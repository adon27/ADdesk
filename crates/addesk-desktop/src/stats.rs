//! Viewer statistics for the on-screen overlay (phase 1, task 6.1).
//!
//! Collects what the viewer sees (decoded frames, received bytes, decode time),
//! what the host reports (`HostStats`), and what the WebRTC stack measures
//! (round-trip time, loss), and turns them into a one-line summary and a
//! detailed multi-line view about once a second.

use std::time::{Duration, Instant};

use addesk_core::proto::ControlMessage;
use addesk_core::transport::NetStats;

/// The two overlay texts.
#[derive(Debug, Clone, PartialEq)]
pub struct StatsText {
    /// Always shown: resolution, frame rate, bitrate, round-trip time.
    pub compact: String,
    /// Shown when the overlay is expanded.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct HostNumbers {
    fps: f32,
    encode_ms: f32,
    kbps: u32,
    target_kbps: u32,
    estimate_kbps: u32,
}

/// Aggregates viewer statistics over one-second windows.
pub struct ViewerStats {
    window: Duration,
    window_start: Instant,
    frames: u32,
    bytes: u64,
    decode: Duration,
    remote: Option<(u32, u32)>,
    host: Option<HostNumbers>,
    net: Option<NetStats>,
}

impl ViewerStats {
    pub fn new(now: Instant) -> Self {
        Self {
            window: Duration::from_secs(1),
            window_start: now,
            frames: 0,
            bytes: 0,
            decode: Duration::ZERO,
            remote: None,
            host: None,
            net: None,
        }
    }

    /// One decoded frame: its encoded size and the time to decode and convert it.
    pub fn on_frame(&mut self, encoded_bytes: usize, decode: Duration) {
        self.frames += 1;
        self.bytes += encoded_bytes as u64;
        self.decode += decode;
    }

    /// A control message from the host. Returns the remote size when it is a
    /// `ScreenInfo`, so the caller can pass it to the UI.
    pub fn on_control(&mut self, msg: &ControlMessage) -> Option<(u32, u32)> {
        match *msg {
            ControlMessage::ScreenInfo { width, height } => {
                self.remote = Some((width, height));
                Some((width, height))
            }
            ControlMessage::HostStats {
                fps,
                encode_ms,
                kbps,
                target_kbps,
                estimate_kbps,
            } => {
                self.host = Some(HostNumbers {
                    fps,
                    encode_ms,
                    kbps,
                    target_kbps,
                    estimate_kbps,
                });
                None
            }
            _ => None,
        }
    }

    pub fn on_net(&mut self, net: NetStats) {
        self.net = Some(net);
    }

    /// If a window has passed, returns the overlay texts and starts a new window.
    pub fn tick(&mut self, now: Instant) -> Option<StatsText> {
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed < self.window {
            return None;
        }
        let secs = elapsed.as_secs_f64();
        let fps = self.frames as f64 / secs;
        let mbps = self.bytes as f64 * 8.0 / 1_000_000.0 / secs;
        let decode_ms = if self.frames > 0 {
            self.decode.as_secs_f64() * 1000.0 / self.frames as f64
        } else {
            0.0
        };
        let text = self.format(fps, mbps, decode_ms);
        self.window_start = now;
        self.frames = 0;
        self.bytes = 0;
        self.decode = Duration::ZERO;
        Some(text)
    }

    fn format(&self, fps: f64, mbps: f64, decode_ms: f64) -> StatsText {
        let res = match self.remote {
            Some((w, h)) => format!("{w}x{h}"),
            None => "?x?".to_string(),
        };
        let rtt = match self.net.and_then(|n| n.rtt_ms) {
            Some(ms) => format!("{ms:.1} ms"),
            None => "-".to_string(),
        };
        let loss = match self.net.and_then(|n| n.loss) {
            Some(l) => format!("{:.1} %", l * 100.0),
            None => "-".to_string(),
        };
        let host = match self.host {
            Some(h) => format!(
                "{:.0} fps   encode {:.1} ms   {:.1} Mbps",
                h.fps,
                h.encode_ms,
                h.kbps as f64 / 1000.0
            ),
            None => "-".to_string(),
        };
        let rate = match self.host {
            Some(h) if h.estimate_kbps > 0 => format!(
                "target {:.1} Mbps of estimated {:.1} Mbps",
                h.target_kbps as f64 / 1000.0,
                h.estimate_kbps as f64 / 1000.0
            ),
            Some(h) => format!("target {:.1} Mbps (no estimate yet)", h.target_kbps as f64 / 1000.0),
            None => "-".to_string(),
        };

        let compact = format!("{res}   {fps:.0} fps   {mbps:.1} Mbps   RTT {rtt}");
        let detail = format!(
            "remote    {res}\n\
             received  {fps:.0} fps   {mbps:.1} Mbps\n\
             decode    {decode_ms:.1} ms/frame (incl. colour conversion)\n\
             host      {host}\n\
             bitrate   {rate}\n\
             network   RTT {rtt}   loss {loss}\n\
             (a still screen sends no frames, so fps drops to 0)"
        );
        StatsText { compact, detail }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_until_a_window_has_passed() {
        let t0 = Instant::now();
        let mut s = ViewerStats::new(t0);
        s.on_frame(1000, Duration::from_millis(5));
        assert!(s.tick(t0 + Duration::from_millis(500)).is_none());
        assert!(s.tick(t0 + Duration::from_secs(1)).is_some());
    }

    #[test]
    fn computes_rates_and_includes_host_and_network() {
        let t0 = Instant::now();
        let mut s = ViewerStats::new(t0);
        assert_eq!(
            s.on_control(&ControlMessage::ScreenInfo {
                width: 2560,
                height: 1440
            }),
            Some((2560, 1440))
        );
        s.on_control(&ControlMessage::HostStats {
            fps: 29.6,
            encode_ms: 21.04,
            kbps: 8000,
            target_kbps: 10_800,
            estimate_kbps: 12_000,
        });
        s.on_net(NetStats {
            rtt_ms: Some(1.3),
            loss: Some(0.0),
        });
        // 30 frames of 25 kB in one second = 30 fps, 6.0 Mbps; 4 ms each.
        for _ in 0..30 {
            s.on_frame(25_000, Duration::from_millis(4));
        }
        let t = s.tick(t0 + Duration::from_secs(1)).unwrap();
        assert_eq!(t.compact, "2560x1440   30 fps   6.0 Mbps   RTT 1.3 ms");
        assert!(t.detail.contains("decode    4.0 ms/frame"), "{}", t.detail);
        assert!(t.detail.contains("host      30 fps   encode 21.0 ms   8.0 Mbps"), "{}", t.detail);
        assert!(t.detail.contains("loss 0.0 %"), "{}", t.detail);
        assert!(
            t.detail.contains("bitrate   target 10.8 Mbps of estimated 12.0 Mbps"),
            "{}",
            t.detail
        );
    }

    #[test]
    fn counters_reset_each_window() {
        let t0 = Instant::now();
        let mut s = ViewerStats::new(t0);
        for _ in 0..10 {
            s.on_frame(1000, Duration::from_millis(1));
        }
        s.tick(t0 + Duration::from_secs(1)).unwrap();
        // A still second: no frames.
        let t = s.tick(t0 + Duration::from_secs(2)).unwrap();
        assert!(t.compact.contains("   0 fps   0.0 Mbps"), "{}", t.compact);
    }
}
