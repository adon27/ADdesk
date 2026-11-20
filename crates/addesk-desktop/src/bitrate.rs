//! How the host turns the network's bandwidth estimate into encoder settings
//! (phase 1, task 4.5).
//!
//! str0m's estimator (transport-wide congestion control) reports how many bits
//! per second the path to the viewer can carry. The encoder aims a little below
//! that, so the queue in str0m's pacer (which sends at ~1.1x the estimate) stays
//! short and latency stays low. The one-off sharp frame sent when the screen
//! goes still is far above the normal rate, so it is only sent when the link can
//! get it through quickly.

use std::time::Duration;

/// Highest bitrate the encoder will aim for: the phase-1 LAN target.
pub const MAX_BITRATE: u32 = 12_000_000;
/// Lowest bitrate the encoder will aim for, however bad the link.
pub const MIN_BITRATE: u32 = 500_000;
/// Fraction of the estimate the encoder aims for. The rest is headroom for
/// estimation error, retransmissions and the control channel.
pub const HEADROOM: f64 = 0.9;
/// What the estimator is asked to probe up to: enough that the encoder can reach
/// [`MAX_BITRATE`] after headroom. (+1 rounds up: truncating would leave the
/// target one bit per second short of the cap.)
pub const PROBE_CEILING: u32 = (MAX_BITRATE as f64 / HEADROOM) as u32 + 1;

/// Ignore estimate changes smaller than this fraction of the current target.
const MIN_CHANGE: f64 = 0.05;

/// The sharp frame uses this multiple of the normal target (rate control reacts
/// slowly to a runtime change, so it must be large; see the codec tests)...
const SHARP_BOOST: u32 = 30;
/// ...but never more than this.
const SHARP_MAX: u32 = 250_000_000;
/// The sharp frame must get through the paced link within this long, or it is
/// not sent: a frame stuck in the pacer delays the frames after it.
pub const SHARP_DRAIN_LIMIT: Duration = Duration::from_millis(250);
/// Size assumed for a sharp frame before one has been measured. (Measured at
/// 2560x1440: 51-181 KB, depending on what is on screen.)
const SHARP_SIZE_GUESS: u64 = 200 * 1024;
/// str0m paces media at this multiple of the estimate.
const PACING_FACTOR: f64 = 1.1;

/// The encoder bitrate for a bandwidth estimate (bits per second).
pub fn encoder_target(estimate_bps: u32) -> u32 {
    ((estimate_bps as f64 * HEADROOM) as u32).clamp(MIN_BITRATE, MAX_BITRATE)
}

/// Whether moving from `current` to `new` is worth reconfiguring the encoder.
pub fn worth_changing(current: u32, new: u32) -> bool {
    (new as f64 - current as f64).abs() > current as f64 * MIN_CHANGE
}

/// The bitrate to use for the one sharp frame, given the normal target.
pub fn sharp_bitrate(target: u32) -> u32 {
    target.saturating_mul(SHARP_BOOST).min(SHARP_MAX)
}

/// How long a frame of `bytes` takes to leave str0m's pacer at `estimate_bps`.
pub fn pacing_time(bytes: u64, estimate_bps: u32) -> Duration {
    if estimate_bps == 0 {
        return Duration::MAX;
    }
    Duration::from_secs_f64(bytes as f64 * 8.0 / (estimate_bps as f64 * PACING_FACTOR))
}

/// Whether a sharp frame may be sent now: only if one of the size last seen
/// (or a typical size, before the first) gets through within
/// [`SHARP_DRAIN_LIMIT`] at the current estimate.
pub fn sharp_allowed(estimate_bps: u32, last_sharp_bytes: Option<u64>) -> bool {
    pacing_time(last_sharp_bytes.unwrap_or(SHARP_SIZE_GUESS), estimate_bps) <= SHARP_DRAIN_LIMIT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_follows_the_estimate_with_headroom_and_limits() {
        assert_eq!(encoder_target(10_000_000), 9_000_000);
        assert_eq!(encoder_target(100_000_000), MAX_BITRATE); // fast LAN: capped
        assert_eq!(encoder_target(200_000), MIN_BITRATE); // terrible link: floor
        assert_eq!(encoder_target(0), MIN_BITRATE);
        // The probe ceiling is high enough to reach the cap after headroom.
        assert_eq!(encoder_target(PROBE_CEILING), MAX_BITRATE);
    }

    #[test]
    fn small_changes_are_ignored() {
        assert!(!worth_changing(10_000_000, 10_400_000)); // 4%
        assert!(worth_changing(10_000_000, 10_600_000)); // 6%
        assert!(worth_changing(10_000_000, 8_000_000));
    }

    #[test]
    fn sharp_frame_bitrate_is_boosted_and_capped() {
        assert_eq!(sharp_bitrate(1_000_000), 30_000_000);
        assert_eq!(sharp_bitrate(MAX_BITRATE), SHARP_MAX);
        assert_eq!(sharp_bitrate(u32::MAX), SHARP_MAX); // no overflow
    }

    #[test]
    fn sharp_frame_only_when_the_link_can_take_it() {
        // 181 KB (the largest measured) at a 12 Mbps estimate: ~112 ms. Fine.
        assert!(sharp_allowed(12_000_000, Some(181 * 1024)));
        // The same frame at 2 Mbps would sit in the pacer for ~670 ms. Not sent.
        assert!(!sharp_allowed(2_000_000, Some(181 * 1024)));
        // Before any measurement, a typical frame at the 8 Mbps start: ~186 ms.
        assert!(sharp_allowed(8_000_000, None));
        // No estimate: no sharp frame.
        assert!(!sharp_allowed(0, None));
        assert!(pacing_time(1_100_000, 8_000_000) > Duration::from_millis(990));
    }
}
