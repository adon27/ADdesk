//! Transport over WebRTC (`str0m`), driven by a `tokio` UDP loop.
//!
//! Signaling comes in as a [`SignalLink`], from a LAN TCP connection or the
//! Worker (`crate::signal`). The host sends an SDP offer, the viewer answers,
//! and both **trickle** their ICE candidates: each is sent as its own message
//! when it is found, rather than all inside the SDP. Today that is one host
//! candidate each; STUN and TURN candidates (phase 2 task 6) take a while to
//! gather and simply follow later. Then all media and control run over a
//! single UDP socket as a normal WebRTC session, DTLS-SRTP encrypted end to end.
//! If signaling ends after the connection is up, the session carries on.
//!
//! - The **host** is the offerer. It adds a reliable "control" data channel and
//!   one send-only H.264 video track, then streams encoded frames.
//! - The **viewer** is the answerer. It receives video frames (handed back as
//!   Annex B H.264 for the decoder) and control messages.
//!
//! str0m is sans-IO: every mutation of the `Rtc` must be followed by draining
//! `poll_output` to `Output::Timeout` before the next one. The run loop here
//! drains first, then waits for exactly one of {timeout, UDP packet, app data}
//! and applies it as a single mutation.

use std::net::{IpAddr, SocketAddr};
use std::sync::Once;
use std::time::Instant;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::signal::{PeerMessage, SignalLink};

use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::ChannelId;
use str0m::media::{Direction, KeyframeRequestKind, MediaKind, MediaTime, Mid};
use str0m::net::{Protocol, Receive};
use str0m::bwe::{Bitrate, BweKind};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

use addesk_proto::input::{InputPacket, Lane, MoveFilter, Sequencer};
use addesk_proto::{wire, ControlMessage, InputEvent, PROTOCOL_VERSION};
use str0m::channel::{ChannelConfig, Reliability};

/// Label of the reliable control channel (both directions).
const CONTROL_LABEL: &str = "control";
/// Label of the reliable, ordered input channel (keys, buttons, wheel, and the
/// position a click belongs to).
const INPUT_LABEL: &str = "input";
/// Label of the unordered, no-retransmit channel for free mouse movement.
const MOVES_LABEL: &str = "input-moves";

/// Handles the host side uses to talk to the rest of the app.
pub struct HostHandles {
    /// Encoded H.264 frames (Annex B) to send to the viewer, in order.
    pub video_rx: mpsc::Receiver<Vec<u8>>,
    /// Pulsed when the viewer needs a fresh key frame; the capture loop should
    /// make its next encoded frame an IDR.
    pub force_keyframe_tx: mpsc::UnboundedSender<()>,
    /// Input events received from the viewer, to inject on this machine.
    pub input_tx: mpsc::UnboundedSender<InputEvent>,
    /// Extra control messages for the viewer (for example `HostStats`). Sent
    /// once the control channel is open; earlier ones wait in the channel.
    pub control_out_rx: mpsc::UnboundedReceiver<ControlMessage>,
    /// Control messages from the viewer, other than `RequestKeyFrame` (which
    /// the transport handles itself): for example the latency probe's
    /// `ProbeMotion`. Dropping the receiver is fine; they are then ignored.
    pub control_in_tx: mpsc::UnboundedSender<ControlMessage>,
    /// The network's estimate of the bandwidth available for sending, in bits
    /// per second (0 until the first estimate). The capture side sets the
    /// encoder's bitrate from it. A watch channel: only the latest value matters.
    pub estimate_tx: tokio::sync::watch::Sender<u32>,
    /// The highest video bitrate the host wants (bits per second). The
    /// estimator probes up to this, and no further.
    pub max_bitrate_bps: u32,
}

/// Where the bandwidth estimate starts, before any feedback has arrived. Media
/// is paced at about 1.1x the estimate, so too low a start makes the first key
/// frame slow to arrive; too high risks loss on a slow link until the estimator
/// backs off. 8 Mbps suits the LAN target of phase 1.
pub const INITIAL_ESTIMATE_BPS: u32 = 8_000_000;

/// Handles the viewer side uses to talk to the rest of the app.
pub struct ViewerHandles {
    /// H.264 frames (Annex B) received from the host, ready to decode.
    pub video_tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Control messages received from the host (for example `ScreenInfo`).
    pub control_tx: mpsc::UnboundedSender<ControlMessage>,
    /// Input events to send to the host (mouse and keyboard).
    pub input_rx: mpsc::UnboundedReceiver<InputEvent>,
    /// Network statistics from the WebRTC stack, about once a second.
    pub net_tx: mpsc::UnboundedSender<NetStats>,
    /// Control messages to send to the host (for example `ProbeMotion`). Sent
    /// once the control channel is open; earlier ones wait.
    pub control_out_rx: mpsc::UnboundedReceiver<ControlMessage>,
}

/// Network statistics the viewer reports for its overlay.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NetStats {
    /// Round-trip time to the host, if str0m has measured it.
    pub rtt_ms: Option<f32>,
    /// Fraction of incoming packets lost (0.0..=1.0), if known.
    pub loss: Option<f32>,
}

/// A transport error.
#[derive(Debug)]
pub enum TransportError {
    Io(std::io::Error),
    Rtc(str0m::RtcError),
    /// An SDP or candidate error from str0m, kept as text.
    Sdp(String),
    /// The offer had no changes to apply.
    NoChanges,
    /// Signaling ended before the connection was up.
    SignalingClosed,
    /// No connection within [`CONNECT_TIMEOUT`].
    ConnectTimeout,
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportError::Io(e) => write!(f, "io: {e}"),
            TransportError::Rtc(e) => write!(f, "rtc: {e}"),
            TransportError::Sdp(e) => write!(f, "sdp: {e}"),
            TransportError::NoChanges => write!(f, "no SDP changes to apply"),
            TransportError::SignalingClosed => write!(f, "signaling ended before the connection was up"),
            TransportError::ConnectTimeout => {
                write!(f, "no connection within {} s", CONNECT_TIMEOUT.as_secs())
            }
        }
    }
}

/// How long setting up a session may take, from the first signaling message
/// to a working connection.
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Adds a local candidate and trickles it to the other end.
fn trickle_local(rtc: &mut Rtc, signal: &SignalLink, candidate: Candidate) {
    // `None` means str0m already had an equivalent one.
    if let Some(c) = rtc.add_local_candidate(candidate) {
        let _ = signal.tx.send(PeerMessage::Candidate { candidate: c.to_sdp_string() });
    }
}

/// Parses a trickled candidate; bad ones are logged and dropped.
fn parse_remote_candidate(text: &str) -> Option<Candidate> {
    match Candidate::from_sdp_string(text) {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::warn!("ignored a bad remote candidate {text:?}: {e}");
            None
        }
    }
}

impl std::error::Error for TransportError {}

impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        TransportError::Io(e)
    }
}
impl From<str0m::RtcError> for TransportError {
    fn from(e: str0m::RtcError) -> Self {
        TransportError::Rtc(e)
    }
}

/// One-time process setup for the transport: the crypto backend, and on
/// Windows 1 ms timer resolution (see [`use_1ms_timers`]).
fn install_crypto() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = str0m::crypto::from_feature_flags().install_process_default();
        use_1ms_timers();
    });
}

#[cfg(windows)]
#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(period: u32) -> u32;
}

/// Asks Windows for 1 ms timer resolution for this process.
///
/// By default Windows wakes sleeping threads on a 15.6 ms tick: every short
/// tokio sleep took ~15.9 ms on the dev laptop (`examples/timer_resolution.rs`).
/// str0m's pacer needs wakeups every few milliseconds; on the coarse tick it
/// sent bandwidth probes far slower than intended, the probes "measured" about
/// 0.7 Mbps even on loopback, and the estimate collapsed to that. With 1 ms
/// resolution the same sleeps take 2-6 ms. Real-time media apps do this (Chrome
/// does during playback); since Windows 10 2004 it affects only this process and
/// ends with it.
pub fn use_1ms_timers() {
    #[cfg(windows)]
    {
        // SAFETY: timeBeginPeriod takes a plain integer and has no preconditions.
        let rc = unsafe { timeBeginPeriod(1) };
        if rc != 0 {
            tracing::warn!("timeBeginPeriod(1) failed ({rc}); pacing will be coarse");
        }
    }
}

/// Runs the host for one viewer: negotiates over `signal`, then streams video
/// and serves the control channel until the connection ends.
///
/// `advertise_ip` is the address the viewer can reach this host at (the UDP ICE
/// candidate uses it). `screen_size` is announced to the viewer as `ScreenInfo`.
pub async fn run_host(
    mut signal: SignalLink,
    advertise_ip: IpAddr,
    screen_size: (u32, u32),
    mut handles: HostHandles,
) -> Result<(), TransportError> {
    install_crypto();

    let udp = bind_udp(SocketAddr::new(advertise_ip, 0))?;
    let udp_addr = SocketAddr::new(advertise_ip, udp.local_addr()?.port());

    // Bandwidth estimation (transport-wide congestion control). It also turns on
    // str0m's pacer: media leaves at ~1.1x the estimate in bursts of at most
    // 63 KB, instead of a whole frame at once.
    let initial = INITIAL_ESTIMATE_BPS.min(handles.max_bitrate_bps.max(1));
    let mut rtc = Rtc::builder()
        .clear_codecs()
        .enable_h264(true)
        .enable_bwe(Some(Bitrate::bps(initial as u64)))
        .build(Instant::now());
    // No minimum (no padding just to keep a rate up while the screen is
    // still); probe up to the host's ceiling.
    rtc.bwe()
        .set_bitrate(Bitrate::ZERO, Bitrate::bps(handles.max_bitrate_bps as u64));

    // Offer: a reliable control channel, a reliable input channel, and a
    // send-only H.264 track.
    let mut change = rtc.sdp_api();
    let control_cid = change.add_channel(CONTROL_LABEL.to_string());
    let input_cid = change.add_channel(INPUT_LABEL.to_string());
    // Mouse moves: unordered, never retransmitted. A lost move is replaced by
    // the next one, and nothing waits behind it (task 5.4).
    let moves_cid = change.add_channel_with_config(ChannelConfig {
        label: MOVES_LABEL.to_string(),
        ordered: false,
        reliability: Reliability::MaxRetransmits { retransmits: 0 },
        ..Default::default()
    });
    let mut move_filter = MoveFilter::new();
    let mid = change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().ok_or(TransportError::NoChanges)?;
    let sent = signal.tx.send(PeerMessage::Offer { sdp: offer.to_sdp_string(), ice_restart: false });
    sent.map_err(|_| TransportError::SignalingClosed)?;

    // Trickle ICE: candidates go out after the offer, one message each.
    let candidate =
        Candidate::host(udp_addr, "udp").map_err(|e| TransportError::Sdp(e.to_string()))?;
    trickle_local(&mut rtc, &signal, candidate);
    let _ = signal.tx.send(PeerMessage::EndOfCandidates);

    // Until the answer arrives, the offer is pending and remote candidates wait.
    let mut pending = Some(pending);
    let mut early_candidates: Vec<Candidate> = Vec::new();
    let mut signal_open = true;
    let deadline = Instant::now() + CONNECT_TIMEOUT;

    let start = Instant::now();
    let mut connected = false;
    let mut control_open = false;
    let mut buf = vec![0u8; 2000];

    loop {
        // Drain all pending output, then stop at the next timeout.
        let timeout = loop {
            match rtc.poll_output()? {
                Output::Timeout(t) => break t,
                Output::Transmit(t) => {
                    udp.send_to(&t.contents, t.destination).await?;
                }
                Output::Event(event) => match event {
                    Event::Connected => {
                        connected = true;
                        tracing::info!("host: connected");
                        // Frames queued before anyone was watching are stale (and
                        // may predate the screen as it is now): drop them and ask
                        // the capture side for a key frame of the current picture.
                        while handles.video_rx.try_recv().is_ok() {}
                        let _ = handles.force_keyframe_tx.send(());
                    }
                    Event::ChannelOpen(id, _) if id == control_cid => {
                        control_open = true;
                        send_control(
                            &mut rtc,
                            control_cid,
                            &ControlMessage::Hello {
                                protocol_version: PROTOCOL_VERSION,
                            },
                        );
                        send_control(
                            &mut rtc,
                            control_cid,
                            &ControlMessage::ScreenInfo {
                                width: screen_size.0,
                                height: screen_size.1,
                            },
                        );
                    }
                    Event::ChannelData(d) if d.id == control_cid => {
                        match wire::decode::<ControlMessage>(&d.data) {
                            Ok(ControlMessage::RequestKeyFrame) => {
                                let _ = handles.force_keyframe_tx.send(());
                            }
                            Ok(msg) => {
                                let _ = handles.control_in_tx.send(msg);
                            }
                            Err(_) => {}
                        }
                    }
                    Event::ChannelData(d) if d.id == input_cid || d.id == moves_cid => {
                        let lane = if d.id == moves_cid { Lane::Moves } else { Lane::Reliable };
                        if let Ok(packet) = wire::decode::<InputPacket>(&d.data) {
                            for event in move_filter.accept(lane, packet) {
                                let _ = handles.input_tx.send(event);
                            }
                        }
                    }
                    // The viewer's str0m asks for a key frame (e.g. after loss).
                    // The bandwidth estimate: hand the latest to the encoder side.
                    Event::EgressBitrateEstimate(kind) => {
                        let estimate = match kind {
                            BweKind::Twcc { estimate, .. } => Some(estimate),
                            BweKind::Remb { estimate, .. } => Some(estimate),
                            _ => None, // BweKind is non-exhaustive
                        };
                        if let Some(e) = estimate {
                            let bps = e.as_u64().min(u32::MAX as u64) as u32;
                            handles.estimate_tx.send_replace(bps);
                        }
                    }
                    Event::KeyframeRequest(_) => {
                        let _ = handles.force_keyframe_tx.send(());
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        tracing::info!("host: viewer disconnected");
                        return Ok(());
                    }
                    _ => {}
                },
            }
        };

        if !rtc.is_alive() {
            break;
        }
        if !connected && Instant::now() >= deadline {
            return Err(TransportError::ConnectTimeout);
        }

        // While connecting, also wake at the deadline.
        let wake = if connected { timeout } else { timeout.min(deadline) };
        let sleep = precise_sleep_until(wake);
        tokio::select! {
            _ = sleep => {
                rtc.handle_input(Input::Timeout(Instant::now()))?;
            }
            msg = signal.rx.recv(), if signal_open => match msg {
                None => {
                    signal_open = false;
                    if !connected {
                        return Err(TransportError::SignalingClosed);
                    }
                    tracing::info!("host: signaling ended; the session carries on");
                }
                Some(PeerMessage::Answer { sdp }) => match pending.take() {
                    Some(p) => {
                        let answer = SdpAnswer::from_sdp_string(&sdp)
                            .map_err(|e| TransportError::Sdp(e.to_string()))?;
                        rtc.sdp_api().accept_answer(p, answer)?;
                        tracing::info!("host: negotiated; waiting for connection");
                        for c in early_candidates.drain(..) {
                            rtc.add_remote_candidate(c);
                        }
                    }
                    None => tracing::warn!("host: ignored a second answer"),
                },
                Some(PeerMessage::Candidate { candidate }) => {
                    if let Some(c) = parse_remote_candidate(&candidate) {
                        if pending.is_some() {
                            early_candidates.push(c);
                        } else {
                            rtc.add_remote_candidate(c);
                        }
                    }
                }
                Some(PeerMessage::EndOfCandidates) => {}
                Some(other) => tracing::debug!("host: ignored signaling message {other:?}"),
            },
            r = udp.recv_from(&mut buf) => {
                let (n, source) = r?;
                let destination = udp.local_addr()?;
                if let Ok(contents) = (&buf[..n]).try_into() {
                    rtc.handle_input(Input::Receive(
                        Instant::now(),
                        Receive { proto: Protocol::Udp, source, destination, contents },
                    ))?;
                }
            }
            Some(msg) = handles.control_out_rx.recv(), if control_open => {
                send_control(&mut rtc, control_cid, &msg);
            }
            maybe = handles.video_rx.recv(), if connected => {
                match maybe {
                    Some(data) => write_video(&mut rtc, mid, start, data),
                    None => {
                        tracing::info!("host: capture ended");
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Runs the viewer: negotiates with the host over `signal`, then feeds received
/// video and control messages back through `handles` until the connection ends.
///
/// `local_ip` is this machine's address the host can reach (its ICE candidate).
pub async fn run_viewer(
    mut signal: SignalLink,
    local_ip: IpAddr,
    mut handles: ViewerHandles,
) -> Result<(), TransportError> {
    install_crypto();
    let deadline = Instant::now() + CONNECT_TIMEOUT;

    // The host speaks first, with its offer. Candidates normally follow it,
    // but any that arrive first are kept.
    let mut early_candidates: Vec<Candidate> = Vec::new();
    let offer = loop {
        let msg = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), signal.rx.recv())
            .await
            .map_err(|_| TransportError::ConnectTimeout)?;
        match msg {
            None => return Err(TransportError::SignalingClosed),
            Some(PeerMessage::Offer { sdp, .. }) => {
                break SdpOffer::from_sdp_string(&sdp).map_err(|e| TransportError::Sdp(e.to_string()))?;
            }
            Some(PeerMessage::Candidate { candidate }) => early_candidates.extend(parse_remote_candidate(&candidate)),
            Some(other) => tracing::debug!("viewer: ignored signaling message {other:?} before the offer"),
        }
    };

    let udp = bind_udp(SocketAddr::new(local_ip, 0))?;
    let udp_addr = SocketAddr::new(local_ip, udp.local_addr()?.port());

    let mut rtc = Rtc::builder()
        .clear_codecs()
        .enable_h264(true)
        // PeerStats (RTT, loss) about once a second, for the overlay.
        .set_stats_interval(Some(std::time::Duration::from_secs(1)))
        .build(Instant::now());

    let answer = rtc
        .sdp_api()
        .accept_offer(offer)
        .map_err(|e| TransportError::Sdp(e.to_string()))?;
    let sent = signal.tx.send(PeerMessage::Answer { sdp: answer.to_sdp_string() });
    sent.map_err(|_| TransportError::SignalingClosed)?;
    for c in early_candidates {
        rtc.add_remote_candidate(c);
    }
    // Trickle ICE: our candidates follow the answer.
    let candidate =
        Candidate::host(udp_addr, "udp").map_err(|e| TransportError::Sdp(e.to_string()))?;
    trickle_local(&mut rtc, &signal, candidate);
    let _ = signal.tx.send(PeerMessage::EndOfCandidates);
    tracing::info!("viewer: negotiated; waiting for video");
    let mut signal_open = true;
    let mut connected = false;

    let mut video_mid: Option<Mid> = None;
    // The input channels' ids, learned when the host opens them.
    let mut input_cid: Option<ChannelId> = None;
    let mut moves_cid: Option<ChannelId> = None;
    let mut control_cid: Option<ChannelId> = None;
    // Numbers input events and picks their channel (task 5.4).
    let mut sequencer = Sequencer::new();
    let mut buf = vec![0u8; 2000];

    loop {
        let timeout = loop {
            match rtc.poll_output()? {
                Output::Timeout(t) => break t,
                Output::Transmit(t) => {
                    udp.send_to(&t.contents, t.destination).await?;
                }
                Output::Event(event) => match event {
                    Event::Connected => {
                        connected = true;
                        tracing::info!("viewer: connected");
                    }
                    Event::ChannelOpen(id, label) if label == INPUT_LABEL => input_cid = Some(id),
                    Event::ChannelOpen(id, label) if label == MOVES_LABEL => moves_cid = Some(id),
                    Event::ChannelOpen(id, label) if label == CONTROL_LABEL => control_cid = Some(id),
                    Event::PeerStats(s) => {
                        // PeerStats.rtt comes from congestion feedback, which
                        // only the sender has; a viewer falls back to the ICE
                        // pair's STUN round-trip time.
                        let rtt = s.rtt.or_else(|| {
                            s.selected_candidate_pair
                                .as_ref()
                                .and_then(|p| p.current_round_trip_time)
                        });
                        let _ = handles.net_tx.send(NetStats {
                            rtt_ms: rtt.map(|d| d.as_secs_f32() * 1000.0),
                            loss: s.ingress_loss_fraction,
                        });
                    }
                    Event::MediaAdded(m) => video_mid = Some(m.mid),
                    Event::MediaData(d) => {
                        // A gap means the last frame was incomplete: ask for a
                        // fresh key frame so the decoder can resync.
                        if !d.contiguous {
                            if let Some(mut w) = video_mid.and_then(|mid| rtc.writer(mid)) {
                                let _ = w.request_keyframe(None, KeyframeRequestKind::Pli);
                            }
                        }
                        let _ = handles.video_tx.send(d.data.to_vec());
                    }
                    Event::ChannelData(d) => {
                        if let Ok(msg) = wire::decode::<ControlMessage>(&d.data) {
                            let _ = handles.control_tx.send(msg);
                        }
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        tracing::info!("viewer: host disconnected");
                        return Ok(());
                    }
                    _ => {}
                },
            }
        };

        if !rtc.is_alive() {
            break;
        }

        if !connected && Instant::now() >= deadline {
            return Err(TransportError::ConnectTimeout);
        }
        let wake = if connected { timeout } else { timeout.min(deadline) };
        let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(wake));
        tokio::select! {
            _ = sleep => {
                rtc.handle_input(Input::Timeout(Instant::now()))?;
            }
            msg = signal.rx.recv(), if signal_open => match msg {
                None => {
                    signal_open = false;
                    if !connected {
                        return Err(TransportError::SignalingClosed);
                    }
                    tracing::info!("viewer: signaling ended; the session carries on");
                }
                Some(PeerMessage::Candidate { candidate }) => {
                    if let Some(c) = parse_remote_candidate(&candidate) {
                        rtc.add_remote_candidate(c);
                    }
                }
                Some(PeerMessage::EndOfCandidates) => {}
                Some(other) => tracing::debug!("viewer: ignored signaling message {other:?}"),
            },
            r = udp.recv_from(&mut buf) => {
                let (n, source) = r?;
                let destination = udp.local_addr()?;
                if let Ok(contents) = (&buf[..n]).try_into() {
                    rtc.handle_input(Input::Receive(
                        Instant::now(),
                        Receive { proto: Protocol::Udp, source, destination, contents },
                    ))?;
                }
            }
            // A closed input source (None) just disables this branch: a viewer
            // that stops sending input keeps watching.
            Some(msg) = handles.control_out_rx.recv(), if control_cid.is_some() => {
                send_control(&mut rtc, control_cid.unwrap(), &msg);
            }
            Some(event) = handles.input_rx.recv(), if input_cid.is_some() => {
                let reliable = input_cid.unwrap();
                for (lane, packet) in sequencer.route(event) {
                    let cid = match lane {
                        Lane::Reliable => reliable,
                        // Free moves only ever go on the moves channel: on the
                        // reliable one the host would take them for a click's
                        // pinned position. Until it opens (a moment at session
                        // start) they are dropped; clicks still carry their own
                        // position.
                        Lane::Moves => match moves_cid {
                            Some(cid) => cid,
                            None => continue,
                        },
                    };
                    send_input(&mut rtc, cid, &packet);
                }
            }
        }
    }
    Ok(())
}

/// Below this, the host loop does not trust an OS sleep to wake it on time.
const SPIN_BELOW: std::time::Duration = std::time::Duration::from_millis(2);

/// Waits until `deadline` more precisely than a plain sleep.
///
/// Even with 1 ms timers a tokio sleep wakes ~1-2 ms late, and str0m's pacer
/// releases about one probe packet per wakeup. Probes then measure the wakeup
/// rate (~1200 bytes per ~2 ms, about 4.8 Mbps), not the link, and the bandwidth
/// estimate plateaus there. So the last [`SPIN_BELOW`] before a deadline is
/// spent yielding to the runtime rather than sleeping. Yielding keeps the other
/// `select!` branches (incoming packets, new frames) polled, and costs CPU only
/// while deadlines are that close, i.e. while media or probes are being paced.
async fn precise_sleep_until(deadline: Instant) {
    // ADDESK_NO_SPIN=1 turns the spin off (for measuring what it costs).
    static NO_SPIN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *NO_SPIN.get_or_init(|| std::env::var_os("ADDESK_NO_SPIN").is_some()) {
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
        return;
    }
    let now = Instant::now();
    if deadline > now + SPIN_BELOW {
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline - SPIN_BELOW)).await;
    }
    while Instant::now() < deadline {
        tokio::task::yield_now().await;
    }
}

/// UDP socket buffer size. Without bandwidth estimation str0m sends a whole
/// frame as one burst (the host now paces in bursts of at most 63 KB, but the
/// large buffers stay as a safety margin), and a full-screen key frame can
/// be several megabytes. Windows' default 64 KB receive buffer overflows on
/// such a burst, which turns into loss, key-frame requests and multi-second
/// stalls. 8 MB holds the largest frames.
const UDP_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Binds a non-blocking UDP socket with large send and receive buffers.
fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(SockProtocol::UDP))?;
    // Best effort: the OS may cap the size; a smaller buffer still works.
    let _ = socket.set_recv_buffer_size(UDP_BUFFER_BYTES);
    let _ = socket.set_send_buffer_size(UDP_BUFFER_BYTES);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    tracing::debug!(
        "udp buffers: recv {:?}, send {:?}",
        socket.recv_buffer_size(),
        socket.send_buffer_size()
    );
    UdpSocket::from_std(socket.into())
}

/// Writes one encoded H.264 frame to the video track. str0m packetizes the
/// Annex B data into RTP and detects key frames from the bitstream itself.
fn write_video(rtc: &mut Rtc, mid: Mid, start: Instant, data: Vec<u8>) {
    let Some(writer) = rtc.writer(mid) else {
        return;
    };
    let Some(pt) = writer.payload_params().next().map(|p| p.pt()) else {
        return;
    };
    // Video media time runs at 90 kHz.
    let rtp_time = MediaTime::from_90khz((start.elapsed().as_secs_f64() * 90_000.0) as u64);
    if let Err(e) = writer.write(pt, Instant::now(), rtp_time, data) {
        tracing::warn!("host: video write failed: {e}");
    }
}

/// Sends a control message on the reliable data channel, if it is open.
fn send_control(rtc: &mut Rtc, cid: ChannelId, msg: &ControlMessage) {
    if let Ok(bytes) = wire::encode(msg) {
        if let Some(mut channel) = rtc.channel(cid) {
            let _ = channel.write(true, &bytes);
        }
    }
}

/// Sends an input packet on an input data channel, if it is open.
fn send_input(rtc: &mut Rtc, cid: ChannelId, packet: &InputPacket) {
    if let Ok(bytes) = wire::encode(packet) {
        if let Some(mut channel) = rtc.channel(cid) {
            let _ = channel.write(true, &bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use addesk_capture::Frame;
    use addesk_codec::{H264Encoder, VideoEncoder};
    use std::time::Duration;

    fn solid_frame(w: u32, h: u32) -> Frame {
        // A simple two-tone frame so the encoder produces real, varying content.
        let mut data = vec![0u8; (w * h * 4) as usize];
        for (i, px) in data.chunks_exact_mut(4).enumerate() {
            let on = (i / 16) % 2 == 0;
            px[0] = if on { 200 } else { 40 }; // B
            px[1] = 60; // G
            px[2] = if on { 40 } else { 200 }; // R
            px[3] = 255;
        }
        Frame {
            width: w,
            height: h,
            stride: w * 4,
            data,
        }
    }

    /// Regression guard for task 4.5: on loopback the bandwidth estimate must
    /// climb well above its 8 Mbps start. With coarse wakeups (no 1 ms timers, or
    /// no spinning before pacer deadlines) it plateaued at ~4.8 Mbps or
    /// collapsed below 1 Mbps, because probes measured our wakeup rate rather
    /// than the link. `--nocapture` prints the trajectory.
    #[tokio::test(flavor = "multi_thread")]
    async fn bwe_climbs_above_its_start_on_loopback() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (host_link, viewer_link) = SignalLink::pair();
        let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (fk_tx, _fk_rx) = mpsc::unbounded_channel::<()>();
        let (input_tx, _input_rx) = mpsc::unbounded_channel::<InputEvent>();
        let (_ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<ControlMessage>();
        let (estimate_tx, estimate_rx) = tokio::sync::watch::channel(0u32);
        let ceiling = 13_333_334u32;
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (640, 360),
            HostHandles {
                video_rx,
                force_keyframe_tx: fk_tx,
                input_tx,
                control_out_rx: ctrl_rx,
                control_in_tx: mpsc::unbounded_channel().0,
                estimate_tx,
                max_bitrate_bps: ceiling,
            },
        ));
        let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (ctx, _crx) = mpsc::unbounded_channel::<ControlMessage>();
        let (_itx, irx) = mpsc::unbounded_channel::<InputEvent>();
        let (ntx, _nrx) = mpsc::unbounded_channel::<NetStats>();
        let (_cotx, corx) = mpsc::unbounded_channel::<ControlMessage>();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: vtx,
                control_tx: ctx,
                input_rx: irx,
                net_tx: ntx,
                control_out_rx: corx,
            },
        ));
        tokio::spawn(async move { while vrx.recv().await.is_some() {} });
        // ~30 fps of changing 640x360 content.
        tokio::task::spawn_blocking(move || {
            let mut enc = H264Encoder::new(4_000_000, 30.0).unwrap();
            for i in 0..300u32 {
                let mut f = solid_frame(640, 360);
                for px in f.data.chunks_exact_mut(4).skip((i as usize * 997) % 200_000).take(20_000) {
                    px[1] = (i * 7) as u8;
                }
                let e = enc.encode(&f, i == 0).unwrap();
                if video_tx.blocking_send(e.data).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(33));
            }
        });
        let start = std::time::Instant::now();
        let mut samples = Vec::new();
        while start.elapsed() < Duration::from_secs(3) {
            tokio::time::sleep(Duration::from_millis(250)).await;
            samples.push(*estimate_rx.borrow() as f64 / 1e6);
        }
        println!(
            "estimate every 0.25 s (Mbps): {}",
            samples.iter().map(|m| format!("{m:.1}")).collect::<Vec<_>>().join(" ")
        );
        host.abort();
        viewer.abort();
        let best = samples.iter().cloned().fold(0.0, f64::max);
        assert!(
            best >= 10.0,
            "estimate never got above {best:.1} Mbps on loopback (start: 8 Mbps): \
             pacing is probably limited by timer wakeups"
        );
    }

    /// Host and viewer connect over loopback UDP and a real WebRTC/DTLS session,
    /// signaling over a real LAN TCP link with trickled candidates; the viewer
    /// receives both the `ScreenInfo` control message and H.264 video.
    #[tokio::test]
    async fn host_and_viewer_connect_and_stream() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let listener = tokio::net::TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (host_link, viewer_link) = tokio::join!(
            crate::signal::lan::accept(&listener),
            crate::signal::lan::connect(SocketAddr::new(ip, port))
        );
        let (host_link, viewer_link) = (host_link.unwrap(), viewer_link.unwrap());

        // Host side.
        let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (fk_tx, mut fk_rx) = mpsc::unbounded_channel::<()>();
        let (host_input_tx, mut host_input_rx) = mpsc::unbounded_channel::<InputEvent>();
        let (ctrl_out_tx, ctrl_out_rx) = mpsc::unbounded_channel::<ControlMessage>();
        // Queued before the channel opens: must still arrive.
        let host_stats = ControlMessage::HostStats {
            fps: 30.0,
            encode_ms: 12.5,
            kbps: 4000,
            target_kbps: 4500,
            estimate_kbps: 5000,
        };
        ctrl_out_tx.send(host_stats.clone()).unwrap();
        let (estimate_tx, mut estimate_rx) = tokio::sync::watch::channel(0u32);
        let (host_ctrl_in_tx, mut host_ctrl_in_rx) = mpsc::unbounded_channel::<ControlMessage>();
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (320, 240),
            HostHandles {
                video_rx,
                force_keyframe_tx: fk_tx,
                input_tx: host_input_tx,
                control_out_rx: ctrl_out_rx,
                control_in_tx: host_ctrl_in_tx,
                estimate_tx,
                max_bitrate_bps: 12_000_000,
            },
        ));

        // Viewer side.
        let (recv_video_tx, mut recv_video_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (recv_ctrl_tx, mut recv_ctrl_rx) = mpsc::unbounded_channel::<ControlMessage>();
        let (send_input_tx, send_input_rx) = mpsc::unbounded_channel::<InputEvent>();
        let (net_tx, mut net_rx) = mpsc::unbounded_channel::<NetStats>();
        let (viewer_ctrl_tx, viewer_ctrl_rx) = mpsc::unbounded_channel::<ControlMessage>();
        // Queued before the channel opens: must still reach the host.
        viewer_ctrl_tx.send(ControlMessage::ProbeMotion { on: true }).unwrap();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: recv_video_tx,
                control_tx: recv_ctrl_tx,
                input_rx: send_input_rx,
                net_tx,
                control_out_rx: viewer_ctrl_rx,
            },
        ));

        // Feed a short stream of real H.264 frames (frame 0 is a key frame).
        tokio::spawn(async move {
            let mut enc = H264Encoder::new(2_000_000, 30.0).unwrap();
            let frame = solid_frame(320, 240);
            // Keep feeding for the whole test (it aborts the tasks at the end).
            for i in 0..1500u32 {
                let e = enc.encode(&frame, i == 0).unwrap();
                if video_tx.send(e.data).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        // The viewer should receive a ScreenInfo control message.
        let ctrl = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match recv_ctrl_rx.recv().await {
                    Some(ControlMessage::ScreenInfo { width, height }) => {
                        return Some((width, height))
                    }
                    Some(_) => continue,
                    None => return None,
                }
            }
        })
        .await
        .expect("timed out waiting for ScreenInfo");
        assert_eq!(ctrl, Some((320, 240)));

        // Control messages flow viewer -> host too (the latency probe needs it).
        let from_viewer = tokio::time::timeout(Duration::from_secs(10), host_ctrl_in_rx.recv())
            .await
            .expect("viewer's control message never reached the host");
        assert_eq!(from_viewer, Some(ControlMessage::ProbeMotion { on: true }));

        // On connect the host drops frames queued before anyone was watching and
        // asks the capture side for a fresh key frame.
        let pulse = tokio::time::timeout(Duration::from_secs(10), fk_rx.recv())
            .await
            .expect("no key-frame request when the viewer connected");
        assert_eq!(pulse, Some(()));

        // ...and at least one video frame.
        let frame = tokio::time::timeout(Duration::from_secs(10), recv_video_rx.recv())
            .await
            .expect("timed out waiting for video");
        assert!(
            frame.map(|f| !f.is_empty()).unwrap_or(false),
            "viewer received no video data"
        );

        // Input flows the other way: the viewer sends an event, the host gets it.
        let sent = InputEvent::Key {
            hid_usage: 0x04, // 'a'
            pressed: true,
        };
        // Send a few times; the input channel may still be opening on the first.
        // Then a mouse sequence (task 5.4): moves, a click, and free moves that
        // can only arrive through the unordered "input-moves" channel.
        let press = InputEvent::MouseButton {
            button: addesk_proto::MouseButton::Left,
            pressed: true,
        };
        let release = InputEvent::MouseButton {
            button: addesk_proto::MouseButton::Left,
            pressed: false,
        };
        tokio::spawn(async move {
            for _ in 0..20 {
                if send_input_tx.send(sent).is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            for i in 0..=10u32 {
                let t = i as f32 / 10.0;
                let _ = send_input_tx.send(InputEvent::MouseMove { x: 0.1 + 0.15 * t, y: 0.1 + 0.65 * t });
            }
            let _ = send_input_tx.send(press);
            let _ = send_input_tx.send(release);
            for _ in 0..20 {
                let _ = send_input_tx.send(InputEvent::MouseMove { x: 0.6, y: 0.4 });
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let got = tokio::time::timeout(Duration::from_secs(10), host_input_rx.recv())
            .await
            .expect("timed out waiting for input event at the host");
        assert_eq!(got, Some(sent), "host received the wrong input event");

        // The click lands at the last position before it, and the free moves
        // after it arrive.
        let mouse = tokio::time::timeout(Duration::from_secs(10), async {
            let mut events = Vec::new();
            while let Some(e) = host_input_rx.recv().await {
                let done = matches!(e, InputEvent::MouseMove { x, .. } if x == 0.6)
                    && events.contains(&release);
                events.push(e);
                if done {
                    break;
                }
            }
            events
        })
        .await
        .expect("timed out waiting for the mouse sequence at the host");
        let at_press = mouse
            .iter()
            .position(|e| *e == press)
            .expect("the press never reached the host");
        let pointer_at_press = mouse[..at_press]
            .iter()
            .rev()
            .find_map(|e| match e {
                InputEvent::MouseMove { x, y } => Some((*x, *y)),
                _ => None,
            })
            .expect("no position before the press");
        assert_eq!(pointer_at_press, (0.25, 0.75), "the click did not land at its position");
        assert_eq!(mouse[at_press + 1], release, "release did not follow the press");
        assert!(
            mouse[at_press..].iter().any(|e| matches!(e, InputEvent::MouseMove { x, .. } if *x == 0.6)),
            "free moves after the click never arrived (moves channel)"
        );

        // The host's queued HostStats reaches the viewer (after ScreenInfo).
        let stats = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match recv_ctrl_rx.recv().await {
                    Some(m @ ControlMessage::HostStats { .. }) => return Some(m),
                    Some(_) => continue,
                    None => return None,
                }
            }
        })
        .await
        .expect("timed out waiting for HostStats");
        assert_eq!(stats, Some(host_stats));

        // The viewer reports network stats from str0m, with a measured RTT.
        let net = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match net_rx.recv().await {
                    Some(n) if n.rtt_ms.is_some() => return Some(n),
                    Some(_) => continue,
                    None => return None,
                }
            }
        })
        .await
        .expect("timed out waiting for NetStats with an RTT");
        let rtt = net.and_then(|n| n.rtt_ms).unwrap();
        assert!(rtt >= 0.0 && rtt < 1000.0, "implausible loopback RTT {rtt} ms");

        // The host's bandwidth estimator reports an estimate (task 4.5).
        let estimate = tokio::time::timeout(Duration::from_secs(10), async {
            while *estimate_rx.borrow_and_update() == 0 {
                if estimate_rx.changed().await.is_err() {
                    return 0;
                }
            }
            *estimate_rx.borrow()
        })
        .await
        .expect("no bandwidth estimate from the host");
        assert!(
            (100_000..=100_000_000).contains(&estimate),
            "implausible estimate {estimate} bps"
        );

        host.abort();
        viewer.abort();
    }
}
