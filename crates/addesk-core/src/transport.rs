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

use crate::auth::{
    prove_identity, safety_number, verify_identity, AuthEvent, DtlsFingerprint, HostAuth, HostPake, PeerCheck, PendingAttempt,
    SessionFingerprints, Side, VerifiedPeer, ViewerPake,
};
use crate::nat::{self, CandidatePolicy, Gatherer, Outgoing, Received};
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
    /// The connection password and the attempt limiter. Until the viewer has
    /// proved it knows the password, nothing but the check flows: no video,
    /// no screen size, no input.
    pub auth: HostAuth,
    /// This device's key, which signs its identity proof in each session.
    pub identity: std::sync::Arc<crate::identity::DeviceIdentity>,
    /// The app's say on the viewer once its proof checks out (show the
    /// safety number, compare with remembered keys).
    pub peer_check: PeerCheck,
    /// UI 2: ask the person at the host before a viewer that gave the right
    /// password may start (`None`: the password alone is enough).
    pub approval: Option<Approval>,
    /// Phase 6: this host is a session broker. Viewers log in to an account
    /// (`SessionLogin`) instead of giving the connection password, and the
    /// handler returns that account's own pipeline. `None`: a shared-screen
    /// host, which refuses logins.
    pub login: Option<LoginHandler>,
}

/// A viewer's login to an account on a session broker (phase 6).
pub struct LoginRequest {
    pub user: String,
    pub password: zeroize::Zeroizing<String>,
    /// The verified device key of the viewer, and its ID as the server named it.
    pub viewer_key: [u8; 32],
    pub viewer_id: Option<String>,
}

/// What a session broker hands the transport once a login succeeds: the
/// account's own desktop, captured and encoded, and where its input goes.
pub struct SessionPipeline {
    pub video_rx: mpsc::Receiver<Vec<u8>>,
    pub force_keyframe_tx: mpsc::UnboundedSender<()>,
    pub input_tx: mpsc::UnboundedSender<InputEvent>,
    pub estimate_tx: tokio::sync::watch::Sender<u32>,
    pub control_out_rx: mpsc::UnboundedReceiver<ControlMessage>,
    pub screen_size: (u32, u32),
}

/// Checks a login and starts (or finds) the account's desktop. `None` on the
/// channel, or a dropped sender, is a refusal; the viewer is not told why.
pub type LoginHandler =
    std::sync::Arc<dyn Fn(LoginRequest) -> tokio::sync::oneshot::Receiver<Option<SessionPipeline>> + Send + Sync>;

/// How long a login may take, desktop start included (both ends).
pub const LOGIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(40);

/// A login on the viewer side: the account on the host, and its password.
#[derive(Clone)]
pub struct Login {
    pub user: String,
    pub password: zeroize::Zeroizing<String>,
}

/// Asks the person at the host whether to let a viewer in. The answer comes
/// on the returned channel; a dropped sender counts as no.
pub type ApprovalAsk = std::sync::Arc<dyn Fn() -> tokio::sync::oneshot::Receiver<bool> + Send + Sync>;

/// The question to the person at the host, and how long they have to answer.
#[derive(Clone)]
pub struct Approval {
    pub ask: ApprovalAsk,
    pub timeout: std::time::Duration,
}

/// The time the person at the host has to answer (the dialog counts down).
pub const APPROVAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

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
    /// once the password check has passed; earlier ones wait.
    pub control_out_rx: mpsc::UnboundedReceiver<ControlMessage>,
    /// The host's connection password, as the user typed it.
    pub password: String,
    /// The app's network watcher sends this machine's new local IP when the
    /// network changes (Wi-Fi to hotspot, say). The viewer then moves the
    /// session to a socket on that IP with an ICE restart: video, input, the
    /// data channels and the encryption carry on. A disconnect it notices
    /// itself triggers the same restart on the current IP.
    pub network_change_rx: mpsc::UnboundedReceiver<IpAddr>,
    /// This device's key, which signs its identity proof in each session.
    pub identity: std::sync::Arc<crate::identity::DeviceIdentity>,
    /// The app's say on the host once its proof checks out.
    pub peer_check: PeerCheck,
    /// Phase 6: log in to an account on the host for its own desktop,
    /// instead of the connection password (`password` is then unused).
    pub login: Option<Login>,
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
    /// Viewer: the host did not accept the password (or someone is in the
    /// middle of the connection).
    WrongPassword,
    /// Viewer: the host refused the attempt; try again after this long.
    AuthRefused { retry_after: std::time::Duration },
    /// Host: the viewer did not pass the password check (wrong, unfinished,
    /// or attempts not allowed yet).
    AuthFailed,
    /// The connection dropped and did not come back within [`RECONNECT_GRACE`].
    ConnectionLost,
    /// The other end's identity proof failed or was refused (phase 4).
    Identity(String),
    /// The person at the host said no, or did not answer in time (UI 2).
    Declined,
    /// Viewer: the host refused the login (wrong name or password, or the
    /// account may not log in remotely); try again after this long.
    LoginFailed { retry_after: std::time::Duration },
    /// The other end does not offer what was asked, with its reason.
    ModeUnavailable(String),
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
            TransportError::WrongPassword => {
                write!(f, "wrong password (or someone in the middle of the connection)")
            }
            TransportError::AuthRefused { retry_after } => write!(
                f,
                "the host refused: too many wrong passwords; try again in {} s",
                retry_after.as_secs().max(1)
            ),
            TransportError::AuthFailed => write!(f, "the viewer did not pass the password check"),
            TransportError::Identity(why) => write!(f, "{why}"),
            TransportError::Declined => write!(f, "the person at the other device did not accept the connection"),
            TransportError::LoginFailed { retry_after } if retry_after.as_secs() >= 2 => write!(
                f,
                "the login was refused (wrong name or password, or this account may not log in remotely); try again in {} s",
                retry_after.as_secs()
            ),
            TransportError::LoginFailed { .. } => {
                write!(f, "the login was refused (wrong name or password, or this account may not log in remotely)")
            }
            TransportError::ModeUnavailable(why) => write!(f, "{why}"),
            TransportError::ConnectionLost => {
                write!(f, "the connection dropped and did not come back within {} s", RECONNECT_GRACE.as_secs())
            }
        }
    }
}

/// ICE timing for noticing a dead path in about 5 s instead of str0m's
/// default of about 19 s (RTO 250 ms doubling to 3 s, 9 retransmits). The
/// viewer restarts sooner after its network dies, and the host notices a
/// vanished viewer sooner. Costs a consent check every 1.5 s; a false alarm
/// on a very lossy link just triggers a restart.
fn with_fast_ice(mut config: str0m::RtcConfig) -> str0m::RtcConfig {
    config.set_max_stun_rto(std::time::Duration::from_millis(1500));
    config.set_max_stun_retransmits(5);
    config
}

/// Nothing at all received for this long means the path is dead. ICE alone
/// is slow to say so: str0m keeps a pair alive for 15 s after the peer's last
/// check (a fixed constant in its ICE agent). With consent checks every
/// 1.5 s (`with_fast_ice`), 5 s of silence is about three missed in a row.
const SILENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a session waits for a dropped connection to come back (through
/// an ICE restart) before it ends.
pub const RECONNECT_GRACE: std::time::Duration = std::time::Duration::from_secs(20);
/// Viewer: while disconnected, try another ICE restart this often.
const RESTART_RETRY: std::time::Duration = std::time::Duration::from_secs(4);

/// Viewer: moves the session to a new UDP socket on `ip` and starts an ICE
/// restart. Returns the socket, its address, a gatherer for it, and the
/// pending offer to complete with the host's answer.
///
/// The offer carries no candidates: str0m restarts ICE (and drops the old
/// local candidates) only when the answer is accepted, so the new ones are
/// added after that.
fn begin_ice_restart(
    rtc: &mut Rtc,
    signal: &SignalLink,
    ip: IpAddr,
    servers: &[nat::Server],
) -> Result<(UdpSocket, SocketAddr, Gatherer, str0m::change::SdpPendingOffer), TransportError> {
    let udp = bind_udp(SocketAddr::new(ip, 0))?;
    let addr = SocketAddr::new(ip, udp.local_addr()?.port());
    let gatherer = Gatherer::new(addr, servers, signal.policy, Instant::now());
    let mut change = rtc.sdp_api();
    change.ice_restart(false);
    let (offer, pending) = change.apply().ok_or(TransportError::NoChanges)?;
    signal
        .tx
        .send(PeerMessage::Offer { sdp: offer.to_sdp_string(), ice_restart: true })
        .map_err(|_| TransportError::SignalingClosed)?;
    tracing::info!("viewer: ICE restart from {addr}");
    Ok((udp, addr, gatherer, pending))
}

/// This device's identity proof for this session, or None before DTLS has
/// connected (the fingerprints are not known yet).
fn identity_proof(rtc: &mut Rtc, we_are_host: bool, me: &crate::identity::DeviceIdentity) -> Option<ControlMessage> {
    let fps = session_fingerprints(rtc, we_are_host)?;
    let side = if we_are_host { Side::Host } else { Side::Viewer };
    let (public_key, signature) = prove_identity(me, side, &fps);
    Some(ControlMessage::Identity { public_key, signature: signature.to_vec() })
}

/// Checks the other end's identity proof against this connection and the
/// key the server announced, then asks the app (`PeerCheck`).
fn check_peer_identity(
    rtc: &mut Rtc,
    we_are_host: bool,
    public_key: [u8; 32],
    signature: &[u8],
    expected: Option<&crate::signal::PeerInfo>,
    me: &crate::identity::DeviceIdentity,
    check: &PeerCheck,
) -> Result<VerifiedPeer, String> {
    let signature: [u8; 64] = signature.try_into().map_err(|_| "malformed identity proof".to_string())?;
    let fps = session_fingerprints(rtc, we_are_host).ok_or_else(|| "identity proof before the connection".to_string())?;
    let signer = if we_are_host { Side::Viewer } else { Side::Host };
    verify_identity(signer, &fps, &public_key, &signature, expected.map(|p| &p.public_key)).map_err(|e| e.to_string())?;
    let peer = VerifiedPeer {
        public_key,
        device_id: expected.map(|p| p.device_id.clone()),
        safety_number: safety_number(&me.public_key(), &public_key),
    };
    check(&peer)?;
    Ok(peer)
}

fn millis(d: std::time::Duration) -> u32 {
    d.as_millis().min(u32::MAX as u128) as u32
}

/// How long the password check may take once the connection is up.
pub const AUTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// How long to keep the connection after a final message (`AuthFailed`,
/// `Bye`), so it is delivered before the session is dropped.
const LINGER: std::time::Duration = std::time::Duration::from_millis(300);

/// Both DTLS fingerprints of this connection, by role. `None` until the
/// remote one is known (it is once DTLS has connected).
fn session_fingerprints(rtc: &mut Rtc, we_are_host: bool) -> Option<SessionFingerprints> {
    fn conv(f: &str0m::crypto::Fingerprint) -> DtlsFingerprint {
        DtlsFingerprint { hash_func: f.hash_func.clone(), bytes: f.bytes.clone() }
    }
    let api = rtc.direct_api();
    let local = conv(api.local_dtls_fingerprint());
    let remote = conv(api.remote_dtls_fingerprint()?);
    Some(if we_are_host {
        SessionFingerprints { host: local, viewer: remote }
    } else {
        SessionFingerprints { host: remote, viewer: local }
    })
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

/// Sends one datagram str0m produced: directly, or through the TURN relay
/// when it is from the relay address.
async fn send_out(udp: &UdpSocket, gatherer: &mut Gatherer, t: str0m::net::Transmit) -> std::io::Result<()> {
    match gatherer.outgoing(t.source, t.destination, &t.contents, Instant::now()) {
        Outgoing::Direct => {
            // Not fatal: right after a network change the socket's address
            // may be gone ("address not available", "network unreachable").
            // ICE decides whether the path is dead, and a restart moves on.
            if let Err(e) = udp.send_to(&t.contents, t.destination).await {
                tracing::debug!("udp: send to {} failed: {e}", t.destination);
            }
        }
        Outgoing::ViaTurn { server, data } => {
            if let Err(e) = udp.send_to(&data, server).await {
                tracing::debug!("turn: send to {server} failed: {e}");
            }
        }
        Outgoing::Drop => {}
    }
    Ok(())
}

/// Lets the gatherer make progress: sends its STUN and TURN messages, adds
/// and trickles the candidates it found, and says `end_of_candidates` once
/// it is done. A mutation of the `Rtc`, so it runs before the output drain.
async fn pump_gatherer(
    udp: &UdpSocket,
    gatherer: &mut Gatherer,
    rtc: &mut Rtc,
    signal: &SignalLink,
    end_sent: &mut bool,
    hold_candidates: bool,
) {
    while let Some((to, data)) = gatherer.poll_transmit() {
        if let Err(e) = udp.send_to(&data, to).await {
            tracing::debug!("gatherer: send to {to} failed: {e}");
        }
    }
    // During an ICE restart, candidates wait until the answer is accepted.
    if hold_candidates {
        return;
    }
    while let Some(c) = gatherer.poll_candidate() {
        tracing::info!("local candidate: {}", c.to_sdp_string());
        trickle_local(rtc, signal, c);
    }
    if !*end_sent && gatherer.is_done() {
        let _ = signal.tx.send(PeerMessage::EndOfCandidates);
        *end_sent = true;
    }
}

/// Hands a received datagram to the gatherer (STUN answers, TURN) or str0m.
fn deliver(rtc: &mut Rtc, gatherer: &mut Gatherer, local: SocketAddr, source: SocketAddr, data: &[u8]) -> Result<(), str0m::RtcError> {
    let now = Instant::now();
    let (source, destination, data) = match gatherer.receive(source, data, now) {
        Received::Consumed => return Ok(()),
        // From a peer through our relay: as if it had arrived at the relay address.
        Received::Relayed { peer, relay, data } => (peer, relay, std::borrow::Cow::Owned(data)),
        Received::NotOurs => (source, local, std::borrow::Cow::Borrowed(data)),
    };
    match (&*data).try_into() {
        Ok(contents) => rtc.handle_input(Input::Receive(now, Receive { proto: Protocol::Udp, source, destination, contents })),
        Err(_) => Ok(()),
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

/// `PROCESS_POWER_THROTTLING_STATE` (processthreadsapi.h).
#[cfg(windows)]
#[repr(C)]
struct PowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn SetProcessInformation(process: isize, class: i32, info: *const std::ffi::c_void, size: u32) -> i32;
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
///
/// Windows 11 may ignore that request while a process that owns windows has
/// them all hidden or minimized, and may slow such a process down (EcoQoS).
/// The app owns windows (Home) and still has to pace a session while they are
/// out of sight, so this process also opts out of both. (A precaution: while
/// chasing a missing picture on 2026-11-23 this was suspected, but the cause
/// turned out to be elsewhere; 1 ms sleeps measured 1.5-2.8 ms in the app.)
pub fn use_1ms_timers() {
    #[cfg(windows)]
    {
        const CURRENT_VERSION: u32 = 1;
        const EXECUTION_SPEED: u32 = 0x1;
        const IGNORE_TIMER_RESOLUTION: u32 = 0x4;
        const PROCESS_POWER_THROTTLING: i32 = 4; // PROCESS_INFORMATION_CLASS
        // Control these two; state 0 = never throttle, always honour.
        let state = PowerThrottlingState {
            version: CURRENT_VERSION,
            control_mask: EXECUTION_SPEED | IGNORE_TIMER_RESOLUTION,
            state_mask: 0,
        };
        // SAFETY: a documented call on this process with a correctly sized struct.
        let ok = unsafe {
            SetProcessInformation(
                GetCurrentProcess(),
                PROCESS_POWER_THROTTLING,
                &state as *const PowerThrottlingState as *const std::ffi::c_void,
                std::mem::size_of::<PowerThrottlingState>() as u32,
            )
        };
        if ok == 0 {
            tracing::warn!("could not opt out of power throttling; pacing may be coarse while hidden");
        }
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
    signal: SignalLink,
    advertise_ip: IpAddr,
    screen_size: (u32, u32),
    mut handles: HostHandles,
) -> Result<(), TransportError> {
    run_host_session(signal, advertise_ip, screen_size, &mut handles).await
}

/// [`run_host`] with borrowed handles, so a host can serve one viewer after
/// another with the same capture pipeline (the app swaps `input_tx` per
/// session so each session's held keys are released when it ends).
pub async fn run_host_session(
    mut signal: SignalLink,
    advertise_ip: IpAddr,
    mut screen_size: (u32, u32),
    handles: &mut HostHandles,
) -> Result<(), TransportError> {
    install_crypto();

    let udp = bind_udp(SocketAddr::new(advertise_ip, 0))?;
    let udp_addr = SocketAddr::new(advertise_ip, udp.local_addr()?.port());

    // Bandwidth estimation (transport-wide congestion control). It also turns on
    // str0m's pacer: media leaves at ~1.1x the estimate in bursts of at most
    // 63 KB, instead of a whole frame at once.
    let initial = INITIAL_ESTIMATE_BPS.min(handles.max_bitrate_bps.max(1));
    let mut rtc = with_fast_ice(
        Rtc::builder()
            .clear_codecs()
            .enable_h264(true)
            .enable_bwe(Some(Bitrate::bps(initial as u64))),
    )
    .build(Instant::now());
    // No minimum (no padding just to keep a rate up while the screen is
    // still); probe up to the host's ceiling.
    //
    // Known (2026-11-21): since video waits for the password check, the first
    // probes run with no media, and on a loaded laptop the loopback estimate
    // settled about a third lower (mean 6.4 vs 8.5 Mbps with video at
    // connect). Holding the desired rate down until the check passes made it
    // worse (mean ~5), so it is not done. To be rechecked on an idle PC.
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

    // Trickle ICE: candidates go out after the offer, one message each. The
    // host candidate at once; server-reflexive and relayed ones as the
    // gatherer finds them.
    if signal.policy == CandidatePolicy::All {
        let candidate =
            Candidate::host(udp_addr, "udp").map_err(|e| TransportError::Sdp(e.to_string()))?;
        trickle_local(&mut rtc, &signal, candidate);
    }
    let servers = nat::resolve(&signal.ice_servers, udp_addr).await;
    let mut gatherer = Gatherer::new(udp_addr, &servers, signal.policy, Instant::now());
    let mut end_sent = false;

    // Until the answer arrives, the offer is pending and remote candidates wait.
    let mut pending = Some(pending);
    let mut early_candidates: Vec<Candidate> = Vec::new();
    let mut signal_open = true;
    let deadline = Instant::now() + CONNECT_TIMEOUT;

    let start = Instant::now();
    let mut connected = false;
    let mut control_open = false;
    let mut buf = vec![0u8; 2000];

    // The password check (`crate::auth`). Until `authed`, only the check runs.
    let mut authed = false;
    let mut connected_at: Option<Instant> = None;
    let mut host_pake: Option<(HostPake, PendingAttempt)> = None;
    // Set when the session is to end after LINGER (a final message is in flight).
    let mut closing: Option<Instant> = None;
    // Identity proof (phase 4): the viewer must prove its device key before
    // the password check; `identity_error` is why the session is closing.
    let expected_peer = signal.peer.clone();
    let mut peer_verified = false;
    let mut identity_error: Option<String> = None;
    // The verified viewer's key: password attempts are limited per key.
    let mut viewer_key = [0u8; 32];
    // When the connection dropped (the viewer may be switching networks),
    // and when anything last arrived (for SILENCE).
    let mut disconnected_since: Option<Instant> = None;
    let mut last_rx = Instant::now();
    // After the password check: send nothing until a key frame.
    let mut awaiting_keyframe = false;
    // UI 2: the open question to the person at the host (the answer, and
    // when no answer counts as no), and whether they said no.
    let mut approval: Option<(tokio::sync::oneshot::Receiver<bool>, Instant)> = None;
    let mut declined = false;
    // Phase 6: a login the broker is checking (its answer, the counted
    // attempt, and when no answer counts as a refusal).
    let mut login_wait: Option<(tokio::sync::oneshot::Receiver<Option<SessionPipeline>>, PendingAttempt, Instant)> = None;
    let viewer_id = signal.peer.as_ref().map(|p| p.device_id.to_string());
    // The viewer asked for what this host does not offer.
    macro_rules! mode_unavailable {
        ($why:expr) => {{
            let reason: String = $why.into();
            tracing::info!("host: {reason}");
            send_control(&mut rtc, control_cid, &ControlMessage::ModeUnavailable { reason });
            closing = Some(Instant::now() + LINGER);
        }};
    }

    // The session starts: tell the viewer, and send from a fresh key frame.
    macro_rules! start_session {
        () => {{
            authed = true;
            tracing::info!("host: password check passed; session starting");
            send_control(&mut rtc, control_cid, &ControlMessage::AuthOk);
            send_control(
                &mut rtc,
                control_cid,
                &ControlMessage::ScreenInfo {
                    width: screen_size.0,
                    height: screen_size.1,
                },
            );
            // Frames queued before anyone was watching are
            // stale (and may predate the screen as it is
            // now): drop them and ask the capture side for
            // a key frame of the current picture.
            while handles.video_rx.try_recv().is_ok() {}
            let _ = handles.force_keyframe_tx.send(());
            // A frame already being encoded can still
            // arrive first; it depends on frames this
            // viewer never got. Send from the key frame on.
            awaiting_keyframe = true;
        }};
    }
    // The person at the host said no (or nothing in time).
    macro_rules! decline {
        () => {{
            tracing::info!("host: the viewer was not accepted");
            approval = None;
            declined = true;
            send_control(&mut rtc, control_cid, &ControlMessage::Declined);
            closing = Some(Instant::now() + LINGER);
        }};
    }

    loop {
        pump_gatherer(&udp, &mut gatherer, &mut rtc, &signal, &mut end_sent, false).await;
        // Drain all pending output, then stop at the next timeout.
        let timeout = loop {
            match rtc.poll_output()? {
                Output::Timeout(t) => break t,
                Output::Transmit(t) => send_out(&udp, &mut gatherer, t).await?,
                Output::Event(event) => match event {
                    Event::Connected => {
                        connected = true;
                        connected_at = Some(Instant::now());
                        tracing::info!("host: connected; waiting for the password check");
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
                        if let Some(proof) = identity_proof(&mut rtc, true, &handles.identity) {
                            #[cfg(test)]
                            let skip_proof = handles.auth.say_ok_at_once;
                            #[cfg(not(test))]
                            let skip_proof = false;
                            if !skip_proof {
                                send_control(&mut rtc, control_cid, &proof);
                            }
                        }
                        // Test-only: a lying host that skips every check and
                        // says "accepted" straight away (review finding 1).
                        #[cfg(test)]
                        if handles.auth.say_ok_at_once {
                            authed = true;
                            send_control(&mut rtc, control_cid, &ControlMessage::AuthOk);
                            send_control(&mut rtc, control_cid, &ControlMessage::ScreenInfo { width: screen_size.0, height: screen_size.1 });
                            let _ = handles.force_keyframe_tx.send(());
                        }
                    }
                    Event::ChannelData(d) if d.id == control_cid => {
                        let Ok(msg) = wire::decode::<ControlMessage>(&d.data) else {
                            continue;
                        };
                        match msg {
                            ControlMessage::Bye => {
                                tracing::info!("host: viewer said bye");
                                return if authed { Ok(()) } else { Err(TransportError::AuthFailed) };
                            }
                            _ if closing.is_some() => {}
                            ControlMessage::Identity { public_key, signature } if !peer_verified => {
                                let checked = check_peer_identity(
                                    &mut rtc,
                                    true,
                                    public_key,
                                    &signature,
                                    expected_peer.as_ref(),
                                    &handles.identity,
                                    &handles.peer_check,
                                );
                                match checked {
                                    Ok(p) => {
                                        peer_verified = true;
                                        viewer_key = p.public_key;
                                        tracing::info!("host: viewer identity verified; safety number {}", p.safety_number);
                                    }
                                    Err(why) => {
                                        tracing::warn!("host: refusing the viewer: {why}");
                                        send_control(&mut rtc, control_cid, &ControlMessage::Bye);
                                        identity_error = Some(why);
                                        closing = Some(Instant::now() + LINGER);
                                    }
                                }
                            }
                            // Phase 6: the two modes, each refused by the other kind of host.
                            ControlMessage::PakeStart { .. } if handles.login.is_some() => {
                                mode_unavailable!("this device offers own sessions only: log in with an account on it");
                            }
                            ControlMessage::SessionLogin { .. } if handles.login.is_none() => {
                                mode_unavailable!("this device shares its screen; it does not offer own sessions");
                            }
                            ControlMessage::SessionLogin { .. } if !peer_verified => {
                                send_control(&mut rtc, control_cid, &ControlMessage::Bye);
                                identity_error = Some("the viewer did not prove its identity".into());
                                closing = Some(Instant::now() + LINGER);
                            }
                            ControlMessage::SessionLogin { user, password } if !authed && login_wait.is_none() => {
                                let password = zeroize::Zeroizing::new(password);
                                let now = Instant::now();
                                if let Err(wait) = handles.auth.check_attempt(&viewer_key, now) {
                                    tracing::info!("host: login attempt refused; next allowed in {wait:?}");
                                    handles.auth.report(AuthEvent::Refused { retry_after: wait });
                                    send_control(&mut rtc, control_cid, &ControlMessage::AuthFailed { retry_after_ms: millis(wait) });
                                    closing = Some(now + LINGER);
                                    continue;
                                }
                                // The shared limit counts it only if refused (below).
                                let (failures, retry_after) = handles.auth.count_login_attempt(&viewer_key, now);
                                let attempt =
                                    PendingAttempt { auth: handles.auth.clone(), failures, retry_after, resolved: false };
                                tracing::info!("host: login to account {user:?}; checking");
                                let handler = handles.login.as_ref().expect("checked above");
                                let request = LoginRequest { user, password, viewer_key, viewer_id: viewer_id.clone() };
                                login_wait = Some((handler(request), attempt, now + LOGIN_TIMEOUT));
                            }
                            ControlMessage::PakeStart { .. } if !peer_verified => {
                                send_control(&mut rtc, control_cid, &ControlMessage::Bye);
                                identity_error = Some("the viewer did not prove its identity".into());
                                closing = Some(Instant::now() + LINGER);
                            }
                            ControlMessage::PakeStart { msg } if !authed && host_pake.is_none() => {
                                let now = Instant::now();
                                if let Err(wait) = handles.auth.check_attempt(&viewer_key, now) {
                                    tracing::info!("host: password attempt refused; next allowed in {wait:?}");
                                    handles.auth.report(AuthEvent::Refused { retry_after: wait });
                                    let refused = ControlMessage::AuthFailed { retry_after_ms: millis(wait) };
                                    send_control(&mut rtc, control_cid, &refused);
                                    closing = Some(now + LINGER);
                                    continue;
                                }
                                // Counted now: the reply lets the viewer test one guess.
                                let (failures, retry_after) = handles.auth.count_attempt(&viewer_key, now);
                                let attempt =
                                    PendingAttempt { auth: handles.auth.clone(), failures, retry_after, resolved: false };
                                let reply = session_fingerprints(&mut rtc, true)
                                    .ok_or(crate::auth::AuthError::BadMessage)
                                    .and_then(|fps| HostPake::respond(&handles.auth.password, &msg, &fps));
                                match reply {
                                    Ok((pake, msg_b, confirm)) => {
                                        send_control(&mut rtc, control_cid, &ControlMessage::PakeReply { msg: msg_b, confirm });
                                        host_pake = Some((pake, attempt));
                                    }
                                    Err(e) => {
                                        tracing::info!("host: password check failed: {e}");
                                        let failed = ControlMessage::AuthFailed { retry_after_ms: millis(retry_after) };
                                        send_control(&mut rtc, control_cid, &failed);
                                        closing = Some(now + LINGER);
                                        drop(attempt); // reports the failure
                                    }
                                }
                            }
                            ControlMessage::PakeConfirm { confirm } if !authed => {
                                let Some((pake, mut attempt)) = host_pake.take() else {
                                    continue;
                                };
                                match pake.verify(&confirm) {
                                    Ok(()) => {
                                        attempt.resolved = true;
                                        handles.auth.clear_attempts(&viewer_key);
                                        handles.auth.report(AuthEvent::Accepted);
                                        match &handles.approval {
                                            // The password alone is enough.
                                            None => start_session!(),
                                            // Ask the person at the host first.
                                            Some(a) => {
                                                tracing::info!("host: password right; asking the person at the host");
                                                let timeout_s = a.timeout.as_secs().min(u16::MAX as u64) as u16;
                                                send_control(&mut rtc, control_cid, &ControlMessage::AwaitingApproval { timeout_s });
                                                approval = Some(((a.ask)(), Instant::now() + a.timeout));
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::info!("host: password check failed: {e}");
                                        let failed =
                                            ControlMessage::AuthFailed { retry_after_ms: millis(attempt.retry_after) };
                                        send_control(&mut rtc, control_cid, &failed);
                                        closing = Some(Instant::now() + LINGER);
                                        drop(attempt); // reports the failure
                                    }
                                }
                            }
                            // Nothing else is served before the check passes.
                            _ if !authed => {}
                            ControlMessage::RequestKeyFrame => {
                                let _ = handles.force_keyframe_tx.send(());
                            }
                            msg => {
                                let _ = handles.control_in_tx.send(msg);
                            }
                        }
                    }
                    // Input from an unchecked viewer is dropped.
                    Event::ChannelData(d) if !authed && (d.id == input_cid || d.id == moves_cid) => {}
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
                        // With signaling still up, the viewer may be switching
                        // networks: wait for its ICE restart. Without it, or
                        // before the password check, the session is over.
                        if !signal_open || !authed {
                            tracing::info!("host: viewer disconnected");
                            return if authed { Ok(()) } else { Err(TransportError::AuthFailed) };
                        }
                        if disconnected_since.is_none() {
                            tracing::info!("host: connection dropped; waiting up to {RECONNECT_GRACE:?} for the viewer");
                            disconnected_since = Some(Instant::now());
                        }
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Connected | IceConnectionState::Completed) => {
                        if let Some(since) = disconnected_since.take() {
                            tracing::info!("host: viewer back after {:?}", since.elapsed());
                            // Frames were lost meanwhile: start the picture afresh.
                            let _ = handles.force_keyframe_tx.send(());
                        }
                    }
                    _ => {}
                },
            }
        };

        if !rtc.is_alive() {
            break;
        }
        let now = Instant::now();
        if !connected && now >= deadline {
            return Err(TransportError::ConnectTimeout);
        }
        if closing.is_some_and(|t| now >= t) {
            if let Some(why) = identity_error.take() {
                return Err(TransportError::Identity(why));
            }
            if declined {
                return Err(TransportError::Declined);
            }
            return if authed { Ok(()) } else { Err(TransportError::AuthFailed) };
        }
        // While the person at the host is asked, their time limit applies
        // instead of the password check's.
        let auth_deadline = connected_at
            .filter(|_| !authed && approval.is_none() && login_wait.is_none() && !declined)
            .map(|t| t + AUTH_TIMEOUT);
        if auth_deadline.is_some_and(|t| now >= t) {
            tracing::info!("host: no password check within {AUTH_TIMEOUT:?}");
            return Err(TransportError::AuthFailed);
        }
        // The broker took too long to answer a login: a refusal.
        let login_deadline = login_wait.as_ref().map(|(_, _, t)| *t);
        if login_deadline.is_some_and(|t| now >= t) && closing.is_none() {
            tracing::warn!("host: the login was not answered within {LOGIN_TIMEOUT:?}");
            let (_, attempt, _) = login_wait.take().expect("checked");
            let wait = attempt.retry_after.max(handles.auth.record_shared_failure(now));
            send_control(&mut rtc, control_cid, &ControlMessage::AuthFailed { retry_after_ms: millis(wait) });
            closing = Some(now + LINGER);
            continue;
        }
        let approval_deadline = approval.as_ref().map(|(_, t)| *t);
        if approval_deadline.is_some_and(|t| now >= t) && closing.is_none() {
            decline!();
            continue;
        }
        // Silence: the same as ICE saying disconnected, only sooner.
        let silent_at = (authed && disconnected_since.is_none()).then_some(last_rx + SILENCE);
        if silent_at.is_some_and(|t| now >= t) {
            if !signal_open {
                tracing::info!("host: viewer gone");
                return Ok(());
            }
            tracing::info!("host: nothing from the viewer for {SILENCE:?}; waiting up to {RECONNECT_GRACE:?}");
            disconnected_since = Some(now);
        }
        let give_up = disconnected_since.map(|t| t + RECONNECT_GRACE);
        if give_up.is_some_and(|t| now >= t) {
            tracing::info!("host: the viewer did not come back");
            return Err(TransportError::ConnectionLost);
        }

        // Also wake for the connect and auth deadlines, the linger, the
        // silence check, the reconnect grace and the gatherer.
        let mut wake = timeout;
        let deadlines = [
            (!connected).then_some(deadline),
            auth_deadline,
            approval_deadline,
            login_deadline,
            closing,
            gatherer.next_timeout(now),
            give_up,
            silent_at,
        ];
        for t in deadlines.into_iter().flatten() {
            wake = wake.min(t);
        }
        let sleep = precise_sleep_until(wake);
        tokio::select! {
            _ = sleep => {
                let now = Instant::now();
                gatherer.handle_timeout(now);
                rtc.handle_input(Input::Timeout(now))?;
            }
            // The answer of the person at the host.
            answer = async { (&mut approval.as_mut().expect("checked").0).await }, if approval.is_some() && closing.is_none() => {
                if answer == Ok(true) {
                    approval = None;
                    tracing::info!("host: the person at the host accepted");
                    // While the question was open no video flowed, and the
                    // estimate drifted down on probes alone (to ~0.1 Mbps):
                    // the first key frame then took ~10 s to pace out. Start
                    // it again from where a fresh session starts.
                    rtc.bwe().reset(Bitrate::bps(initial as u64));
                    start_session!();
                } else {
                    decline!();
                }
            }
            // The broker's answer to a login (phase 6).
            answer = async { (&mut login_wait.as_mut().expect("checked").0).await }, if login_wait.is_some() && closing.is_none() => {
                let (_, mut attempt, _) = login_wait.take().expect("checked");
                match answer {
                    Ok(Some(p)) => {
                        attempt.resolved = true;
                        handles.auth.clear_attempts(&viewer_key);
                        handles.auth.report(AuthEvent::Accepted);
                        tracing::info!("host: login accepted; the account's desktop is {}x{}", p.screen_size.0, p.screen_size.1);
                        // This viewer's own pipeline from now on.
                        handles.video_rx = p.video_rx;
                        handles.force_keyframe_tx = p.force_keyframe_tx;
                        handles.input_tx = p.input_tx;
                        handles.estimate_tx = p.estimate_tx;
                        handles.control_out_rx = p.control_out_rx;
                        screen_size = p.screen_size;
                        // As after an approval: no video flowed while the login
                        // was checked, so start the estimate afresh.
                        rtc.bwe().reset(Bitrate::bps(initial as u64));
                        start_session!();
                    }
                    _ => {
                        tracing::info!("host: login refused");
                        let wait = attempt.retry_after.max(handles.auth.record_shared_failure(Instant::now()));
                        send_control(&mut rtc, control_cid, &ControlMessage::AuthFailed { retry_after_ms: millis(wait) });
                        closing = Some(Instant::now() + LINGER);
                        drop(attempt); // reports the failure
                    }
                }
            }
            msg = signal.rx.recv(), if signal_open => match msg {
                None => {
                    signal_open = false;
                    if !connected {
                        return Err(TransportError::SignalingClosed);
                    }
                    // A dropped connection can no longer be restarted.
                    if disconnected_since.is_some() {
                        tracing::info!("host: viewer gone");
                        return Ok(());
                    }
                    tracing::info!("host: signaling ended; the session carries on");
                }
                // The viewer's ICE restart (its network changed): answer it.
                // Our local candidates are kept and go in the answer.
                Some(PeerMessage::Offer { sdp, .. }) if pending.is_none() => {
                    let answer = SdpOffer::from_sdp_string(&sdp)
                        .map_err(|e| e.to_string())
                        .and_then(|o| rtc.sdp_api().accept_offer(o).map_err(|e| e.to_string()));
                    match answer {
                        Ok(a) => {
                            tracing::info!("host: answering the viewer's ICE restart");
                            let _ = signal.tx.send(PeerMessage::Answer { sdp: a.to_sdp_string() });
                        }
                        Err(e) => tracing::warn!("host: could not accept the viewer's offer: {e}"),
                    }
                }
                Some(PeerMessage::Answer { sdp }) => match pending.take() {
                    Some(p) => {
                        let answer = SdpAnswer::from_sdp_string(&sdp)
                            .map_err(|e| TransportError::Sdp(e.to_string()))?;
                        rtc.sdp_api().accept_answer(p, answer)?;
                        tracing::info!("host: negotiated; waiting for connection");
                        for c in early_candidates.drain(..) {
                            gatherer.permit(c.addr().ip(), Instant::now());
                            rtc.add_remote_candidate(c);
                        }
                    }
                    None => tracing::warn!("host: ignored a second answer"),
                },
                Some(PeerMessage::Candidate { candidate }) => {
                    if let Some(c) = parse_remote_candidate(&candidate) {
                        tracing::info!("host: remote candidate {}", c.to_sdp_string());
                        if pending.is_some() {
                            early_candidates.push(c);
                        } else {
                            gatherer.permit(c.addr().ip(), Instant::now());
                            rtc.add_remote_candidate(c);
                        }
                    }
                }
                Some(PeerMessage::EndOfCandidates) => {}
                Some(other) => tracing::debug!("host: ignored signaling message {other:?}"),
            },
            r = udp.recv_from(&mut buf) => {
                let Some((n, source)) = udp_received(r)? else { continue };
                deliver(&mut rtc, &mut gatherer, udp_addr, source, &buf[..n])?;
                last_rx = Instant::now();
                // Traffic again after a drop: the viewer is back.
                if let Some(since) = disconnected_since.take() {
                    tracing::info!("host: viewer back after {:?}", since.elapsed());
                    let _ = handles.force_keyframe_tx.send(());
                }
            }
            Some(msg) = handles.control_out_rx.recv(), if control_open && authed => {
                send_control(&mut rtc, control_cid, &msg);
            }
            maybe = handles.video_rx.recv(), if authed => {
                match maybe {
                    Some(data) => {
                        if awaiting_keyframe && !is_h264_keyframe(&data) {
                            tracing::debug!("host: dropped a frame from before the key frame");
                        } else {
                            awaiting_keyframe = false;
                            write_video(&mut rtc, mid, start, data);
                        }
                    }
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

/// How long a viewer waits for a key frame before asking again.
const KEY_FRAME_RETRY: std::time::Duration = std::time::Duration::from_secs(1);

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

    // Replaced on a network change (see `begin_ice_restart`).
    let mut current_ip = local_ip;
    let mut udp = bind_udp(SocketAddr::new(local_ip, 0))?;
    let mut udp_addr = SocketAddr::new(local_ip, udp.local_addr()?.port());

    let mut rtc = with_fast_ice(
        Rtc::builder()
            .clear_codecs()
            .enable_h264(true)
            // PeerStats (RTT, loss) about once a second, for the overlay.
            .set_stats_interval(Some(std::time::Duration::from_secs(1))),
    )
    .build(Instant::now());

    let answer = rtc
        .sdp_api()
        .accept_offer(offer)
        .map_err(|e| TransportError::Sdp(e.to_string()))?;
    let sent = signal.tx.send(PeerMessage::Answer { sdp: answer.to_sdp_string() });
    sent.map_err(|_| TransportError::SignalingClosed)?;
    // Trickle ICE: our candidates follow the answer, the host one at once and
    // the gathered ones as they are found.
    if signal.policy == CandidatePolicy::All {
        let candidate =
            Candidate::host(udp_addr, "udp").map_err(|e| TransportError::Sdp(e.to_string()))?;
        trickle_local(&mut rtc, &signal, candidate);
    }
    let servers = nat::resolve(&signal.ice_servers, udp_addr).await;
    let mut gatherer = Gatherer::new(udp_addr, &servers, signal.policy, Instant::now());
    let mut end_sent = false;
    for c in early_candidates {
        gatherer.permit(c.addr().ip(), Instant::now());
        rtc.add_remote_candidate(c);
    }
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

    // The password check (`crate::auth`): started when the control channel
    // opens; nothing else is sent until the host says `AuthOk`.
    let mut authed = false;
    let mut connected_at: Option<Instant> = None;
    let mut viewer_pake: Option<ViewerPake> = None;
    // A final `Bye` is in flight; end with this result after LINGER.
    let mut closing: Option<(Instant, TransportError)> = None;
    // Identity proof (phase 4): the host must prove its device key before
    // its password-check reply is accepted.
    let expected_peer = signal.peer.clone();
    let mut peer_verified = false;
    // This viewer sent its PakeConfirm: only then can a real AuthOk come.
    let mut confirm_sent = false;
    // Phase 6: this viewer sent its own-session login.
    let mut login_sent = false;
    // UI 2: the host is asking its user; wait for the answer until then.
    let mut approval_until: Option<Instant> = None;
    // From the password check until the first key frame arrives: when to ask
    // for one again. A still screen sends a single key frame and then nothing,
    // so if that one is lost the picture would never come.
    let mut key_retry_at: Option<Instant> = None;

    // Surviving a network switch: the restart offer waiting for its answer
    // (with when it was sent), when the connection dropped, and a restart to
    // begin after the next output drain (on this IP).
    let mut restart: Option<(str0m::change::SdpPendingOffer, Instant)> = None;
    let mut last_restart: Option<Instant> = None;
    let mut disconnected_since: Option<Instant> = None;
    let mut want_restart: Option<IpAddr> = None;
    // When anything last arrived (for SILENCE), and whether the current drop
    // was noticed that way (then traffic resuming ends it).
    let mut last_rx = Instant::now();
    let mut silence_flagged = false;

    loop {
        if let Some(ip) = want_restart.take() {
            let (new_udp, new_addr, new_gatherer, pending) = begin_ice_restart(&mut rtc, &signal, ip, &servers)?;
            udp = new_udp;
            udp_addr = new_addr;
            gatherer = new_gatherer;
            current_ip = ip;
            end_sent = false;
            let now = Instant::now();
            restart = Some((pending, now));
            last_restart = Some(now);
        }
        pump_gatherer(&udp, &mut gatherer, &mut rtc, &signal, &mut end_sent, restart.is_some()).await;
        let timeout = loop {
            match rtc.poll_output()? {
                Output::Timeout(t) => break t,
                Output::Transmit(t) => send_out(&udp, &mut gatherer, t).await?,
                Output::Event(event) => match event {
                    Event::Connected => {
                        connected = true;
                        connected_at = Some(Instant::now());
                        tracing::info!("viewer: connected; checking the password");
                    }
                    Event::ChannelOpen(id, label) if label == INPUT_LABEL => input_cid = Some(id),
                    Event::ChannelOpen(id, label) if label == MOVES_LABEL => moves_cid = Some(id),
                    Event::ChannelOpen(id, label) if label == CONTROL_LABEL => {
                        control_cid = Some(id);
                        if let Some(proof) = identity_proof(&mut rtc, false, &handles.identity) {
                            send_control(&mut rtc, id, &proof);
                        }
                        // An own-session login waits for the host's proof (below);
                        // the password check can start at once, as it gives
                        // nothing away to the wrong host.
                        if handles.login.is_none() {
                            let (pake, msg) = ViewerPake::start(&handles.password);
                            viewer_pake = Some(pake);
                            send_control(&mut rtc, id, &ControlMessage::PakeStart { msg });
                        }
                    }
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
                    // The host sends no video before the check; ignore any anyway.
                    Event::MediaData(_) if !authed => {}
                    Event::MediaData(d) => {
                        // A gap means the last frame was incomplete: ask for a
                        // fresh key frame so the decoder can resync.
                        if !d.contiguous {
                            if let Some(mut w) = video_mid.and_then(|mid| rtc.writer(mid)) {
                                let _ = w.request_keyframe(None, KeyframeRequestKind::Pli);
                            }
                        }
                        if key_retry_at.is_some() && is_h264_keyframe(&d.data) {
                            key_retry_at = None;
                        }
                        let _ = handles.video_tx.send(d.data.to_vec());
                    }
                    Event::ChannelData(d) => {
                        // Only the control channel carries control messages.
                        if Some(d.id) != control_cid {
                            continue;
                        }
                        let Ok(msg) = wire::decode::<ControlMessage>(&d.data) else {
                            continue;
                        };
                        match msg {
                            _ if closing.is_some() => {}
                            ControlMessage::Identity { public_key, signature } if !peer_verified => {
                                let checked = check_peer_identity(
                                    &mut rtc,
                                    false,
                                    public_key,
                                    &signature,
                                    expected_peer.as_ref(),
                                    &handles.identity,
                                    &handles.peer_check,
                                );
                                match checked {
                                    Ok(p) => {
                                        peer_verified = true;
                                        tracing::info!("viewer: host identity verified; safety number {}", p.safety_number);
                                        // Only now, to the device it proved to be.
                                        if let (Some(login), Some(cid)) = (&handles.login, control_cid) {
                                            tracing::info!("viewer: logging in to account {:?}", login.user);
                                            let msg = ControlMessage::SessionLogin {
                                                user: login.user.clone(),
                                                password: login.password.to_string(),
                                            };
                                            send_control(&mut rtc, cid, &msg);
                                            login_sent = true;
                                        }
                                    }
                                    Err(why) => {
                                        tracing::warn!("viewer: refusing the host: {why}");
                                        if let Some(cid) = control_cid {
                                            send_control(&mut rtc, cid, &ControlMessage::Bye);
                                        }
                                        closing = Some((Instant::now() + LINGER, TransportError::Identity(why)));
                                    }
                                }
                            }
                            ControlMessage::PakeReply { .. } if !peer_verified => {
                                if let Some(cid) = control_cid {
                                    send_control(&mut rtc, cid, &ControlMessage::Bye);
                                }
                                let why = "the host did not prove its identity".to_string();
                                closing = Some((Instant::now() + LINGER, TransportError::Identity(why)));
                            }
                            ControlMessage::PakeReply { msg, confirm } if !authed => {
                                let Some(pake) = viewer_pake.take() else {
                                    continue;
                                };
                                let result = session_fingerprints(&mut rtc, false)
                                    .ok_or(crate::auth::AuthError::BadMessage)
                                    .and_then(|fps| pake.finish(&msg, &confirm, &fps));
                                match result {
                                    Ok(confirm) => {
                                        if let Some(cid) = control_cid {
                                            send_control(&mut rtc, cid, &ControlMessage::PakeConfirm { confirm });
                                            confirm_sent = true;
                                        }
                                    }
                                    Err(e) => {
                                        // Say goodbye so the host ends the session
                                        // now, not when its timeout runs out.
                                        tracing::info!("viewer: password check failed: {e}");
                                        if let Some(cid) = control_cid {
                                            send_control(&mut rtc, cid, &ControlMessage::Bye);
                                        }
                                        let err = match e {
                                            crate::auth::AuthError::Mismatch => TransportError::WrongPassword,
                                            crate::auth::AuthError::BadMessage => TransportError::AuthFailed,
                                        };
                                        closing = Some((Instant::now() + LINGER, err));
                                    }
                                }
                            }
                            ControlMessage::AuthOk if !authed => {
                                // Only after the host proved its identity and this
                                // viewer completed the password check. A host that
                                // just says "accepted" is refused (review finding 1).
                                if peer_verified && ((confirm_sent && viewer_pake.is_none()) || login_sent) {
                                    authed = true;
                                    tracing::info!("viewer: password accepted");
                                    // A safeguard: video (RTP) and this message
                                    // (SCTP) travel separately, so a key frame can
                                    // arrive before this and be dropped above; on a
                                    // still screen nothing would replace it. Ask for
                                    // a fresh one. (Added after sessions on
                                    // 2026-11-22 showed no picture; that failure was
                                    // not reproduced with or without this, so its
                                    // cause is not confirmed.)
                                    if let Some(cid) = control_cid {
                                        send_control(&mut rtc, cid, &ControlMessage::RequestKeyFrame);
                                    }
                                    key_retry_at = Some(Instant::now() + KEY_FRAME_RETRY);
                                } else {
                                    if let Some(cid) = control_cid {
                                        send_control(&mut rtc, cid, &ControlMessage::Bye);
                                    }
                                    let why = "the host claimed the password check passed without doing it".to_string();
                                    closing = Some((Instant::now() + LINGER, TransportError::Identity(why)));
                                }
                            }
                            ControlMessage::AuthFailed { retry_after_ms } => {
                                let retry_after = std::time::Duration::from_millis(retry_after_ms as u64);
                                return Err(if handles.login.is_some() {
                                    TransportError::LoginFailed { retry_after }
                                } else if viewer_pake.is_some() {
                                    // Refused before the check even ran.
                                    TransportError::AuthRefused { retry_after }
                                } else {
                                    TransportError::WrongPassword
                                });
                            }
                            // The password was right; the person at the host is being
                            // asked. Wait (a little longer than they have) and say so.
                            ControlMessage::AwaitingApproval { timeout_s } if !authed && confirm_sent => {
                                tracing::info!("viewer: waiting for the person at the host to accept");
                                approval_until = Some(Instant::now() + std::time::Duration::from_secs(timeout_s as u64 + 10));
                                let _ = handles.control_tx.send(ControlMessage::AwaitingApproval { timeout_s });
                            }
                            ControlMessage::Declined if !authed => {
                                tracing::info!("viewer: the person at the host did not accept");
                                return Err(TransportError::Declined);
                            }
                            ControlMessage::ModeUnavailable { reason } if !authed => {
                                tracing::info!("viewer: {reason}");
                                return Err(TransportError::ModeUnavailable(reason));
                            }
                            // Nothing from the host reaches the app before the check.
                            _ if !authed => {}
                            // The host ended the session (its user pressed
                            // Disconnect): end now, not after the silence and
                            // reconnect timeouts.
                            ControlMessage::Bye => {
                                tracing::info!("viewer: the host ended the session");
                                return Ok(());
                            }
                            msg => {
                                let _ = handles.control_tx.send(msg);
                            }
                        }
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        // Without signaling there is no way to restart; before
                        // the password check there is no session to keep.
                        if !signal_open || !authed {
                            tracing::info!("viewer: host disconnected");
                            return Ok(());
                        }
                        if disconnected_since.is_none() {
                            tracing::info!("viewer: connection dropped; restarting ICE");
                            disconnected_since = Some(Instant::now());
                            if restart.is_none() {
                                want_restart = Some(current_ip);
                            }
                        }
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Connected | IceConnectionState::Completed) => {
                        if let Some(since) = disconnected_since.take() {
                            tracing::info!("viewer: reconnected after {:?}", since.elapsed());
                            silence_flagged = false;
                        }
                    }
                    _ => {}
                },
            }
        };

        if !rtc.is_alive() {
            break;
        }

        let now = Instant::now();
        if !connected && now >= deadline {
            return Err(TransportError::ConnectTimeout);
        }
        if let Some((t, _)) = &closing {
            if now >= *t {
                return Err(closing.take().unwrap().1);
            }
        }
        // A login may start a whole desktop first, so it gets longer.
        let auth_limit = if handles.login.is_some() { LOGIN_TIMEOUT + AUTH_TIMEOUT } else { AUTH_TIMEOUT };
        let auth_deadline = match approval_until {
            Some(t) if !authed => Some(t),
            _ => connected_at.filter(|_| !authed).map(|t| t + auth_limit),
        };
        if closing.is_none() && auth_deadline.is_some_and(|t| now >= t) {
            return Err(TransportError::AuthFailed);
        }
        // Silence: the same as ICE saying disconnected, only sooner.
        let silent_at = (authed && disconnected_since.is_none()).then_some(last_rx + SILENCE);
        if silent_at.is_some_and(|t| now >= t) {
            if !signal_open {
                tracing::info!("viewer: nothing from the host for {SILENCE:?}, and no signaling to restart with");
                return Ok(());
            }
            tracing::info!("viewer: nothing from the host for {SILENCE:?}; restarting ICE");
            disconnected_since = Some(now);
            silence_flagged = true;
            if restart.is_none() {
                want_restart = Some(current_ip);
                continue;
            }
        }
        // While disconnected: give up after the grace period, and retry the
        // restart every RESTART_RETRY (the first may have been lost, or the
        // network may still have been settling).
        let give_up = disconnected_since.map(|t| t + RECONNECT_GRACE);
        if give_up.is_some_and(|t| now >= t) {
            return Err(TransportError::ConnectionLost);
        }
        let retry_at = disconnected_since.and(last_restart).map(|t| t + RESTART_RETRY);
        if retry_at.is_some_and(|t| now >= t) && want_restart.is_none() {
            tracing::info!("viewer: still disconnected; restarting ICE again");
            want_restart = Some(current_ip);
            continue;
        }
        // Still no key frame since the password check: ask again.
        if key_retry_at.is_some_and(|t| now >= t) {
            tracing::info!("viewer: no key frame yet; asking the host again");
            if let Some(cid) = control_cid {
                send_control(&mut rtc, cid, &ControlMessage::RequestKeyFrame);
            }
            key_retry_at = Some(now + KEY_FRAME_RETRY);
            continue;
        }
        let mut wake = timeout;
        let deadlines = [
            (!connected).then_some(deadline),
            key_retry_at,
            auth_deadline,
            closing.as_ref().map(|c| c.0),
            gatherer.next_timeout(now),
            give_up,
            retry_at,
            silent_at,
        ];
        for t in deadlines.into_iter().flatten() {
            wake = wake.min(t);
        }
        let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(wake));
        tokio::select! {
            _ = sleep => {
                let now = Instant::now();
                gatherer.handle_timeout(now);
                rtc.handle_input(Input::Timeout(now))?;
            }
            // The network changed: move to the new address.
            Some(ip) = handles.network_change_rx.recv(), if signal_open && authed => {
                tracing::info!("viewer: network changed; local address now {ip}");
                want_restart = Some(ip);
            }
            msg = signal.rx.recv(), if signal_open => match msg {
                None => {
                    signal_open = false;
                    if !connected {
                        return Err(TransportError::SignalingClosed);
                    }
                    tracing::info!("viewer: signaling ended; the session carries on");
                }
                // The host's answer to our ICE restart.
                Some(PeerMessage::Answer { sdp }) => match restart.take() {
                    Some((pending, sent)) => {
                        let accepted = SdpAnswer::from_sdp_string(&sdp)
                            .map_err(|e| e.to_string())
                            .and_then(|a| rtc.sdp_api().accept_answer(pending, a).map_err(|e| e.to_string()));
                        match accepted {
                            Ok(()) => {
                                tracing::info!("viewer: ICE restart answered after {:?}", sent.elapsed());
                                // ICE has restarted: now the new socket's candidates.
                                if signal.policy == CandidatePolicy::All {
                                    if let Ok(c) = Candidate::host(udp_addr, "udp") {
                                        trickle_local(&mut rtc, &signal, c);
                                    }
                                }
                            }
                            // A stale answer (a newer restart replaced it): the
                            // retry timer starts another.
                            Err(e) => tracing::warn!("viewer: ICE restart answer not accepted: {e}"),
                        }
                    }
                    None => tracing::debug!("viewer: ignored an answer with no restart pending"),
                },
                Some(PeerMessage::Candidate { candidate }) => {
                    if let Some(c) = parse_remote_candidate(&candidate) {
                        tracing::info!("viewer: remote candidate {}", c.to_sdp_string());
                        gatherer.permit(c.addr().ip(), Instant::now());
                        rtc.add_remote_candidate(c);
                    }
                }
                Some(PeerMessage::EndOfCandidates) => {}
                Some(other) => tracing::debug!("viewer: ignored signaling message {other:?}"),
            },
            r = udp.recv_from(&mut buf) => {
                let Some((n, source)) = udp_received(r)? else { continue };
                deliver(&mut rtc, &mut gatherer, udp_addr, source, &buf[..n])?;
                last_rx = Instant::now();
                // Traffic again after a silence-flagged drop: the path is back.
                if silence_flagged && disconnected_since.take().is_some() {
                    silence_flagged = false;
                    tracing::info!("viewer: traffic resumed");
                }
            }
            // A closed input source (None) just disables this branch: a viewer
            // that stops sending input keeps watching.
            Some(msg) = handles.control_out_rx.recv(), if control_cid.is_some() && authed => {
                send_control(&mut rtc, control_cid.unwrap(), &msg);
            }
            Some(event) = handles.input_rx.recv(), if input_cid.is_some() && authed => {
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

/// The result of a UDP receive, with the errors that are not about this
/// socket turned into "nothing received" (`None`).
///
/// On Windows, when a packet we sent earlier hits a closed port, the ICMP
/// "port unreachable" that comes back is reported as `ConnectionReset`
/// (WSAECONNRESET) on the *next receive*, although UDP has no connection.
/// That happens whenever the other side has just closed its socket (a viewer
/// leaving after a failed password, or a peer restarting) and must not end
/// the session: ICE decides when the peer is really gone.
fn udp_received(r: std::io::Result<(usize, SocketAddr)>) -> std::io::Result<Option<(usize, SocketAddr)>> {
    use std::io::ErrorKind::*;
    match r {
        Ok(x) => Ok(Some(x)),
        // The network changing underneath the socket reports these too.
        Err(e) if matches!(e.kind(), ConnectionReset | NetworkUnreachable | HostUnreachable | NetworkDown | AddrNotAvailable) => {
            tracing::debug!("udp: ignored {e} (an earlier packet hit a closed port, or the network changed)");
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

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
/// Whether an Annex B H.264 access unit starts a new picture on its own: it
/// holds an IDR slice (NAL type 5) or a sequence parameter set (type 7, which
/// OpenH264 sends with each IDR).
fn is_h264_keyframe(data: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 < data.len() {
        // Start codes are 00 00 01 or 00 00 00 01.
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let nal_type = data[i + 3] & 0x1f;
            if nal_type == 5 || nal_type == 7 {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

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
    use std::sync::Arc;
    use std::time::Duration;

    const TEST_PASSWORD: &str = "k7m2p9xq";

    #[test]
    fn key_frames_are_told_apart_in_real_encoder_output() {
        let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
        let f = solid_frame(320, 240);
        let first = enc.encode(&f, false).unwrap().data; // the first is always a key frame
        let next = enc.encode(&f, false).unwrap().data;
        let forced = enc.encode(&f, true).unwrap().data;
        assert!(is_h264_keyframe(&first), "first frame not seen as a key frame");
        assert!(!is_h264_keyframe(&next), "a P frame seen as a key frame");
        assert!(is_h264_keyframe(&forced), "a forced key frame not seen");
        assert!(!is_h264_keyframe(&[]));
        assert!(!is_h264_keyframe(&[0, 0, 1]));
    }

    /// What a session with given passwords did, seen from both ends.
    struct Outcome {
        host: Result<(), TransportError>,
        viewer: Result<(), TransportError>,
        host_inputs: usize,
        viewer_videos: usize,
        viewer_controls: Vec<ControlMessage>,
        events: Vec<AuthEvent>,
        keyframe_pulses: usize,
    }

    /// Runs a host and a viewer over an in-memory signaling link until both
    /// end (or `limit` passes), with the viewer typing `viewer_password` and
    /// sending input the whole time.
    async fn session(auth: HostAuth, viewer_password: &str, limit: Duration) -> Outcome {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (host_link, viewer_link) = SignalLink::pair();
        let (events_tx, mut events_rx) = mpsc::unbounded_channel();
        let auth = HostAuth { events: Some(events_tx), ..auth };
        let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (fk_tx, mut fk_rx) = mpsc::unbounded_channel::<()>();
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<InputEvent>();
        let (estimate_tx, _e) = tokio::sync::watch::channel(0u32);
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (320, 240),
            HostHandles {
                video_rx,
                force_keyframe_tx: fk_tx,
                input_tx,
                control_out_rx: mpsc::unbounded_channel().1,
                control_in_tx: mpsc::unbounded_channel().0,
                estimate_tx,
                max_bitrate_bps: 4_000_000,
                auth,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                approval: None,
                login: None,
            },
        ));
        let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (ctx, mut crx) = mpsc::unbounded_channel::<ControlMessage>();
        let (itx, irx) = mpsc::unbounded_channel::<InputEvent>();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: vtx,
                control_tx: ctx,
                input_rx: irx,
                net_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                password: viewer_password.into(),
                network_change_rx: mpsc::unbounded_channel().1,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                login: None,
            },
        ));
        let feeder = tokio::spawn(async move {
            let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
            let f = solid_frame(320, 240);
            for i in 0..1000u32 {
                let _ = itx.send(InputEvent::Key { hid_usage: 0x04, pressed: i % 2 == 0 });
                if video_tx.send(enc.encode(&f, i % 30 == 0).unwrap().data).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let both = async { (host.await.unwrap(), viewer.await.unwrap()) };
        let (host, viewer) = tokio::time::timeout(limit, both).await.expect("session did not end in time");
        feeder.abort();
        let mut out = Outcome {
            host,
            viewer,
            host_inputs: 0,
            viewer_videos: 0,
            viewer_controls: Vec::new(),
            events: Vec::new(),
            keyframe_pulses: 0,
        };
        while input_rx.try_recv().is_ok() {
            out.host_inputs += 1;
        }
        while vrx.try_recv().is_ok() {
            out.viewer_videos += 1;
        }
        while let Ok(m) = crx.try_recv() {
            out.viewer_controls.push(m);
        }
        while let Ok(e) = events_rx.try_recv() {
            out.events.push(e);
        }
        while fk_rx.try_recv().is_ok() {
            out.keyframe_pulses += 1;
        }
        out
    }

    /// What an approval session did: both results, the videos and control
    /// messages the viewer got, and how often the host's user was asked.
    struct ApprovalOutcome {
        host: Result<(), TransportError>,
        viewer: Result<(), TransportError>,
        videos: usize,
        controls: Vec<ControlMessage>,
        asked: usize,
    }

    /// A session whose host asks its user (`answer`: `Some(yes)` after 300 ms,
    /// or `None` for never) before starting, with `timeout` to decide.
    async fn approval_session(answer: Option<bool>, timeout: Duration, run_for: Duration) -> ApprovalOutcome {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (host_link, viewer_link) = SignalLink::pair();
        let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (fk_tx, mut fk_rx) = mpsc::unbounded_channel::<()>();
        let (estimate_tx, _e) = tokio::sync::watch::channel(0u32);
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        let ask: ApprovalAsk = std::sync::Arc::new(move || {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                match answer {
                    Some(yes) => {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        let _ = tx.send(yes);
                    }
                    // Never answers (and never drops the sender).
                    None => {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        drop(tx);
                    }
                }
            });
            rx
        });
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (320, 240),
            HostHandles {
                video_rx,
                force_keyframe_tx: fk_tx,
                input_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                control_in_tx: mpsc::unbounded_channel().0,
                estimate_tx,
                max_bitrate_bps: 4_000_000,
                auth: HostAuth::new("correct-horse"),
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                approval: Some(Approval { ask, timeout }),
                login: None,
            },
        ));
        let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (ctx, mut crx) = mpsc::unbounded_channel::<ControlMessage>();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: vtx,
                control_tx: ctx,
                input_rx: mpsc::unbounded_channel().1,
                net_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                password: "correct-horse".into(),
                network_change_rx: mpsc::unbounded_channel().1,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                login: None,
            },
        ));
        // The screen: frames all the time, key frames when asked.
        let feeder = tokio::spawn(async move {
            let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
            let f = solid_frame(320, 240);
            loop {
                let key = fk_rx.try_recv().is_ok();
                if video_tx.send(enc.encode(&f, key).unwrap().data).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        });
        // Run until both end, or `run_for` passes (then stop them).
        let both = async { (host.await.unwrap(), viewer.await.unwrap()) };
        let (host, viewer) = match tokio::time::timeout(run_for, both).await {
            Ok(r) => r,
            Err(_) => (Ok(()), Ok(())),
        };
        feeder.abort();
        let mut out = ApprovalOutcome { host, viewer, videos: 0, controls: Vec::new(), asked: asked.load(std::sync::atomic::Ordering::SeqCst) };
        while vrx.try_recv().is_ok() {
            out.videos += 1;
        }
        while let Ok(m) = crx.try_recv() {
            out.controls.push(m);
        }
        out
    }

    // ---- Phase 6: own sessions (login to an account on a broker) ----

    /// A pretend broker: `alice` / `right` and `bob` / `right` log in, each to
    /// a desktop of its own size, fed by its own encoder. Counts its calls.
    fn test_broker(calls: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> LoginHandler {
        std::sync::Arc::new(move |req: LoginRequest| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let size = match (req.user.as_str(), req.password.as_str()) {
                ("alice", "right") => Some((320, 240)),
                ("bob", "right") => Some((160, 128)),
                _ => None,
            };
            let Some((w, h)) = size else {
                drop(tx); // a refusal
                return rx;
            };
            let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
            let (fk_tx, mut fk_rx) = mpsc::unbounded_channel::<()>();
            let (estimate_tx, _) = tokio::sync::watch::channel(0u32);
            tokio::spawn(async move {
                let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
                let f = solid_frame(w, h);
                loop {
                    let key = fk_rx.try_recv().is_ok();
                    if video_tx.send(enc.encode(&f, key).unwrap().data).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            });
            let pipeline = SessionPipeline {
                video_rx,
                force_keyframe_tx: fk_tx,
                input_tx: mpsc::unbounded_channel().0,
                estimate_tx,
                control_out_rx: mpsc::unbounded_channel().1,
                screen_size: (w, h),
            };
            // A real check (PAM) and desktop start take a while.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let _ = tx.send(Some(pipeline));
            });
            rx
        })
    }

    struct LoginOutcome {
        host: Result<(), TransportError>,
        viewer: Result<(), TransportError>,
        videos: usize,
        screen: Option<(u32, u32)>,
        /// Control messages that reached the host's app (a login among them
        /// would mean the viewer sent it where it should not have).
        host_heard: Vec<ControlMessage>,
    }

    /// One viewer against one host: `broker` makes it a session broker,
    /// `login` makes the viewer ask for an own session. `lying_host` skips
    /// its identity proof and says "accepted" at once.
    async fn login_session(
        links: (SignalLink, SignalLink),
        broker: Option<LoginHandler>,
        login: Option<(&str, &str)>,
        lying_host: bool,
        run_for: Duration,
    ) -> LoginOutcome {
        let mut auth = HostAuth::new("correct-horse");
        auth.say_ok_at_once = lying_host;
        login_session_with(links, auth, broker, login, run_for).await
    }

    /// [`login_session`] with the host's attempt limits given (a broker
    /// shares one set across all its viewers).
    async fn login_session_with(
        (host_link, viewer_link): (SignalLink, SignalLink),
        auth: HostAuth,
        broker: Option<LoginHandler>,
        login: Option<(&str, &str)>,
        run_for: Duration,
    ) -> LoginOutcome {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (_video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (heard_tx, mut heard_rx) = mpsc::unbounded_channel::<ControlMessage>();
        let (estimate_tx, _e) = tokio::sync::watch::channel(0u32);
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (64, 64),
            HostHandles {
                video_rx,
                force_keyframe_tx: mpsc::unbounded_channel().0,
                input_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                control_in_tx: heard_tx,
                estimate_tx,
                max_bitrate_bps: 4_000_000,
                auth,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                approval: None,
                login: broker,
            },
        ));
        let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (ctx, mut crx) = mpsc::unbounded_channel::<ControlMessage>();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: vtx,
                control_tx: ctx,
                input_rx: mpsc::unbounded_channel().1,
                net_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                password: "correct-horse".into(),
                network_change_rx: mpsc::unbounded_channel().1,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                login: login.map(|(u, p)| Login { user: u.into(), password: zeroize::Zeroizing::new(p.into()) }),
            },
        ));
        let both = async { (host.await.unwrap(), viewer.await.unwrap()) };
        let (host, viewer) = match tokio::time::timeout(run_for, both).await {
            Ok(r) => r,
            Err(_) => (Ok(()), Ok(())),
        };
        let mut out = LoginOutcome { host, viewer, videos: 0, screen: None, host_heard: Vec::new() };
        while vrx.try_recv().is_ok() {
            out.videos += 1;
        }
        while let Ok(m) = crx.try_recv() {
            if let ControlMessage::ScreenInfo { width, height } = m {
                out.screen = Some((width, height));
            }
        }
        while let Ok(m) = heard_rx.try_recv() {
            out.host_heard.push(m);
        }
        out
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_right_login_gives_that_accounts_own_desktop() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let out = login_session(SignalLink::pair(), Some(test_broker(calls.clone())), Some(("alice", "right")), false, Duration::from_secs(5)).await;
        assert!(out.viewer.is_ok(), "{:?}", out.viewer.err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(out.screen, Some((320, 240)), "the screen is the account's desktop, not the host's");
        assert!(out.videos > 0, "the desktop's picture flows");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_login_is_refused_and_nothing_crosses() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let out = login_session(SignalLink::pair(), Some(test_broker(calls)), Some(("alice", "wrong")), false, Duration::from_secs(10)).await;
        assert!(matches!(out.viewer, Err(TransportError::LoginFailed { .. })), "{:?}", out.viewer);
        assert!(matches!(out.host, Err(TransportError::AuthFailed)), "{:?}", out.host);
        assert_eq!(out.videos, 0);
        assert_eq!(out.screen, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_kind_of_host_refuses_the_other_mode() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // A broker asked for a shared screen.
        let out = login_session(SignalLink::pair(), Some(test_broker(calls.clone())), None, false, Duration::from_secs(10)).await;
        assert!(matches!(&out.viewer, Err(TransportError::ModeUnavailable(why)) if why.contains("own sessions only")), "{:?}", out.viewer);
        assert_eq!(out.videos, 0);
        // A shared-screen host asked for an own session.
        let out = login_session(SignalLink::pair(), None, Some(("alice", "right")), false, Duration::from_secs(10)).await;
        assert!(matches!(&out.viewer, Err(TransportError::ModeUnavailable(why)) if why.contains("does not offer own sessions")), "{:?}", out.viewer);
        assert_eq!(out.videos, 0);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_password_goes_only_to_a_host_that_proved_itself() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let out = login_session(SignalLink::pair(), Some(test_broker(calls.clone())), Some(("alice", "right")), true, Duration::from_secs(5)).await;
        assert!(matches!(out.viewer, Err(TransportError::Identity(_))), "{:?}", out.viewer);
        assert!(
            !out.host_heard.iter().any(|m| matches!(m, ControlMessage::SessionLogin { .. })),
            "the login reached a host that never proved its identity"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refused_logins_still_count_against_the_shared_limit() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let broker = test_broker(calls.clone());
        let auth = HostAuth::new("unused");
        let wrong = login_session_with(SignalLink::pair(), auth.clone(), Some(broker.clone()), Some(("alice", "guess")), Duration::from_secs(10)).await;
        assert!(matches!(wrong.viewer, Err(TransportError::LoginFailed { .. })), "{:?}", wrong.viewer);
        assert_eq!(auth.limiter.lock().unwrap().failures(), 1, "the refusal was not counted against the shared limit");
        // Another device straight after: held off by the shared delay, unchecked.
        let next = login_session_with(SignalLink::pair(), auth, Some(broker), Some(("bob", "right")), Duration::from_secs(10)).await;
        assert!(matches!(next.viewer, Err(TransportError::LoginFailed { .. })), "{:?}", next.viewer);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "the held-off login reached the broker");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_viewers_at_once_each_get_only_their_own_desktop() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let broker = test_broker(calls.clone());
        // One set of attempt limits for both, as on a real broker: people
        // logging in at the same moment must not hold each other up.
        let auth = HostAuth::new("unused");
        let a = login_session_with(SignalLink::pair(), auth.clone(), Some(broker.clone()), Some(("alice", "right")), Duration::from_secs(5));
        let b = login_session_with(SignalLink::pair(), auth, Some(broker), Some(("bob", "right")), Duration::from_secs(5));
        let (a, b) = tokio::join!(a, b);
        assert!(a.viewer.is_ok() && b.viewer.is_ok(), "{:?} / {:?}", a.viewer.err(), b.viewer.err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!((a.screen, b.screen), (Some((320, 240)), Some((160, 128))));
        assert!(a.videos > 0 && b.videos > 0, "both pictures flow ({} and {})", a.videos, b.videos);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_accepted_viewer_gets_the_picture_only_after_the_yes() {
        let out = approval_session(Some(true), Duration::from_secs(30), Duration::from_secs(6)).await;
        assert_eq!(out.asked, 1, "the host's user is asked once");
        assert!(matches!(out.controls.first(), Some(ControlMessage::AwaitingApproval { timeout_s: 30 })), "the viewer is told to wait first: {:?}", out.controls);
        assert!(out.videos > 0, "after the yes, the picture flows");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_declined_viewer_gets_nothing_and_is_told() {
        let out = approval_session(Some(false), Duration::from_secs(30), Duration::from_secs(8)).await;
        assert_eq!(out.asked, 1);
        assert_eq!(out.videos, 0, "no picture for a declined viewer");
        assert!(matches!(out.viewer, Err(TransportError::Declined)), "viewer ended with {:?}", out.viewer);
        assert!(matches!(out.host, Err(TransportError::Declined)), "host ended with {:?}", out.host);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_answer_in_time_is_a_no_even_past_the_password_time_limit() {
        // Longer than AUTH_TIMEOUT would allow on its own: neither end may
        // give up on the password check while the question is open.
        let wait = AUTH_TIMEOUT + Duration::from_secs(2);
        let out = approval_session(None, wait, wait + Duration::from_secs(8)).await;
        assert_eq!(out.asked, 1);
        assert_eq!(out.videos, 0);
        assert!(matches!(out.viewer, Err(TransportError::Declined)), "viewer ended with {:?}", out.viewer);
    }

    /// When the host's user disconnects the viewer, the host sends `Bye`; the
    /// viewer must end at once (before: it waited out the silence check and
    /// the reconnect grace, about 25 s).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_viewer_ends_at_once_when_the_host_says_bye() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (host_link, viewer_link) = SignalLink::pair();
        let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (fk_tx, mut fk_rx) = mpsc::unbounded_channel::<()>();
        let (estimate_tx, _e) = tokio::sync::watch::channel(0u32);
        let (out_tx, out_rx) = mpsc::unbounded_channel::<ControlMessage>();
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (320, 240),
            HostHandles {
                video_rx,
                force_keyframe_tx: fk_tx,
                input_tx: mpsc::unbounded_channel().0,
                control_out_rx: out_rx,
                control_in_tx: mpsc::unbounded_channel().0,
                estimate_tx,
                max_bitrate_bps: 4_000_000,
                auth: HostAuth::new("correct-horse"),
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                approval: None,
                login: None,
            },
        ));
        let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: vtx,
                control_tx: mpsc::unbounded_channel().0,
                input_rx: mpsc::unbounded_channel().1,
                net_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                password: "correct-horse".into(),
                network_change_rx: mpsc::unbounded_channel().1,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                login: None,
            },
        ));
        let feeder = tokio::spawn(async move {
            let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
            let f = solid_frame(320, 240);
            while fk_rx.recv().await.is_some() {
                if video_tx.send(enc.encode(&f, true).unwrap().data).await.is_err() {
                    break;
                }
            }
        });
        // In session: a picture arrives.
        tokio::time::timeout(Duration::from_secs(8), vrx.recv()).await.expect("no picture").expect("video closed");
        // The host's user disconnects.
        out_tx.send(ControlMessage::Bye).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(3), viewer).await;
        host.abort();
        feeder.abort();
        let result = ended.expect("the viewer did not end within 3 s of the host's Bye").unwrap();
        assert!(result.is_ok(), "ended with {result:?}");
    }

    /// A still screen sends one key frame per request and nothing else. If
    /// that frame is lost (here: the first two requests go unanswered, as if
    /// their key frames were dropped on the way), the viewer must keep asking
    /// until a key frame arrives, or it shows no picture at all (seen through
    /// the WSL NAT on 2026-11-22).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_viewer_asks_again_until_a_key_frame_arrives() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (host_link, viewer_link) = SignalLink::pair();
        let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (fk_tx, mut fk_rx) = mpsc::unbounded_channel::<()>();
        let (estimate_tx, _e) = tokio::sync::watch::channel(0u32);
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (320, 240),
            HostHandles {
                video_rx,
                force_keyframe_tx: fk_tx,
                input_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                control_in_tx: mpsc::unbounded_channel().0,
                estimate_tx,
                max_bitrate_bps: 4_000_000,
                auth: HostAuth::new("correct-horse"),
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                approval: None,
                login: None,
            },
        ));
        let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: vtx,
                control_tx: mpsc::unbounded_channel().0,
                input_rx: mpsc::unbounded_channel().1,
                net_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                password: "correct-horse".into(),
                network_change_rx: mpsc::unbounded_channel().1,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                login: None,
            },
        ));
        // The still screen: answers only the third key-frame request.
        let feeder = tokio::spawn(async move {
            let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
            let f = solid_frame(320, 240);
            let mut requests = 0;
            while fk_rx.recv().await.is_some() {
                requests += 1;
                if requests >= 3 && video_tx.send(enc.encode(&f, true).unwrap().data).await.is_err() {
                    break;
                }
            }
        });
        let got = tokio::time::timeout(Duration::from_secs(8), vrx.recv()).await;
        host.abort();
        viewer.abort();
        feeder.abort();
        let frame = got.expect("no picture: the viewer stopped asking for a key frame").expect("video channel closed");
        assert!(is_h264_keyframe(&frame));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_password_is_refused_and_nothing_crosses() {
        let auth = HostAuth::new(TEST_PASSWORD);
        let limiter = auth.limiter.clone();
        let o = session(auth, "k7m2p9xr", Duration::from_secs(15)).await;
        assert!(matches!(o.viewer, Err(TransportError::WrongPassword)), "viewer: {:?}", o.viewer);
        assert!(matches!(o.host, Err(TransportError::AuthFailed)), "host: {:?}", o.host);
        assert_eq!(o.host_inputs, 0, "input from an unchecked viewer reached the host");
        assert_eq!(o.viewer_videos, 0, "video reached an unchecked viewer");
        assert!(o.viewer_controls.is_empty(), "control messages reached the app: {:?}", o.viewer_controls);
        assert_eq!(o.keyframe_pulses, 0, "the capture side was woken for an unchecked viewer");
        assert_eq!(o.events, vec![AuthEvent::Failed { failures: 1, retry_after: Duration::from_secs(1) }]);
        assert_eq!(limiter.lock().unwrap().failures(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_locked_out_host_refuses_without_checking() {
        let auth = HostAuth::new(TEST_PASSWORD);
        {
            let mut l = auth.limiter.lock().unwrap();
            for _ in 0..crate::auth::GLOBAL_LOCK_AFTER {
                l.record_failure(Instant::now());
            }
        }
        // Even the right password is refused while locked out.
        let o = session(auth, TEST_PASSWORD, Duration::from_secs(15)).await;
        match o.viewer {
            Err(TransportError::AuthRefused { retry_after }) => {
                assert!(retry_after > Duration::from_secs(250), "retry after {retry_after:?}");
            }
            other => panic!("viewer: {other:?}"),
        }
        assert!(matches!(o.host, Err(TransportError::AuthFailed)), "host: {:?}", o.host);
        assert!(matches!(o.events.as_slice(), [AuthEvent::Refused { .. }]), "events: {:?}", o.events);
        assert_eq!((o.host_inputs, o.viewer_videos), (0, 0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_right_password_starts_the_session_and_clears_failures() {
        let auth = HostAuth::new(TEST_PASSWORD);
        auth.limiter.lock().unwrap().record_failure(Instant::now() - Duration::from_secs(10));
        let limiter = auth.limiter.clone();
        // The session runs until the limit; it is aborted then, so measure
        // what crossed by a deadline instead of waiting for it to end.
        let o = tokio::time::timeout(Duration::from_secs(4), session(auth, "K7M2 P9XQ", Duration::from_secs(60))).await;
        assert!(o.is_err(), "a good session ended by itself");
        assert_eq!(limiter.lock().unwrap().failures(), 0, "a success did not clear the earlier failure");
    }

    /// A host and a viewer streaming over an in-memory signaling link, with
    /// the viewer's network-change sender and the receiving ends exposed.
    struct Live {
        host: tokio::task::JoinHandle<Result<(), TransportError>>,
        viewer: tokio::task::JoinHandle<Result<(), TransportError>>,
        net_change: mpsc::UnboundedSender<IpAddr>,
        videos: mpsc::UnboundedReceiver<Vec<u8>>,
        controls: mpsc::UnboundedReceiver<ControlMessage>,
        inputs: mpsc::UnboundedReceiver<InputEvent>,
        feeder: tokio::task::JoinHandle<()>,
    }

    fn live_session() -> Live {
        live_session_with(SignalLink::pair())
    }

    fn live_session_with((host_link, viewer_link): (SignalLink, SignalLink)) -> Live {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (input_tx, inputs) = mpsc::unbounded_channel::<InputEvent>();
        let (estimate_tx, _e) = tokio::sync::watch::channel(0u32);
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (320, 240),
            HostHandles {
                video_rx,
                force_keyframe_tx: mpsc::unbounded_channel().0,
                input_tx,
                control_out_rx: mpsc::unbounded_channel().1,
                control_in_tx: mpsc::unbounded_channel().0,
                estimate_tx,
                max_bitrate_bps: 2_000_000,
                auth: HostAuth::new(TEST_PASSWORD),
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                approval: None,
                login: None,
            },
        ));
        let (vtx, videos) = mpsc::unbounded_channel::<Vec<u8>>();
        let (ctx, controls) = mpsc::unbounded_channel::<ControlMessage>();
        let (itx, irx) = mpsc::unbounded_channel::<InputEvent>();
        let (net_change, network_change_rx) = mpsc::unbounded_channel();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: vtx,
                control_tx: ctx,
                input_rx: irx,
                net_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                password: TEST_PASSWORD.into(),
                network_change_rx,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                login: None,
            },
        ));
        let feeder = tokio::spawn(async move {
            let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
            let f = solid_frame(320, 240);
            for i in 0..100_000u32 {
                let _ = itx.send(InputEvent::Key { hid_usage: 0x04, pressed: i % 2 == 0 });
                // A key frame now and then, as the host's capture side sends
                // one when asked after a reconnect.
                if video_tx.send(enc.encode(&f, i % 50 == 0).unwrap().data).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        Live { host, viewer, net_change, videos, controls, inputs, feeder }
    }

    /// Waits for `n` video frames; returns when each arrived.
    async fn frames(videos: &mut mpsc::UnboundedReceiver<Vec<u8>>, n: usize, limit: Duration) -> Vec<Instant> {
        let mut at = Vec::new();
        let _ = tokio::time::timeout(limit, async {
            while at.len() < n {
                match videos.recv().await {
                    Some(_) => at.push(Instant::now()),
                    None => return,
                }
            }
        })
        .await;
        at
    }

    /// What each end's app check saw, and how each end ended.
    struct IdentityOutcome {
        host_saw: Vec<VerifiedPeer>,
        viewer_saw: Vec<VerifiedPeer>,
        host: Option<Result<(), TransportError>>,
        viewer: Option<Result<(), TransportError>>,
        videos: usize,
        inputs: usize,
    }

    /// A session with real device keys; `viewer_expects` is the key the
    /// viewer was told the host has (as the server would); `viewer_check`
    /// is the viewer app's say. Runs until both end or `limit`.
    async fn identity_session(
        host_key: Arc<crate::identity::DeviceIdentity>,
        viewer_expects: Option<[u8; 32]>,
        viewer_check: PeerCheck,
        limit: Duration,
        lying_host: bool,
    ) -> IdentityOutcome {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (host_link, mut viewer_link) = SignalLink::pair();
        let viewer_key = Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap());
        viewer_link.peer = viewer_expects.map(|k| crate::signal::PeerInfo {
            device_id: addesk_proto::signal::DeviceId::new("123456789").unwrap(),
            public_key: k,
        });
        let host_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let viewer_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hs = host_seen.clone();
        let vs = viewer_seen.clone();
        let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<InputEvent>();
        let (estimate_tx, _e) = tokio::sync::watch::channel(0u32);
        let host = tokio::spawn(run_host(
            host_link,
            ip,
            (320, 240),
            HostHandles {
                video_rx,
                force_keyframe_tx: mpsc::unbounded_channel().0,
                input_tx,
                control_out_rx: mpsc::unbounded_channel().1,
                control_in_tx: mpsc::unbounded_channel().0,
                estimate_tx,
                max_bitrate_bps: 2_000_000,
                auth: {
                    let mut a = HostAuth::new(TEST_PASSWORD);
                    a.say_ok_at_once = lying_host;
                    a
                },
                identity: host_key,
                peer_check: Arc::new(move |p| {
                    hs.lock().unwrap().push(p.clone());
                    Ok(())
                }),
                approval: None,
                login: None,
            },
        ));
        let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (itx, irx) = mpsc::unbounded_channel::<InputEvent>();
        let viewer = tokio::spawn(run_viewer(
            viewer_link,
            ip,
            ViewerHandles {
                video_tx: vtx,
                control_tx: mpsc::unbounded_channel().0,
                input_rx: irx,
                net_tx: mpsc::unbounded_channel().0,
                control_out_rx: mpsc::unbounded_channel().1,
                password: TEST_PASSWORD.into(),
                network_change_rx: mpsc::unbounded_channel().1,
                identity: viewer_key,
                peer_check: Arc::new(move |p| {
                    vs.lock().unwrap().push(p.clone());
                    viewer_check(p)
                }),
                login: None,
            },
        ));
        let feeder = tokio::spawn(async move {
            let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
            let f = solid_frame(320, 240);
            for i in 0..1000u32 {
                let _ = itx.send(InputEvent::Key { hid_usage: 0x04, pressed: i % 2 == 0 });
                if video_tx.send(enc.encode(&f, i % 30 == 0).unwrap().data).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        tokio::time::sleep(limit).await;
        let host = if host.is_finished() { Some(host.await.unwrap()) } else { host.abort(); None };
        let viewer = if viewer.is_finished() { Some(viewer.await.unwrap()) } else { viewer.abort(); None };
        feeder.abort();
        let mut videos = 0;
        while vrx.try_recv().is_ok() {
            videos += 1;
        }
        let mut inputs = 0;
        while input_rx.try_recv().is_ok() {
            inputs += 1;
        }
        let host_saw = host_seen.lock().unwrap().clone();
        let viewer_saw = viewer_seen.lock().unwrap().clone();
        IdentityOutcome { host_saw, viewer_saw, host, viewer, videos, inputs }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn both_ends_verify_each_other_and_see_the_same_safety_number() {
        let host_key = Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap());
        let expected = host_key.public_key();
        let o = identity_session(host_key, Some(expected), crate::auth::accept_any_peer(), Duration::from_secs(4), false).await;
        assert_eq!(o.host_saw.len(), 1, "host's check ran {} times", o.host_saw.len());
        assert_eq!(o.viewer_saw.len(), 1, "viewer's check ran {} times", o.viewer_saw.len());
        assert_eq!(o.viewer_saw[0].public_key, expected, "the viewer saw another key");
        assert_eq!(o.host_saw[0].safety_number, o.viewer_saw[0].safety_number, "the safety numbers differ");
        assert!(o.host.is_none() && o.viewer.is_none(), "a side ended: {:?} {:?}", o.host, o.viewer);
        assert!(o.videos > 0 && o.inputs > 0, "nothing crossed: {} videos, {} inputs", o.videos, o.inputs);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_host_whose_key_is_not_the_announced_one_is_refused_before_anything_crosses() {
        // The server (say, a dishonest one) announced a different key.
        let host_key = Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap());
        let announced = crate::identity::DeviceIdentity::ephemeral().unwrap().public_key();
        let o = identity_session(host_key, Some(announced), crate::auth::accept_any_peer(), Duration::from_secs(4), false).await;
        assert!(o.viewer_saw.is_empty(), "the viewer's app was asked about a peer that failed");
        assert!(matches!(o.viewer, Some(Err(TransportError::Identity(_)))), "viewer: {:?}", o.viewer);
        assert_eq!((o.videos, o.inputs), (0, 0), "something crossed");
        // The host gets the viewer's goodbye and ends too.
        assert!(o.host.as_ref().is_some_and(|r| r.is_err()), "host: {:?}", o.host);
    }

    /// Review finding 1: a host (or someone posing as one) that skips the
    /// identity proof and the password check and just says "accepted".
    #[tokio::test(flavor = "multi_thread")]
    async fn a_host_that_claims_acceptance_without_the_checks_is_refused() {
        let host_key = Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap());
        let o = identity_session(host_key, None, crate::auth::accept_any_peer(), Duration::from_secs(4), true).await;
        match &o.viewer {
            Some(Err(TransportError::Identity(why))) => assert!(why.contains("without doing it"), "{why}"),
            other => panic!("viewer accepted a lying host: {other:?}"),
        }
        assert_eq!(o.videos, 0, "the viewer showed a picture from a host that skipped the checks");
        assert_eq!(o.inputs, 0, "the viewer sent input to a host that skipped the checks");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_app_can_refuse_a_verified_peer() {
        let host_key = Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap());
        let refuse: PeerCheck = Arc::new(|_| Err("this device's key has changed since you last connected".into()));
        let o = identity_session(host_key, None, refuse, Duration::from_secs(4), false).await;
        match &o.viewer {
            Some(Err(TransportError::Identity(why))) => assert!(why.contains("key has changed"), "{why}"),
            other => panic!("viewer: {other:?}"),
        }
        assert_eq!((o.videos, o.inputs), (0, 0), "something crossed");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_network_switch_moves_the_session_without_starting_it_again() {
        let mut s = live_session();
        assert_eq!(frames(&mut s.videos, 25, Duration::from_secs(15)).await.len(), 25, "no video before the switch");
        while s.inputs.try_recv().is_ok() {}

        // The viewer "moves" to another address (another loopback address
        // stands in for a new network). Its old socket is dropped.
        let switched = Instant::now();
        s.net_change.send("127.0.0.2".parse().unwrap()).unwrap();
        let after = frames(&mut s.videos, 60, Duration::from_secs(15)).await;
        assert_eq!(after.len(), 60, "video did not carry on after the switch");
        // The longest gap in the picture around the switch.
        let mut times = vec![switched];
        times.extend(&after);
        let freeze = times.windows(2).map(|w| w[1] - w[0]).max().unwrap();
        println!("longest gap in the video around the switch: {freeze:?}");
        assert!(freeze < Duration::from_secs(5), "picture froze for {freeze:?}");

        // Input still reaches the host, after the switch.
        let input = tokio::time::timeout(Duration::from_secs(5), s.inputs.recv()).await.expect("no input after the switch");
        assert!(input.is_some());
        // The same session: one ScreenInfo, no second password check.
        let mut screen_infos = 0;
        while let Ok(m) = s.controls.try_recv() {
            if matches!(m, ControlMessage::ScreenInfo { .. }) {
                screen_infos += 1;
            }
        }
        assert_eq!(screen_infos, 1, "the session started again instead of moving");
        assert!(!s.host.is_finished() && !s.viewer.is_finished(), "a side ended");

        // And a second switch, back again.
        s.net_change.send("127.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(frames(&mut s.videos, 30, Duration::from_secs(15)).await.len(), 30, "no video after switching back");

        s.feeder.abort();
        s.host.abort();
        s.viewer.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_host_ends_promptly_when_the_viewer_vanishes_with_its_signaling() {
        let mut s = live_session();
        assert_eq!(frames(&mut s.videos, 10, Duration::from_secs(15)).await.len(), 10);
        // Gone without a word: no Bye, signaling closed (as a dropped
        // connection to the server looks), socket closed.
        let gone = Instant::now();
        s.viewer.abort();
        let ended = tokio::time::timeout(Duration::from_secs(15), &mut s.host).await;
        let ended = ended.expect("host still waiting after 15 s").unwrap();
        println!("host ended {:?} after the viewer vanished: {ended:?}", gone.elapsed());
        assert!(ended.is_ok(), "host: {ended:?}");
        assert!(gone.elapsed() < Duration::from_secs(8), "the host took {:?} to notice", gone.elapsed());
        s.feeder.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn with_signaling_still_up_the_host_waits_for_a_restart_then_gives_up() {
        let (host_link, viewer_link) = SignalLink::pair();
        // Keep the viewer's side of signaling open after the viewer is gone,
        // as when only its network dropped.
        let _signaling = viewer_link.tx.clone();
        let mut s = live_session_with((host_link, viewer_link));
        assert_eq!(frames(&mut s.videos, 10, Duration::from_secs(15)).await.len(), 10);
        let gone = Instant::now();
        s.viewer.abort();
        let ended = tokio::time::timeout(SILENCE + RECONNECT_GRACE + Duration::from_secs(5), &mut s.host).await;
        let ended = ended.expect("the host waited forever").unwrap();
        let waited = gone.elapsed();
        println!("host gave up after {waited:?}: {ended:?}");
        assert!(matches!(ended, Err(TransportError::ConnectionLost)), "host: {ended:?}");
        assert!(waited >= RECONNECT_GRACE, "the host did not wait for a restart ({waited:?})");
        s.feeder.abort();
    }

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
                auth: HostAuth::new(TEST_PASSWORD),
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                approval: None,
                login: None,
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
                password: TEST_PASSWORD.into(),
                network_change_rx: mpsc::unbounded_channel().1,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                login: None,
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
                let e = enc.encode(&f, i % 30 == 0).unwrap();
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
                auth: HostAuth::new(TEST_PASSWORD),
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                approval: None,
                login: None,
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
                password: TEST_PASSWORD.into(),
                network_change_rx: mpsc::unbounded_channel().1,
                identity: std::sync::Arc::new(crate::identity::DeviceIdentity::ephemeral().unwrap()),
                peer_check: crate::auth::accept_any_peer(),
                login: None,
            },
        ));

        // Feed a short stream of real H.264 frames (frame 0 is a key frame).
        tokio::spawn(async move {
            let mut enc = H264Encoder::new(2_000_000, 30.0).unwrap();
            let frame = solid_frame(320, 240);
            // Keep feeding for the whole test (it aborts the tasks at the end).
            for i in 0..1500u32 {
                let e = enc.encode(&frame, i % 30 == 0).unwrap();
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
