//! Message types shared by the controlling side (viewer) and the controlled side (host).
//!
//! The wire encoding is [`postcard`]: a compact, `no_std`-friendly binary format
//! with a stable layout, used for both the control channel and the input channel.
//! Video does not go through here — it rides an RTP H.264 track.
//!
//! Signaling with the Cloudflare Worker is JSON instead; see [`signal`].

use serde::{Deserialize, Serialize};

pub mod input;
pub mod account;
pub mod signal;

/// Version of the session protocol. Both ends must agree on it.
/// 2: input events travel as sequenced `InputPacket`s on two channels.
/// 3: latency-probe messages; the viewer can send control messages too.
/// 4: the connection-password check (`Pake*`, `AuthOk`, `AuthFailed`) before
///    anything else flows.
/// 5: each end proves its device identity (`Identity`) before the check.
/// 6: the person at the host is asked first (`AwaitingApproval`, `Declined`).
/// 7: own sessions (`SessionLogin`, `ModeUnavailable`).
/// 8: Ctrl+Alt+Del (`SecureAttention`).
pub const PROTOCOL_VERSION: u16 = 8;

/// A mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// An input event sent from the viewer to the host.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum InputEvent {
    /// Pointer position as a fraction of the host screen, 0.0 to 1.0 on each axis.
    /// Fractions keep the event valid when the viewer scales the picture.
    MouseMove { x: f32, y: f32 },
    MouseButton { button: MouseButton, pressed: bool },
    /// Wheel movement in notches. Positive `dy` scrolls up.
    MouseWheel { dx: i32, dy: i32 },
    /// A physical key, identified by its USB HID usage code so that
    /// keyboard layouts on the two machines do not have to match.
    Key { hid_usage: u16, pressed: bool },
}

/// Messages on the reliable control channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ControlMessage {
    Hello { protocol_version: u16 },
    /// The host announces the size of the screen it is sending.
    ScreenInfo { width: u32, height: u32 },
    /// The viewer asks for a full picture, for example after packet loss.
    RequestKeyFrame,
    Bye,
    /// The host's own numbers, sent about once a second for the viewer's
    /// statistics overlay: frames encoded per second, average encode time per
    /// frame (including colour conversion), the encoded bitrate, the bitrate the
    /// encoder is aiming for, and the network's bandwidth estimate it is derived
    /// from (0 until the first estimate).
    HostStats {
        fps: f32,
        encode_ms: f32,
        kbps: u32,
        target_kbps: u32,
        estimate_kbps: u32,
    },
    /// Latency probe, host -> viewer: the probe square's centre, in pixels of
    /// the host screen (the same pixels as the video). The viewer clicks there
    /// and watches that pixel for the square changing colour.
    ProbeTarget { x: u32, y: u32 },
    /// Latency probe, host -> viewer: a click just reached the probe square.
    /// The viewer uses its arrival time (minus half the round trip) to estimate
    /// the input half of the delay, as the two PCs' clocks are not comparable.
    ProbeClicked,
    /// Latency probe, viewer -> host: start or stop the motion phase (the
    /// square grows and animates every frame).
    ProbeMotion { on: bool },
    /// Password check, viewer -> host: the viewer's SPAKE2 message. The first
    /// thing the viewer sends; see `addesk_core::auth`.
    PakeStart { msg: Vec<u8> },
    /// Password check, host -> viewer: the host's SPAKE2 message and its key
    /// confirmation (bound to both DTLS fingerprints).
    PakeReply { msg: Vec<u8>, confirm: [u8; 32] },
    /// Password check, viewer -> host: the viewer's key confirmation.
    PakeConfirm { confirm: [u8; 32] },
    /// Host -> viewer: the password check passed; the session starts.
    AuthOk,
    /// Host -> viewer: refused, because the check failed or because there
    /// have been too many failed attempts. The next attempt is allowed after
    /// `retry_after_ms`. The host then ends the session.
    AuthFailed { retry_after_ms: u32 },
    /// Both ends, first thing on the control channel: this device's public
    /// key and its Ed25519 signature over both DTLS fingerprints (see
    /// `addesk_core::auth::identity_message`). `signature` is 64 bytes (a
    /// Vec only because serde has no 64-byte arrays).
    Identity { public_key: [u8; 32], signature: Vec<u8> },
    /// Host -> viewer (protocol 6): the password was right, and now the
    /// person at the host is asked whether to let this viewer in; the answer
    /// comes within `timeout_s` seconds (`AuthOk` or `Declined`).
    AwaitingApproval { timeout_s: u16 },
    /// Host -> viewer (protocol 6): the person at the host said no, or did
    /// not answer in time.
    Declined,
    /// Viewer -> host (protocol 7): log in to this account on the host and
    /// get its own desktop (phase 6, own session). Sent instead of
    /// `PakeStart`, and only once the host has proved its identity, so the
    /// password goes to no one else. Answered with `AuthOk` or `AuthFailed`.
    SessionLogin { user: String, password: String },
    /// Host -> viewer (protocol 7): this host does not offer what was asked
    /// (a session broker asked for a shared screen, or a shared-screen host
    /// asked for an own session). The host then ends the session.
    ModeUnavailable { reason: String },
    /// Viewer -> host (protocol 8): press Ctrl+Alt+Del on the host. Only the
    /// Windows service can (Windows takes it from a service alone); other
    /// hosts ignore it.
    SecureAttention,
}

impl ControlMessage {
    /// Debug output that never shows a login password.
    pub fn redacted(&self) -> String {
        match self {
            ControlMessage::SessionLogin { user, .. } => format!("SessionLogin {{ user: {user:?}, password: <hidden> }}"),
            other => format!("{other:?}"),
        }
    }
}

/// Encoding and decoding of protocol messages for the data channels.
pub mod wire {
    use serde::{de::DeserializeOwned, Serialize};

    /// A wire encode or decode error.
    pub type Error = postcard::Error;

    /// Encodes a message to its postcard bytes.
    pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, Error> {
        postcard::to_allocvec(msg)
    }

    /// Decodes a message from postcard bytes.
    pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
        postcard::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_carries_the_current_version() {
        let hello = ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
        };
        assert_eq!(hello, ControlMessage::Hello { protocol_version: 8 });
    }

    #[test]
    fn control_messages_round_trip() {
        let cases = [
            ControlMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
            },
            ControlMessage::ScreenInfo {
                width: 2560,
                height: 1440,
            },
            ControlMessage::RequestKeyFrame,
            ControlMessage::Bye,
            ControlMessage::ProbeTarget { x: 280, y: 280 },
            ControlMessage::ProbeClicked,
            ControlMessage::ProbeMotion { on: true },
            ControlMessage::HostStats {
                fps: 29.5,
                encode_ms: 21.25,
                kbps: 8000,
                target_kbps: 10_800,
                estimate_kbps: 12_000,
            },
            ControlMessage::PakeStart { msg: vec![0x5a; 33] },
            ControlMessage::PakeReply { msg: vec![0xa5; 33], confirm: [7; 32] },
            ControlMessage::PakeConfirm { confirm: [9; 32] },
            ControlMessage::AuthOk,
            ControlMessage::AuthFailed { retry_after_ms: 300_000 },
            ControlMessage::Identity { public_key: [3; 32], signature: vec![4; 64] },
            ControlMessage::AwaitingApproval { timeout_s: 30 },
            ControlMessage::Declined,
            ControlMessage::SessionLogin { user: "alice".into(), password: "pä55 word".into() },
            ControlMessage::ModeUnavailable { reason: "own sessions only".into() },
            ControlMessage::SecureAttention,
        ];
        for msg in cases {
            let bytes = wire::encode(&msg).expect("encode");
            let back: ControlMessage = wire::decode(&bytes).expect("decode");
            assert_eq!(msg, back, "round trip changed the message");
        }
    }

    #[test]
    fn a_login_is_logged_without_its_password() {
        let login = ControlMessage::SessionLogin { user: "alice".into(), password: "hunter2-secret".into() };
        let shown = login.redacted();
        assert!(shown.contains("alice") && !shown.contains("hunter2"), "{shown}");
    }

    #[test]
    fn input_events_round_trip() {
        let cases = [
            InputEvent::MouseMove { x: 0.0, y: 1.0 },
            InputEvent::MouseMove { x: 0.333, y: 0.5 },
            InputEvent::MouseButton {
                button: MouseButton::Right,
                pressed: true,
            },
            InputEvent::MouseWheel { dx: -2, dy: 3 },
            InputEvent::Key {
                hid_usage: 0x04, // 'a'
                pressed: false,
            },
        ];
        for event in cases {
            let bytes = wire::encode(&event).expect("encode");
            let back: InputEvent = wire::decode(&bytes).expect("decode");
            assert_eq!(event, back, "round trip changed the event");
        }
    }

    #[test]
    fn decode_rejects_truncated_input() {
        let bytes = wire::encode(&ControlMessage::ScreenInfo {
            width: 1920,
            height: 1080,
        })
        .unwrap();
        // Dropping the last byte must not silently decode to something valid.
        let truncated = &bytes[..bytes.len() - 1];
        assert!(wire::decode::<ControlMessage>(truncated).is_err());
    }
}
