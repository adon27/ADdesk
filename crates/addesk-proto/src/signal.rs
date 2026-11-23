//! Signaling messages between a device and the Cloudflare Worker (phase 2).
//!
//! These are JSON, because the Worker is TypeScript. The Worker understands the
//! envelope (registration, authentication, joining and leaving) and passes
//! [`PeerMessage`]s between the two ends of a session without looking inside.
//!
//! The JSON shapes are pinned by the fixtures in `protocol/signal/` at the
//! repository root. The Rust tests here and the Worker's tests both check
//! against those files, so the two sides cannot drift apart.
//!
//! # Flow
//!
//! 1. Once per device: `POST /v1/devices` with a [`RegisterRequest`] returns a
//!    [`RegisterResponse`] with the device's 9-digit ID. Registering the same
//!    key again returns the same ID.
//! 2. WebSocket to `/v1/devices/{target ID}/ws`. A host connects to its own ID
//!    and stays connected; a viewer connects to the ID it wants to reach.
//! 3. The server sends [`ServerMessage::Challenge`]. The client answers with
//!    [`ClientMessage::Hello`], signing [`auth_message`] with its device key.
//! 4. The server replies [`ServerMessage::Welcome`], or an
//!    [`ServerMessage::Error`] and closes.
//! 5. When a viewer has joined a host, both get [`ServerMessage::PeerJoined`],
//!    with the STUN/TURN servers to use for this session. A viewer whose host
//!    is not connected gets `Error { code: HostOffline }`.
//! 6. Each side sends [`ClientMessage::Relay`]; the other side receives it as
//!    [`ServerMessage::Relay`] with the same payload. When either side leaves,
//!    the other gets [`ServerMessage::PeerLeft`].
//!
//! Binary values (keys, signatures, nonces, PAKE messages) are base64url
//! without padding.
//!
//! Keepalive: a client may send the plain text `ping` (not JSON) at any time
//! and gets the plain text `pong`. The server answers these without waking
//! the Durable Object, so they cost nothing.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Version of the signaling protocol, sent in the server's challenge.
pub const SIGNAL_VERSION: u16 = 1;

/// A device's public ID: 9 digits, the first not zero (100000000-999999999).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeviceId(String);

/// The text was not a valid device ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidDeviceId(pub String);

impl fmt::Display for InvalidDeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a valid ADdesk ID (9 digits): {:?}", self.0)
    }
}

impl std::error::Error for InvalidDeviceId {}

impl DeviceId {
    /// Exactly 9 ASCII digits, first not zero. This is the wire form.
    pub fn new(s: &str) -> Result<Self, InvalidDeviceId> {
        let ok = s.len() == 9 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0');
        if ok {
            Ok(Self(s.to_string()))
        } else {
            Err(InvalidDeviceId(s.to_string()))
        }
    }

    /// Parses an ID as a person types it: spaces and dashes are ignored, so
    /// "123 456 789" and "123-456-789" both work.
    pub fn parse_typed(s: &str) -> Result<Self, InvalidDeviceId> {
        let digits: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
        Self::new(&digits).map_err(|_| InvalidDeviceId(s.to_string()))
    }

    /// The wire form, "123456789".
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The form shown to people, "123 456 789".
    pub fn grouped(&self) -> String {
        format!("{} {} {}", &self.0[0..3], &self.0[3..6], &self.0[6..9])
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for DeviceId {
    type Error = InvalidDeviceId;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

impl From<DeviceId> for String {
    fn from(id: DeviceId) -> String {
        id.0
    }
}

/// `POST /v1/devices` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    /// Ed25519 public key.
    #[serde(with = "b64")]
    pub public_key: [u8; 32],
}

/// `POST /v1/devices` reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub device_id: DeviceId,
}

/// Which end of a session a client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalRole {
    /// Connected to its own ID, waiting for viewers.
    Host,
    /// Connected to someone else's ID.
    Viewer,
}

impl SignalRole {
    pub fn as_str(self) -> &'static str {
        match self {
            SignalRole::Host => "host",
            SignalRole::Viewer => "viewer",
        }
    }
}

/// Messages from a device to the server over the WebSocket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    /// The answer to [`ServerMessage::Challenge`]: who this is, proven by a
    /// signature over [`auth_message`].
    Hello {
        role: SignalRole,
        device_id: DeviceId,
        #[serde(with = "b64")]
        signature: [u8; 64],
        /// Host only (phase 6): this host takes several viewers at once. Every
        /// message between it and the server then names the viewer's
        /// [`SessionTag`].
        #[serde(default, skip_serializing_if = "is_false")]
        multi_viewer: bool,
    },
    /// A message for the other end of the session. A multi-viewer host names
    /// the viewer's session; everyone else leaves it out.
    Relay {
        payload: PeerMessage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<SessionTag>,
    },
    /// Host only: its session with the current viewer (or, for a multi-viewer
    /// host, the named one) is over. The server tells the viewer (`peer_left`)
    /// and frees the slot for the next one.
    EndSession {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<SessionTag>,
    },
}

/// Names one viewer's session with a multi-viewer host (phase 6): 1 to 32
/// characters of `A-Z a-z 0-9 _ -`. The server makes them up.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionTag(String);

impl SessionTag {
    pub fn new(s: &str) -> Result<Self, String> {
        let ok = (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if ok { Ok(Self(s.to_string())) } else { Err(format!("not a session tag: {s:?}")) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SessionTag {
    type Error = String;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

impl From<SessionTag> for String {
    fn from(t: SessionTag) -> String {
        t.0
    }
}

impl fmt::Display for SessionTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Messages from the server to a device over the WebSocket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServerMessage {
    /// The first message on every connection.
    Challenge {
        version: u16,
        #[serde(with = "b64")]
        nonce: [u8; 32],
    },
    /// The `Hello` was accepted.
    Welcome,
    /// The other end of the session is here: to a host, a viewer arrived; to
    /// a viewer, it has reached the host. Carries the STUN and TURN servers
    /// for this session, with short-lived TURN credentials when the server
    /// has a TURN key (none in local testing), and who the other end is:
    /// its ID and device key, which it must prove it holds inside the
    /// session (phase 4).
    /// To a multi-viewer host, `session` names the new viewer's session.
    PeerJoined {
        ice_servers: Vec<IceServer>,
        peer: PeerInfo,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<SessionTag>,
    },
    /// The other end of the session left (to a multi-viewer host: the viewer
    /// of the named session).
    PeerLeft {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<SessionTag>,
    },
    /// A message from the other end of the session, passed through unchanged
    /// (to a multi-viewer host: from the viewer of the named session).
    Relay {
        payload: PeerMessage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<SessionTag>,
    },
    /// Something went wrong. The server closes the connection after this
    /// unless the code says otherwise ([`ErrorCode::closes`]).
    Error { code: ErrorCode, message: String },
}

/// The other end of a session, as the server knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerInfo {
    pub device_id: DeviceId,
    /// Its Ed25519 public key.
    #[serde(with = "b64")]
    pub public_key: [u8; 32],
}

/// A STUN or TURN server, in the shape WebRTC's `RTCIceServer` uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceServer {
    /// `stun:host:port`, `turn:host:port?transport=udp`, `turns:...`.
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

/// Why the server refused something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The message could not be understood.
    BadRequest,
    /// The client speaks a signaling version the server does not.
    UnsupportedVersion,
    /// The signature did not verify, or a host tried to use another ID.
    Unauthorized,
    /// No device has this ID.
    UnknownDevice,
    /// The host for this ID is not connected.
    HostOffline,
    /// The host already has a viewer (one session at a time for now).
    Busy,
    /// A relay was sent with no one on the other end.
    NoPeer,
    /// A fault on the server.
    Internal,
    /// A code from a newer server that this build does not know.
    #[serde(other)]
    Unknown,
}

impl ErrorCode {
    /// Whether the server closes the connection after sending this code.
    /// `NoPeer` is the only one that leaves it open: the peer may simply have
    /// left a moment ago.
    pub fn closes(self) -> bool {
        !matches!(self, ErrorCode::NoPeer)
    }
}

/// End-to-end messages between host and viewer. The server passes these
/// through without reading them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PeerMessage {
    /// SDP offer (from the host). `ice_restart` marks the offer of an ICE
    /// restart after a network change, as opposed to the first offer.
    Offer {
        sdp: String,
        #[serde(default, skip_serializing_if = "is_false")]
        ice_restart: bool,
    },
    /// SDP answer (from the viewer).
    Answer { sdp: String },
    /// One trickled ICE candidate, as the `candidate:...` attribute value.
    Candidate { candidate: String },
    /// No more candidates for now.
    EndOfCandidates,
    /// One message of the password check (SPAKE2 and its confirmation).
    Pake {
        #[serde(with = "b64_vec")]
        message: Vec<u8>,
    },
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Prefix of the signed authentication message, naming the protocol and its
/// version so a signature cannot be reused anywhere else.
pub const AUTH_CONTEXT: &str = "addesk-signal-v1";

/// The bytes a client signs to answer a challenge: the context, role, own ID
/// and target ID, one per line, then the 32 raw nonce bytes.
///
/// ```text
/// addesk-signal-v1\n{role}\n{device_id}\n{target_id}\n{nonce}
/// ```
///
/// A host's target is its own ID. Binding the role and target means a
/// signature made to reach one device cannot be used to reach another, or to
/// act as a host.
pub fn auth_message(role: SignalRole, device_id: &DeviceId, target_id: &DeviceId, nonce: &[u8; 32]) -> Vec<u8> {
    let mut m = format!("{AUTH_CONTEXT}\n{}\n{}\n{}\n", role.as_str(), device_id, target_id).into_bytes();
    m.extend_from_slice(nonce);
    m
}

/// Encodes a message as JSON text.
pub fn to_json<T: Serialize>(msg: &T) -> String {
    serde_json::to_string(msg).expect("signaling messages always serialize")
}

/// Decodes a message from JSON text.
pub fn from_json<'a, T: Deserialize<'a>>(text: &'a str) -> Result<T, serde_json::Error> {
    serde_json::from_str(text)
}

/// base64url (no padding) for fixed-size byte arrays.
pub(crate) mod b64 {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(b: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        let v = URL_SAFE_NO_PAD.decode(&s).map_err(D::Error::custom)?;
        let len = v.len();
        v.try_into()
            .map_err(|_| D::Error::custom(format!("expected {N} bytes, got {len}")))
    }
}

/// base64url (no padding) for variable-length bytes.
pub(crate) mod b64_vec {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Upper bound on a decoded PAKE message; SPAKE2 messages are 33 bytes and
    /// confirmations 32, so this only stops abuse.
    const MAX: usize = 1024;

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        let v = URL_SAFE_NO_PAD.decode(&s).map_err(D::Error::custom)?;
        if v.len() > MAX {
            return Err(D::Error::custom(format!("at most {MAX} bytes, got {}", v.len())));
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeMap;

    const MESSAGES: &str = include_str!("../../../protocol/signal/messages.json");
    const INVALID: &str = include_str!("../../../protocol/signal/invalid.json");
    const AUTH: &str = include_str!("../../../protocol/signal/auth.json");

    fn id(s: &str) -> DeviceId {
        DeviceId::new(s).unwrap()
    }

    fn seq<const N: usize>(start: u8) -> [u8; N] {
        std::array::from_fn(|i| start.wrapping_add(i as u8))
    }

    /// One typed value of every message kind, named as in `messages.json`.
    enum Any {
        RegisterRequest(RegisterRequest),
        RegisterResponse(RegisterResponse),
        Client(ClientMessage),
        Server(ServerMessage),
    }

    fn examples() -> BTreeMap<&'static str, Any> {
        use Any::*;
        let relay = |p| Client(ClientMessage::Relay { payload: p, session: None });
        let tag = || Some(SessionTag::new("s-Ab3_x9").unwrap());
        let mut m = BTreeMap::new();
        m.insert("register_request", RegisterRequest(super::RegisterRequest { public_key: seq(1) }));
        m.insert("register_response", RegisterResponse(super::RegisterResponse { device_id: id("123456789") }));
        m.insert(
            "hello_host",
            Client(ClientMessage::Hello {
                role: SignalRole::Host,
                device_id: id("123456789"),
                signature: seq(100),
                multi_viewer: false,
            }),
        );
        m.insert(
            "hello_viewer",
            Client(ClientMessage::Hello {
                role: SignalRole::Viewer,
                device_id: id("987654321"),
                signature: seq(200),
                multi_viewer: false,
            }),
        );
        m.insert(
            "hello_host_multi",
            Client(ClientMessage::Hello {
                role: SignalRole::Host,
                device_id: id("123456789"),
                signature: seq(100),
                multi_viewer: true,
            }),
        );
        m.insert(
            "relay_answer_tagged",
            Client(ClientMessage::Relay { payload: PeerMessage::Answer { sdp: "v=0\r\n".into() }, session: tag() }),
        );
        m.insert("end_session_tagged", Client(ClientMessage::EndSession { session: tag() }));
        m.insert(
            "peer_joined_tagged",
            Server(ServerMessage::PeerJoined {
                ice_servers: vec![IceServer {
                    urls: vec!["stun:stun.cloudflare.com:3478".into()],
                    username: None,
                    credential: None,
                }],
                peer: PeerInfo { device_id: id("987654321"), public_key: seq(10) },
                session: tag(),
            }),
        );
        m.insert("peer_left_tagged", Server(ServerMessage::PeerLeft { session: tag() }));
        m.insert(
            "server_relay_tagged",
            Server(ServerMessage::Relay { payload: PeerMessage::Offer { sdp: "v=0\r\n".into(), ice_restart: false }, session: tag() }),
        );
        m.insert(
            "relay_offer",
            relay(PeerMessage::Offer { sdp: "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\n".into(), ice_restart: false }),
        );
        m.insert("relay_offer_restart", relay(PeerMessage::Offer { sdp: "v=0\r\n".into(), ice_restart: true }));
        m.insert("relay_answer", relay(PeerMessage::Answer { sdp: "v=0\r\n".into() }));
        m.insert(
            "relay_candidate",
            relay(PeerMessage::Candidate {
                candidate: "candidate:1 1 udp 2130706431 192.168.1.20 50000 typ host".into(),
            }),
        );
        m.insert("relay_end_of_candidates", relay(PeerMessage::EndOfCandidates));
        m.insert("end_session", Client(ClientMessage::EndSession { session: None }));
        m.insert("relay_pake", relay(PeerMessage::Pake { message: vec![0xff, 0x00, 0x10, 0x20, 0xfb] }));
        m.insert("challenge", Server(ServerMessage::Challenge { version: SIGNAL_VERSION, nonce: seq(0) }));
        m.insert("welcome", Server(ServerMessage::Welcome));
        m.insert(
            "peer_joined",
            Server(ServerMessage::PeerJoined {
                ice_servers: vec![IceServer {
                    urls: vec!["stun:stun.cloudflare.com:3478".into()],
                    username: None,
                    credential: None,
                }],
                peer: PeerInfo { device_id: id("987654321"), public_key: seq(10) },
                session: None,
            }),
        );
        m.insert(
            "peer_joined_with_turn",
            Server(ServerMessage::PeerJoined {
                ice_servers: vec![
                    IceServer { urls: vec!["stun:stun.cloudflare.com:3478".into()], username: None, credential: None },
                    IceServer {
                        urls: vec![
                            "turn:turn.cloudflare.com:3478?transport=udp".into(),
                            "turns:turn.cloudflare.com:5349?transport=tcp".into(),
                        ],
                        username: Some("u-example".into()),
                        credential: Some("c-example".into()),
                    },
                ],
                peer: PeerInfo { device_id: id("123456789"), public_key: seq(20) },
                session: None,
            }),
        );
        m.insert("peer_left", Server(ServerMessage::PeerLeft { session: None }));
        m.insert(
            "server_relay_answer",
            Server(ServerMessage::Relay { payload: PeerMessage::Answer { sdp: "v=0\r\n".into() }, session: None }),
        );
        m.insert(
            "error_host_offline",
            Server(ServerMessage::Error { code: ErrorCode::HostOffline, message: "host is not connected".into() }),
        );
        m.insert(
            "error_no_peer",
            Server(ServerMessage::Error { code: ErrorCode::NoPeer, message: "no one to relay to".into() }),
        );
        m
    }

    fn encode(v: &Any) -> Value {
        match v {
            Any::RegisterRequest(x) => serde_json::to_value(x),
            Any::RegisterResponse(x) => serde_json::to_value(x),
            Any::Client(x) => serde_json::to_value(x),
            Any::Server(x) => serde_json::to_value(x),
        }
        .unwrap()
    }

    /// Decodes `json` as the same kind as `like` and checks it equals it.
    fn decodes_to(json: &Value, like: &Any) -> bool {
        let t = json.to_string();
        match like {
            Any::RegisterRequest(x) => from_json::<RegisterRequest>(&t).ok().as_ref() == Some(x),
            Any::RegisterResponse(x) => from_json::<RegisterResponse>(&t).ok().as_ref() == Some(x),
            Any::Client(x) => from_json::<ClientMessage>(&t).ok().as_ref() == Some(x),
            Any::Server(x) => from_json::<ServerMessage>(&t).ok().as_ref() == Some(x),
        }
    }

    fn fixture(text: &str) -> BTreeMap<String, Value> {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn every_message_matches_the_shared_fixtures_both_ways() {
        let fixtures = fixture(MESSAGES);
        let ours = examples();
        let fixture_names: Vec<_> = fixtures.keys().map(String::as_str).filter(|k| !k.starts_with('_')).collect();
        let our_names: Vec<_> = ours.keys().copied().collect();
        assert_eq!(fixture_names, our_names, "fixture file and Rust examples list different messages");
        for (name, value) in &ours {
            let want = &fixtures[*name]["json"];
            assert_eq!(&encode(value), want, "{name}: Rust encodes differently from the fixture");
            assert!(decodes_to(want, value), "{name}: the fixture does not decode to the Rust value");
        }
    }

    #[test]
    fn invalid_messages_are_rejected() {
        let cases = fixture(INVALID);
        let mut checked = 0;
        for (name, case) in cases.iter().filter(|(k, _)| !k.starts_with('_')) {
            let t = case["json"].to_string();
            let result = match case["as"].as_str().unwrap() {
                "register_request" => from_json::<RegisterRequest>(&t).map(|_| ()),
                "register_response" => from_json::<RegisterResponse>(&t).map(|_| ()),
                "client" => from_json::<ClientMessage>(&t).map(|_| ()),
                "server" => from_json::<ServerMessage>(&t).map(|_| ()),
                other => panic!("{name}: unknown kind {other}"),
            };
            // Shown with --nocapture, to check each case fails for its own reason.
            match result {
                Ok(()) => panic!("{name} was accepted: {t}"),
                Err(e) => eprintln!("{name}: {e}"),
            }
            checked += 1;
        }
        assert!(checked >= 8, "only {checked} invalid cases");
    }

    #[test]
    fn an_unknown_error_code_from_a_newer_server_still_decodes() {
        let m: ServerMessage = from_json(r#"{"type":"error","code":"too_many_cats","message":"x"}"#).unwrap();
        assert_eq!(m, ServerMessage::Error { code: ErrorCode::Unknown, message: "x".into() });
    }

    #[test]
    fn the_auth_message_and_signature_match_the_fixture() {
        use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
        let f: Value = serde_json::from_str(AUTH).unwrap();
        let hex = |k: &str| -> Vec<u8> {
            let s = f[k].as_str().unwrap();
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        let seed: [u8; 32] = hex("seed_hex").try_into().unwrap();
        let nonce: [u8; 32] = hex("nonce_hex").try_into().unwrap();
        let role: SignalRole = serde_json::from_value(f["role"].clone()).unwrap();
        let device = id(f["device_id"].as_str().unwrap());
        let target = id(f["target_id"].as_str().unwrap());

        let msg = auth_message(role, &device, &target, &nonce);
        assert_eq!(msg, hex("message_hex"), "auth message bytes differ from the fixture");

        let key = SigningKey::from_bytes(&seed);
        assert_eq!(key.verifying_key().to_bytes().to_vec(), hex("public_key_hex"));
        // Ed25519 signatures are deterministic, so the fixture can pin one.
        let sig = key.sign(&msg);
        assert_eq!(sig.to_bytes().to_vec(), hex("signature_hex"), "signature differs from the fixture");

        // The signature also travels as base64url in a Hello.
        let hello: ClientMessage = serde_json::from_value(f["hello"].clone()).unwrap();
        let ClientMessage::Hello { signature, device_id, role: r, .. } = hello else { panic!("not a hello") };
        assert_eq!((device_id, r), (device.clone(), role));
        assert_eq!(signature, sig.to_bytes());
        let vk = VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
        assert!(vk.verify(&msg, &sig).is_ok());
        // Binding: the same signature does not cover another target or role.
        let other = auth_message(role, &device, &id("111111111"), &nonce);
        assert!(vk.verify(&other, &sig).is_err());
        let as_host = auth_message(SignalRole::Host, &device, &target, &nonce);
        assert!(vk.verify(&as_host, &sig).is_err());
    }

    #[test]
    fn device_ids_parse_the_way_people_type_them() {
        assert_eq!(DeviceId::parse_typed(" 123 456 789 ").unwrap(), id("123456789"));
        assert_eq!(DeviceId::parse_typed("123-456-789").unwrap(), id("123456789"));
        assert_eq!(id("123456789").grouped(), "123 456 789");
        for bad in ["", "12345678", "1234567890", "023456789", "12345678a", "١٢٣٤٥٦٧٨٩", "123 456 78"] {
            assert!(DeviceId::parse_typed(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn only_no_peer_keeps_the_connection_open() {
        assert!(!ErrorCode::NoPeer.closes());
        assert!(ErrorCode::Unauthorized.closes());
        assert!(ErrorCode::Unknown.closes());
    }
}
