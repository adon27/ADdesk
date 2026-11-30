//! Signaling through the ADdesk Worker (`server/`), by device ID.
//!
//! - [`register`]: once per start, `POST /v1/devices` with the device's public
//!   key; returns its ID (the same ID every time for the same key).
//! - [`HostSignaling::connect`]: the host stays connected to its own ID and
//!   gets one [`SignalLink`] per viewer that joins. It reconnects by itself if
//!   the connection to the server drops.
//! - [`connect_viewer`]: a viewer reaches an ID and gets a [`SignalLink`] to
//!   that host once they are paired.
//!
//! The protocol is in `addesk_proto::signal`.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use std::collections::HashMap;

use addesk_proto::signal::{
    ClientMessage, DeviceId, ErrorCode, IceServer, PeerInfo, PeerMessage, RegisterRequest, RegisterResponse, ServerMessage,
    SessionTag, SignalRole, auth_message, from_json, to_json, SIGNAL_VERSION,
};

use super::SignalLink;
use crate::identity::DeviceIdentity;

/// The signaling server built into this binary, if any: the value of
/// `ADDESK_DEFAULT_SERVER` when it was compiled. Builds from source have none
/// and need `ADDESK_SERVER` at run time, so no build reaches someone's server
/// unless whoever built it chose that server. `ADDESK_SERVER` always wins.
pub const DEFAULT_SERVER: Option<&str> = option_env!("ADDESK_DEFAULT_SERVER");

/// How long to wait for the server at each step of connecting.
const STEP_TIMEOUT: Duration = Duration::from_secs(15);
/// Keepalive: a text "ping" this often keeps NATs and proxies from dropping an
/// idle connection. The Worker answers without waking up.
const PING_EVERY: Duration = Duration::from_secs(25);
/// Reconnect backoff for the host.
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(30);

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A signaling error.
#[derive(Debug)]
pub enum SignalError {
    /// HTTP or WebSocket connection failure, or the connection dropped.
    Network(String),
    /// The server refused, with its reason.
    Refused { code: ErrorCode, message: String },
    /// The server sent something this build does not understand.
    Protocol(String),
    /// The server took too long.
    Timeout,
}

impl std::fmt::Display for SignalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignalError::Network(e) => write!(f, "signaling server: {e}"),
            SignalError::Refused { code, message } => write!(f, "signaling server refused ({code:?}): {message}"),
            SignalError::Protocol(e) => write!(f, "signaling protocol: {e}"),
            SignalError::Timeout => write!(f, "signaling server did not answer in time"),
        }
    }
}

impl std::error::Error for SignalError {}

impl SignalError {
    /// Whether trying again later can help (as opposed to a refusal).
    pub fn is_retryable(&self) -> bool {
        match self {
            SignalError::Network(_) | SignalError::Timeout => true,
            SignalError::Refused { code, .. } => matches!(code, ErrorCode::Internal),
            SignalError::Protocol(_) => false,
        }
    }
}

/// rustls needs a process-wide crypto provider; use aws-lc-rs, as str0m does.
fn install_tls_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn base(server: &str) -> &str {
    server.trim_end_matches('/')
}

/// Registers this device's key with the server and returns its ID.
pub async fn register(server: &str, identity: &DeviceIdentity) -> Result<DeviceId, SignalError> {
    install_tls_provider();
    let client = reqwest::Client::builder()
        .timeout(STEP_TIMEOUT)
        .build()
        .map_err(|e| SignalError::Network(e.to_string()))?;
    let res = client
        .post(format!("{}/v1/devices", base(server)))
        .json(&RegisterRequest { public_key: identity.public_key() })
        .send()
        .await
        .map_err(|e| SignalError::Network(e.to_string()))?;
    let status = res.status();
    let text = res.text().await.map_err(|e| SignalError::Network(e.to_string()))?;
    if !status.is_success() {
        return Err(SignalError::Network(format!("register: HTTP {status}: {text}")));
    }
    let reply: RegisterResponse = from_json(&text).map_err(|e| SignalError::Protocol(format!("register reply: {e}")))?;
    Ok(reply.device_id)
}

fn ws_url(server: &str, target: &DeviceId) -> String {
    let b = base(server);
    let b = if let Some(rest) = b.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = b.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        b.to_string()
    };
    format!("{b}/v1/devices/{target}/ws")
}

async fn send(ws: &mut Ws, msg: &ClientMessage) -> Result<(), SignalError> {
    ws.send(Message::text(to_json(msg))).await.map_err(|e| SignalError::Network(e.to_string()))
}

/// The next JSON message from the server, skipping keepalive answers.
/// `None` when the connection has ended.
async fn recv(ws: &mut Ws) -> Result<Option<ServerMessage>, SignalError> {
    loop {
        match ws.next().await {
            None | Some(Ok(Message::Close(_))) => return Ok(None),
            Some(Err(e)) => return Err(SignalError::Network(e.to_string())),
            Some(Ok(Message::Text(t))) => {
                if t.as_str() == "pong" {
                    continue;
                }
                return from_json(t.as_str())
                    .map(Some)
                    .map_err(|e| SignalError::Protocol(format!("{e}: {}", t.as_str())));
            }
            Some(Ok(_)) => continue, // pings and pongs at the WebSocket level
        }
    }
}

async fn recv_in_time(ws: &mut Ws) -> Result<ServerMessage, SignalError> {
    match tokio::time::timeout(STEP_TIMEOUT, recv(ws)).await {
        Err(_) => Err(SignalError::Timeout),
        Ok(Ok(Some(m))) => Ok(m),
        Ok(Ok(None)) => Err(SignalError::Network("connection closed".into())),
        Ok(Err(e)) => Err(e),
    }
}

/// Opens the WebSocket to `target`'s room and answers the challenge. Returns
/// once the server has said `welcome`.
async fn authenticate(
    server: &str,
    identity: &DeviceIdentity,
    own_id: &DeviceId,
    role: SignalRole,
    target: &DeviceId,
    multi_viewer: bool,
) -> Result<Ws, SignalError> {
    install_tls_provider();
    let (mut ws, _) = tokio::time::timeout(STEP_TIMEOUT, tokio_tungstenite::connect_async(ws_url(server, target)))
        .await
        .map_err(|_| SignalError::Timeout)?
        .map_err(|e| SignalError::Network(e.to_string()))?;
    let nonce = match recv_in_time(&mut ws).await? {
        ServerMessage::Challenge { version, nonce } if version == SIGNAL_VERSION => nonce,
        ServerMessage::Challenge { version, .. } => {
            return Err(SignalError::Protocol(format!(
                "server speaks signaling version {version}, this build {SIGNAL_VERSION}"
            )));
        }
        other => return Err(unexpected(other)),
    };
    let signature = identity.sign(&auth_message(role, own_id, target, &nonce));
    send(&mut ws, &ClientMessage::Hello { role, device_id: own_id.clone(), signature, multi_viewer }).await?;
    match recv_in_time(&mut ws).await? {
        ServerMessage::Welcome => Ok(ws),
        other => Err(unexpected(other)),
    }
}

fn unexpected(msg: ServerMessage) -> SignalError {
    match msg {
        ServerMessage::Error { code, message } => SignalError::Refused { code, message },
        other => SignalError::Protocol(format!("unexpected {other:?}")),
    }
}

/// Viewer side: reaches `target` and returns the link to its host once they
/// are paired. Fails with `Refused { code: HostOffline | Busy | UnknownDevice }`
/// when the host can't be reached.
pub async fn connect_viewer(
    server: &str,
    identity: &DeviceIdentity,
    own_id: &DeviceId,
    target: &DeviceId,
) -> Result<SignalLink, SignalError> {
    let mut ws = authenticate(server, identity, own_id, SignalRole::Viewer, target, false).await?;
    let (ice_servers, peer) = match recv_in_time(&mut ws).await? {
        ServerMessage::PeerJoined { ice_servers, peer, .. } => (ice_servers, peer),
        other => return Err(unexpected(other)),
    };
    check_announced_peer(target, &peer)?;
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, out_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut session = Some((in_tx, out_rx));
        // A viewer has one session: the pump ends with it.
        if let Err(e) = pump(&mut ws, &mut session, None).await {
            tracing::debug!("signaling (viewer): {e}");
        }
        let _ = ws.close(None).await;
    });
    Ok(SignalLink { tx: out_tx, rx: in_rx, ice_servers, policy: Default::default(), peer: Some(peer) })
}

/// The server must pair a viewer with the device it asked for. A server that
/// announces some other ID (with a key of its own) would otherwise slip past
/// the remembered-keys check, which is keyed by ID (review finding 2).
fn check_announced_peer(target: &DeviceId, peer: &PeerInfo) -> Result<(), SignalError> {
    if &peer.device_id != target {
        return Err(SignalError::Protocol(format!(
            "the server paired this viewer with {} instead of {}; refusing",
            peer.device_id, target
        )));
    }
    Ok(())
}

/// One session's ends of its link, held by the pump.
type SessionEnds = (mpsc::UnboundedSender<PeerMessage>, mpsc::UnboundedReceiver<PeerMessage>);

/// Moves messages between the WebSocket and the current session until the
/// connection ends.
///
/// Host: `on_joined` is called for each `peer_joined` and returns the new
/// session's ends; the pump runs across sessions. Viewer: `on_joined` is
/// `None`, the one session is set up front, and the pump returns when it ends.
async fn pump(
    ws: &mut Ws,
    session: &mut Option<SessionEnds>,
    mut on_joined: Option<&mut (dyn FnMut(Vec<IceServer>, PeerInfo) -> Option<SessionEnds> + Send)>,
) -> Result<(), SignalError> {
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await; // the first tick is immediate
    loop {
        if session.is_none() && on_joined.is_none() {
            return Ok(());
        }
        enum Step {
            Server(Result<Option<ServerMessage>, SignalError>),
            Outgoing(Option<PeerMessage>),
            Ping,
        }
        let step = {
            // Messages from the transport, while there is a session.
            let outgoing = async {
                match session.as_mut() {
                    Some((_, out_rx)) => out_rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                msg = recv(ws) => Step::Server(msg),
                out = outgoing => Step::Outgoing(out),
                _ = ping.tick() => Step::Ping,
            }
        };
        match step {
            Step::Server(msg) => match msg? {
                None => return Ok(()),
                Some(ServerMessage::Relay { payload, .. }) => {
                    if let Some((in_tx, _)) = session.as_ref() {
                        let _ = in_tx.send(payload);
                    }
                }
                Some(ServerMessage::PeerJoined { ice_servers, peer, .. }) => {
                    if let Some(f) = on_joined.as_mut() {
                        *session = f(ice_servers, peer);
                    }
                }
                // Ends the session's rx; the transport decides what that means.
                Some(ServerMessage::PeerLeft { .. }) => *session = None,
                Some(ServerMessage::Error { code: ErrorCode::NoPeer, .. }) => {}
                Some(ServerMessage::Error { code, message }) => return Err(SignalError::Refused { code, message }),
                Some(other) => tracing::debug!("signaling: ignored {other:?}"),
            },
            Step::Outgoing(Some(payload)) => send(ws, &ClientMessage::Relay { payload, session: None }).await?,
            // The transport dropped its link: this session is over for us.
            // A host tells the server, which frees the viewer slot (otherwise
            // a viewer could hold it after the session ended).
            Step::Outgoing(None) => {
                *session = None;
                if on_joined.is_some() {
                    send(ws, &ClientMessage::EndSession { session: None }).await?;
                }
            }
            Step::Ping => {
                ws.send(Message::text("ping")).await.map_err(|e| SignalError::Network(e.to_string()))?;
            }
        }
    }
}

/// [`pump`] for a host that takes several viewers at once (phase 6). Each
/// `peer_joined` gives a new [`SignalLink`] on `links`; messages are routed by
/// the session tag the server puts on each. A transport dropping its link
/// ends that session alone.
async fn pump_multi(ws: &mut Ws, links: &mpsc::UnboundedSender<SignalLink>) -> Result<(), SignalError> {
    let mut sessions: HashMap<SessionTag, mpsc::UnboundedSender<PeerMessage>> = HashMap::new();
    // Every session's outgoing messages, merged; `None` when its link is dropped.
    let (merged_tx, mut merged_rx) = mpsc::unbounded_channel::<(SessionTag, Option<PeerMessage>)>();
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await; // the first tick is immediate
    loop {
        enum Step {
            Server(Result<Option<ServerMessage>, SignalError>),
            Outgoing(SessionTag, Option<PeerMessage>),
            Ping,
        }
        let step = tokio::select! {
            msg = recv(ws) => Step::Server(msg),
            Some((tag, out)) = merged_rx.recv() => Step::Outgoing(tag, out),
            _ = ping.tick() => Step::Ping,
        };
        match step {
            Step::Server(msg) => match msg? {
                None => return Ok(()),
                Some(ServerMessage::Relay { payload, session: Some(tag) }) => {
                    if let Some(in_tx) = sessions.get(&tag) {
                        let _ = in_tx.send(payload);
                    }
                }
                Some(ServerMessage::PeerJoined { ice_servers, peer, session: Some(tag) }) => {
                    let (in_tx, in_rx) = mpsc::unbounded_channel();
                    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<PeerMessage>();
                    let merged = merged_tx.clone();
                    let t = tag.clone();
                    tokio::spawn(async move {
                        while let Some(m) = out_rx.recv().await {
                            if merged.send((t.clone(), Some(m))).is_err() {
                                return;
                            }
                        }
                        let _ = merged.send((t, None));
                    });
                    tracing::info!("signaling: viewer {} joined (session {tag})", peer.device_id);
                    sessions.insert(tag, in_tx);
                    let link = SignalLink { tx: out_tx, rx: in_rx, ice_servers, policy: Default::default(), peer: Some(peer) };
                    if links.send(link).is_err() {
                        return Ok(()); // nobody wants sessions any more
                    }
                }
                // Ends that session's rx; the transport decides what that means.
                Some(ServerMessage::PeerLeft { session: Some(tag) }) => {
                    sessions.remove(&tag);
                }
                Some(ServerMessage::Error { code: ErrorCode::NoPeer, .. }) => {}
                Some(ServerMessage::Error { code, message }) => return Err(SignalError::Refused { code, message }),
                Some(other) => tracing::debug!("signaling: ignored {other:?}"),
            },
            Step::Outgoing(tag, Some(payload)) => {
                // A viewer that has left gets nothing more.
                if sessions.contains_key(&tag) {
                    send(ws, &ClientMessage::Relay { payload, session: Some(tag) }).await?;
                }
            }
            // The transport dropped its link: tell the server, which frees
            // the viewer's slot.
            Step::Outgoing(tag, None) => {
                if sessions.remove(&tag).is_some() {
                    send(ws, &ClientMessage::EndSession { session: Some(tag) }).await?;
                }
            }
            Step::Ping => {
                ws.send(Message::text("ping")).await.map_err(|e| SignalError::Network(e.to_string()))?;
            }
        }
    }
}

/// The host's standing connection to the server.
pub struct HostSignaling {
    device_id: DeviceId,
    sessions: mpsc::UnboundedReceiver<SignalLink>,
    task: tokio::task::JoinHandle<()>,
}

impl HostSignaling {
    /// Connects to the server as the host of `own_id`. Returns once the first
    /// connection is authenticated, so a wrong server or key fails here.
    /// After that it reconnects by itself when the connection drops.
    pub async fn connect(server: &str, identity: Arc<DeviceIdentity>, own_id: DeviceId) -> Result<Self, SignalError> {
        Self::connect_with(server, identity, own_id, false).await
    }

    /// [`connect`](Self::connect) for a host that serves several viewers at
    /// once (phase 6, the session broker): [`next_session`](Self::next_session)
    /// gives a new link while earlier ones are still running.
    pub async fn connect_multi(server: &str, identity: Arc<DeviceIdentity>, own_id: DeviceId) -> Result<Self, SignalError> {
        Self::connect_with(server, identity, own_id, true).await
    }

    async fn connect_with(
        server: &str,
        identity: Arc<DeviceIdentity>,
        own_id: DeviceId,
        multi: bool,
    ) -> Result<Self, SignalError> {
        let first = authenticate(server, &identity, &own_id, SignalRole::Host, &own_id, multi).await?;
        tracing::info!("signaling: host {own_id} online");
        let (sessions_tx, sessions) = mpsc::unbounded_channel();
        let server = server.to_string();
        let id = own_id.clone();
        let task = tokio::spawn(async move {
            let mut ws = Some(first);
            let mut backoff = RECONNECT_MIN;
            loop {
                let mut conn = match ws.take() {
                    Some(c) => c,
                    None => match authenticate(&server, &identity, &id, SignalRole::Host, &id, multi).await {
                        Ok(c) => {
                            tracing::info!("signaling: host {id} back online");
                            backoff = RECONNECT_MIN;
                            c
                        }
                        Err(e) => {
                            tracing::warn!("signaling: reconnect failed ({e}); retrying in {backoff:?}");
                            if !e.is_retryable() {
                                tracing::warn!("signaling: not retryable; host is offline");
                                return;
                            }
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(RECONNECT_MAX);
                            continue;
                        }
                    },
                };
                let result = if multi {
                    pump_multi(&mut conn, &sessions_tx).await
                } else {
                    let mut session = None;
                    let tx = sessions_tx.clone();
                    let mut on_joined = move |ice_servers: Vec<IceServer>, peer: PeerInfo| {
                        let (in_tx, in_rx) = mpsc::unbounded_channel();
                        let (out_tx, out_rx) = mpsc::unbounded_channel();
                        tx.send(SignalLink { tx: out_tx, rx: in_rx, ice_servers, policy: Default::default(), peer: Some(peer) })
                            .ok()?;
                        Some((in_tx, out_rx))
                    };
                    pump(&mut conn, &mut session, Some(&mut on_joined)).await
                };
                if sessions_tx.is_closed() {
                    return; // nobody wants sessions any more
                }
                match result {
                    Ok(()) => tracing::info!("signaling: connection closed; reconnecting"),
                    // Refused for good, for example replaced by a newer
                    // connection for this ID (another copy of the host). Not
                    // reconnecting, or two copies would keep replacing each other.
                    Err(e) if !e.is_retryable() => {
                        tracing::warn!("signaling: {e}; host is offline");
                        return;
                    }
                    Err(e) => tracing::warn!("signaling: {e}; reconnecting"),
                }
                tokio::time::sleep(RECONNECT_MIN).await;
            }
        });
        Ok(Self { device_id: own_id, sessions, task })
    }

    /// This host's ID.
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// Waits for the next viewer. `None` if the host can no longer be reached
    /// (the server refused it for good).
    pub async fn next_session(&mut self) -> Option<SignalLink> {
        self.sessions.recv().await
    }
}

impl Drop for HostSignaling {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_urls_follow_the_server_scheme() {
        let id = DeviceId::new("123456789").unwrap();
        assert_eq!(ws_url("http://127.0.0.1:8787", &id), "ws://127.0.0.1:8787/v1/devices/123456789/ws");
        assert_eq!(ws_url("https://example.com/", &id), "wss://example.com/v1/devices/123456789/ws");
    }

    #[test]
    fn a_pairing_with_another_id_than_the_one_asked_for_is_refused() {
        let want = DeviceId::new("123456789").unwrap();
        let ok = PeerInfo { device_id: want.clone(), public_key: [1; 32] };
        let other = PeerInfo { device_id: DeviceId::new("987654321").unwrap(), public_key: [1; 32] };
        assert!(check_announced_peer(&want, &ok).is_ok());
        assert!(matches!(check_announced_peer(&want, &other), Err(SignalError::Protocol(_))));
    }

    #[test]
    fn only_network_trouble_and_server_faults_are_retried() {
        assert!(SignalError::Timeout.is_retryable());
        assert!(SignalError::Network("x".into()).is_retryable());
        let refused = |code| SignalError::Refused { code, message: String::new() };
        assert!(refused(ErrorCode::Internal).is_retryable());
        assert!(!refused(ErrorCode::Unauthorized).is_retryable());
        assert!(!refused(ErrorCode::HostOffline).is_retryable());
    }
}
