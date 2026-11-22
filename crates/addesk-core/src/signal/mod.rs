//! Signaling: how host and viewer exchange the messages that set up a
//! WebRTC session (SDP offer and answer, ICE candidates, later the password
//! check), before and alongside the direct connection.
//!
//! The transport only sees a [`SignalLink`]: a pair of channels carrying
//! [`PeerMessage`]s to and from the other end. Where they travel is up to the
//! backend:
//!
//! - [`lan`]: a direct TCP connection to the host's IP (phase 1, and for
//!   testing on a LAN).
//! - [`worker`]: the Cloudflare Worker, by device ID (phase 2).
//!
//! Signaling is only needed to set the session up (and for ICE restarts,
//! later). If it ends after the connection is up, the session carries on.

pub mod lan;
pub mod worker;

use tokio::sync::mpsc;

pub use addesk_proto::signal::{IceServer, PeerInfo, PeerMessage};

/// One session's signaling, as the transport sees it.
#[derive(Debug)]
pub struct SignalLink {
    /// Messages to the other end.
    pub tx: mpsc::UnboundedSender<PeerMessage>,
    /// Messages from the other end. Ends (`None`) when signaling ends: the
    /// other end left, or the connection to the server dropped.
    pub rx: mpsc::UnboundedReceiver<PeerMessage>,
    /// STUN and TURN servers for this session (none on a LAN).
    pub ice_servers: Vec<IceServer>,
    /// Which candidates this end offers (all, or relayed only).
    pub policy: crate::nat::CandidatePolicy,
    /// Who the server says the other end is (its ID and device key). The
    /// other end must prove it holds that key inside the session (phase 4).
    /// `None` on a LAN, where no server vouches for anyone.
    pub peer: Option<PeerInfo>,
}

impl SignalLink {
    /// Two links wired to each other in memory, for tests.
    pub fn pair() -> (SignalLink, SignalLink) {
        let (a_tx, b_rx) = mpsc::unbounded_channel();
        let (b_tx, a_rx) = mpsc::unbounded_channel();
        (
            SignalLink { tx: a_tx, rx: a_rx, ice_servers: Vec::new(), policy: Default::default(), peer: None },
            SignalLink { tx: b_tx, rx: b_rx, ice_servers: Vec::new(), policy: Default::default(), peer: None },
        )
    }
}
