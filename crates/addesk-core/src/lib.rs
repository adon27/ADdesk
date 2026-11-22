//! Session logic: connection state, transport and authentication.

pub mod account;
pub mod auth;
pub mod identity;
pub mod known_peers;
pub mod nat;
pub mod signal;
pub mod transport;

pub use addesk_proto as proto;

/// Which end of a session this process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Shares its screen and accepts input.
    Host,
    /// Shows the remote screen and sends input.
    Viewer,
}

/// Where a session is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Connecting,
    Connected,
    Closed,
}
