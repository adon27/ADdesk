//! How the app reaches the other end (phase 2, task 8): by ADdesk ID through
//! the signaling Worker, or by IP address on a LAN.
//!
//! Settings (environment variables, until there is a settings screen):
//! - `ADDESK_SERVER`: the Worker's address (default
//!   [`addesk_core::signal::worker::DEFAULT_SERVER`]); `http://127.0.0.1:8787`
//!   for a local `wrangler dev`.
//! - `ADDESK_IDENTITY_DIR`: where this device's key lives (default: the
//!   per-user local data folder). Two copies of the app on one PC need two
//!   folders, or they are the same device and cannot connect to each other.
//! - `ADDESK_RELAY_ONLY=1`: offer only TURN-relayed candidates.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use addesk_core::identity::DeviceIdentity;
use addesk_core::nat::CandidatePolicy;
use addesk_core::proto::signal::{DeviceId, ErrorCode};
use addesk_core::signal::worker::{self, SignalError};
use addesk_core::signal::{lan, SignalLink};

/// The other end, as the user typed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// "192.168.1.20": LAN, signaling over TCP to that address.
    Lan(IpAddr),
    /// "123 456 789": through the Worker.
    Id(DeviceId),
}

impl Target {
    /// An IP address, else an ADdesk ID (spaces and dashes allowed).
    pub fn parse(s: &str) -> Result<Self, String> {
        if let Ok(ip) = s.trim().parse::<IpAddr>() {
            return Ok(Target::Lan(ip));
        }
        DeviceId::parse_typed(s)
            .map(Target::Id)
            .map_err(|_| format!("`{s}` is neither an ADdesk ID (9 digits) nor an IP address"))
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Lan(ip) => write!(f, "{ip}"),
            Target::Id(id) => write!(f, "ID {}", id.grouped()),
        }
    }
}

/// The Worker's address.
pub fn server_url() -> String {
    std::env::var("ADDESK_SERVER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| worker::DEFAULT_SERVER.to_string())
}

/// Which candidates to offer.
pub fn policy() -> CandidatePolicy {
    match std::env::var("ADDESK_RELAY_ONLY").as_deref() {
        Ok("1") | Ok("true") | Ok("yes") => CandidatePolicy::RelayOnly,
        _ => CandidatePolicy::All,
    }
}

/// This device's identity (made on first use).
pub fn identity() -> Result<Arc<DeviceIdentity>, String> {
    let dir = match std::env::var_os("ADDESK_IDENTITY_DIR") {
        Some(d) => std::path::PathBuf::from(d),
        None => DeviceIdentity::default_dir().map_err(|e| e.to_string())?,
    };
    DeviceIdentity::load_or_create(&dir).map(Arc::new).map_err(|e| e.to_string())
}

/// Registers this device with the Worker (the same ID every time).
pub async fn register(identity: &DeviceIdentity) -> Result<DeviceId, String> {
    let server = server_url();
    worker::register(&server, identity).await.map_err(|e| explain(&e, &server))
}

/// Signaling errors in words for the person at the keyboard.
pub fn explain(e: &SignalError, server: &str) -> String {
    match e {
        SignalError::Refused { code: ErrorCode::HostOffline, .. } => "that ID is not online right now".into(),
        SignalError::Refused { code: ErrorCode::UnknownDevice, .. } => "there is no device with that ID".into(),
        SignalError::Refused { code: ErrorCode::Busy, .. } => "that device already has a viewer".into(),
        SignalError::Network(_) | SignalError::Timeout => {
            format!("cannot reach the ADdesk server at {server} ({e}); set ADDESK_SERVER to use another")
        }
        other => other.to_string(),
    }
}

/// Viewer: opens the signaling link to `target`.
pub async fn viewer_link(target: &Target) -> Result<SignalLink, String> {
    let mut link = match target {
        Target::Lan(ip) => lan::connect(SocketAddr::new(*ip, lan::DEFAULT_PORT))
            .await
            .map_err(|e| format!("no connection to {ip}:{} ({e}) — is the host running `host-lan`?", lan::DEFAULT_PORT))?,
        Target::Id(id) => {
            let identity = identity()?;
            let own = register(&identity).await?;
            let server = server_url();
            println!("ADdesk viewer: this device is {}; reaching {} via {server}", own.grouped(), id.grouped());
            worker::connect_viewer(&server, &identity, &own, id).await.map_err(|e| explain(&e, &server))?
        }
    };
    link.policy = policy();
    Ok(link)
}

/// What the app does once the other end has proved its identity: shows the
/// safety number to compare with the other screen. (`me` and `them` are
/// "host" and "viewer" for the messages.)
pub fn peer_check(me: &'static str, them: &'static str) -> addesk_core::auth::PeerCheck {
    Arc::new(move |p: &addesk_core::auth::VerifiedPeer| {
        let who = match &p.device_id {
            Some(id) => format!("the {them} (ID {})", id.grouped()),
            None => format!("the {them}"),
        };
        println!("ADdesk {me}: {who} proved its identity.");
        println!("ADdesk {me}: safety number  {}", p.safety_number);
        println!("ADdesk {me}: compare it with the other screen; if both show the same number, nobody is in the middle.");
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_told_apart() {
        assert_eq!(Target::parse("192.168.1.20"), Ok(Target::Lan("192.168.1.20".parse().unwrap())));
        assert_eq!(Target::parse("::1"), Ok(Target::Lan("::1".parse().unwrap())));
        let id = Target::Id(DeviceId::new("123456789").unwrap());
        assert_eq!(Target::parse("123 456 789"), Ok(id.clone()));
        assert_eq!(Target::parse("123-456-789"), Ok(id.clone()));
        assert_eq!(Target::parse("123456789"), Ok(id.clone()));
        assert_eq!(id.to_string(), "ID 123 456 789");
        assert!(Target::parse("12345").is_err());
        assert!(Target::parse("host.local").is_err());
    }
}
