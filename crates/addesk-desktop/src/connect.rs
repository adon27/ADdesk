//! How the app reaches the other end (phase 2, task 8): by ADdesk ID through
//! the signaling Worker, or by IP address on a LAN.
//!
//! Settings (environment variables, until there is a settings screen):
//! - `ADDESK_SERVER`: the signaling server's address; `http://127.0.0.1:8787`
//!   for a local `wrangler dev`. Without it, the one built in with
//!   `ADDESK_DEFAULT_SERVER` ([`addesk_core::signal::worker::DEFAULT_SERVER`]);
//!   builds from source have none.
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

/// The signaling server's address: `ADDESK_SERVER`, else the one built in
/// (`ADDESK_DEFAULT_SERVER` at build time), else an error that says how to
/// set one.
pub fn server_url() -> Result<String, String> {
    let from_env = std::env::var("ADDESK_SERVER").ok().filter(|s| !s.trim().is_empty());
    let built_in = worker::DEFAULT_SERVER.filter(|s| !s.trim().is_empty()).map(str::to_string);
    from_env.or(built_in).ok_or_else(|| {
        concat!(
            "no ADdesk signaling server is set. Set ADDESK_SERVER to its address ",
            "(run your own: see server/README.md), or build with ADDESK_DEFAULT_SERVER set"
        )
        .to_string()
    })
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
    DeviceIdentity::load_or_create(&identity_dir()?).map(Arc::new).map_err(|e| e.to_string())
}

/// The folder of this device's key (and its remembered peers).
pub fn identity_dir() -> Result<std::path::PathBuf, String> {
    match std::env::var_os("ADDESK_IDENTITY_DIR") {
        Some(d) => Ok(std::path::PathBuf::from(d)),
        None => DeviceIdentity::default_dir().map_err(|e| e.to_string()),
    }
}

/// Registers this device with the Worker (the same ID every time).
pub async fn register(identity: &DeviceIdentity) -> Result<DeviceId, String> {
    let server = server_url()?;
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
            let server = server_url()?;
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
        let Some(id) = &p.device_id else {
            // A LAN session: no ID to pin a key to.
            println!("ADdesk {me}: compare it with the other screen; if both show the same number, nobody is in the middle.");
            return Ok(());
        };
        // Remembered keys (trust on first use): a known ID must keep its key.
        let mut known = addesk_core::known_peers::KnownPeers::load(&identity_dir()?)?;
        use addesk_core::known_peers::PeerStatus;
        match known.check(id.as_str(), &p.public_key)? {
            PeerStatus::New => {
                println!("ADdesk {me}: first session with this device; its key is now remembered.");
                println!("ADdesk {me}: compare the safety number with the other screen, then run:  addesk-desktop peers verify {}", id.grouped());
            }
            PeerStatus::Known { verified: true } => println!("ADdesk {me}: known device, verified earlier."),
            PeerStatus::Known { verified: false } => {
                println!("ADdesk {me}: known device (same key as before; not yet verified with the safety number).")
            }
            PeerStatus::Changed { .. } => {
                return Err(format!(
                    "the key of device {} has CHANGED since you last connected. Someone may be impersonating it. \
                     If the device was reinstalled, check the safety number with its owner, then run \
                     `addesk-desktop peers forget {}` and connect again.",
                    id.grouped(),
                    id.grouped()
                ));
            }
        }
        Ok(())
    })
}

/// `addesk-desktop peers [verify|forget <ID>]`: this device's remembered keys.
pub fn peers_command(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut known = addesk_core::known_peers::KnownPeers::load(&identity_dir()?)?;
    let id_arg = || -> Result<DeviceId, String> {
        DeviceId::parse_typed(&args[1..].join(" ")).map_err(|_| "usage: addesk-desktop peers verify|forget <ID>".to_string())
    };
    match args.first().map(String::as_str) {
        None => {
            println!("{:<13} {:<10} {}", "ID", "VERIFIED", "KEY (first 16 hex)");
            for (id, p) in known.list() {
                let grouped = DeviceId::new(id).map(|d| d.grouped()).unwrap_or_else(|_| id.clone());
                println!("{:<13} {:<10} {}", grouped, if p.verified { "yes" } else { "no" }, &p.public_key[..16]);
            }
        }
        Some("verify") => {
            let id = id_arg()?;
            if known.verify(id.as_str())? {
                println!("Device {} marked as verified.", id.grouped());
            } else {
                return Err(format!("never connected with device {}", id.grouped()).into());
            }
        }
        Some("forget") => {
            let id = id_arg()?;
            if known.forget(id.as_str())? {
                println!("Forgot device {}; its key will be remembered afresh next time.", id.grouped());
            } else {
                return Err(format!("device {} is not remembered", id.grouped()).into());
            }
        }
        Some(_) => return Err("usage: addesk-desktop peers [verify|forget <ID>]".into()),
    }
    Ok(())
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
