//! Remembered device keys (phase 4, task 3): trust on first use, like SSH.
//!
//! The first session with a device ID remembers its key. Later sessions with
//! that ID must show the same key; a different one is refused until the
//! user confirms it (after comparing the safety number) by forgetting the old
//! one. This catches a server that starts handing out a key of its own for a
//! device you have met before.
//!
//! Kept in `known_peers.json` beside the device key. Only devices reached by
//! ID are remembered: on a LAN there is no ID to pin a key to, and the safety
//! number is the check.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const FILE: &str = "known_peers.json";

/// One remembered device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownPeer {
    /// Its Ed25519 public key, in hex.
    pub public_key: String,
    /// When it was first met (Unix ms).
    pub first_seen: u64,
    /// When it was last met (Unix ms).
    pub last_seen: u64,
    /// The user compared the safety number and said it matched.
    pub verified: bool,
}

/// What the remembered keys say about a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerStatus {
    /// Never met before (now remembered).
    New,
    /// Met before with this same key.
    Known { verified: bool },
    /// Met before with a different key: refuse until confirmed.
    Changed { remembered: KnownPeer },
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    /// By 9-digit device ID.
    peers: BTreeMap<String, KnownPeer>,
}

/// The remembered keys of this device.
pub struct KnownPeers {
    path: PathBuf,
    store: Store,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

impl KnownPeers {
    /// Loads the remembered keys from `dir` (none yet is fine). A damaged
    /// file is an error, not silently emptied: emptying it would forget every
    /// key and so disarm the check.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(FILE);
        let store = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{} is damaged ({e}); move it away to start over", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Store::default(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self { path, store })
    }

    fn save(&self) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(&self.store).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }

    /// Checks a peer's key against the remembered one, remembering it if new,
    /// and noting when it was last seen.
    pub fn check(&mut self, device_id: &str, public_key: &[u8; 32]) -> Result<PeerStatus, String> {
        let key = hex(public_key);
        let now = now_ms();
        let status = match self.store.peers.get_mut(device_id) {
            None => {
                self.store.peers.insert(device_id.to_string(), KnownPeer { public_key: key, first_seen: now, last_seen: now, verified: false });
                PeerStatus::New
            }
            Some(p) if p.public_key == key => {
                p.last_seen = now;
                PeerStatus::Known { verified: p.verified }
            }
            Some(p) => return Ok(PeerStatus::Changed { remembered: p.clone() }),
        };
        self.save()?;
        Ok(status)
    }

    /// Marks a remembered device as checked (safety number compared).
    pub fn verify(&mut self, device_id: &str) -> Result<bool, String> {
        let Some(p) = self.store.peers.get_mut(device_id) else { return Ok(false) };
        p.verified = true;
        self.save()?;
        Ok(true)
    }

    /// Forgets a device, so its next key is accepted as new.
    pub fn forget(&mut self, device_id: &str) -> Result<bool, String> {
        let gone = self.store.peers.remove(device_id).is_some();
        if gone {
            self.save()?;
        }
        Ok(gone)
    }

    pub fn list(&self) -> impl Iterator<Item = (&String, &KnownPeer)> {
        self.store.peers.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let d = std::env::temp_dir().join(format!("addesk-known-peers-{n:x}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn first_use_is_remembered_the_same_key_is_known_and_a_new_key_is_flagged() {
        let d = dir();
        let mut k = KnownPeers::load(&d).unwrap();
        assert_eq!(k.check("123456789", &[1; 32]).unwrap(), PeerStatus::New);
        assert_eq!(k.check("123456789", &[1; 32]).unwrap(), PeerStatus::Known { verified: false });
        // Survives a restart (written to disk).
        let mut again = KnownPeers::load(&d).unwrap();
        assert_eq!(again.check("123456789", &[1; 32]).unwrap(), PeerStatus::Known { verified: false });
        match again.check("123456789", &[2; 32]).unwrap() {
            PeerStatus::Changed { remembered } => assert_eq!(remembered.public_key, hex(&[1; 32])),
            other => panic!("{other:?}"),
        }
        // A changed key does not replace the remembered one.
        assert_eq!(again.check("123456789", &[1; 32]).unwrap(), PeerStatus::Known { verified: false });
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn verify_and_forget() {
        let d = dir();
        let mut k = KnownPeers::load(&d).unwrap();
        k.check("123456789", &[1; 32]).unwrap();
        assert!(k.verify("123456789").unwrap());
        assert!(!k.verify("987654321").unwrap(), "verified a device never met");
        assert_eq!(k.check("123456789", &[1; 32]).unwrap(), PeerStatus::Known { verified: true });
        assert!(k.forget("123456789").unwrap());
        // After forgetting, a different key is accepted as new.
        assert_eq!(k.check("123456789", &[2; 32]).unwrap(), PeerStatus::New);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_damaged_file_is_an_error_not_an_empty_list() {
        let d = dir();
        std::fs::write(d.join(FILE), "{not json").unwrap();
        assert!(KnownPeers::load(&d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
