//! Device identity and connection passwords (phase 2, task 1).
//!
//! Each device has an Ed25519 key pair, made on first run and kept for good.
//! The server stores only the public key and maps it to the device's 9-digit
//! ID; the device proves it owns the ID by signing the server's challenge.
//!
//! The key lives in the per-machine, per-user local data folder
//! (`%LOCALAPPDATA%\ADdesk` on Windows, `~/.local/share/ADdesk` on Linux). Not
//! the roaming `%APPDATA%`: a roaming profile would copy one device's identity,
//! and so its ID, onto other PCs.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// File name of the device key inside the identity folder.
const KEY_FILE: &str = "device.key";
/// First line of the key file, so a future format can be told apart.
const KEY_HEADER: &str = "addesk-device-key v1";

/// Errors loading or creating the device identity.
#[derive(Debug)]
pub enum IdentityError {
    Io(std::io::Error),
    /// The key file exists but is not a valid key. It is never silently
    /// replaced: a new key would mean a new device ID.
    Corrupt(PathBuf),
    /// The OS random number generator failed.
    Random(String),
    /// No local data folder could be found for this user.
    NoDataDir,
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::Io(e) => write!(f, "device key: {e}"),
            IdentityError::Corrupt(p) => write!(
                f,
                "device key file {} is damaged; move it away to make a new identity (this gives the device a new ID)",
                p.display()
            ),
            IdentityError::Random(e) => write!(f, "OS random number generator failed: {e}"),
            IdentityError::NoDataDir => write!(f, "no local data folder for this user"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<std::io::Error> for IdentityError {
    fn from(e: std::io::Error) -> Self {
        IdentityError::Io(e)
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], IdentityError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| IdentityError::Random(e.to_string()))?;
    Ok(b)
}

/// This device's long-term key pair.
pub struct DeviceIdentity {
    key: SigningKey,
    path: PathBuf,
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the private key.
        f.debug_struct("DeviceIdentity")
            .field("public_key", &hex(&self.public_key()))
            .field("path", &self.path)
            .finish()
    }
}

impl DeviceIdentity {
    /// The default identity folder for this user on this machine.
    pub fn default_dir() -> Result<PathBuf, IdentityError> {
        dirs::data_local_dir()
            .map(|d| d.join("ADdesk"))
            .ok_or(IdentityError::NoDataDir)
    }

    /// A new identity kept only in memory (tests, and one-off tools).
    pub fn ephemeral() -> Result<Self, IdentityError> {
        let seed: [u8; 32] = random_bytes()?;
        Ok(Self { key: SigningKey::from_bytes(&seed), path: PathBuf::new() })
    }

    /// Loads the identity from `dir`, or creates and saves a new one there.
    pub fn load_or_create(dir: &Path) -> Result<Self, IdentityError> {
        let path = dir.join(KEY_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => {
                let seed = parse_key_file(&text).ok_or_else(|| IdentityError::Corrupt(path.clone()))?;
                Ok(Self {
                    key: SigningKey::from_bytes(&seed),
                    path,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(dir)?;
                let seed: [u8; 32] = random_bytes()?;
                write_key_file(&path, &seed)?;
                Ok(Self {
                    key: SigningKey::from_bytes(&seed),
                    path,
                })
            }
            Err(e) => Err(e.into()),
        }
    }

    /// The public key, as the server stores it.
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Signs a message (for example the server's challenge).
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }

    /// Where the key is stored.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Checks a signature made by [`DeviceIdentity::sign`]. Uses strict
/// verification (rejects malleable and small-order edge cases).
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    key.verify(message, &sig).is_ok() && key.verify_strict(message, &sig).is_ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_key_file(text: &str) -> Option<[u8; 32]> {
    let mut lines = text.lines();
    if lines.next()?.trim() != KEY_HEADER {
        return None;
    }
    let h = lines.next()?.trim();
    if h.len() != 64 {
        return None;
    }
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::from_str_radix(h.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(seed)
}

/// Writes the key file atomically (temporary file, then rename), so a crash
/// never leaves half a key. On Unix the file is readable by the user only; on
/// Windows the per-user local data folder is already private to the user.
fn write_key_file(path: &Path, seed: &[u8; 32]) -> Result<(), IdentityError> {
    let tmp = path.with_extension("key.tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        writeln!(f, "{KEY_HEADER}")?;
        writeln!(f, "{}", hex(seed))?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Characters for connection passwords: lowercase letters and digits without
/// the ones that are easy to confuse when read aloud or copied (0/o, 1/l/i).
pub const PASSWORD_ALPHABET: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";
/// Password length. 8 characters from 31 is about 39.6 bits: plenty when it
/// can only be guessed online (the password is checked with a PAKE, task 5)
/// and the host limits failed attempts.
pub const PASSWORD_LEN: usize = 8;

/// A fresh random connection password, for the host to show.
pub fn connection_password() -> Result<String, IdentityError> {
    // Rejection sampling: only bytes below a multiple of the alphabet size are
    // used, so every character is equally likely.
    let n = PASSWORD_ALPHABET.len();
    let limit = (256 / n * n) as u8;
    let mut out = String::with_capacity(PASSWORD_LEN);
    while out.len() < PASSWORD_LEN {
        for b in random_bytes::<16>()? {
            if b < limit && out.len() < PASSWORD_LEN {
                out.push(PASSWORD_ALPHABET[b as usize % n] as char);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let r: [u8; 8] = random_bytes().unwrap();
        let d = std::env::temp_dir().join(format!("addesk-identity-test-{}", hex(&r)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_identity_is_created_once_and_then_reused() {
        let dir = temp_dir();
        let a = DeviceIdentity::load_or_create(&dir).unwrap();
        assert!(a.path().exists());
        let b = DeviceIdentity::load_or_create(&dir).unwrap();
        assert_eq!(a.public_key(), b.public_key(), "a second run made a new key");
        let other_dir = temp_dir();
        let other = DeviceIdentity::load_or_create(&other_dir).unwrap();
        assert_ne!(a.public_key(), other.public_key());
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&other_dir).unwrap();
    }

    #[test]
    fn signatures_verify_and_tampering_is_caught() {
        let dir = temp_dir();
        let id = DeviceIdentity::load_or_create(&dir).unwrap();
        let sig = id.sign(b"challenge-123");
        assert!(verify(&id.public_key(), b"challenge-123", &sig));
        assert!(!verify(&id.public_key(), b"challenge-124", &sig), "wrong message accepted");
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(!verify(&id.public_key(), b"challenge-123", &bad), "altered signature accepted");
        let other_dir = temp_dir();
        let other = DeviceIdentity::load_or_create(&other_dir).unwrap();
        assert!(!verify(&other.public_key(), b"challenge-123", &sig), "wrong key accepted");
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&other_dir).unwrap();
    }

    #[test]
    fn a_damaged_key_file_is_an_error_not_silently_replaced() {
        let dir = temp_dir();
        fs::write(dir.join(KEY_FILE), "addesk-device-key v1\nnot-hex\n").unwrap();
        assert!(matches!(
            DeviceIdentity::load_or_create(&dir),
            Err(IdentityError::Corrupt(_))
        ));
        // Still the damaged file: nothing was overwritten.
        assert!(fs::read_to_string(dir.join(KEY_FILE)).unwrap().contains("not-hex"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn debug_output_never_shows_the_private_key() {
        let dir = temp_dir();
        let id = DeviceIdentity::load_or_create(&dir).unwrap();
        let file = fs::read_to_string(id.path()).unwrap();
        let secret_hex = file.lines().nth(1).unwrap().trim().to_string();
        assert!(!format!("{id:?}").contains(&secret_hex));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn passwords_have_the_right_shape_and_use_every_character() {
        let mut seen = std::collections::HashSet::new();
        let mut previous = String::new();
        for _ in 0..2000 {
            let p = connection_password().unwrap();
            assert_eq!(p.len(), PASSWORD_LEN);
            assert!(p.bytes().all(|c| PASSWORD_ALPHABET.contains(&c)), "bad character in {p}");
            assert_ne!(p, previous, "two passwords in a row were equal");
            seen.extend(p.bytes());
            previous = p;
        }
        // 16,000 characters: every one of the 31 should have turned up.
        assert_eq!(seen.len(), PASSWORD_ALPHABET.len());
        // None of the confusable characters is in the alphabet.
        for c in b"01ilo" {
            assert!(!PASSWORD_ALPHABET.contains(c));
        }
    }
}
