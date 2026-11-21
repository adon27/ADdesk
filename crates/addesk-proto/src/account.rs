//! ADdesk accounts (phase 3): the JSON messages between a device and the
//! Worker's `/v1/account/...` endpoints.
//!
//! Pinned by the fixtures in `protocol/account/` (written by
//! `node protocol/account/generate.mjs`), which the Worker's tests check too.
//!
//! # Passwords
//!
//! The password never leaves the device. The device stretches it with
//! Argon2id ([`KdfParams`]) using the account's salt and sends the 32-byte
//! result as `auth_key`. For sign-up the device picks the salt; for sign-in it
//! asks for it first (`prelogin`). An email with no account gets a made-up
//! salt that is the same on every request, so the answer does not reveal
//! whether the account exists.
//!
//! # Signed requests
//!
//! Every request except `prelogin` is signed with the device's Ed25519 key
//! (phase 2). The signature travels in headers ([`HEADER_DEVICE`] ...) and
//! covers [`request_message`]: the method, path, device ID, time, a single-use
//! nonce and the SHA-256 of the body. Sign-up, sign-in and recovery link the
//! signing device to the account; every other request must come from a
//! device already linked to it. There are no session tokens.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::signal::{b64, DeviceId};

/// Request headers carrying a device's signature.
pub const HEADER_DEVICE: &str = "X-ADdesk-Device";
pub const HEADER_TIME: &str = "X-ADdesk-Time";
pub const HEADER_NONCE: &str = "X-ADdesk-Nonce";
pub const HEADER_SIGNATURE: &str = "X-ADdesk-Signature";

/// Prefix of the signed request message.
pub const REQUEST_CONTEXT: &str = "addesk-account-v1";
/// How far a signed request's time may be from the server's, either way.
pub const MAX_CLOCK_SKEW_MS: u64 = 120_000;

/// Paths of the account endpoints.
pub mod paths {
    pub const PRELOGIN: &str = "/v1/account/prelogin";
    pub const SIGNUP: &str = "/v1/account/signup";
    pub const LOGIN: &str = "/v1/account/login";
    pub const RECOVER: &str = "/v1/account/recover";
    pub const STATUS: &str = "/v1/account";
    pub const DEVICES: &str = "/v1/account/devices";
    pub const LOGOUT: &str = "/v1/account/logout";
    pub const TOTP_SETUP: &str = "/v1/account/2fa/setup";
    pub const TOTP_CONFIRM: &str = "/v1/account/2fa/confirm";
    pub const TOTP_DISABLE: &str = "/v1/account/2fa/disable";
    pub const ACTIVITY: &str = "/v1/account/activity";
}

/// The bytes a device signs for an account request:
///
/// ```text
/// addesk-account-v1\n{METHOD}\n{path}\n{device_id}\n{time_ms}\n{nonce, base64url}\n{SHA-256 of the body, 32 raw bytes}
/// ```
///
/// Binding the method and path means a signature for one request cannot be
/// replayed as another; the nonce and time stop it being replayed as itself.
pub fn request_message(method: &str, path: &str, device_id: &DeviceId, time_ms: u64, nonce: &[u8; 16], body: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
    let mut m = format!("{REQUEST_CONTEXT}\n{method}\n{path}\n{device_id}\n{time_ms}\n{nonce}\n").into_bytes();
    m.extend_from_slice(&Sha256::digest(body));
    m
}

/// Puts an email in the one form accounts are keyed by: trimmed, lowercase.
/// `None` if it does not look like an address.
pub fn normalize_email(email: &str) -> Option<String> {
    let e = email.trim().to_lowercase();
    let (local, domain) = e.split_once('@')?;
    let ok = !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && e.len() <= 254
        && !e.chars().any(|c| c.is_whitespace() || c.is_control())
        && !domain.contains('@');
    ok.then_some(e)
}

/// Argon2id settings for stretching the password on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    /// Always "argon2id" for now; a new algorithm gets a new name.
    pub algorithm: KdfAlgorithm,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KdfAlgorithm {
    Argon2id,
}

impl KdfParams {
    /// What new accounts use: 64 MiB, 3 passes, 1 lane (about 0.3-0.5 s on a
    /// laptop; OWASP's minimum is 19 MiB and 2 passes).
    pub const DEFAULT: KdfParams = KdfParams { algorithm: KdfAlgorithm::Argon2id, memory_kib: 65_536, iterations: 3, parallelism: 1 };

    /// Whether these settings are acceptable at all: no weaker than OWASP's
    /// minimum, and not so heavy that a device cannot run them.
    pub fn is_acceptable(&self) -> bool {
        (19_456..=1_048_576).contains(&self.memory_kib) && (2..=10).contains(&self.iterations) && (1..=4).contains(&self.parallelism)
    }
}

/// `POST /v1/account/prelogin` (not signed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreloginRequest {
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreloginResponse {
    #[serde(with = "b64")]
    pub salt: [u8; 16],
    pub kdf: KdfParams,
}

/// `POST /v1/account/signup` (signed; links this device).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignupRequest {
    pub email: String,
    #[serde(with = "b64")]
    pub salt: [u8; 16],
    pub kdf: KdfParams,
    /// Argon2id(password, salt, kdf), 32 bytes.
    #[serde(with = "b64")]
    pub auth_key: [u8; 32],
    pub device_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignupResponse {
    pub account_id: String,
    /// Shown to the user once; each signs in once in place of the password
    /// (with `recover`) or of a two-factor code.
    pub recovery_codes: Vec<String>,
}

/// A second factor at sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecondFactor {
    /// A 6-digit code from an authenticator app.
    Totp { code: String },
    /// One of the recovery codes (used up).
    RecoveryCode { code: String },
}

/// `POST /v1/account/login` (signed; links this device).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub email: String,
    #[serde(with = "b64")]
    pub auth_key: [u8; 32],
    pub device_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_factor: Option<SecondFactor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginResponse {
    pub account_id: String,
    /// Recovery codes not yet used.
    pub recovery_codes_left: u32,
}

/// `POST /v1/account/recover` (signed; links this device): a forgotten
/// password, replaced using a recovery code. Every other device is signed out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverRequest {
    pub email: String,
    pub recovery_code: String,
    #[serde(with = "b64")]
    pub new_salt: [u8; 16],
    pub new_kdf: KdfParams,
    #[serde(with = "b64")]
    pub new_auth_key: [u8; 32],
    pub device_name: String,
}

/// `GET /v1/account` (signed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountStatus {
    pub account_id: String,
    pub email: String,
    pub two_factor: bool,
    pub devices: u32,
    pub recovery_codes_left: u32,
}

/// One device in `GET /v1/account/devices` (signed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDevice {
    pub device_id: DeviceId,
    pub name: String,
    /// Unix milliseconds.
    pub linked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<u64>,
    /// Its host is connected to the Worker now.
    pub online: bool,
    /// The device that made this request.
    pub this_device: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicesResponse {
    pub devices: Vec<AccountDevice>,
}

/// `POST /v1/account/logout` (signed). Without `device_id`, this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogoutRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
}

/// `POST /v1/account/2fa/setup` (signed, empty body) answer: a new secret,
/// not active until confirmed with a first code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpSetup {
    /// Base32, as authenticator apps take it.
    pub secret: String,
    /// `otpauth://totp/ADdesk:<email>?secret=...&issuer=ADdesk`.
    pub otpauth_uri: String,
}

/// `POST /v1/account/2fa/confirm` and `/2fa/disable` (signed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpCode {
    pub code: String,
}

/// What an activity-log entry records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    SignedUp,
    SignedIn,
    SignInFailed,
    Locked,
    SignedOut,
    DeviceRemoved,
    TwoFactorOn,
    TwoFactorOff,
    Recovered,
    RecoveryCodeUsed,
    /// A kind from a newer server.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityEntry {
    /// Unix milliseconds.
    pub at: u64,
    pub kind: ActivityKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// `GET /v1/account/activity` (signed): newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityResponse {
    pub entries: Vec<ActivityEntry>,
}

/// Why an account request was refused (the HTTP error body).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountErrorCode {
    BadRequest,
    /// The request's signature, time or nonce was not accepted, or the device
    /// is not linked to an account.
    Unauthorized,
    /// Email and password do not match an account (deliberately the same for
    /// an unknown email and a wrong password).
    InvalidCredentials,
    /// The password was right; a second factor is needed.
    SecondFactorRequired,
    /// The second factor was wrong or already used.
    InvalidSecondFactor,
    /// Too many failures; try again after `retry_after_ms`.
    Locked,
    EmailTaken,
    NotFound,
    Internal,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountError {
    pub code: AccountErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};

    const MESSAGES: &str = include_str!("../../../protocol/account/messages.json");
    const INVALID: &str = include_str!("../../../protocol/account/invalid.json");
    const SIGNED: &str = include_str!("../../../protocol/account/signed_request.json");

    fn fixtures(text: &str) -> BTreeMap<String, Value> {
        let all: BTreeMap<String, Value> = serde_json::from_str(text).unwrap();
        all.into_iter().filter(|(k, _)| !k.starts_with('_')).collect()
    }

    fn id(s: &str) -> DeviceId {
        DeviceId::new(s).unwrap()
    }

    fn seq<const N: usize>(start: u8) -> [u8; N] {
        std::array::from_fn(|i| start.wrapping_add(i as u8))
    }

    /// Checks one typed example against its fixture, both ways.
    fn check<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(
        name: &str,
        value: T,
        all: &BTreeMap<String, Value>,
        seen: &mut BTreeSet<String>,
    ) {
        let f = all.get(name).unwrap_or_else(|| panic!("no fixture {name}"));
        let want = &f["json"];
        assert_eq!(&serde_json::to_value(&value).unwrap(), want, "{name}: Rust encodes differently");
        let back: T = serde_json::from_value(want.clone()).unwrap_or_else(|e| panic!("{name}: fixture does not decode: {e}"));
        assert_eq!(back, value, "{name}: fixture decodes to something else");
        seen.insert(name.to_string());
    }

    #[test]
    fn every_message_matches_the_shared_fixtures_both_ways() {
        let all = fixtures(MESSAGES);
        let mut seen = BTreeSet::new();
        let s = &mut seen;
        let kdf = KdfParams::DEFAULT;
        check("prelogin_request", PreloginRequest { email: "ada@example.com".into() }, &all, s);
        check("prelogin_response", PreloginResponse { salt: seq(1), kdf }, &all, s);
        check(
            "signup_request",
            SignupRequest { email: "ada@example.com".into(), salt: seq(1), kdf, auth_key: seq(50), device_name: "ADA-LAPTOP".into() },
            &all,
            s,
        );
        check(
            "signup_response",
            SignupResponse { account_id: "acc_01".into(), recovery_codes: vec!["k7m2-p9xq-4hcd".into(), "3vbn-8wrt-ejkm".into()] },
            &all,
            s,
        );
        check(
            "login_request",
            LoginRequest { email: "ada@example.com".into(), auth_key: seq(50), device_name: "ADA-DESKTOP".into(), second_factor: None },
            &all,
            s,
        );
        check(
            "login_request_totp",
            LoginRequest {
                email: "ada@example.com".into(),
                auth_key: seq(50),
                device_name: "ADA-DESKTOP".into(),
                second_factor: Some(SecondFactor::Totp { code: "123456".into() }),
            },
            &all,
            s,
        );
        check(
            "login_request_recovery_code",
            LoginRequest {
                email: "ada@example.com".into(),
                auth_key: seq(50),
                device_name: "ADA-DESKTOP".into(),
                second_factor: Some(SecondFactor::RecoveryCode { code: "k7m2-p9xq-4hcd".into() }),
            },
            &all,
            s,
        );
        check("login_response", LoginResponse { account_id: "acc_01".into(), recovery_codes_left: 9 }, &all, s);
        check(
            "recover_request",
            RecoverRequest {
                email: "ada@example.com".into(),
                recovery_code: "k7m2-p9xq-4hcd".into(),
                new_salt: seq(80),
                new_kdf: kdf,
                new_auth_key: seq(120),
                device_name: "ADA-LAPTOP".into(),
            },
            &all,
            s,
        );
        check(
            "status_response",
            AccountStatus { account_id: "acc_01".into(), email: "ada@example.com".into(), two_factor: true, devices: 2, recovery_codes_left: 9 },
            &all,
            s,
        );
        check(
            "devices_response",
            DevicesResponse {
                devices: vec![
                    AccountDevice {
                        device_id: id("123456789"),
                        name: "ADA-LAPTOP".into(),
                        linked_at: 1_795_000_000_000,
                        last_seen_at: Some(1_795_000_600_000),
                        online: true,
                        this_device: true,
                    },
                    AccountDevice {
                        device_id: id("987654321"),
                        name: "ADA-DESKTOP".into(),
                        linked_at: 1_795_000_100_000,
                        last_seen_at: None,
                        online: false,
                        this_device: false,
                    },
                ],
            },
            &all,
            s,
        );
        check("logout_request_this", LogoutRequest { device_id: None }, &all, s);
        check("logout_request_other", LogoutRequest { device_id: Some(id("987654321")) }, &all, s);
        check(
            "totp_setup",
            TotpSetup {
                secret: "JBSWY3DPEHPK3PXP".into(),
                otpauth_uri: "otpauth://totp/ADdesk:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=ADdesk".into(),
            },
            &all,
            s,
        );
        check("totp_code", TotpCode { code: "123456".into() }, &all, s);
        check(
            "activity_response",
            ActivityResponse {
                entries: vec![
                    ActivityEntry { at: 1_795_000_600_000, kind: ActivityKind::SignInFailed, device_id: Some(id("987654321")), detail: Some("wrong password".into()) },
                    ActivityEntry { at: 1_795_000_000_000, kind: ActivityKind::SignedUp, device_id: Some(id("123456789")), detail: None },
                ],
            },
            &all,
            s,
        );
        check(
            "error_locked",
            AccountError { code: AccountErrorCode::Locked, message: "too many attempts".into(), retry_after_ms: Some(900_000) },
            &all,
            s,
        );
        check(
            "error_invalid_credentials",
            AccountError { code: AccountErrorCode::InvalidCredentials, message: "email or password is wrong".into(), retry_after_ms: None },
            &all,
            s,
        );
        let names: BTreeSet<String> = all.keys().cloned().collect();
        assert_eq!(seen, names, "fixture file and Rust examples list different messages");
    }

    #[test]
    fn invalid_messages_are_rejected() {
        let mut n = 0;
        for (name, case) in fixtures(INVALID) {
            let j = case["json"].clone();
            let result: Result<(), String> = match case["as"].as_str().unwrap() {
                "prelogin_request" => serde_json::from_value::<PreloginRequest>(j).map(|_| ()).map_err(|e| e.to_string()),
                "signup_request" => serde_json::from_value::<SignupRequest>(j).map(|_| ()).map_err(|e| e.to_string()),
                "login_request" => serde_json::from_value::<LoginRequest>(j).map(|_| ()).map_err(|e| e.to_string()),
                "recover_request" => serde_json::from_value::<RecoverRequest>(j).map(|_| ()).map_err(|e| e.to_string()),
                "logout_request" => serde_json::from_value::<LogoutRequest>(j).map(|_| ()).map_err(|e| e.to_string()),
                "totp_code" => serde_json::from_value::<TotpCode>(j).map(|_| ()).map_err(|e| e.to_string()),
                other => panic!("{name}: unknown kind {other}"),
            };
            match result {
                Ok(()) => panic!("{name} was accepted"),
                Err(e) => eprintln!("{name}: {e}"),
            }
            n += 1;
        }
        assert!(n >= 8, "only {n} invalid cases");
    }

    #[test]
    fn the_signed_request_bytes_and_signature_match_the_fixture() {
        use ed25519_dalek::{Signer, SigningKey};
        let f: Value = serde_json::from_str(SIGNED).unwrap();
        let hex = |k: &str| -> Vec<u8> {
            let s = f[k].as_str().unwrap();
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        let nonce: [u8; 16] = hex("nonce_hex").try_into().unwrap();
        let msg = request_message(
            f["method"].as_str().unwrap(),
            f["path"].as_str().unwrap(),
            &id(f["device_id"].as_str().unwrap()),
            f["time_ms"].as_u64().unwrap(),
            &nonce,
            f["body"].as_str().unwrap().as_bytes(),
        );
        assert_eq!(msg, hex("message_hex"), "request message bytes differ from the fixture");
        let key = SigningKey::from_bytes(&hex("seed_hex").try_into().unwrap());
        assert_eq!(key.sign(&msg).to_bytes().to_vec(), hex("signature_hex"), "signature differs from Node's");
        // Another path, method or body is another message.
        let other = request_message("POST", "/v1/account/logout", &id(f["device_id"].as_str().unwrap()), f["time_ms"].as_u64().unwrap(), &nonce, b"{}");
        assert_ne!(other, msg);
    }

    #[test]
    fn emails_are_normalized_and_checked() {
        assert_eq!(normalize_email("  Ada@Example.COM "), Some("ada@example.com".into()));
        for bad in ["", "ada", "ada@", "@example.com", "ada@example", "ada@.com", "a da@example.com", "ada@ex@ample.com"] {
            assert_eq!(normalize_email(bad), None, "{bad:?} accepted");
        }
    }

    #[test]
    fn only_sane_kdf_settings_are_accepted() {
        assert!(KdfParams::DEFAULT.is_acceptable());
        let weak = KdfParams { memory_kib: 4096, ..KdfParams::DEFAULT };
        let heavy = KdfParams { memory_kib: 4 * 1024 * 1024, ..KdfParams::DEFAULT };
        let one_pass = KdfParams { iterations: 1, ..KdfParams::DEFAULT };
        assert!(!weak.is_acceptable() && !heavy.is_acceptable() && !one_pass.is_acceptable());
    }
}
