//! The ADdesk account client (phase 3): sign up, sign in, two-factor,
//! recovery and the device list, against the Worker's `/v1/account`.
//!
//! The password never leaves this device: [`stretch_password`] turns it into
//! `auth_key` with Argon2id, and only that is sent. Every request but
//! pre-login is signed with this device's key ([`DeviceIdentity`]); there are
//! no session tokens to store or steal. The protocol is in
//! `addesk_proto::account`.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use addesk_proto::account::{
    paths, request_message, AccountError, AccountStatus, ActivityResponse, DevicesResponse, KdfParams, LoginRequest,
    LoginResponse, LogoutRequest, PreloginRequest, PreloginResponse, RecoverRequest, SecondFactor, SignupRequest,
    SignupResponse, TotpCode, TotpSetup, HEADER_DEVICE, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIME,
};
use addesk_proto::signal::DeviceId;
use serde::de::DeserializeOwned;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::identity::DeviceIdentity;

/// How long one account request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// An account error.
#[derive(Debug)]
pub enum AccountClientError {
    /// The server could not be reached, or the connection failed.
    Network(String),
    /// The server refused, with its reason.
    Refused(AccountError),
    /// The server answered something this build does not understand.
    Protocol(String),
    /// Password stretching failed, or the server asked for settings that are
    /// unsafe or too heavy to run.
    Kdf(String),
}

impl std::fmt::Display for AccountClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountClientError::Network(e) => write!(f, "cannot reach the ADdesk server: {e}"),
            AccountClientError::Refused(e) => write!(f, "{}", e.message),
            AccountClientError::Protocol(e) => write!(f, "unexpected answer from the server: {e}"),
            AccountClientError::Kdf(e) => write!(f, "password stretching: {e}"),
        }
    }
}

impl std::error::Error for AccountClientError {}

impl AccountClientError {
    /// The server's refusal code, if it refused.
    pub fn code(&self) -> Option<addesk_proto::account::AccountErrorCode> {
        match self {
            AccountClientError::Refused(e) => Some(e.code),
            _ => None,
        }
    }
}

/// Argon2id(password, salt) with `kdf`: the 32-byte `auth_key` the server
/// sees instead of the password. Refuses settings outside the protocol's
/// range, so a server cannot ask for a weak hash (making a stolen database
/// easy to crack) or an enormous one (freezing this device).
pub fn stretch_password(password: &str, salt: &[u8; 16], kdf: &KdfParams) -> Result<[u8; 32], AccountClientError> {
    // No weaker than what this client itself uses for new accounts: a server
    // must not be able to make guessing the password cheaper (review finding 9).
    let d = KdfParams::DEFAULT;
    if !kdf.is_acceptable() || kdf.memory_kib < d.memory_kib || kdf.iterations < d.iterations {
        return Err(AccountClientError::Kdf(format!("refusing settings weaker than the default {kdf:?}")));
    }
    argon2id(password, salt, kdf)
}

/// Argon2id itself, without the policy check.
fn argon2id(password: &str, salt: &[u8; 16], kdf: &KdfParams) -> Result<[u8; 32], AccountClientError> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|e| AccountClientError::Kdf(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|e| AccountClientError::Kdf(e.to_string()))?;
    Ok(*out)
}

/// The stretching runs on a worker thread: it takes a few hundred
/// milliseconds of CPU and 64 MiB of memory.
async fn stretch(password: &str, salt: [u8; 16], kdf: KdfParams) -> Result<[u8; 32], AccountClientError> {
    let password = Zeroizing::new(password.to_string());
    tokio::task::spawn_blocking(move || stretch_password(&password, &salt, &kdf))
        .await
        .map_err(|e| AccountClientError::Kdf(e.to_string()))?
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random number generator");
    b
}

/// An account client for this device.
pub struct AccountClient {
    base: String,
    identity: Arc<DeviceIdentity>,
    device_id: DeviceId,
    http: reqwest::Client,
}

impl AccountClient {
    /// A client for `server`, signing as this device. Registers the device
    /// first (the same ID every time) so the server knows its key.
    pub async fn new(server: &str, identity: Arc<DeviceIdentity>) -> Result<Self, AccountClientError> {
        let device_id = crate::signal::worker::register(server, &identity)
            .await
            .map_err(|e| AccountClientError::Network(e.to_string()))?;
        Self::with_device(server, identity, device_id)
    }

    /// As [`AccountClient::new`], for a device whose ID is already known.
    pub fn with_device(server: &str, identity: Arc<DeviceIdentity>, device_id: DeviceId) -> Result<Self, AccountClientError> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| AccountClientError::Network(e.to_string()))?;
        Ok(Self { base: server.trim_end_matches('/').to_string(), identity, device_id, http })
    }

    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    // ---- requests ----

    async fn send<T: DeserializeOwned>(&self, method: &str, path: &str, body: Option<String>, signed: bool) -> Result<T, AccountClientError> {
        let body = body.unwrap_or_default();
        let url = format!("{}{path}", self.base);
        let mut req = match method {
            "GET" => self.http.get(&url),
            _ => self.http.post(&url).header("Content-Type", "application/json").body(body.clone()),
        };
        if signed {
            let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
            let nonce: [u8; 16] = random_bytes();
            let message = request_message(method, path, &self.device_id, time, &nonce, body.as_bytes());
            let signature = self.identity.sign(&message);
            use base64::Engine;
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            req = req
                .header(HEADER_DEVICE, self.device_id.as_str())
                .header(HEADER_TIME, time.to_string())
                .header(HEADER_NONCE, b64.encode(nonce))
                .header(HEADER_SIGNATURE, b64.encode(signature));
        }
        let res = req.send().await.map_err(|e| AccountClientError::Network(e.to_string()))?;
        let status = res.status();
        let text = res.text().await.map_err(|e| AccountClientError::Network(e.to_string()))?;
        if !status.is_success() {
            return Err(match serde_json::from_str::<AccountError>(&text) {
                Ok(e) => AccountClientError::Refused(e),
                Err(_) => AccountClientError::Protocol(format!("HTTP {status}: {text}")),
            });
        }
        serde_json::from_str(&text).map_err(|e| AccountClientError::Protocol(format!("{e}: {text}")))
    }

    async fn post<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T, AccountClientError> {
        let json = serde_json::to_string(body).expect("account messages serialize");
        self.send("POST", path, Some(json), true).await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, AccountClientError> {
        self.send("GET", path, None, true).await
    }

    // ---- the API ----

    /// Creates an account and signs this device in. Returns the recovery
    /// codes, which the user must save: they are shown only now.
    pub async fn signup(&self, email: &str, password: &str, device_name: &str) -> Result<SignupResponse, AccountClientError> {
        let salt: [u8; 16] = random_bytes();
        let kdf = KdfParams::DEFAULT;
        let auth_key = Zeroizing::new(stretch(password, salt, kdf).await?);
        let req = SignupRequest { email: email.to_string(), salt, kdf, auth_key: *auth_key, device_name: device_name.to_string() };
        self.post(paths::SIGNUP, &req).await
    }

    /// Asks for the account's salt and settings (or the made-up ones an
    /// unknown email gets) and stretches the password with them.
    async fn auth_key(&self, email: &str, password: &str) -> Result<Zeroizing<[u8; 32]>, AccountClientError> {
        let body = serde_json::to_string(&PreloginRequest { email: email.to_string() }).expect("serializes");
        let pre: PreloginResponse = self.send("POST", paths::PRELOGIN, Some(body), false).await?;
        Ok(Zeroizing::new(stretch(password, pre.salt, pre.kdf).await?))
    }

    /// Signs this device in. With two-factor on, the first try without a
    /// code fails with `second_factor_required`; try again with one.
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        device_name: &str,
        second_factor: Option<SecondFactor>,
    ) -> Result<LoginResponse, AccountClientError> {
        let auth_key = self.auth_key(email, password).await?;
        let req = LoginRequest { email: email.to_string(), auth_key: *auth_key, device_name: device_name.to_string(), second_factor };
        self.post(paths::LOGIN, &req).await
    }

    /// Sets a new password with a recovery code, signs this device in and
    /// every other device of the account out.
    pub async fn recover(&self, email: &str, recovery_code: &str, new_password: &str, device_name: &str) -> Result<LoginResponse, AccountClientError> {
        let new_salt: [u8; 16] = random_bytes();
        let new_kdf = KdfParams::DEFAULT;
        let new_auth_key = Zeroizing::new(stretch(new_password, new_salt, new_kdf).await?);
        let req = RecoverRequest {
            email: email.to_string(),
            recovery_code: recovery_code.to_string(),
            new_salt,
            new_kdf,
            new_auth_key: *new_auth_key,
            device_name: device_name.to_string(),
        };
        self.post(paths::RECOVER, &req).await
    }

    pub async fn status(&self) -> Result<AccountStatus, AccountClientError> {
        self.get(paths::STATUS).await
    }

    pub async fn devices(&self) -> Result<DevicesResponse, AccountClientError> {
        self.get(paths::DEVICES).await
    }

    /// Signs a device out of the account: this one, or another of its devices.
    pub async fn logout(&self, device: Option<DeviceId>) -> Result<(), AccountClientError> {
        let _: serde_json::Value = self.post(paths::LOGOUT, &LogoutRequest { device_id: device }).await?;
        Ok(())
    }

    /// Starts two-factor set-up: a secret for an authenticator app. Not on
    /// until [`AccountClient::totp_confirm`] with a first code.
    pub async fn totp_setup(&self) -> Result<TotpSetup, AccountClientError> {
        self.post(paths::TOTP_SETUP, &serde_json::json!({})).await
    }

    pub async fn totp_confirm(&self, code: &str) -> Result<(), AccountClientError> {
        let _: serde_json::Value = self.post(paths::TOTP_CONFIRM, &TotpCode { code: code.to_string() }).await?;
        Ok(())
    }

    pub async fn totp_disable(&self, code: &str) -> Result<(), AccountClientError> {
        let _: serde_json::Value = self.post(paths::TOTP_DISABLE, &TotpCode { code: code.to_string() }).await?;
        Ok(())
    }

    pub async fn activity(&self) -> Result<ActivityResponse, AccountClientError> {
        self.get(paths::ACTIVITY).await
    }
}

/// The current TOTP code for a base32 secret (RFC 6238, SHA-1, 30 s, 6
/// digits). For tests and for showing a code during set-up checks; ADdesk
/// does not keep the secret.
pub fn totp_now(secret_base32: &str, offset_steps: i64) -> Option<String> {
    let secret = base32_decode(secret_base32)?;
    let step = (SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() / 30) as i64 + offset_steps;
    Some(totp_at(&secret, step as u64))
}

/// The 6-digit TOTP code for one time step.
fn totp_at(secret: &[u8], step: u64) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((h[o] as u32 & 0x7f) << 24) | ((h[o + 1] as u32) << 16) | ((h[o + 2] as u32) << 8) | h[o + 3] as u32;
    format!("{:06}", bin % 1_000_000)
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::new();
    let (mut bits, mut value) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = A.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        value = (value << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((value >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stretching_is_deterministic_salted_and_password_dependent() {
        // Lighter settings than the default so the test is quick, still
        // inside the accepted range.
        let kdf = KdfParams { memory_kib: 19_456, iterations: 2, ..KdfParams::DEFAULT };
        let salt = [7u8; 16];
        let a = argon2id("correct horse", &salt, &kdf).unwrap();
        assert_eq!(a, argon2id("correct horse", &salt, &kdf).unwrap());
        assert_ne!(a, argon2id("correct horsf", &salt, &kdf).unwrap());
        assert_ne!(a, argon2id("correct horse", &[8u8; 16], &kdf).unwrap());
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn stretching_matches_a_known_argon2id_vector() {
        // Argon2id, m=19456 KiB, t=2, p=1, 32-byte output, password
        // "password", salt "somesaltsomesalt"; computed with Node's built-in
        // crypto.argon2Sync (OpenSSL's implementation), an independent reference.
        const REFERENCE_VECTOR: &str = "2b5dc4054886ec957ef59c73b661c54dd6fb274590b278f657c6d96aac8fa6d1";
        let kdf = KdfParams { memory_kib: 19_456, iterations: 2, ..KdfParams::DEFAULT };
        let out = argon2id("password", b"somesaltsomesalt", &kdf).unwrap();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, REFERENCE_VECTOR, "Argon2id output differs from the reference");
    }

    #[test]
    fn unsafe_settings_from_a_server_are_refused() {
        let weak = KdfParams { memory_kib: 1024, iterations: 1, ..KdfParams::DEFAULT };
        let huge = KdfParams { memory_kib: 8 * 1024 * 1024, ..KdfParams::DEFAULT };
        assert!(matches!(stretch_password("x", &[0; 16], &weak), Err(AccountClientError::Kdf(_))));
        assert!(matches!(stretch_password("x", &[0; 16], &huge), Err(AccountClientError::Kdf(_))));
        // Inside the protocol's range but weaker than the default: refused too.
        let cheaper = KdfParams { memory_kib: 19_456, iterations: 2, ..KdfParams::DEFAULT };
        assert!(cheaper.is_acceptable());
        assert!(matches!(stretch_password("x", &[0; 16], &cheaper), Err(AccountClientError::Kdf(_))));
    }

    #[test]
    fn the_default_settings_take_a_noticeable_but_bearable_time() {
        let t = std::time::Instant::now();
        stretch_password("correct horse battery staple", &[1; 16], &KdfParams::DEFAULT).unwrap();
        let took = t.elapsed();
        println!("Argon2id with the default settings took {took:?}");
        assert!(took < Duration::from_secs(10), "far too slow: {took:?}");
    }

    #[test]
    fn totp_codes_match_rfc_6238_and_base32_decodes() {
        assert_eq!(base32_decode("MZXW6YTBOI").unwrap(), b"foobar");
        // RFC 6238 SHA-1 secret "12345678901234567890" in base32.
        let s = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(base32_decode(s).unwrap(), b"12345678901234567890");
        // RFC 6238 appendix B, the last 6 of the 8 digits.
        let secret = b"12345678901234567890";
        assert_eq!(totp_at(secret, 59 / 30), "287082");
        assert_eq!(totp_at(secret, 1_111_111_109 / 30), "081804");
        assert_eq!(totp_at(secret, 1_234_567_890 / 30), "005924");
        assert_eq!(totp_at(secret, 2_000_000_000 / 30), "279037");
        let code = totp_now(s, 0).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
    }
}
