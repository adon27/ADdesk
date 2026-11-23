//! The connection-password check (phase 2, task 5).
//!
//! Runs over the control channel, inside the DTLS connection, before any video
//! or input flows. It is a SPAKE2 exchange followed by key confirmation:
//!
//! ```text
//! viewer                                   host
//!   PakeStart { msg_a }            ->
//!                                  <-      PakeReply { msg_b, confirm_host }
//!   PakeConfirm { confirm_viewer } ->
//!                                  <-      AuthOk | AuthFailed
//! ```
//!
//! Neither the password nor anything that lets it be checked offline crosses
//! the network: an eavesdropper (the signaling server included) learns
//! nothing, and an active attacker gets one guess per run, which the host
//! counts and limits ([`AttemptLimiter`]).
//!
//! **Binding to DTLS.** The confirmations are HMACs over a transcript that
//! includes both DTLS certificate fingerprints, the host's and the viewer's,
//! as each side sees them. A man in the middle who terminates DTLS separately
//! with each side (a malicious signaling server could arrange that by
//! rewriting the SDP) shows each side a different pair of fingerprints, so the
//! confirmations do not match even if it passes the SPAKE2 messages through
//! unchanged.

use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};

/// A DTLS certificate fingerprint, as str0m reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtlsFingerprint {
    /// Normally "sha-256".
    pub hash_func: String,
    pub bytes: Vec<u8>,
}

/// The two fingerprints of one DTLS connection, named by role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFingerprints {
    pub host: DtlsFingerprint,
    pub viewer: DtlsFingerprint,
}

/// Why a password check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// The other side's confirmation did not match: a wrong password, or
    /// someone in the middle.
    Mismatch,
    /// A malformed SPAKE2 message.
    BadMessage,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Mismatch => write!(f, "wrong password (or someone in the middle of the connection)"),
            AuthError::BadMessage => write!(f, "malformed password-check message"),
        }
    }
}

impl std::error::Error for AuthError {}

/// SPAKE2 identities: fixed role names, so the two sides can never be mixed up.
const ID_VIEWER: &[u8] = b"addesk-viewer";
const ID_HOST: &[u8] = b"addesk-host";
/// Names this protocol and its version in the transcript.
const TRANSCRIPT_CONTEXT: &[u8] = b"addesk-pake-v1";

/// Puts a typed password in the form the host shows: lowercase, no spaces or
/// dashes. So "ABCD EFGH" and "abcd-efgh" both match "abcdefgh".
pub fn normalize_password(typed: &str) -> String {
    typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

fn spake_password(password: &str) -> Password {
    Password::new(normalize_password(password).as_bytes())
}

fn put(h: &mut Sha256, field: &[u8]) {
    h.update((field.len() as u32).to_be_bytes());
    h.update(field);
}

/// Hash of everything both sides must agree on.
fn transcript(fps: &SessionFingerprints, msg_a: &[u8], msg_b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    put(&mut h, TRANSCRIPT_CONTEXT);
    put(&mut h, fps.host.hash_func.as_bytes());
    put(&mut h, &fps.host.bytes);
    put(&mut h, fps.viewer.hash_func.as_bytes());
    put(&mut h, &fps.viewer.bytes);
    put(&mut h, msg_a);
    put(&mut h, msg_b);
    h.finalize().into()
}

fn mac(key: &[u8], role: &[u8], transcript: &[u8; 32]) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(role);
    m.update(transcript);
    m
}

fn confirmation(key: &[u8], role: &[u8], transcript: &[u8; 32]) -> [u8; 32] {
    mac(key, role, transcript).finalize().into_bytes().into()
}

fn check(key: &[u8], role: &[u8], transcript: &[u8; 32], got: &[u8; 32]) -> Result<(), AuthError> {
    // Constant-time comparison.
    mac(key, role, transcript).verify_slice(got).map_err(|_| AuthError::Mismatch)
}

/// The viewer's side, between sending `PakeStart` and receiving `PakeReply`.
pub struct ViewerPake {
    state: Spake2<Ed25519Group>,
    msg_a: Vec<u8>,
}

impl ViewerPake {
    /// Starts the check; send the returned message as `PakeStart`.
    pub fn start(password: &str) -> (Self, Vec<u8>) {
        let (state, msg_a) =
            Spake2::<Ed25519Group>::start_a(&spake_password(password), &Identity::new(ID_VIEWER), &Identity::new(ID_HOST));
        (Self { state, msg_a: msg_a.clone() }, msg_a)
    }

    /// Takes the host's `PakeReply`. Returns the viewer's confirmation (send
    /// as `PakeConfirm`) if the host proved it knows the password and sees the
    /// same DTLS connection.
    pub fn finish(self, msg_b: &[u8], confirm_host: &[u8; 32], fps: &SessionFingerprints) -> Result<[u8; 32], AuthError> {
        let key = self.state.finish(msg_b).map_err(|_| AuthError::BadMessage)?;
        let t = transcript(fps, &self.msg_a, msg_b);
        check(&key, b"host", &t, confirm_host)?;
        Ok(confirmation(&key, b"viewer", &t))
    }
}

/// The host's side, between sending `PakeReply` and receiving `PakeConfirm`.
pub struct HostPake {
    key: Vec<u8>,
    transcript: [u8; 32],
}

impl HostPake {
    /// Answers a viewer's `PakeStart`. Returns the state and the reply's
    /// `(msg_b, confirm_host)`.
    pub fn respond(password: &str, msg_a: &[u8], fps: &SessionFingerprints) -> Result<(Self, Vec<u8>, [u8; 32]), AuthError> {
        let (state, msg_b) =
            Spake2::<Ed25519Group>::start_b(&spake_password(password), &Identity::new(ID_VIEWER), &Identity::new(ID_HOST));
        let key = state.finish(msg_a).map_err(|_| AuthError::BadMessage)?;
        let t = transcript(fps, msg_a, &msg_b);
        let confirm_host = confirmation(&key, b"host", &t);
        Ok((Self { key, transcript: t }, msg_b, confirm_host))
    }

    /// Checks the viewer's `PakeConfirm`.
    pub fn verify(self, confirm_viewer: &[u8; 32]) -> Result<(), AuthError> {
        check(&self.key, b"viewer", &self.transcript, confirm_viewer)
    }
}

/// Failures allowed before the host refuses all attempts for [`LOCKOUT`].
pub const LOCK_AFTER: u32 = 5;
/// How long the host refuses attempts after [`LOCK_AFTER`] failures.
pub const LOCKOUT: Duration = Duration::from_secs(5 * 60);

/// Limits password guesses on the host, across viewer sessions.
///
/// An attempt counts as soon as the host has replied (its reply lets the
/// other side test one guess), and is cleared only by a correct
/// confirmation. After each failure the next attempt waits 1, 2, 4, 8 s; after
/// [`LOCK_AFTER`] failures, [`LOCKOUT`]. With an 8-character password from 31
/// characters (about 2^39.6) that leaves an online guesser no real chance.
#[derive(Debug, Clone)]
pub struct AttemptLimiter {
    failures: u32,
    next_allowed: Option<Instant>,
    lock_after: u32,
}

impl Default for AttemptLimiter {
    fn default() -> Self {
        Self { failures: 0, next_allowed: None, lock_after: LOCK_AFTER }
    }
}

/// Failures, from all viewers together, before the host refuses everyone for
/// [`LOCKOUT`]. Looser than the per-viewer limit: one attacker can lock out
/// only its own key, and only a flood from many keys reaches this.
pub const GLOBAL_LOCK_AFTER: u32 = 20;
/// Viewer keys remembered by the per-viewer limiter (bounds its memory).
const MAX_TRACKED_VIEWERS: usize = 4096;

impl AttemptLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// The shared limiter across all viewers ([`GLOBAL_LOCK_AFTER`]).
    pub fn global() -> Self {
        Self { lock_after: GLOBAL_LOCK_AFTER, ..Self::default() }
    }

    /// `Ok` if an attempt may start now, else how long until one may.
    pub fn check(&self, now: Instant) -> Result<(), Duration> {
        match self.next_allowed {
            Some(t) if now < t => Err(t - now),
            _ => Ok(()),
        }
    }

    /// Counts an attempt that has not (yet) succeeded. Returns the failures
    /// so far and how long until the next attempt is allowed.
    pub fn record_failure(&mut self, now: Instant) -> (u32, Duration) {
        self.failures += 1;
        let delay = if self.failures >= self.lock_after {
            LOCKOUT
        } else {
            // 1, 2, 4, then 8 s at most until the lockout.
            Duration::from_secs(1 << (self.failures - 1).min(3))
        };
        self.next_allowed = Some(now + delay);
        (self.failures, delay)
    }

    /// A correct password: the counted attempt is cleared, and so are earlier
    /// failures.
    pub fn record_success(&mut self) {
        self.failures = 0;
        self.next_allowed = None;
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }
}

/// What happened to a password attempt, for the host to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthEvent {
    /// The viewer knew the password; the session is starting.
    Accepted,
    /// An attempt failed (wrong password, or it never finished). `failures`
    /// counts failures since the last success.
    Failed { failures: u32, retry_after: Duration },
    /// An attempt came while attempts were not allowed; it was refused
    /// without a check.
    Refused { retry_after: Duration },
}

/// The host's password settings, shared by all its sessions.
#[derive(Clone)]
pub struct HostAuth {
    /// The connection password the host shows.
    pub password: String,
    /// The shared limit across all viewers ([`AttemptLimiter::global`]).
    /// Shared across sessions, so reconnecting does not reset the count.
    pub limiter: std::sync::Arc<std::sync::Mutex<AttemptLimiter>>,
    /// The strict limit per viewer device key (review finding 5: a shared
    /// strict limit let any one device lock everyone out).
    pub per_viewer: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], AttemptLimiter>>>,
    /// Where to report attempts (optional).
    pub events: Option<tokio::sync::mpsc::UnboundedSender<AuthEvent>>,
    /// Test-only: make the host lie, skipping every check.
    #[cfg(test)]
    pub(crate) say_ok_at_once: bool,
}

impl HostAuth {
    pub fn new(password: impl Into<String>) -> Self {
        Self {
            password: password.into(),
            limiter: std::sync::Arc::new(std::sync::Mutex::new(AttemptLimiter::global())),
            per_viewer: Default::default(),
            events: None,
            #[cfg(test)]
            say_ok_at_once: false,
        }
    }

    /// May `viewer` try now? Both its own limit and the shared one must allow it.
    pub(crate) fn check_attempt(&self, viewer: &[u8; 32], now: Instant) -> Result<(), Duration> {
        let own = self.per_viewer.lock().unwrap().get(viewer).map(|l| l.check(now)).unwrap_or(Ok(()));
        let all = self.limiter.lock().unwrap().check(now);
        match (own, all) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(a), Err(b)) => Err(a.max(b)),
            (Err(w), _) | (_, Err(w)) => Err(w),
        }
    }

    /// Counts an attempt by `viewer` against both limits. Returns its own
    /// failure count and the longer of the two waits.
    pub(crate) fn count_attempt(&self, viewer: &[u8; 32], now: Instant) -> (u32, Duration) {
        let (failures, own_wait) = {
            let mut map = self.per_viewer.lock().unwrap();
            if map.len() >= MAX_TRACKED_VIEWERS && !map.contains_key(viewer) {
                // Forget the ones that are not waiting out a delay.
                map.retain(|_, l| l.check(now).is_err());
            }
            map.entry(*viewer).or_default().record_failure(now)
        };
        let (_, all_wait) = self.limiter.lock().unwrap().record_failure(now);
        (failures, own_wait.max(all_wait))
    }

    /// An own-session login (phase 6): counted against this viewer's own
    /// limit at once, so one key cannot run guesses side by side, but against
    /// the shared limit only when refused ([`record_shared_failure`](Self::record_shared_failure)).
    /// On a session broker many people log in, and a login in progress (PAM
    /// takes a moment) must not hold up someone else's.
    pub(crate) fn count_login_attempt(&self, viewer: &[u8; 32], now: Instant) -> (u32, Duration) {
        let mut map = self.per_viewer.lock().unwrap();
        if map.len() >= MAX_TRACKED_VIEWERS && !map.contains_key(viewer) {
            map.retain(|_, l| l.check(now).is_err());
        }
        map.entry(*viewer).or_default().record_failure(now)
    }

    /// A refused login, against the shared limit. Returns how long until the
    /// next attempt is allowed there.
    pub(crate) fn record_shared_failure(&self, now: Instant) -> Duration {
        self.limiter.lock().unwrap().record_failure(now).1
    }

    /// The right password: clears this viewer's count and the shared one.
    pub(crate) fn clear_attempts(&self, viewer: &[u8; 32]) {
        self.per_viewer.lock().unwrap().remove(viewer);
        self.limiter.lock().unwrap().record_success();
    }

    pub(crate) fn report(&self, event: AuthEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(event);
        }
    }
}

/// A counted attempt that has not been confirmed. Reports it as failed when
/// dropped unresolved, so every way a session can end is covered.
pub(crate) struct PendingAttempt {
    pub(crate) auth: HostAuth,
    pub(crate) failures: u32,
    pub(crate) retry_after: Duration,
    pub(crate) resolved: bool,
}

impl Drop for PendingAttempt {
    fn drop(&mut self) {
        if !self.resolved {
            self.auth.report(AuthEvent::Failed { failures: self.failures, retry_after: self.retry_after });
        }
    }
}

// ---------------------------------------------------------------------------
// Identity proof and safety number (phase 4)
// ---------------------------------------------------------------------------

/// Prefix of the bytes a device signs to prove its identity in a session.
const IDENTITY_CONTEXT: &[u8] = b"addesk-identity-v1";
/// Prefix of the safety-number hash.
const SAFETY_CONTEXT: &[u8] = b"addesk-safety-v1";

/// Which end signed an identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Host,
    Viewer,
}

/// The bytes a device signs to prove, inside this DTLS connection, that it
/// holds its device key: the context, its role, then both DTLS fingerprints
/// (host's first). A relay that terminates DTLS separately with each side
/// shows each a different pair, so a proof made for one is worthless on the
/// other.
pub fn identity_message(signer: Side, fps: &SessionFingerprints) -> Vec<u8> {
    let mut h = Sha256::new();
    put(&mut h, IDENTITY_CONTEXT);
    put(&mut h, match signer {
        Side::Host => b"host",
        Side::Viewer => b"viewer",
    });
    put(&mut h, fps.host.hash_func.as_bytes());
    put(&mut h, &fps.host.bytes);
    put(&mut h, fps.viewer.hash_func.as_bytes());
    put(&mut h, &fps.viewer.bytes);
    h.finalize().to_vec()
}

/// This device's proof for this session: its public key and its signature.
pub fn prove_identity(identity: &crate::identity::DeviceIdentity, me: Side, fps: &SessionFingerprints) -> ([u8; 32], [u8; 64]) {
    (identity.public_key(), identity.sign(&identity_message(me, fps)))
}

/// Why the other end's identity was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// The signature does not verify over this connection's fingerprints.
    BadSignature,
    /// The key is not the one the server said this device has.
    UnexpectedKey { expected: [u8; 32], got: [u8; 32] },
    /// The app refused the peer (for example a changed key for a device met
    /// before); the message says why.
    Refused(String),
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::BadSignature => {
                write!(f, "the other end could not prove its identity for this connection (someone may be in the middle)")
            }
            IdentityError::UnexpectedKey { .. } => {
                write!(f, "the other end's key is not the one the server announced (someone may be in the middle)")
            }
            IdentityError::Refused(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Checks the other end's proof. `signer` is the other end's role;
/// `expected` is the key the server announced for it, if any.
pub fn verify_identity(
    signer: Side,
    fps: &SessionFingerprints,
    public_key: &[u8; 32],
    signature: &[u8; 64],
    expected: Option<&[u8; 32]>,
) -> Result<(), IdentityError> {
    if !crate::identity::verify(public_key, &identity_message(signer, fps), signature) {
        return Err(IdentityError::BadSignature);
    }
    if let Some(e) = expected {
        if e != public_key {
            return Err(IdentityError::UnexpectedKey { expected: *e, got: *public_key });
        }
    }
    Ok(())
}

/// The safety number of two devices: 25 digits in 5 groups, the same
/// whichever end computes it and for every session between them. Two people
/// read theirs to each other; if they match, nobody is in the middle.
///
/// About 83 bits: too many for an attacker to find, by generating keys, one
/// that gives the same number.
pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = Sha256::new();
    put(&mut h, SAFETY_CONTEXT);
    put(&mut h, lo);
    put(&mut h, hi);
    let d = h.finalize();
    (0..5)
        .map(|i| {
            let chunk = &d[i * 5..i * 5 + 5];
            let n = chunk.iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
            format!("{:05}", n % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The other end of a session, once its proof has been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeer {
    pub public_key: [u8; 32],
    /// Its ADdesk ID, when the server announced one (not on a LAN).
    pub device_id: Option<addesk_proto::signal::DeviceId>,
    /// This device's and the peer's safety number.
    pub safety_number: String,
}

/// The app's say on a verified peer (show the safety number, compare with
/// remembered keys). An `Err` ends the session with that message.
pub type PeerCheck = std::sync::Arc<dyn Fn(&VerifiedPeer) -> Result<(), String> + Send + Sync>;

/// A [`PeerCheck`] that accepts every verified peer.
pub fn accept_any_peer() -> PeerCheck {
    std::sync::Arc::new(|_| Ok(()))
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    use crate::identity::DeviceIdentity;

    fn fp(tag: u8) -> DtlsFingerprint {
        DtlsFingerprint { hash_func: "sha-256".into(), bytes: vec![tag; 32] }
    }

    fn fps(host: u8, viewer: u8) -> SessionFingerprints {
        SessionFingerprints { host: fp(host), viewer: fp(viewer) }
    }

    #[test]
    fn a_proof_verifies_for_its_own_connection_and_role_only() {
        let id = DeviceIdentity::ephemeral().unwrap();
        let f = fps(1, 2);
        let (key, sig) = prove_identity(&id, Side::Host, &f);
        assert_eq!(verify_identity(Side::Host, &f, &key, &sig, Some(&key)), Ok(()));
        assert_eq!(verify_identity(Side::Host, &f, &key, &sig, None), Ok(()));
        // Another connection (a relay shows different fingerprints).
        assert_eq!(verify_identity(Side::Host, &fps(9, 2), &key, &sig, None), Err(IdentityError::BadSignature));
        assert_eq!(verify_identity(Side::Host, &fps(1, 9), &key, &sig, None), Err(IdentityError::BadSignature));
        // Replayed as the other role.
        assert_eq!(verify_identity(Side::Viewer, &f, &key, &sig, None), Err(IdentityError::BadSignature));
    }

    #[test]
    fn a_valid_proof_with_a_key_the_server_did_not_announce_is_refused() {
        let real = DeviceIdentity::ephemeral().unwrap();
        let impostor = DeviceIdentity::ephemeral().unwrap();
        let f = fps(1, 2);
        let (key, sig) = prove_identity(&impostor, Side::Viewer, &f);
        let r = verify_identity(Side::Viewer, &f, &key, &sig, Some(&real.public_key()));
        assert!(matches!(r, Err(IdentityError::UnexpectedKey { .. })), "{r:?}");
    }

    #[test]
    fn the_safety_number_is_symmetric_stable_and_key_dependent() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let n = safety_number(&a, &b);
        assert_eq!(n, safety_number(&b, &a), "not the same from both ends");
        assert_eq!(n.len(), 29);
        assert!(n.split(' ').all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit())), "{n}");
        assert_ne!(n, safety_number(&a, &[3u8; 32]));
        // Pinned, so a change to the derivation is noticed (both ends must agree).
        assert_eq!(n, SAFETY_VECTOR, "safety number derivation changed");
    }

    /// safety_number([1; 32], [2; 32]), computed independently with Node's
    /// SHA-256 from the same definition. Change only on purpose (every
    /// user's numbers would change too).
    const SAFETY_VECTOR: &str = "47776 26461 97001 56505 96573";
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(tag: u8) -> DtlsFingerprint {
        DtlsFingerprint { hash_func: "sha-256".into(), bytes: vec![tag; 32] }
    }

    fn fps(host: u8, viewer: u8) -> SessionFingerprints {
        SessionFingerprints { host: fp(host), viewer: fp(viewer) }
    }

    /// Runs the whole exchange; returns (viewer's result, host's result).
    fn run(
        viewer_pw: &str,
        host_pw: &str,
        viewer_sees: &SessionFingerprints,
        host_sees: &SessionFingerprints,
    ) -> (Result<(), AuthError>, Option<Result<(), AuthError>>) {
        let (viewer, msg_a) = ViewerPake::start(viewer_pw);
        let (host, msg_b, confirm_host) = HostPake::respond(host_pw, &msg_a, host_sees).unwrap();
        match viewer.finish(&msg_b, &confirm_host, viewer_sees) {
            Err(e) => (Err(e), None),
            Ok(confirm_viewer) => (Ok(()), Some(host.verify(&confirm_viewer))),
        }
    }

    #[test]
    fn the_right_password_passes_on_both_sides() {
        let f = fps(1, 2);
        assert_eq!(run("k7m2p9xq", "k7m2p9xq", &f, &f), (Ok(()), Some(Ok(()))));
        // Typed with capitals, spaces or a dash: the same password.
        assert_eq!(run("K7M2 P9XQ", "k7m2p9xq", &f, &f), (Ok(()), Some(Ok(()))));
        assert_eq!(run("k7m2-p9xq", "k7m2p9xq", &f, &f), (Ok(()), Some(Ok(()))));
    }

    #[test]
    fn a_wrong_password_fails_at_the_viewer_before_it_sends_anything_more() {
        let f = fps(1, 2);
        assert_eq!(run("k7m2p9xr", "k7m2p9xq", &f, &f), (Err(AuthError::Mismatch), None));
    }

    #[test]
    fn a_relay_in_the_middle_is_caught_even_with_the_right_password() {
        // The attacker terminates DTLS with each side using its own
        // certificates (fingerprints 8 and 9) and passes the SPAKE2 messages
        // through untouched. Each side sees a different pair.
        let viewer_sees = fps(8, 2); // "host" is really the attacker
        let host_sees = fps(1, 9); // "viewer" is really the attacker
        let (viewer, _) = run("k7m2p9xq", "k7m2p9xq", &viewer_sees, &host_sees);
        assert_eq!(viewer, Err(AuthError::Mismatch));
    }

    #[test]
    fn a_tampered_confirmation_is_refused_by_the_host() {
        let f = fps(1, 2);
        let (viewer, msg_a) = ViewerPake::start("k7m2p9xq");
        let (host, msg_b, confirm_host) = HostPake::respond("k7m2p9xq", &msg_a, &f).unwrap();
        let mut confirm_viewer = viewer.finish(&msg_b, &confirm_host, &f).unwrap();
        confirm_viewer[0] ^= 1;
        assert_eq!(host.verify(&confirm_viewer), Err(AuthError::Mismatch));
    }

    #[test]
    fn the_roles_cannot_be_swapped() {
        // Echoing the host's own confirmation back as the viewer's fails.
        let f = fps(1, 2);
        let (_, msg_a) = ViewerPake::start("k7m2p9xq");
        let (host, _, confirm_host) = HostPake::respond("k7m2p9xq", &msg_a, &f).unwrap();
        assert_eq!(host.verify(&confirm_host), Err(AuthError::Mismatch));
    }

    #[test]
    fn malformed_messages_are_errors_not_panics() {
        let f = fps(1, 2);
        assert!(matches!(HostPake::respond("x", &[1, 2, 3], &f), Err(AuthError::BadMessage)));
        let (viewer, _) = ViewerPake::start("x");
        assert_eq!(viewer.finish(&[], &[0; 32], &f), Err(AuthError::BadMessage));
    }

    #[test]
    fn nothing_the_host_sends_reveals_the_password_directly() {
        // Two runs with the same password give unrelated messages.
        let f = fps(1, 2);
        let (_, a1) = ViewerPake::start("k7m2p9xq");
        let (_, a2) = ViewerPake::start("k7m2p9xq");
        assert_ne!(a1, a2);
        let (_, b1, c1) = HostPake::respond("k7m2p9xq", &a1, &f).unwrap();
        let (_, b2, c2) = HostPake::respond("k7m2p9xq", &a1, &f).unwrap();
        assert_ne!(b1, b2);
        assert_ne!(c1, c2);
    }

    #[test]
    fn one_viewer_cannot_lock_out_another_but_a_flood_reaches_the_shared_cap() {
        let auth = HostAuth::new("k7m2p9xq");
        let t0 = Instant::now();
        let attacker = [1u8; 32];
        let user = [2u8; 32];
        for _ in 0..LOCK_AFTER {
            auth.count_attempt(&attacker, t0);
        }
        assert!(auth.check_attempt(&attacker, t0 + Duration::from_secs(60)).is_err(), "the attacker is not locked");
        // The shared waits are capped at 8 s, so the user gets in shortly after.
        assert!(auth.check_attempt(&user, t0 + Duration::from_secs(9)).is_ok(), "the user was locked out by the attacker");
        // Many keys together reach the shared lockout.
        let auth = HostAuth::new("k7m2p9xq");
        for i in 0..GLOBAL_LOCK_AFTER {
            auth.count_attempt(&[i as u8 + 10; 32], t0);
        }
        assert!(auth.check_attempt(&user, t0 + Duration::from_secs(60)).is_err(), "no shared cap");
        assert!(auth.check_attempt(&user, t0 + LOCKOUT).is_ok());
        // A success clears both.
        auth.clear_attempts(&user);
        assert!(auth.check_attempt(&user, t0).is_ok());
    }

    #[test]
    fn the_limiter_backs_off_then_locks_and_a_success_clears_it() {
        let t0 = Instant::now();
        let mut l = AttemptLimiter::new();
        assert!(l.check(t0).is_ok());
        let delays: Vec<_> = (0..LOCK_AFTER).map(|_| l.record_failure(t0).1).collect();
        let s = Duration::from_secs;
        assert_eq!(delays, vec![s(1), s(2), s(4), s(8), LOCKOUT]);
        assert_eq!(l.check(t0 + s(299)), Err(s(1)));
        assert!(l.check(t0 + LOCKOUT).is_ok());
        // Still locked out again after each further failure.
        assert_eq!(l.record_failure(t0 + LOCKOUT).1, LOCKOUT);
        l.record_success();
        assert_eq!(l.failures(), 0);
        assert!(l.check(t0 + LOCKOUT).is_ok());
    }
}
