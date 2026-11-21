-- ADdesk accounts (phase 3). See crates/addesk-proto/src/account.rs.

CREATE TABLE accounts (
  -- "acc_" and 16 random hex digits.
  id TEXT PRIMARY KEY NOT NULL CHECK (id GLOB 'acc_*' AND length(id) = 20),
  -- Normalized (trimmed, lowercase). Not verified: no email is sent.
  email TEXT NOT NULL UNIQUE,
  -- The salt and Argon2id settings the device stretches the password with.
  salt BLOB NOT NULL CHECK (length(salt) = 16),
  kdf TEXT NOT NULL,
  -- HMAC-SHA256(pepper, auth_key). The password itself never reaches us.
  verifier BLOB NOT NULL CHECK (length(verifier) = 32),
  -- TOTP: the active secret, a set-up one awaiting its first code, and the
  -- last time step accepted (so a code works only once).
  totp_secret BLOB,
  totp_pending BLOB,
  totp_last_step INTEGER,
  created_at INTEGER NOT NULL
) STRICT;

-- A device belongs to at most one account.
CREATE TABLE account_devices (
  device_id TEXT PRIMARY KEY NOT NULL REFERENCES devices(id),
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
  linked_at INTEGER NOT NULL,
  last_seen_at INTEGER
) STRICT;
CREATE INDEX account_devices_by_account ON account_devices(account_id);

-- One-time recovery codes, stored as HMAC-SHA256(pepper, normalized code).
CREATE TABLE recovery_codes (
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code_hash BLOB NOT NULL CHECK (length(code_hash) = 32),
  used_at INTEGER,
  PRIMARY KEY (account_id, code_hash)
) STRICT;

-- Nonces of signed requests seen recently, so none can be replayed.
CREATE TABLE request_nonces (
  device_id TEXT NOT NULL,
  nonce BLOB NOT NULL CHECK (length(nonce) = 16),
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (device_id, nonce)
) STRICT;
CREATE INDEX request_nonces_by_expiry ON request_nonces(expires_at);

CREATE TABLE account_activity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  at INTEGER NOT NULL,
  kind TEXT NOT NULL,
  device_id TEXT,
  detail TEXT
) STRICT;
CREATE INDEX account_activity_by_account ON account_activity(account_id, at DESC);
