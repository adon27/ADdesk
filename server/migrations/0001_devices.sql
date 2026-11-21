-- Registered devices: a 9-digit ID per Ed25519 public key.
CREATE TABLE devices (
  -- 9 digits, first not zero (see DeviceId in addesk-proto).
  id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 9 AND id GLOB '[1-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]'),
  -- Raw 32-byte Ed25519 public key. One ID per key.
  public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
  -- Unix milliseconds.
  created_at INTEGER NOT NULL
) STRICT;
