// Small cryptographic helpers for accounts, all on WebCrypto.

const enc = new TextEncoder();

export function bytes(text: string): Uint8Array {
  return enc.encode(text);
}

export function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function hexOf(b: Uint8Array): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** D1 returns BLOBs as arrays of numbers. */
export function blob(v: ArrayBuffer | number[] | Uint8Array | null | undefined): Uint8Array | null {
  if (v == null) return null;
  if (v instanceof Uint8Array) return v;
  return v instanceof ArrayBuffer ? new Uint8Array(v) : Uint8Array.from(v);
}

/** For binding a Uint8Array to D1 as a BLOB. */
export function toBlob(b: Uint8Array): ArrayBuffer {
  return b.slice().buffer;
}

export async function hmacSha256(key: Uint8Array | string, data: Uint8Array | string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? bytes(key) : key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, typeof data === "string" ? bytes(data) : data));
}

/** Constant-time equality of two byte strings of the same length. */
export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

// ---- base32 (RFC 4648, no padding), for TOTP secrets ----

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32(b: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const x of b) {
    value = (value << 8) | x;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

// ---- TOTP (RFC 6238: HMAC-SHA1, 30 s steps, 6 digits) ----

export const TOTP_STEP_SECONDS = 30;

/** The code for one time step. */
export async function totpCode(secret: Uint8Array, step: number, digits = 6): Promise<string> {
  const counter = new Uint8Array(8);
  new DataView(counter.buffer).setBigUint64(0, BigInt(step));
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = mac[mac.length - 1]! & 0x0f;
  const bin =
    ((mac[offset]! & 0x7f) << 24) | (mac[offset + 1]! << 16) | (mac[offset + 2]! << 8) | mac[offset + 3]!;
  return String(bin % 10 ** digits).padStart(digits, "0");
}

export function totpStep(nowMs: number): number {
  return Math.floor(nowMs / 1000 / TOTP_STEP_SECONDS);
}

/**
 * Checks a code against the current step and one either side (clock drift).
 * Returns the step it matched, or null. Steps at or before `lastStep` are
 * refused, so each code works once.
 */
export async function verifyTotp(
  secret: Uint8Array,
  code: string,
  nowMs: number,
  lastStep: number | null,
): Promise<number | null> {
  if (!/^[0-9]{6}$/.test(code)) return null;
  const now = totpStep(nowMs);
  for (const step of [now - 1, now, now + 1]) {
    if (lastStep !== null && step <= lastStep) continue;
    const want = await totpCode(secret, step);
    if (sameBytes(bytes(want), bytes(code))) return step;
  }
  return null;
}

// ---- recovery codes ----

const CODE_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz";
export const RECOVERY_CODE_COUNT = 10;

/** "k7m2-p9xq-4hcd": 12 characters from 31 (about 59 bits). */
export function newRecoveryCode(): string {
  const n = CODE_ALPHABET.length;
  const limit = Math.floor(256 / n) * n;
  let s = "";
  while (s.length < 12) {
    for (const b of randomBytes(16)) {
      if (b < limit && s.length < 12) s += CODE_ALPHABET[b % n];
    }
  }
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8)}`;
}

/** As typed: case, spaces and dashes do not matter. */
export function normalizeRecoveryCode(code: string): string {
  return code.toLowerCase().replace(/[\s-]/g, "");
}
