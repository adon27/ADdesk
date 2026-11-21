// The account protocol as the Worker sees it (Rust: crates/addesk-proto/src/
// account.rs; both are tested against protocol/account/). Parsing is strict:
// exact fields, exact sizes, canonical base64url.

import { ProtocolError, b64decode, isDeviceId } from "../protocol";

export const REQUEST_CONTEXT = "addesk-account-v1";
export const MAX_CLOCK_SKEW_MS = 120_000;
export const HEADERS = {
  device: "X-ADdesk-Device",
  time: "X-ADdesk-Time",
  nonce: "X-ADdesk-Nonce",
  signature: "X-ADdesk-Signature",
} as const;

export interface KdfParams {
  algorithm: "argon2id";
  memory_kib: number;
  iterations: number;
  parallelism: number;
}

export const DEFAULT_KDF: KdfParams = { algorithm: "argon2id", memory_kib: 65536, iterations: 3, parallelism: 1 };

export type SecondFactor = { kind: "totp"; code: string } | { kind: "recovery_code"; code: string };

export type AccountErrorCode =
  | "bad_request"
  | "unauthorized"
  | "invalid_credentials"
  | "second_factor_required"
  | "invalid_second_factor"
  | "locked"
  | "email_taken"
  | "not_found"
  | "internal";

export type ActivityKind =
  | "signed_up"
  | "signed_in"
  | "sign_in_failed"
  | "locked"
  | "signed_out"
  | "device_removed"
  | "two_factor_on"
  | "two_factor_off"
  | "recovered"
  | "recovery_code_used";

type Obj = Record<string, unknown>;

function isObject(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function fields(json: unknown, required: string[], optional: string[] = []): Obj {
  if (!isObject(json)) throw new ProtocolError("expected an object");
  for (const k of required) if (!Object.hasOwn(json, k)) throw new ProtocolError(`missing ${k}`);
  for (const k of Object.keys(json)) {
    if (!required.includes(k) && !optional.includes(k)) throw new ProtocolError(`unknown field ${k}`);
  }
  return json;
}

function str(o: Obj, k: string): string {
  const v = o[k];
  if (typeof v !== "string") throw new ProtocolError(`${k} must be a string`);
  return v;
}

function bin(o: Obj, k: string, size: number): Uint8Array {
  const v = o[k];
  const b = typeof v === "string" ? b64decode(v) : null;
  if (!b || b.length !== size) throw new ProtocolError(`${k}: expected ${size} bytes of base64url`);
  return b;
}

function uint(o: Obj, k: string): number {
  const v = o[k];
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 0xffffffff) {
    throw new ProtocolError(`${k} must be a whole number`);
  }
  return v;
}

/** Normalized email, or null (as `normalize_email` in Rust). */
export function normalizeEmail(email: string): string | null {
  const e = email.trim().toLowerCase();
  const at = e.indexOf("@");
  if (at <= 0 || e.indexOf("@", at + 1) !== -1) return null;
  const domain = e.slice(at + 1);
  const ok =
    domain.includes(".") &&
    !domain.startsWith(".") &&
    !domain.endsWith(".") &&
    e.length <= 254 &&
    !/[\s\u0000-\u001f\u007f]/.test(e);
  return ok ? e : null;
}

function email(o: Obj, k = "email"): string {
  const e = normalizeEmail(str(o, k));
  if (!e) throw new ProtocolError(`${k} is not an email address`);
  return e;
}

function deviceName(o: Obj): string {
  const n = str(o, "device_name").trim();
  if (n.length < 1 || n.length > 64) throw new ProtocolError("device_name must be 1 to 64 characters");
  return n;
}

export function parseKdf(v: unknown): KdfParams {
  const o = fields(v, ["algorithm", "memory_kib", "iterations", "parallelism"]);
  if (o.algorithm !== "argon2id") throw new ProtocolError("unsupported kdf algorithm");
  const kdf: KdfParams = {
    algorithm: "argon2id",
    memory_kib: uint(o, "memory_kib"),
    iterations: uint(o, "iterations"),
    parallelism: uint(o, "parallelism"),
  };
  return kdf;
}

/** As `KdfParams::is_acceptable` in Rust. */
export function kdfAcceptable(k: KdfParams): boolean {
  return (
    k.memory_kib >= 19456 &&
    k.memory_kib <= 1048576 &&
    k.iterations >= 2 &&
    k.iterations <= 10 &&
    k.parallelism >= 1 &&
    k.parallelism <= 4
  );
}

function secondFactor(v: unknown): SecondFactor {
  const o = fields(v, ["kind", "code"]);
  if (o.kind !== "totp" && o.kind !== "recovery_code") throw new ProtocolError("unknown second factor");
  return { kind: o.kind, code: str(o, "code") };
}

export const parse = {
  prelogin(json: unknown) {
    return { email: email(fields(json, ["email"])) };
  },
  signup(json: unknown) {
    const o = fields(json, ["email", "salt", "kdf", "auth_key", "device_name"]);
    return {
      email: email(o),
      salt: bin(o, "salt", 16),
      kdf: parseKdf(o.kdf),
      authKey: bin(o, "auth_key", 32),
      deviceName: deviceName(o),
    };
  },
  login(json: unknown) {
    const o = fields(json, ["email", "auth_key", "device_name"], ["second_factor"]);
    return {
      email: email(o),
      authKey: bin(o, "auth_key", 32),
      deviceName: deviceName(o),
      secondFactor: o.second_factor === undefined ? null : secondFactor(o.second_factor),
    };
  },
  recover(json: unknown) {
    const o = fields(json, ["email", "recovery_code", "new_salt", "new_kdf", "new_auth_key", "device_name"]);
    return {
      email: email(o),
      recoveryCode: str(o, "recovery_code"),
      salt: bin(o, "new_salt", 16),
      kdf: parseKdf(o.new_kdf),
      authKey: bin(o, "new_auth_key", 32),
      deviceName: deviceName(o),
    };
  },
  logout(json: unknown) {
    const o = fields(json, [], ["device_id"]);
    if (o.device_id !== undefined && !isDeviceId(o.device_id)) throw new ProtocolError("device_id must be 9 digits");
    return { deviceId: (o.device_id as string | undefined) ?? null };
  },
  totpCode(json: unknown) {
    return { code: str(fields(json, ["code"]), "code") };
  },
};

/** The bytes a device signs for an account request (see account.rs). */
export async function requestMessage(
  method: string,
  path: string,
  deviceId: string,
  timeMs: number,
  nonceB64: string,
  body: Uint8Array,
): Promise<Uint8Array> {
  const head = new TextEncoder().encode(`${REQUEST_CONTEXT}\n${method}\n${path}\n${deviceId}\n${timeMs}\n${nonceB64}\n`);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", body));
  const out = new Uint8Array(head.length + hash.length);
  out.set(head);
  out.set(hash, head.length);
  return out;
}
