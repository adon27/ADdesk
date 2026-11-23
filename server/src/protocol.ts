// The signaling protocol, as the Worker sees it.
//
// The Rust side is crates/addesk-proto/src/signal.rs; both are tested against
// the fixtures in protocol/signal/. The Worker parses the envelope strictly
// (same rules as Rust: exact fields, exact sizes, canonical base64url) and
// passes relay payloads through without looking inside, except that a payload
// must be a JSON object.

export const SIGNAL_VERSION = 1;
export const AUTH_CONTEXT = "addesk-signal-v1";

/** Largest WebSocket message accepted (an SDP offer is a few KB). */
export const MAX_MESSAGE_BYTES = 64 * 1024;

export type Role = "host" | "viewer";

export type ErrorCode =
  | "bad_request"
  | "unsupported_version"
  | "unauthorized"
  | "unknown_device"
  | "host_offline"
  | "busy"
  | "no_peer"
  | "internal";

/** The other end of a session: its ID and device key (base64url). */
export interface PeerInfo {
  device_id: string;
  public_key: string;
}

export interface IceServer {
  urls: string[];
  username?: string;
  credential?: string;
}

/**
 * Phase 6: a host may take several viewers at once (`multi_viewer` in its
 * hello). Messages between such a host and the server carry the viewer's
 * session tag; viewers and plain hosts never see one.
 */
export const MAX_VIEWERS = 8;

export type ClientMessage =
  | { type: "hello"; role: Role; device_id: string; signature: Uint8Array; multi_viewer: boolean }
  | { type: "relay"; payload: Record<string, unknown>; session?: string }
  | { type: "end_session"; session?: string };

const SESSION_TAG = /^[A-Za-z0-9_-]{1,32}$/;

export function isSessionTag(v: unknown): v is string {
  return typeof v === "string" && SESSION_TAG.test(v);
}

/** A fresh session tag: 9 random bytes, 12 characters of base64url. */
export function newSessionTag(): string {
  return b64encode(crypto.getRandomValues(new Uint8Array(9)));
}

/** Exactly `required`, plus any of `optional`. */
function keysWithOptional(obj: Record<string, unknown>, required: string[], optional: string[]): void {
  const have = Object.keys(obj);
  const allowed = new Set([...required, ...optional]);
  if (!required.every((k) => Object.hasOwn(obj, k)) || !have.every((k) => allowed.has(k))) {
    throw new ProtocolError(`expected fields ${required.join(", ")} (optional ${optional.join(", ")}); got ${have.join(", ")}`);
  }
}

function optionalSession(obj: Record<string, unknown>): string | undefined {
  if (!Object.hasOwn(obj, "session")) return undefined;
  if (!isSessionTag(obj.session)) throw new ProtocolError("session must be 1-32 characters of A-Z, a-z, 0-9, _ or -");
  return obj.session;
}

/** Thrown for any message that does not follow the protocol. */
export class ProtocolError extends Error {}

const DEVICE_ID = /^[1-9][0-9]{8}$/;

export function isDeviceId(v: unknown): v is string {
  return typeof v === "string" && DEVICE_ID.test(v);
}

// ---- base64url, no padding, canonical (as Rust's URL_SAFE_NO_PAD) ----

export function b64encode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Decodes base64url without padding; null if it is not exactly that. */
export function b64decode(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  let bin: string;
  try {
    bin = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  } catch {
    return null;
  }
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  // Reject non-canonical encodings (stray low bits in the last character),
  // which Rust's decoder also rejects.
  return b64encode(bytes) === text ? bytes : null;
}

function bytesField(obj: Record<string, unknown>, key: string, size: number): Uint8Array {
  const v = obj[key];
  const bytes = typeof v === "string" ? b64decode(v) : null;
  if (!bytes || bytes.length !== size) throw new ProtocolError(`${key}: expected ${size} bytes of base64url`);
  return bytes;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function exactKeys(obj: Record<string, unknown>, keys: string[]): void {
  const have = Object.keys(obj);
  if (have.length !== keys.length || !keys.every((k) => Object.hasOwn(obj, k))) {
    throw new ProtocolError(`expected fields ${keys.join(", ")}; got ${have.join(", ")}`);
  }
}

// ---- parsing what clients send ----

/** `POST /v1/devices` body: returns the 32-byte public key. */
export function parseRegisterRequest(json: unknown): Uint8Array {
  if (!isObject(json)) throw new ProtocolError("expected an object");
  exactKeys(json, ["public_key"]);
  return bytesField(json, "public_key", 32);
}

export function parseClientMessage(json: unknown): ClientMessage {
  if (!isObject(json)) throw new ProtocolError("expected an object");
  switch (json.type) {
    case "hello": {
      keysWithOptional(json, ["type", "role", "device_id", "signature"], ["multi_viewer"]);
      if (json.role !== "host" && json.role !== "viewer") throw new ProtocolError("role must be host or viewer");
      if (!isDeviceId(json.device_id)) throw new ProtocolError("device_id must be 9 digits");
      if (Object.hasOwn(json, "multi_viewer") && typeof json.multi_viewer !== "boolean") {
        throw new ProtocolError("multi_viewer must be true or false");
      }
      const multi_viewer = json.multi_viewer === true;
      if (multi_viewer && json.role !== "host") throw new ProtocolError("only a host takes several viewers");
      return { type: "hello", role: json.role, device_id: json.device_id, signature: bytesField(json, "signature", 64), multi_viewer };
    }
    case "relay": {
      keysWithOptional(json, ["type", "payload"], ["session"]);
      if (!isObject(json.payload)) throw new ProtocolError("payload must be an object");
      const session = optionalSession(json);
      return session === undefined ? { type: "relay", payload: json.payload } : { type: "relay", payload: json.payload, session };
    }
    case "end_session": {
      keysWithOptional(json, ["type"], ["session"]);
      const session = optionalSession(json);
      return session === undefined ? { type: "end_session" } : { type: "end_session", session };
    }
    default:
      throw new ProtocolError("unknown message type");
  }
}

// ---- building what the server sends ----

export const serverMessage = {
  challenge: (nonce: Uint8Array) => ({ type: "challenge", version: SIGNAL_VERSION, nonce: b64encode(nonce) }),
  welcome: () => ({ type: "welcome" }),
  peerJoined: (ice_servers: IceServer[], peer: PeerInfo, session?: string) =>
    session === undefined ? { type: "peer_joined", ice_servers, peer } : { type: "peer_joined", ice_servers, peer, session },
  peerLeft: (session?: string) => (session === undefined ? { type: "peer_left" } : { type: "peer_left", session }),
  relay: (payload: Record<string, unknown>, session?: string) =>
    session === undefined ? { type: "relay", payload } : { type: "relay", payload, session },
  error: (code: ErrorCode, message: string) => ({ type: "error", code, message }),
};

// ---- authentication ----

/** The bytes a client signs; see `auth_message` in signal.rs. */
export function authMessage(role: Role, deviceId: string, targetId: string, nonce: Uint8Array): Uint8Array {
  const head = new TextEncoder().encode(`${AUTH_CONTEXT}\n${role}\n${deviceId}\n${targetId}\n`);
  const out = new Uint8Array(head.length + nonce.length);
  out.set(head);
  out.set(nonce, head.length);
  return out;
}

/** Checks an Ed25519 signature. False for a malformed key as well. */
export async function verifySignature(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signature, message);
  } catch {
    return false;
  }
}
