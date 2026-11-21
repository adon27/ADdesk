// Checks a signed account request: the device's signature over the method,
// path, time, nonce and body, the time window, and that the nonce is new.

import { b64decode, isDeviceId, verifySignature } from "../protocol";
import { publicKeyOf } from "../registry";
import { toBlob } from "./crypto";
import { HEADERS, MAX_CLOCK_SKEW_MS, requestMessage } from "./protocol";

/** Largest request body accepted. */
export const MAX_BODY_BYTES = 8 * 1024;

export class AuthError extends Error {}

export interface SignedRequest {
  deviceId: string;
  /** The body as text (already read). */
  body: string;
}

/**
 * Verifies the request's signature headers. Throws `AuthError` (answered as
 * `unauthorized`) for anything wrong; the reason is logged, not returned.
 */
export async function verifySignedRequest(request: Request, db: D1Database, nowMs: number): Promise<SignedRequest> {
  const deviceId = request.headers.get(HEADERS.device) ?? "";
  const timeText = request.headers.get(HEADERS.time) ?? "";
  const nonceB64 = request.headers.get(HEADERS.nonce) ?? "";
  const sigB64 = request.headers.get(HEADERS.signature) ?? "";
  if (!isDeviceId(deviceId)) throw new AuthError("no device");
  if (!/^[0-9]{1,16}$/.test(timeText)) throw new AuthError("bad time");
  const timeMs = Number(timeText);
  if (Math.abs(nowMs - timeMs) > MAX_CLOCK_SKEW_MS) throw new AuthError("time outside the window");
  const nonce = b64decode(nonceB64);
  if (!nonce || nonce.length !== 16) throw new AuthError("bad nonce");
  const signature = b64decode(sigB64);
  if (!signature || signature.length !== 64) throw new AuthError("bad signature");

  const raw = new Uint8Array(await request.arrayBuffer());
  if (raw.length > MAX_BODY_BYTES) throw new AuthError("body too large");
  const url = new URL(request.url);
  const message = await requestMessage(request.method, url.pathname, deviceId, timeMs, nonceB64, raw);
  const key = await publicKeyOf(db, deviceId);
  if (!key || !(await verifySignature(key, message, signature))) throw new AuthError("signature check failed");

  // Single use: a nonce is remembered until its request could no longer be
  // inside the time window. Old ones are swept as we go.
  await db.prepare("DELETE FROM request_nonces WHERE expires_at < ?").bind(nowMs).run();
  const inserted = await db
    .prepare("INSERT INTO request_nonces (device_id, nonce, expires_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
    .bind(deviceId, toBlob(nonce), timeMs + 2 * MAX_CLOCK_SKEW_MS)
    .run();
  if (inserted.meta.changes !== 1) throw new AuthError("nonce reused");

  return { deviceId, body: new TextDecoder().decode(raw) };
}
