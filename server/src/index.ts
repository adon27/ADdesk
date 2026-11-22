// ADdesk signaling Worker.
//
//   POST /v1/devices              register a public key, get its 9-digit ID
//   GET  /v1/devices/{id}/ws      WebSocket to that ID's DeviceRoom
//   *    /v1/account/...          ADdesk accounts (account/index.ts)
//   GET  /                        health check
//
// The protocols are documented in crates/addesk-proto/src/signal.rs and
// account.rs.

import { handleAccount } from "./account";
import { RETRY_AFTER_SECONDS, overLimit } from "./limits";
import { ProtocolError, isDeviceId, parseRegisterRequest } from "./protocol";
import { register } from "./registry";

export { AccountGuard } from "./account/guard";
export { DeviceRoom } from "./room";

/** Registration bodies are tiny; anything bigger is refused unread. */
const MAX_BODY_BYTES = 1024;

function httpError(status: number, code: string, message: string): Response {
  return Response.json({ code, message }, { status });
}

function tooMany(): Response {
  return Response.json(
    { code: "rate_limited", message: "too many requests from this address; try again in a minute" },
    { status: 429, headers: { "Retry-After": String(RETRY_AFTER_SECONDS) } },
  );
}

async function registerDevice(request: Request, env: Env): Promise<Response> {
  const length = Number(request.headers.get("Content-Length") ?? "0");
  if (length > MAX_BODY_BYTES) return httpError(413, "bad_request", "body too large");
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) return httpError(413, "bad_request", "body too large");
  let publicKey: Uint8Array;
  try {
    publicKey = parseRegisterRequest(JSON.parse(text));
  } catch (e) {
    const why = e instanceof ProtocolError ? e.message : "not JSON";
    return httpError(400, "bad_request", why);
  }
  // The key is not checked to be a curve point (WebCrypto's importKey does
  // not check either). A non-key is harmless: no signature verifies against
  // it, so its ID can never be used. Junk registrations are a rate-limit
  // matter (phase 4).
  const { deviceId, created } = await register(env.DB, publicKey);
  return Response.json({ device_id: deviceId }, { status: created ? 201 : 200 });
}

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);

    if (url.pathname === "/") return new Response("addesk-signal\n");

    if (url.pathname === "/v1/account" || url.pathname.startsWith("/v1/account/")) {
      return handleAccount(request, env, url.pathname);
    }

    if (parts[0] === "v1" && parts[1] === "devices") {
      if (parts.length === 2) {
        if (request.method !== "POST") return httpError(405, "bad_request", "use POST");
        if (await overLimit(env.RL_REGISTER, request, "register")) return tooMany();
        return registerDevice(request, env);
      }
      if (parts.length === 4 && parts[3] === "ws") {
        const id = parts[2];
        if (!isDeviceId(id)) return httpError(400, "bad_request", "not a device ID");
        if (request.method !== "GET") return httpError(405, "bad_request", "use GET");
        if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
          return httpError(426, "bad_request", "expected a WebSocket upgrade");
        }
        if (await overLimit(env.RL_CONNECT, request, "connect")) return tooMany();
        return env.DEVICE.getByName(id).fetch(request);
      }
    }
    return httpError(404, "bad_request", "no such endpoint");
  },
} satisfies ExportedHandler<Env>;
