// STUN and TURN servers handed to each session (in `peer_joined`).

import type { IceServer } from "./protocol";

export const STUN_ONLY: IceServer[] = [{ urls: ["stun:stun.cloudflare.com:3478"] }];

/** How long TURN credentials last. Longer than any session we expect. */
export const TURN_TTL_SECONDS = 12 * 60 * 60;

export interface TurnEnv {
  TURN_KEY_ID?: string;
  TURN_KEY_API_TOKEN?: string;
}

function isIceServer(v: unknown): v is IceServer {
  if (typeof v !== "object" || v === null) return false;
  const s = v as Record<string, unknown>;
  const urls = typeof s.urls === "string" ? [s.urls] : s.urls;
  return (
    Array.isArray(urls) &&
    urls.length > 0 &&
    urls.every((u) => typeof u === "string") &&
    (s.username === undefined || typeof s.username === "string") &&
    (s.credential === undefined || typeof s.credential === "string")
  );
}

/**
 * STUN plus short-lived Cloudflare TURN credentials when a TURN key is set;
 * STUN only otherwise, or if Cloudflare cannot be reached (direct
 * connections still work then; only relayed ones do not).
 */
export async function iceServers(env: TurnEnv): Promise<IceServer[]> {
  if (!env.TURN_KEY_ID || !env.TURN_KEY_API_TOKEN) return STUN_ONLY;
  try {
    const res = await fetch(
      `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(env.TURN_KEY_ID)}/credentials/generate-ice-servers`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${env.TURN_KEY_API_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify({ ttl: TURN_TTL_SECONDS }),
      },
    );
    if (!res.ok) throw new Error(`TURN credentials: HTTP ${res.status}`);
    const body = (await res.json()) as { iceServers?: unknown };
    const list = Array.isArray(body.iceServers) ? body.iceServers : [body.iceServers];
    if (!list.every(isIceServer)) throw new Error("TURN credentials: unexpected response shape");
    return list.map((s) => ({
      urls: typeof s.urls === "string" ? [s.urls] : s.urls,
      ...(s.username !== undefined && { username: s.username }),
      ...(s.credential !== undefined && { credential: s.credential }),
    }));
  } catch (e) {
    console.error("TURN credentials unavailable, sessions get STUN only:", e);
    return STUN_ONLY;
  }
}
