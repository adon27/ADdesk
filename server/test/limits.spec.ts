// Abuse limits per address (phase 4, task 4). Cloudflare counts; these tests
// check what the Worker does when a limiter says a request is over.

import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import worker from "../src";
import { clientAddress, overLimit } from "../src/limits";
import { b64encode } from "../src/protocol";
import { BASE } from "./helpers";

/** A limiter that refuses everything, and records the keys it was asked about. */
function refusing() {
  const keys: string[] = [];
  return { keys, limiter: { limit: async ({ key }: { key: string }) => (keys.push(key), { success: false }) } as unknown as RateLimit };
}

async function call(e: Record<string, unknown>, path: string, init: RequestInit = {}) {
  return worker.fetch(new Request(`${BASE}${path}`, init) as any, { ...env, ...e } as any);
}

const ip = { "CF-Connecting-IP": "203.0.113.7" };

describe("rate limits", () => {
  it("refuse registration over the limit, keyed by address", async () => {
    const r = refusing();
    const res = await call({ RL_REGISTER: r.limiter }, "/v1/devices", {
      method: "POST",
      headers: { ...ip, "Content-Type": "application/json" },
      body: JSON.stringify({ public_key: b64encode(new Uint8Array(32).fill(5)) }),
    });
    expect(res.status).toBe(429);
    expect(res.headers.get("Retry-After")).toBe("60");
    expect(((await res.json()) as any).code).toBe("rate_limited");
    expect(r.keys).toEqual(["register:203.0.113.7"]);
  });

  it("refuse WebSocket connections over the limit before reaching the device room", async () => {
    const r = refusing();
    const res = await call({ RL_CONNECT: r.limiter }, "/v1/devices/123456789/ws", { headers: { ...ip, Upgrade: "websocket" } });
    expect(res.status).toBe(429);
    expect(r.keys).toEqual(["connect:203.0.113.7"]);
  });

  it("refuse password endpoints with the tight limit and the rest with the loose one", async () => {
    const tight = refusing();
    const pre = await call({ RL_ACCOUNT_AUTH: tight.limiter }, "/v1/account/prelogin", {
      method: "POST",
      headers: ip,
      body: JSON.stringify({ email: "a@example.com" }),
    });
    expect(pre.status).toBe(429);
    const body = (await pre.json()) as any;
    expect(body.code).toBe("locked");
    expect(body.retry_after_ms).toBe(60000);
    expect(tight.keys).toEqual(["account-auth:203.0.113.7"]);

    // The tight limiter does not touch other account requests.
    const loose = refusing();
    const status = await call({ RL_ACCOUNT_AUTH: tight.limiter, RL_ACCOUNT: loose.limiter }, "/v1/account", { headers: ip });
    expect(status.status).toBe(429);
    expect(loose.keys).toEqual(["account:203.0.113.7"]);
    expect(tight.keys).toHaveLength(1);
  });

  it("let normal use through, and never fail closed when the counter itself fails", async () => {
    const ok = { limit: async () => ({ success: true }) } as unknown as RateLimit;
    const broken = { limit: async () => { throw new Error("counter down"); } } as unknown as RateLimit;
    const req = new Request(`${BASE}/`, { headers: ip });
    expect(await overLimit(ok, req, "x")).toBe(false);
    expect(await overLimit(broken, req, "x")).toBe(false);
    expect(await overLimit(undefined, req, "x")).toBe(false);
    expect(clientAddress(new Request(`${BASE}/`))).toBe("unknown");
    const health = await call({ RL_REGISTER: refusing().limiter }, "/", { headers: ip });
    expect(health.status).toBe(200);
  });
});

describe("addresses as limit keys (finding 6)", () => {
  it("keys IPv6 by its /64 and IPv4 as it is", async () => {
    const { ipv6Prefix64 } = await import("../src/limits");
    expect(ipv6Prefix64("2001:db8:1:2:3:4:5:6")).toBe("2001:db8:1:2::/64");
    expect(ipv6Prefix64("2001:db8:1:2::9")).toBe("2001:db8:1:2::/64");
    expect(ipv6Prefix64("2001:db8::1")).toBe("2001:db8:0:0::/64");
    expect(ipv6Prefix64("::1")).toBe("0:0:0:0::/64");
    expect(ipv6Prefix64("2001:0DB8:0001:0002::")).toBe("2001:db8:1:2::/64");
    const req = (ip: string) => new Request(`${BASE}/`, { headers: { "CF-Connecting-IP": ip } });
    expect(clientAddress(req("2001:db8:1:2:aaaa::1"))).toBe(clientAddress(req("2001:db8:1:2:bbbb::7")));
    expect(clientAddress(req("2001:db8:1:3::1"))).not.toBe(clientAddress(req("2001:db8:1:2::1")));
    expect(clientAddress(req("203.0.113.7"))).toBe("203.0.113.7");
  });
});
