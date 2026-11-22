// Accounts (phase 3, task 2): the shared fixtures, the signed-request check,
// and every endpoint, including the ways people try to get in.

import { runInDurableObject } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import invalid from "../../protocol/account/invalid.json";
import messages from "../../protocol/account/messages.json";
import signedFixture from "../../protocol/account/signed_request.json";
import { base32, totpCode, totpStep } from "../src/account/crypto";
import { parse, requestMessage } from "../src/account/protocol";
import { ProtocolError, b64decode, b64encode, verifySignature } from "../src/protocol";
import { BASE, newDevice, type Device } from "./helpers";

type Fixture = { as: string; json: any };
const entries = (f: Record<string, unknown>) => Object.entries(f).filter(([k]) => !k.startsWith("_")) as [string, Fixture][];
const hex = (s: string) => Uint8Array.from(s.match(/../g)!, (h) => parseInt(h, 16));

// ---- a signing client ----

let clock = 0;
const now = () => Date.now() + clock;

async function call(device: Device | null, method: string, path: string, body?: unknown, opts: { time?: number; nonce?: Uint8Array; tamper?: boolean } = {}) {
  const text = body === undefined ? "" : JSON.stringify(body);
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (device) {
    const time = opts.time ?? now();
    const nonce = b64encode(opts.nonce ?? crypto.getRandomValues(new Uint8Array(16)));
    const msg = await requestMessage(method, path, device.id, time, nonce, new TextEncoder().encode(opts.tamper ? text + " " : text));
    headers["X-ADdesk-Device"] = device.id;
    headers["X-ADdesk-Time"] = String(time);
    headers["X-ADdesk-Nonce"] = nonce;
    headers["X-ADdesk-Signature"] = b64encode(await device.sign(msg));
  }
  const res = await exports.default.fetch(`${BASE}${path}`, { method, headers, body: method === "GET" ? undefined : text });
  const json = (await res.json()) as any;
  return { status: res.status, json };
}

const KDF = { algorithm: "argon2id", memory_kib: 65536, iterations: 3, parallelism: 1 };
const key = (n: number) => b64encode(new Uint8Array(32).fill(n));
const salt = () => b64encode(crypto.getRandomValues(new Uint8Array(16)));
let emails = 0;
const freshEmail = () => `user${++emails}.${Date.now()}@example.com`;

async function signup(device: Device, email = freshEmail(), authKey = key(1)) {
  const r = await call(device, "POST", "/v1/account/signup", { email, salt: salt(), kdf: KDF, auth_key: authKey, device_name: "PC-ONE" });
  expect(r.status, JSON.stringify(r.json)).toBe(201);
  return { email, codes: r.json.recovery_codes as string[], accountId: r.json.account_id as string };
}

const login = (device: Device, email: string, authKey = key(1), second_factor?: unknown) =>
  call(device, "POST", "/v1/account/login", { email, auth_key: authKey, device_name: "PC-TWO", ...(second_factor ? { second_factor } : {}) });

async function totpFor(secretB32: string, offsetSteps = 0) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const c of secretB32) {
    value = (value << 5) | alphabet.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return totpCode(Uint8Array.from(out), totpStep(Date.now()) + offsetSteps);
}

// ---- tests ----

describe("account fixtures", () => {
  it("parses every request the fixtures hold, and refuses every invalid one", () => {
    const parsers: Record<string, (j: unknown) => unknown> = {
      prelogin_request: parse.prelogin,
      signup_request: parse.signup,
      login_request: parse.login,
      recover_request: parse.recover,
      logout_request: parse.logout,
      totp_code: parse.totpCode,
    };
    let ok = 0;
    for (const [name, f] of entries(messages)) {
      const p = parsers[f.as];
      if (p) {
        expect(() => p(f.json), name).not.toThrow();
        ok++;
      }
    }
    expect(ok).toBe(9);
    let bad = 0;
    for (const [name, f] of entries(invalid)) {
      expect(() => parsers[f.as]!(f.json), name).toThrow(ProtocolError);
      bad++;
    }
    expect(bad).toBe(12);
  });

  it("builds the same signed-request bytes as Rust and verifies Node's signature", async () => {
    const f = signedFixture;
    const msg = await requestMessage(f.method, f.path, f.device_id, f.time_ms, f.headers["X-ADdesk-Nonce"], new TextEncoder().encode(f.body));
    expect([...msg]).toEqual([...hex(f.message_hex)]);
    const seed = hex(f.seed_hex);
    const pkcs8 = new Uint8Array([...hex("302e020100300506032b657004220420"), ...seed]);
    const priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    const jwk = (await crypto.subtle.exportKey("jwk", priv)) as JsonWebKey;
    const pub = b64decode(jwk.x!)!;
    expect(await verifySignature(pub, msg, b64decode(f.headers["X-ADdesk-Signature"])!)).toBe(true);
  });

  it("TOTP matches the RFC 6238 test vectors (SHA-1)", async () => {
    const secret = new TextEncoder().encode("12345678901234567890");
    expect(await totpCode(secret, Math.floor(59 / 30), 8)).toBe("94287082");
    expect(await totpCode(secret, Math.floor(1111111109 / 30), 8)).toBe("07081804");
    expect(await totpCode(secret, Math.floor(1234567890 / 30), 8)).toBe("89005924");
    expect(await totpCode(secret, Math.floor(2000000000 / 30), 8)).toBe("69279037");
    expect(base32(new TextEncoder().encode("foobar"))).toBe("MZXW6YTBOI");
  });
});

describe("signed requests", () => {
  it("refuses unsigned, tampered, stale, future and replayed requests", async () => {
    const d = await newDevice();
    await signup(d);
    expect((await call(d, "GET", "/v1/account")).status).toBe(200);
    expect((await call(null, "GET", "/v1/account")).status).toBe(401);
    expect((await call(d, "POST", "/v1/account/logout", {}, { tamper: true })).status).toBe(401);
    expect((await call(d, "GET", "/v1/account", undefined, { time: Date.now() - 180_000 })).status).toBe(401);
    expect((await call(d, "GET", "/v1/account", undefined, { time: Date.now() + 180_000 })).status).toBe(401);
    const nonce = crypto.getRandomValues(new Uint8Array(16));
    expect((await call(d, "GET", "/v1/account", undefined, { nonce })).status).toBe(200);
    const replay = await call(d, "GET", "/v1/account", undefined, { nonce });
    expect(replay.status).toBe(401);
    expect(replay.json.code).toBe("unauthorized");
  });

  it("refuses a device that is not linked to an account", async () => {
    const r = await call(await newDevice(), "GET", "/v1/account");
    expect(r.status).toBe(401);
  });
});

describe("sign-up and sign-in", () => {
  it("signs up, signs in on a second device, and lists both", async () => {
    const a = await newDevice();
    const b = await newDevice();
    const { email, codes, accountId } = await signup(a);
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    for (const c of codes) expect(c).toMatch(/^[2-9a-hjkmnp-z]{4}-[2-9a-hjkmnp-z]{4}-[2-9a-hjkmnp-z]{4}$/);

    const r = await login(b, email.toUpperCase());
    expect(r.status, JSON.stringify(r.json)).toBe(200);
    expect(r.json).toEqual({ account_id: accountId, recovery_codes_left: 10 });

    const devices = await call(a, "GET", "/v1/account/devices");
    expect(devices.status).toBe(200);
    const list = devices.json.devices as any[];
    expect(list.map((d) => d.device_id).sort()).toEqual([a.id, b.id].sort());
    expect(list.find((d) => d.device_id === a.id).this_device).toBe(true);
    expect(list.find((d) => d.device_id === b.id).name).toBe("PC-TWO");
    expect(list.every((d) => d.online === false)).toBe(true);

    const status = await call(b, "GET", "/v1/account");
    expect(status.json).toEqual({ account_id: accountId, email, two_factor: false, devices: 2, recovery_codes_left: 10 });
  });

  it("refuses a taken email, weak stretching and a device already in another account", async () => {
    const a = await newDevice();
    const { email } = await signup(a);
    const b = await newDevice();
    const taken = await call(b, "POST", "/v1/account/signup", { email, salt: salt(), kdf: KDF, auth_key: key(2), device_name: "X" });
    expect(taken.json.code).toBe("email_taken");
    const weak = await call(b, "POST", "/v1/account/signup", {
      email: freshEmail(),
      salt: salt(),
      kdf: { ...KDF, memory_kib: 1024 },
      auth_key: key(2),
      device_name: "X",
    });
    expect(weak.json.code).toBe("bad_request");
    const again = await call(a, "POST", "/v1/account/signup", { email: freshEmail(), salt: salt(), kdf: KDF, auth_key: key(2), device_name: "X" });
    expect(again.json.code).toBe("bad_request");
  });

  it("answers an unknown email exactly like a wrong password, and prelogin gives a stable made-up salt", async () => {
    const a = await newDevice();
    const { email } = await signup(a);
    const wrong = await login(await newDevice(), email, key(9));
    const unknown = await login(await newDevice(), freshEmail(), key(9));
    expect(wrong.status).toBe(unknown.status);
    expect(wrong.json).toEqual(unknown.json);
    expect(wrong.json.code).toBe("invalid_credentials");

    const nobody = freshEmail();
    const p1 = await call(null, "POST", "/v1/account/prelogin", { email: nobody });
    const p2 = await call(null, "POST", "/v1/account/prelogin", { email: nobody });
    const real = await call(null, "POST", "/v1/account/prelogin", { email });
    expect(p1.json).toEqual(p2.json);
    expect(Object.keys(p1.json).sort()).toEqual(Object.keys(real.json).sort());
    expect(b64decode(p1.json.salt)!.length).toBe(16);
  });

  it("backs off after failures and locks the account after five", async () => {
    const { email } = await signup(await newDevice());
    const d = await newDevice();
    const r1 = await login(d, email, key(9));
    expect(r1.json.code).toBe("invalid_credentials");
    // Straight away again: still in the back-off.
    const r2 = await login(d, email, key(1));
    expect(r2.status).toBe(429);
    expect(r2.json.code).toBe("locked");
    expect(r2.json.retry_after_ms).toBeGreaterThan(0);
    // Drive the guard to the lockout without waiting (each failure is counted
    // through the same object the Worker uses).
    const guard = env.ACCOUNT_GUARD.getByName(email);
    for (let i = 0; i < 4; i++) await guard.fail(Date.now());
    const locked = await login(d, email, key(1));
    expect(locked.json.code).toBe("locked");
    expect(locked.json.retry_after_ms).toBeGreaterThan(14 * 60 * 1000);
    // After the lockout ends the right password works again and clears it.
    await runInDurableObject(guard, async (_o, state) => {
      await state.storage.put("s", { failures: 5, nextAllowedAt: Date.now() - 1 });
    });
    expect((await login(d, email, key(1))).status).toBe(200);
    expect(await guard.check(Date.now())).toEqual({ allowed: true, retryAfterMs: 0 });
  });
});

describe("two-factor codes", () => {
  it("is set up with a confirming code, then required at sign-in, and each code works once", async () => {
    const a = await newDevice();
    const { email } = await signup(a);
    const setup = await call(a, "POST", "/v1/account/2fa/setup", {});
    expect(setup.status).toBe(200);
    expect(setup.json.otpauth_uri).toContain(`secret=${setup.json.secret}`);
    expect(setup.json.otpauth_uri).toContain("issuer=ADdesk");
    // Not active until confirmed.
    expect((await login(await newDevice(), email)).status).toBe(200);
    expect((await call(a, "POST", "/v1/account/2fa/confirm", { code: "000000" })).json.code).toBe("invalid_second_factor");
    expect((await call(a, "POST", "/v1/account/2fa/confirm", { code: await totpFor(setup.json.secret) })).status).toBe(200);

    const b = await newDevice();
    const missing = await login(b, email);
    expect(missing.json.code).toBe("second_factor_required");
    // The code used to confirm (same step) is not accepted again; the next one is.
    const reused = await login(b, email, key(1), { kind: "totp", code: await totpFor(setup.json.secret) });
    expect(reused.json.code).toBe("invalid_second_factor");
    await env.ACCOUNT_GUARD.getByName(email).succeed();
    const next = await login(b, email, key(1), { kind: "totp", code: await totpFor(setup.json.secret, 1) });
    expect(next.status, JSON.stringify(next.json)).toBe(200);
    expect((await call(b, "GET", "/v1/account")).json.two_factor).toBe(true);
  });

  it("accepts a recovery code once in place of a two-factor code", async () => {
    const a = await newDevice();
    const { email, codes } = await signup(a);
    const setup = await call(a, "POST", "/v1/account/2fa/setup", {});
    await call(a, "POST", "/v1/account/2fa/confirm", { code: await totpFor(setup.json.secret) });
    const typed = codes[0]!.toUpperCase().replace(/-/g, " ");
    const r = await login(await newDevice(), email, key(1), { kind: "recovery_code", code: typed });
    expect(r.status, JSON.stringify(r.json)).toBe(200);
    expect(r.json.recovery_codes_left).toBe(9);
    const again = await login(await newDevice(), email, key(1), { kind: "recovery_code", code: codes[0] });
    expect(again.json.code).toBe("invalid_second_factor");
  });
});

describe("recovery and devices", () => {
  it("recovers a forgotten password with a code and signs every other device out", async () => {
    const a = await newDevice();
    const { email, codes } = await signup(a);
    const b = await newDevice();
    expect((await login(b, email)).status).toBe(200);

    const c = await newDevice();
    const bad = await call(c, "POST", "/v1/account/recover", {
      email,
      recovery_code: "aaaa-bbbb-cccc",
      new_salt: salt(),
      new_kdf: KDF,
      new_auth_key: key(7),
      device_name: "NEW-PC",
    });
    expect(bad.json.code).toBe("invalid_credentials");
    await env.ACCOUNT_GUARD.getByName(email).succeed();
    const r = await call(c, "POST", "/v1/account/recover", {
      email,
      recovery_code: codes[3],
      new_salt: salt(),
      new_kdf: KDF,
      new_auth_key: key(7),
      device_name: "NEW-PC",
    });
    expect(r.status, JSON.stringify(r.json)).toBe(200);
    expect(r.json.recovery_codes_left).toBe(9);
    // The old devices are out, the old password is dead, the new one works.
    expect((await call(a, "GET", "/v1/account")).status).toBe(401);
    expect((await call(b, "GET", "/v1/account")).status).toBe(401);
    expect((await login(await newDevice(), email, key(1))).json.code).toBe("invalid_credentials");
    await env.ACCOUNT_GUARD.getByName(email).succeed();
    expect((await login(await newDevice(), email, key(7))).status).toBe(200);
  });

  it("signs a device out from itself or from another device of the account, and nothing else", async () => {
    const a = await newDevice();
    const { email } = await signup(a);
    const b = await newDevice();
    await login(b, email);
    const stranger = await newDevice();
    await signup(stranger);
    // Not someone else's device.
    expect((await call(stranger, "POST", "/v1/account/logout", { device_id: b.id })).json.code).toBe("not_found");
    expect((await call(a, "POST", "/v1/account/logout", { device_id: b.id })).status).toBe(200);
    expect((await call(b, "GET", "/v1/account")).status).toBe(401);
    expect((await call(a, "POST", "/v1/account/logout", {})).status).toBe(200);
    expect((await call(a, "GET", "/v1/account")).status).toBe(401);
  });

  it("shows a device online while its host is connected", async () => {
    const { connect, expectType } = await import("./helpers");
    const a = await newDevice();
    await signup(a);
    const host = await connect(a, "host");
    expectType(await host.nextJson(), "welcome");
    const list = (await call(a, "GET", "/v1/account/devices")).json.devices as any[];
    expect(list[0].online).toBe(true);
    expect(list[0].last_seen_at).toBeGreaterThan(0);
  });

  it("keeps an activity log, newest first", async () => {
    const a = await newDevice();
    const { email } = await signup(a);
    await login(await newDevice(), email, key(9));
    await env.ACCOUNT_GUARD.getByName(email).succeed();
    await login(await newDevice(), email);
    const log = (await call(a, "GET", "/v1/account/activity")).json.entries as any[];
    expect(log.map((e) => e.kind)).toEqual(["signed_in", "sign_in_failed", "signed_up"]);
    expect(log[1].detail).toBe("wrong password");
  });
});

describe("configuration", () => {
  it("refuses to run accounts without the server secrets", async () => {
    const { handleAccount } = await import("../src/account");
    const r = await handleAccount(
      new Request(`${BASE}/v1/account/prelogin`, { method: "POST", body: JSON.stringify({ email: "a@b.co" }) }),
      { ...env, ACCOUNT_PEPPER: undefined } as any,
      "/v1/account/prelogin",
    );
    expect(r.status).toBe(500);
  });
});

void clock;
void now;

describe("review fixes (phase 4)", () => {
  it("lets only one of many parallel wrong sign-ins through to the check (finding 3)", async () => {
    const { email } = await signup(await newDevice());
    const devices = await Promise.all(Array.from({ length: 10 }, () => newDevice()));
    const results = await Promise.all(devices.map((d) => login(d, email, key(9))));
    const codes = results.map((r) => r.json.code);
    expect(codes.filter((c) => c === "invalid_credentials")).toHaveLength(1);
    expect(codes.filter((c) => c === "locked")).toHaveLength(9);
  });

  it("refuses settings other than the default, even stronger ones (finding 7)", async () => {
    const d = await newDevice();
    const r = await call(d, "POST", "/v1/account/signup", {
      email: freshEmail(),
      salt: salt(),
      kdf: { ...KDF, memory_kib: 131072 },
      auth_key: key(1),
      device_name: "X",
    });
    expect(r.json.code).toBe("bad_request");
  });

  it("stores two-factor secrets sealed, not as the raw secret (finding 9)", async () => {
    const a = await newDevice();
    const { accountId } = await signup(a);
    const setup = await call(a, "POST", "/v1/account/2fa/setup", {});
    const row = await env.DB.prepare("SELECT totp_pending FROM accounts WHERE id = ?").bind(accountId).first<{ totp_pending: number[] }>();
    const stored = Uint8Array.from(row!.totp_pending);
    expect(stored.length).toBe(12 + 20 + 16); // nonce, secret, tag
    const raw = new TextEncoder().encode(setup.json.secret);
    expect(stored).not.toEqual(raw);
    // And it still works.
    expect((await call(a, "POST", "/v1/account/2fa/confirm", { code: await totpFor(setup.json.secret) })).status).toBe(200);
  });
});
