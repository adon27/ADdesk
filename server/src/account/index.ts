// /v1/account/... : ADdesk accounts (phase 3).
//
// Every request but prelogin is signed by a device key (auth.ts). Sign-up,
// sign-in and recovery link the signing device to the account; the rest
// need a device already linked. The password never arrives here: devices
// send auth_key = Argon2id(password, salt), and we keep an HMAC of it under
// the server's pepper.

import { ProtocolError, b64encode as b64 } from "../protocol";
import { RETRY_AFTER_SECONDS, overLimit, type LimitEnv } from "../limits";
import { AuthError, verifySignedRequest } from "./auth";
import {
  RECOVERY_CODE_COUNT,
  base32,
  blob,
  hexOf,
  hmacSha256,
  newRecoveryCode,
  normalizeRecoveryCode,
  randomBytes,
  sameBytes,
  toBlob,
  verifyTotp,
} from "./crypto";
import type { GuardAnswer } from "./guard";
import { DEFAULT_KDF, kdfAcceptable, parse, type AccountErrorCode, type ActivityKind, type KdfParams } from "./protocol";

export interface AccountEnv extends LimitEnv {
  DB: D1Database;
  DEVICE: DurableObjectNamespace<import("../room").DeviceRoom>;
  ACCOUNT_GUARD: DurableObjectNamespace<import("./guard").AccountGuard>;
  /** HMAC key for stored verifiers and recovery codes. */
  ACCOUNT_PEPPER?: string;
  /** HMAC key for the made-up salts of unknown emails. */
  SALT_SECRET?: string;
}

const STATUS: Record<AccountErrorCode, number> = {
  bad_request: 400,
  unauthorized: 401,
  invalid_credentials: 401,
  second_factor_required: 401,
  invalid_second_factor: 401,
  locked: 429,
  email_taken: 409,
  not_found: 404,
  internal: 500,
};

class Refusal extends Error {
  constructor(
    readonly code: AccountErrorCode,
    message: string,
    readonly retryAfterMs?: number,
  ) {
    super(message);
  }
}

function refusal(e: Refusal): Response {
  const body: Record<string, unknown> = { code: e.code, message: e.message };
  if (e.retryAfterMs !== undefined) body.retry_after_ms = Math.ceil(e.retryAfterMs);
  const headers: Record<string, string> = {};
  if (e.retryAfterMs !== undefined) headers["Retry-After"] = String(Math.ceil(e.retryAfterMs / 1000));
  return Response.json(body, { status: STATUS[e.code], headers });
}

interface AccountRow {
  id: string;
  email: string;
  salt: number[] | ArrayBuffer;
  kdf: string;
  verifier: number[] | ArrayBuffer;
  totp_secret: number[] | ArrayBuffer | null;
  totp_pending: number[] | ArrayBuffer | null;
  totp_last_step: number | null;
}

/** Handles a request under /v1/account. */
export async function handleAccount(request: Request, env: AccountEnv, path: string): Promise<Response> {
  if (!env.ACCOUNT_PEPPER || !env.SALT_SECRET) {
    // Never run with a made-up or empty pepper.
    console.error("accounts: ACCOUNT_PEPPER or SALT_SECRET is not set");
    return refusal(new Refusal("internal", "accounts are not configured on this server"));
  }
  const now = Date.now();
  const a = new Accounts(env, env.ACCOUNT_PEPPER, env.SALT_SECRET, now);
  try {
    const route = `${request.method} ${path}`;
    // Per address: the endpoints where passwords are tried get a tight limit,
    // the rest a loose one. Answered like the per-account lockout, so clients
    // already know what to do.
    const passwordRoutes = ["POST /v1/account/prelogin", "POST /v1/account/signup", "POST /v1/account/login", "POST /v1/account/recover"];
    const auth = passwordRoutes.includes(route);
    if (await overLimit(auth ? env.RL_ACCOUNT_AUTH : env.RL_ACCOUNT, request, auth ? "account-auth" : "account")) {
      throw new Refusal("locked", "too many requests from this address; try again in a minute", RETRY_AFTER_SECONDS * 1000);
    }
    if (route === "POST /v1/account/prelogin") {
      return Response.json(await a.prelogin(parse.prelogin(await jsonBody(request))));
    }
    // Everything else is signed.
    let signed;
    try {
      signed = await verifySignedRequest(request, env.DB, now);
    } catch (e) {
      if (e instanceof AuthError) {
        console.log("accounts: unsigned or bad request:", e.message);
        throw new Refusal("unauthorized", "request signature not accepted");
      }
      throw e;
    }
    const json = () => parseJson(signed.body);
    switch (route) {
      case "POST /v1/account/signup":
        return Response.json(await a.signup(signed.deviceId, parse.signup(json())), { status: 201 });
      case "POST /v1/account/login":
        return Response.json(await a.login(signed.deviceId, parse.login(json())));
      case "POST /v1/account/recover":
        return Response.json(await a.recover(signed.deviceId, parse.recover(json())));
    }
    const account = await a.accountOfDevice(signed.deviceId);
    switch (route) {
      case "GET /v1/account":
        return Response.json(await a.status(account));
      case "GET /v1/account/devices":
        return Response.json(await a.devices(account, signed.deviceId));
      case "POST /v1/account/logout":
        return Response.json(await a.logout(account, signed.deviceId, parse.logout(json()).deviceId));
      case "POST /v1/account/2fa/setup":
        return Response.json(await a.totpSetup(account));
      case "POST /v1/account/2fa/confirm":
        return Response.json(await a.totpConfirm(account, signed.deviceId, parse.totpCode(json()).code));
      case "POST /v1/account/2fa/disable":
        return Response.json(await a.totpDisable(account, signed.deviceId, parse.totpCode(json()).code));
      case "GET /v1/account/activity":
        return Response.json(await a.activity(account));
    }
    return refusal(new Refusal("not_found", "no such endpoint"));
  } catch (e) {
    if (e instanceof Refusal) return refusal(e);
    if (e instanceof ProtocolError) return refusal(new Refusal("bad_request", e.message));
    console.error("accounts: fault:", e);
    return refusal(new Refusal("internal", "server fault"));
  }
}

async function jsonBody(request: Request): Promise<unknown> {
  const text = await request.text();
  if (text.length > 8192) throw new ProtocolError("body too large");
  return parseJson(text);
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new ProtocolError("not JSON");
  }
}

class Accounts {
  constructor(
    private env: AccountEnv,
    private pepper: string,
    private saltSecret: string,
    private now: number,
  ) {}

  private get db() {
    return this.env.DB;
  }

  private verifier(authKey: Uint8Array) {
    return hmacSha256(this.pepper, authKey);
  }

  private codeHash(code: string) {
    return hmacSha256(this.pepper, `recovery\n${normalizeRecoveryCode(code)}`);
  }

  private guard(email: string) {
    return this.env.ACCOUNT_GUARD.getByName(email);
  }

  private async log(accountId: string, kind: ActivityKind, deviceId: string | null, detail: string | null = null) {
    await this.db
      .prepare("INSERT INTO account_activity (account_id, at, kind, device_id, detail) VALUES (?, ?, ?, ?, ?)")
      .bind(accountId, this.now, kind, deviceId, detail)
      .run();
  }

  private async byEmail(email: string): Promise<AccountRow | null> {
    return this.db.prepare("SELECT * FROM accounts WHERE email = ?").bind(email).first<AccountRow>();
  }

  private async byId(id: string): Promise<AccountRow> {
    const row = await this.db.prepare("SELECT * FROM accounts WHERE id = ?").bind(id).first<AccountRow>();
    if (!row) throw new Refusal("unauthorized", "no such account");
    return row;
  }

  /** The account this device is linked to; refuses otherwise. */
  async accountOfDevice(deviceId: string): Promise<AccountRow> {
    const link = await this.db
      .prepare("SELECT account_id FROM account_devices WHERE device_id = ?")
      .bind(deviceId)
      .first<{ account_id: string }>();
    if (!link) throw new Refusal("unauthorized", "this device is not signed in to an account");
    await this.db.prepare("UPDATE account_devices SET last_seen_at = ? WHERE device_id = ?").bind(this.now, deviceId).run();
    return this.byId(link.account_id);
  }

  private async checkGuard(email: string): Promise<void> {
    const g: GuardAnswer = await this.guard(email).check(this.now);
    if (!g.allowed) throw new Refusal("locked", "too many attempts; try again later", g.retryAfterMs);
  }

  /** Counts a failure, logs it, and returns the refusal to send. */
  private async failed(email: string, account: AccountRow | null, deviceId: string, code: AccountErrorCode, reason: string) {
    const r = await this.guard(email).fail(this.now);
    if (account) {
      await this.log(account.id, "sign_in_failed", deviceId, reason);
      if (r.locked) await this.log(account.id, "locked", deviceId, `${r.failures} failures`);
    }
    if (r.locked) return new Refusal("locked", "too many attempts; try again later", r.retryAfterMs);
    return new Refusal(code, code === "invalid_credentials" ? "email or password is wrong" : "the code is wrong or already used");
  }

  private async link(accountId: string, deviceId: string, name: string): Promise<void> {
    const other = await this.db
      .prepare("SELECT account_id FROM account_devices WHERE device_id = ?")
      .bind(deviceId)
      .first<{ account_id: string }>();
    if (other && other.account_id !== accountId) {
      throw new Refusal("bad_request", "this device is signed in to another account; sign out of it first");
    }
    await this.db
      .prepare(
        "INSERT INTO account_devices (device_id, account_id, name, linked_at, last_seen_at) VALUES (?, ?, ?, ?, ?) " +
          "ON CONFLICT (device_id) DO UPDATE SET name = excluded.name, last_seen_at = excluded.last_seen_at",
      )
      .bind(deviceId, accountId, name, this.now, this.now)
      .run();
  }

  private async recoveryCodesLeft(accountId: string): Promise<number> {
    const row = await this.db
      .prepare("SELECT count(*) AS n FROM recovery_codes WHERE account_id = ? AND used_at IS NULL")
      .bind(accountId)
      .first<{ n: number }>();
    return row?.n ?? 0;
  }

  /** Uses up a recovery code; false if it is not a current one. */
  private async useRecoveryCode(accountId: string, code: string): Promise<boolean> {
    const r = await this.db
      .prepare("UPDATE recovery_codes SET used_at = ? WHERE account_id = ? AND code_hash = ? AND used_at IS NULL")
      .bind(this.now, accountId, toBlob(await this.codeHash(code)))
      .run();
    return r.meta.changes === 1;
  }

  // ---- endpoints ----

  async prelogin({ email }: { email: string }) {
    const row = await this.byEmail(email);
    if (row) return { salt: b64(blob(row.salt)!), kdf: JSON.parse(row.kdf) as KdfParams };
    // The same made-up salt every time for an unknown email, so the answer
    // does not show whether the account exists.
    const fake = (await hmacSha256(this.saltSecret, `salt\n${email}`)).slice(0, 16);
    return { salt: b64(fake), kdf: DEFAULT_KDF };
  }

  async signup(deviceId: string, req: ReturnType<typeof parse.signup>) {
    if (!kdfAcceptable(req.kdf)) throw new Refusal("bad_request", "password stretching settings are too weak or too heavy");
    const linked = await this.db.prepare("SELECT 1 FROM account_devices WHERE device_id = ?").bind(deviceId).first();
    if (linked) throw new Refusal("bad_request", "this device is signed in to another account; sign out of it first");
    const id = `acc_${hexOf(randomBytes(8))}`;
    const inserted = await this.db
      .prepare(
        "INSERT INTO accounts (id, email, salt, kdf, verifier, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (email) DO NOTHING",
      )
      .bind(id, req.email, toBlob(req.salt), JSON.stringify(req.kdf), toBlob(await this.verifier(req.authKey)), this.now)
      .run();
    if (inserted.meta.changes !== 1) throw new Refusal("email_taken", "an account with this email already exists");
    await this.link(id, deviceId, req.deviceName);
    const codes = Array.from({ length: RECOVERY_CODE_COUNT }, newRecoveryCode);
    for (const c of codes) {
      await this.db
        .prepare("INSERT INTO recovery_codes (account_id, code_hash) VALUES (?, ?)")
        .bind(id, toBlob(await this.codeHash(c)))
        .run();
    }
    await this.log(id, "signed_up", deviceId);
    return { account_id: id, recovery_codes: codes };
  }

  async login(deviceId: string, req: ReturnType<typeof parse.login>) {
    await this.checkGuard(req.email);
    const row = await this.byEmail(req.email);
    // Compare even for an unknown email, so both take the same time.
    const want = row ? blob(row.verifier)! : randomBytes(32);
    const ok = sameBytes(await this.verifier(req.authKey), want) && row !== null;
    if (!ok || !row) throw await this.failed(req.email, row, deviceId, "invalid_credentials", "wrong password");

    const totp = blob(row.totp_secret);
    if (totp) {
      const f = req.secondFactor;
      if (!f) throw new Refusal("second_factor_required", "enter the code from your authenticator app");
      if (f.kind === "totp") {
        const step = await verifyTotp(totp, f.code, this.now, row.totp_last_step);
        if (step === null) throw await this.failed(req.email, row, deviceId, "invalid_second_factor", "wrong two-factor code");
        await this.db.prepare("UPDATE accounts SET totp_last_step = ? WHERE id = ?").bind(step, row.id).run();
      } else if (await this.useRecoveryCode(row.id, f.code)) {
        await this.log(row.id, "recovery_code_used", deviceId, "in place of a two-factor code");
      } else {
        throw await this.failed(req.email, row, deviceId, "invalid_second_factor", "wrong recovery code");
      }
    }
    await this.guard(req.email).succeed();
    await this.link(row.id, deviceId, req.deviceName);
    await this.log(row.id, "signed_in", deviceId);
    return { account_id: row.id, recovery_codes_left: await this.recoveryCodesLeft(row.id) };
  }

  async recover(deviceId: string, req: ReturnType<typeof parse.recover>) {
    if (!kdfAcceptable(req.kdf)) throw new Refusal("bad_request", "password stretching settings are too weak or too heavy");
    await this.checkGuard(req.email);
    const row = await this.byEmail(req.email);
    if (!row || !(await this.useRecoveryCode(row.id, req.recoveryCode))) {
      throw await this.failed(req.email, row, deviceId, "invalid_credentials", "wrong recovery code");
    }
    await this.db
      .prepare("UPDATE accounts SET salt = ?, kdf = ?, verifier = ? WHERE id = ?")
      .bind(toBlob(req.salt), JSON.stringify(req.kdf), toBlob(await this.verifier(req.authKey)), row.id)
      .run();
    // Whoever knew the old password is signed out everywhere.
    await this.db.prepare("DELETE FROM account_devices WHERE account_id = ? AND device_id != ?").bind(row.id, deviceId).run();
    await this.guard(req.email).succeed();
    await this.link(row.id, deviceId, req.deviceName);
    await this.log(row.id, "recovery_code_used", deviceId, "to set a new password");
    await this.log(row.id, "recovered", deviceId, "new password; other devices signed out");
    return { account_id: row.id, recovery_codes_left: await this.recoveryCodesLeft(row.id) };
  }

  async status(row: AccountRow) {
    const devices = await this.db
      .prepare("SELECT count(*) AS n FROM account_devices WHERE account_id = ?")
      .bind(row.id)
      .first<{ n: number }>();
    return {
      account_id: row.id,
      email: row.email,
      two_factor: row.totp_secret !== null,
      devices: devices?.n ?? 0,
      recovery_codes_left: await this.recoveryCodesLeft(row.id),
    };
  }

  async devices(row: AccountRow, me: string) {
    const rows = await this.db
      .prepare("SELECT device_id, name, linked_at, last_seen_at FROM account_devices WHERE account_id = ? ORDER BY linked_at")
      .bind(row.id)
      .all<{ device_id: string; name: string; linked_at: number; last_seen_at: number | null }>();
    const devices = [];
    for (const d of rows.results) {
      let online = false;
      try {
        online = await this.env.DEVICE.getByName(d.device_id).hostOnline();
      } catch (e) {
        console.error("accounts: online check failed:", e);
      }
      devices.push({
        device_id: d.device_id,
        name: d.name,
        linked_at: d.linked_at,
        ...(d.last_seen_at !== null && { last_seen_at: d.last_seen_at }),
        online,
        this_device: d.device_id === me,
      });
    }
    return { devices };
  }

  async logout(row: AccountRow, me: string, target: string | null) {
    const id = target ?? me;
    const r = await this.db
      .prepare("DELETE FROM account_devices WHERE device_id = ? AND account_id = ?")
      .bind(id, row.id)
      .run();
    if (r.meta.changes !== 1) throw new Refusal("not_found", "that device is not in this account");
    await this.log(row.id, id === me ? "signed_out" : "device_removed", me, id === me ? null : `removed ${id}`);
    return {};
  }

  async totpSetup(row: AccountRow) {
    if (row.totp_secret !== null) throw new Refusal("bad_request", "two-factor is already on; turn it off first");
    const secret = randomBytes(20);
    await this.db.prepare("UPDATE accounts SET totp_pending = ? WHERE id = ?").bind(toBlob(secret), row.id).run();
    const s = base32(secret);
    const label = encodeURIComponent(`ADdesk:${row.email}`).replace("%3A", ":");
    return { secret: s, otpauth_uri: `otpauth://totp/${label}?secret=${s}&issuer=ADdesk` };
  }

  async totpConfirm(row: AccountRow, me: string, code: string) {
    const pending = blob(row.totp_pending);
    if (!pending) throw new Refusal("bad_request", "start two-factor set-up first");
    const step = await verifyTotp(pending, code, this.now, null);
    if (step === null) throw new Refusal("invalid_second_factor", "the code is wrong; check the authenticator app's clock");
    await this.db
      .prepare("UPDATE accounts SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ? WHERE id = ?")
      .bind(step, row.id)
      .run();
    await this.log(row.id, "two_factor_on", me);
    return {};
  }

  async totpDisable(row: AccountRow, me: string, code: string) {
    const secret = blob(row.totp_secret);
    if (!secret) throw new Refusal("bad_request", "two-factor is not on");
    const step = await verifyTotp(secret, code, this.now, row.totp_last_step);
    if (step === null) throw new Refusal("invalid_second_factor", "the code is wrong or already used");
    await this.db
      .prepare("UPDATE accounts SET totp_secret = NULL, totp_pending = NULL, totp_last_step = NULL WHERE id = ?")
      .bind(row.id)
      .run();
    await this.log(row.id, "two_factor_off", me);
    return {};
  }

  async activity(row: AccountRow) {
    const rows = await this.db
      .prepare("SELECT at, kind, device_id, detail FROM account_activity WHERE account_id = ? ORDER BY at DESC, id DESC LIMIT 50")
      .bind(row.id)
      .all<{ at: number; kind: string; device_id: string | null; detail: string | null }>();
    return {
      entries: rows.results.map((r) => ({
        at: r.at,
        kind: r.kind,
        ...(r.device_id !== null && { device_id: r.device_id }),
        ...(r.detail !== null && { detail: r.detail }),
      })),
    };
  }
}

