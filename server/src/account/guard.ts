// AccountGuard: one Durable Object per email address, counting failed
// sign-ins and recoveries. It is keyed by the email whether or not an
// account exists, so its answers say nothing about which emails have one.

import { DurableObject } from "cloudflare:workers";

/** Failures before the lockout; until then the wait doubles from 1 s. */
export const LOCK_AFTER = 5;
export const LOCKOUT_MS = 15 * 60 * 1000;

interface State {
  failures: number;
  nextAllowedAt: number;
}

export interface GuardAnswer {
  allowed: boolean;
  retryAfterMs: number;
}

export class AccountGuard extends DurableObject<Env> {
  private async state(): Promise<State> {
    return (await this.ctx.storage.get<State>("s")) ?? { failures: 0, nextAllowedAt: 0 };
  }

  /** May an attempt start now? */
  async check(nowMs: number): Promise<GuardAnswer> {
    const s = await this.state();
    const wait = Math.max(0, s.nextAllowedAt - nowMs);
    return { allowed: wait === 0, retryAfterMs: wait };
  }

  /** Records a failure; returns the count and the wait before the next try. */
  async fail(nowMs: number): Promise<{ failures: number; retryAfterMs: number; locked: boolean }> {
    const s = await this.state();
    s.failures += 1;
    const locked = s.failures >= LOCK_AFTER;
    const wait = locked ? LOCKOUT_MS : 1000 * 2 ** (s.failures - 1);
    s.nextAllowedAt = nowMs + wait;
    await this.ctx.storage.put("s", s);
    return { failures: s.failures, retryAfterMs: wait, locked };
  }

  /** A success clears the count. */
  async succeed(): Promise<void> {
    await this.ctx.storage.delete("s");
  }
}
