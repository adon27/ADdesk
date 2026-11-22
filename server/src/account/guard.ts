// AccountGuard: one Durable Object per email address, counting failed
// sign-ins and recoveries. It is keyed by the email whether or not an
// account exists, so its answers say nothing about which emails have one.

import { DurableObject } from "cloudflare:workers";

/** Failures before the lockout; until then the wait doubles from 1 s. */
export const LOCK_AFTER = 5;
export const LOCKOUT_MS = 15 * 60 * 1000;

export interface State {
  failures: number;
  nextAllowedAt: number;
}

export interface GuardAnswer {
  allowed: boolean;
  retryAfterMs: number;
}

/** An attempt reserved by `attempt`; `release` undoes it. */
export interface Reservation {
  allowed: boolean;
  retryAfterMs: number;
  failures: number;
  locked: boolean;
  /** The state before this reservation, for `release`. */
  before: State;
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

  /**
   * Checks and counts in one step: if an attempt may start now, it is counted
   * as a failure straight away (a success clears it). A Durable Object runs
   * one call at a time, so parallel sign-ins cannot all slip past the check
   * before the first one is counted (review finding 3).
   */
  async attempt(nowMs: number): Promise<Reservation> {
    const before = await this.state();
    const wait = Math.max(0, before.nextAllowedAt - nowMs);
    if (wait > 0) return { allowed: false, retryAfterMs: wait, failures: before.failures, locked: before.failures >= LOCK_AFTER, before };
    const r = await this.fail(nowMs);
    return { allowed: true, retryAfterMs: r.retryAfterMs, failures: r.failures, locked: r.locked, before };
  }

  /**
   * Undoes a reservation that turned out not to be a guess (the password was
   * right and only the second factor is missing). Only if nothing else was
   * counted since, so it can never hide another failure.
   */
  async release(r: Reservation): Promise<void> {
    const now = await this.state();
    if (r.allowed && now.failures === r.before.failures + 1) await this.ctx.storage.put("s", r.before);
  }

  /** A success clears the count. */
  async succeed(): Promise<void> {
    await this.ctx.storage.delete("s");
  }
}
