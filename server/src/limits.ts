// Abuse limits per client address (phase 4), on Cloudflare's rate-limit
// bindings (see wrangler.jsonc). Counted per Cloudflare location and
// approximate; that is fine for stopping floods and password guessing.

export interface LimitEnv {
  RL_REGISTER?: RateLimit;
  RL_CONNECT?: RateLimit;
  RL_ACCOUNT_AUTH?: RateLimit;
  RL_ACCOUNT?: RateLimit;
}

/** How long a caller over a limit should wait (the windows are 60 s). */
export const RETRY_AFTER_SECONDS = 60;

/** The address the request came from (set by Cloudflare's edge). */
export function clientAddress(request: Request): string {
  return request.headers.get("CF-Connecting-IP") ?? "unknown";
}

/**
 * True if this request is over the limit. A missing binding (an old local
 * setup) never limits; a binding that fails is treated as allowing, so an
 * outage of the counter cannot take the service down with it.
 */
export async function overLimit(limiter: RateLimit | undefined, request: Request, scope: string): Promise<boolean> {
  if (!limiter) return false;
  try {
    const { success } = await limiter.limit({ key: `${scope}:${clientAddress(request)}` });
    return !success;
  } catch (e) {
    console.error(`rate limit ${scope} failed:`, e);
    return false;
  }
}
