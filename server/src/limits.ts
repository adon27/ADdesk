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

/**
 * The address the request came from (set by Cloudflare's edge), as a limit
 * key: an IPv6 address by its /64, since one machine usually has a whole /64
 * to pick addresses from (review finding 6).
 */
export function clientAddress(request: Request): string {
  const ip = request.headers.get("CF-Connecting-IP");
  if (!ip) return "unknown";
  return ip.includes(":") ? ipv6Prefix64(ip) : ip;
}

/** "2001:db8:1:2:3:4:5:6" -> "2001:db8:1:2::/64" (also expands "::"). */
export function ipv6Prefix64(ip: string): string {
  const [head, tail] = ip.split("::", 2) as [string, string | undefined];
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail !== "" ? tail.split(":") : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t];
  const first4 = groups.slice(0, 4).map((g) => (parseInt(g || "0", 16) || 0).toString(16));
  return `${first4.join(":")}::/64`;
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
