// Secrets are not in wrangler.jsonc, so `wrangler types` does not know them.
interface Env {
  TURN_KEY_ID?: string;
  TURN_KEY_API_TOKEN?: string;
  ACCOUNT_PEPPER?: string;
  SALT_SECRET?: string;
}
