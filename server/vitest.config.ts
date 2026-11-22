import path from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest(async () => {
      const migrations = await readD1Migrations(path.join(import.meta.dirname, "migrations"));
      return {
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: {
          // Test-only bindings: the migrations (applied by
          // test/apply-migrations.ts) and fixed account secrets.
          bindings: {
            TEST_MIGRATIONS: migrations,
            ACCOUNT_PEPPER: "test-pepper-not-secret",
            SALT_SECRET: "test-salt-secret-not-secret",
          },
          // The suites make many requests from one test address; the real
          // limits (wrangler.jsonc) would refuse them. limits.spec.ts tests
          // the refusals with limiters that always say "over".
          ratelimits: Object.fromEntries(
            ["RL_REGISTER", "RL_CONNECT", "RL_ACCOUNT_AUTH", "RL_ACCOUNT"].map((n, i) => [
              n,
              { namespace_id: String(4001 + i), simple: { limit: 100000, period: 60 as const } },
            ]),
          ),
        },
      };
    }),
  ],
  // The shared protocol fixtures live outside this folder.
  server: { fs: { allow: [path.join(import.meta.dirname, "..", "protocol")] } },
  test: {
    setupFiles: ["./test/apply-migrations.ts"],
  },
});
