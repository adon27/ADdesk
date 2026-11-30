# ADdesk server (signaling Worker)

A Cloudflare Worker that gives each device a 9-digit ID and introduces a viewer to a host so they can set up a direct WebRTC connection (phase 2). It never sees the screen, the input or the connection password: video and input go peer to peer, and the password check (SPAKE2) runs end to end through it.

- `POST /v1/devices`: register an Ed25519 public key and get its ID (201 when new, 200 with the same ID when the key is already registered).
- `GET /v1/devices/{id}/ws`: WebSocket to that ID's Durable Object (`DeviceRoom`). A host connects to its own ID and stays connected; a viewer connects to the ID it wants. Each side answers a challenge by signing it with its device key. The room pairs one viewer with the host, gives both the STUN/TURN servers for the session in `peer_joined`, and relays messages between them.
- `GET /`: health check (`addesk-signal`).

The protocol is documented in `crates/addesk-proto/src/signal.rs`. The JSON is pinned by the fixtures in `protocol/signal/`, and both the Rust tests and these tests check against them.

## Layout

| Path | What |
|------|------|
| `src/index.ts` | Routes; registration. |
| `src/room.ts` | `DeviceRoom` Durable Object: authentication, pairing, relay, hello timeout (alarm). Hibernating WebSockets; all per-connection state is in the socket attachment. |
| `src/protocol.ts` | Strict parsing of what clients send, building what the server sends, the signed auth message, Ed25519 verification. |
| `src/registry.ts` | D1 device table: unbiased random IDs, register-or-return-existing. |
| `src/turn.ts` | STUN, plus short-lived Cloudflare Realtime TURN credentials when a TURN key is set. |
| `migrations/` | D1 schema. |
| `test/` | Vitest on the real `workerd` runtime (`@cloudflare/vitest-plugin`). |
| `scripts/smoke.mjs` | End-to-end check of a running Worker with real WebSockets. |

## Commands

Needs Node 22 or later. Run in this folder.

```
npm install
npm test                     # the tests, on workerd
npm run types                # regenerate worker-configuration.d.ts (needed by typecheck)
npm run typecheck
npm run migrate:local        # create the local D1 table (once)
npm run dev                  # wrangler dev on http://127.0.0.1:8787
node scripts/smoke.mjs       # against the local dev server
node scripts/smoke.mjs https://<worker-url>
```

`npm install` reports that the install scripts of `esbuild` and `workerd` were not run. Neither is needed: their binaries come from the platform packages (`@esbuild/win32-x64`, `@cloudflare/workerd-windows-64`).

## Deploying your own

ADdesk has no server address built in, so run your own Worker on your Cloudflare account (the free plan is enough to start):

1. Sign in: `npx wrangler login`.
2. Make the database: `npx wrangler d1 create addesk`, and put the `database_id` it prints into `wrangler.jsonc` in place of the one there.
3. Create its tables: `npx wrangler d1 migrations apply addesk --remote`.
4. Set the secrets (below).
5. Deploy: `npx wrangler deploy`. It prints the Worker's address.
6. Point ADdesk at it: run it with `ADDESK_SERVER=<that address>`, or build it with `ADDESK_DEFAULT_SERVER=<that address>` to make it the default.

## Secrets

Set with `wrangler secret put`, never in `wrangler.jsonc`:

- **Account secrets** (required for accounts): `ACCOUNT_PEPPER` and `SALT_SECRET`, random values set once with `scripts/set-account-secrets.cmd` on Windows, or the same two `wrangler secret put` commands elsewhere.
  - **Never change them** afterwards: every account password would stop working.
- **TURN key** (optional): `TURN_KEY_ID` and `TURN_KEY_API_TOKEN`, a Cloudflare Realtime TURN key.
  - Without them, sessions get STUN only. Direct connections still work, but connections through strict NATs that need a relay do not.
  - Relayed traffic counts against the account that owns the key.

## Behaviour worth knowing

- A connection must send its `hello` within 10 s, or it is closed.
- The newest host connection for an ID wins; the old one is closed (it may be a dead link). For now that also ends any session the old connection had. Keeping a session across a signaling reconnect is part of phase 2 task 7.
- When the host leaves, the viewer gets `peer_left` and is closed. When the viewer leaves, the host gets `peer_left` and stays, ready for the next viewer.
- A client may send the text `ping` and gets `pong`, without waking the Durable Object (a keepalive for NATs and proxies).
- Registration does not check that the key is a valid curve point: WebCrypto doesn't, and a non-key is harmless, since no signature verifies against it. Rate limits on registration come in phase 4.
