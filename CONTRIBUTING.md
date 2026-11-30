# Contributing

Thank you for your interest in ADdesk. Issues and pull requests are welcome.

## Before you start

- For anything larger than a small fix, open an issue first, so we can agree on the approach.
- Read [docs/architecture-and-build-plan.md](docs/architecture-and-build-plan.md) for how the parts fit together, and [docs/roadmap.md](docs/roadmap.md) for what comes next.
- Security problems go through private reporting, not issues: see [SECURITY.md](SECURITY.md).

## Building

You need:
- **Rust** 1.85 or newer, and **nasm**, which OpenH264 and aws-lc-rs use for their assembly.
- **On Windows:** the MSVC build tools.
- **On Linux:** the packages listed in [docs/linux.md](docs/linux.md).

```
cargo build
cargo test
```

The signaling server is a Cloudflare Worker:

```
cd server
npm ci
npm test
```

Some tests need more than a plain `cargo test`. They are marked `#[ignore]` and say what they need, for example a local Worker (`npm run dev` in `server/`), an X server (Xvfb), or root with test accounts.

## Changes

- **One change per pull request,** with tests that show it works. For a bug fix, add a test that fails without the fix.
- **Keep both sides in step.** The protocol is shared by Rust and the Worker through the fixtures in `protocol/`. Change `protocol/signal/generate.mjs`, run it, then run `cargo test -p addesk-proto` and `npm test`.
- **Bump `PROTOCOL_VERSION`** (`crates/addesk-proto`) when the session protocol changes.
- **Write plainly** in comments and docs: short sentences, and say what is not done or not checked.

By contributing, you agree that your contributions are licensed under the Apache License 2.0, as the rest of the project is.
