# ADdesk

Remote desktop for Windows, Linux and Android. Rust core, Cloudflare Workers for signaling.

Status: scaffold only. Nothing connects yet.

- Design: [docs/architecture-and-build-plan.md](docs/architecture-and-build-plan.md)
- Current work: [docs/phase-1-tasks.md](docs/phase-1-tasks.md)

## Layout

| Path | Contents |
|---|---|
| `crates/addesk-proto` | Message types shared by both ends |
| `crates/addesk-core` | Session state machine, transport, authentication |
| `crates/addesk-capture` | Screen capture, one backend per platform |
| `crates/addesk-codec` | Video encode and decode |
| `crates/addesk-input` | Mouse and keyboard injection |
| `crates/addesk-service` | Background service for unattended access |
| `crates/addesk-desktop` | Desktop app (Windows, Linux) |
| `crates/addesk-ffi` | Bindings for the Android app |
| `server/` | Cloudflare Worker (phase 2) |

## Build

```
cargo build
cargo test
```
