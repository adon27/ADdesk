# ADdesk

Open-source remote desktop for Windows and Linux, written in Rust: connect by ID, end-to-end encrypted.

[![CI](https://github.com/adon27/ADdesk/actions/workflows/ci.yml/badge.svg)](https://github.com/adon27/ADdesk/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-000000?style=flat-square&logo=rust&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-0078D4?style=flat-square&logo=windows&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![Status](https://img.shields.io/badge/status-early_development-orange?style=flat-square)

## Overview

Connect to another computer by its ADdesk ID and control it as if you were sitting in front of it. Sessions are end-to-end encrypted, and both ends prove who they are.

On Linux, ADdesk can also give each remote person **their own desktop** on the same machine, while the person at the computer keeps working undisturbed.

ADdesk is an independent project, written from scratch. It is not affiliated with, endorsed by or connected to AnyDesk Software GmbH, and contains no AnyDesk code. AnyDesk is a trademark of its owner.

> **Status: early development.** The core works and is tested, but there is no installer or signed release yet, and parts are still being built. Expect rough edges and breaking changes.

## What works today

| | Windows | Linux (X11) |
|---|---|---|
| View and control another device by ID, over the internet | ✅ | ✅ |
| Share this device's screen | ✅ | ✅ |
| Desktop app (Home, session window, request dialog) | ✅ | ✅ |
| Unattended access, including the login screen and UAC | ✅ Windows service, built; install tested soon | — |
| Several people at once, each in their own desktop | — | ✅ session broker |
| Packaging | portable `.exe` | AppImage |

- **Security:**
  - end-to-end encryption (WebRTC DTLS);
  - device keys (Ed25519) with a safety number to compare;
  - the password checked by SPAKE2, so it never crosses the network;
  - rate-limited attempts;
  - the person at the computer asked before anyone takes over (unless unattended access is on).
- **Connection:**
  - by 9-digit ID through a small Cloudflare Worker, which only introduces the two devices;
  - direct peer-to-peer where possible, and a TURN relay where not;
  - sessions survive a network switch.
- **Optional ADdesk account** to link your devices: passwords stretched on the device, two-factor codes, recovery codes.

## How it works

```
 viewer ──────── WebRTC (video, input, control; end-to-end encrypted) ─────── host
    │                                                                         │
    └──────────── signaling: ID lookup and introduction (Cloudflare Worker) ──┘
```

- **The host** captures the screen (DXGI on Windows, X11 on Linux), encodes it with H.264 (OpenH264) and streams it over WebRTC ([str0m](https://github.com/algesten/str0m)).
- **The viewer** decodes the picture and sends back mouse and keyboard events. Keys travel as positions, not characters, so the two keyboard layouts need not match.
- **The server** is a Cloudflare Worker with Durable Objects and D1. It never sees the picture, the input or the password.

## Getting started

Build from source. You need Rust 1.85 or newer and nasm. On Linux, also the packages in [docs/linux.md](docs/linux.md).

```
cargo build --release -p addesk-desktop
```

Then:
- **The app:** run `addesk-desktop` with no arguments. It shows your ID and one-time password, and lets you connect to another device.
- **From the command line:** `addesk-desktop host` shares this device; `addesk-desktop view <ID>` connects to another.
- **Linux AppImage:** see [docs/linux.md](docs/linux.md). The same page covers the session broker (own desktops).
- **The Windows service** (unattended access): see [docs/windows-service.md](docs/windows-service.md).

**A signaling server is needed for connecting by ID.** ADdesk built from source has no server address built in.
- **Run your own:** it's a small Cloudflare Worker; see [server/README.md](server/README.md).
- **Point ADdesk at it:** set `ADDESK_SERVER=https://your-worker.example.workers.dev` when you run ADdesk.
- **Or build the address in:** set `ADDESK_DEFAULT_SERVER` to it when you build.

Connecting by IP address on a local network (`host-lan`, `view <IP>`) needs no server.

## Repository layout

| Path | Contents |
|---|---|
| `crates/addesk-proto` | Wire messages shared by both ends, and the signaling protocol |
| `crates/addesk-core` | Transport (WebRTC), password check, device identity, signaling client, accounts |
| `crates/addesk-capture` | Screen capture: DXGI and GDI on Windows, X11 on Linux |
| `crates/addesk-codec` | H.264 encode and decode, colour conversion |
| `crates/addesk-input` | Mouse and keyboard injection: SendInput, XTEST |
| `crates/addesk-desktop` | The desktop app and command line (Slint UI), and the Linux session broker |
| `crates/addesk-service` | The Windows service |
| `crates/addesk-ffi` | Bindings for the planned Android viewer (placeholder) |
| `server/` | The signaling and account server (Cloudflare Worker, TypeScript) |
| `protocol/` | Shared test fixtures that keep Rust and the Worker in step |
| `packaging/` | AppImage, PAM file and systemd unit for Linux |
| `docs/` | Guides: [Linux](docs/linux.md) and [the Windows service](docs/windows-service.md) |

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, use private reporting as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution and third-party notes.
