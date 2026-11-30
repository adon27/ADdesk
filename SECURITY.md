# Security

ADdesk controls computers remotely, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it privately through GitHub's **"Report a vulnerability"** button on the repository's Security tab (private vulnerability reporting).

Include what you found, how to reproduce it, and what an attacker could do with it. You will get an answer within a week. Please allow time for a fix before publishing details.

## Scope

**In scope:**
- the desktop app and host (`crates/`);
- the signaling and account server (`server/`);
- the Windows service (`crates/addesk-service`);
- the Linux session broker (`addesk-desktop broker`).

**Especially interesting:**
- reaching a device without its password;
- getting past the identity check or the safety number;
- getting into another person's own session on a session broker;
- escaping from an own session to root or SYSTEM;
- making the server pair or relay what it should not.

## How ADdesk is built to resist attack

The design is described in [docs/architecture-and-build-plan.md](docs/architecture-and-build-plan.md) and the phase notes in `docs/`. In short:
- **Encryption:** sessions are encrypted end to end (WebRTC DTLS).
- **Device identity:** both ends prove their device keys (Ed25519), bound to the session.
- **The password:** it is checked with SPAKE2, so it never crosses the network and the server never sees it. Wrong attempts are rate-limited.
- **Own-session logins:** the password is sent only after the host has proved its identity, and is checked by the host's PAM.

ADdesk is under active development and has not had an external audit yet.
