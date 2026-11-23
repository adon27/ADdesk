// The Worker's side of the shared fixtures in protocol/signal/ (the Rust side
// is in crates/addesk-proto/src/signal.rs).

import { describe, expect, it } from "vitest";
import auth from "../../protocol/signal/auth.json";
import invalid from "../../protocol/signal/invalid.json";
import messages from "../../protocol/signal/messages.json";
import {
  ProtocolError,
  authMessage,
  b64decode,
  b64encode,
  parseClientMessage,
  parseRegisterRequest,
  serverMessage,
  verifySignature,
} from "../src/protocol";
import { randomDeviceId } from "../src/registry";

type Fixture = { as: string; json: any; worker?: boolean };
const entries = (f: Record<string, unknown>) =>
  Object.entries(f).filter(([k]) => !k.startsWith("_")) as [string, Fixture][];

const hex = (s: string) => Uint8Array.from(s.match(/../g)!, (h) => parseInt(h, 16));

describe("shared fixtures", () => {
  it("accepts every valid message a client can send", () => {
    let n = 0;
    for (const [name, f] of entries(messages)) {
      if (f.as === "register_request") {
        expect(b64encode(parseRegisterRequest(f.json)), name).toBe(f.json.public_key);
        n++;
      } else if (f.as === "client") {
        const m = parseClientMessage(f.json);
        // Re-encoded, it is the fixture again.
        // (A hello without `multi_viewer` means false.)
        const hello = (h: Extract<typeof m, { type: "hello" }>) => {
          const { multi_viewer, ...rest } = h;
          return { ...rest, signature: b64encode(h.signature), ...(multi_viewer ? { multi_viewer } : {}) };
        };
        const back = m.type === "hello" ? hello(m) : m;
        expect(back, name).toEqual(f.json);
        n++;
      }
    }
    expect(n).toBeGreaterThanOrEqual(8);
  });

  it("builds server messages exactly as the fixtures show", () => {
    const f = Object.fromEntries(entries(messages)) as Record<string, Fixture>;
    const built: Record<string, object> = {
      challenge: serverMessage.challenge(b64decode(f.challenge!.json.nonce)!),
      welcome: serverMessage.welcome(),
      peer_joined: serverMessage.peerJoined(f.peer_joined!.json.ice_servers, f.peer_joined!.json.peer),
      peer_joined_with_turn: serverMessage.peerJoined(f.peer_joined_with_turn!.json.ice_servers, f.peer_joined_with_turn!.json.peer),
      peer_left: serverMessage.peerLeft(),
      server_relay_answer: serverMessage.relay(f.server_relay_answer!.json.payload),
      error_host_offline: serverMessage.error("host_offline", "host is not connected"),
      error_no_peer: serverMessage.error("no_peer", "no one to relay to"),
      peer_joined_tagged: serverMessage.peerJoined(
        f.peer_joined_tagged!.json.ice_servers,
        f.peer_joined_tagged!.json.peer,
        f.peer_joined_tagged!.json.session,
      ),
      peer_left_tagged: serverMessage.peerLeft(f.peer_left_tagged!.json.session),
      server_relay_tagged: serverMessage.relay(f.server_relay_tagged!.json.payload, f.server_relay_tagged!.json.session),
    };
    const serverNames = entries(messages).filter(([, x]) => x.as === "server").map(([k]) => k);
    expect(Object.keys(built).sort()).toEqual(serverNames.sort());
    for (const [name, value] of Object.entries(built)) {
      // Compare the JSON text, which is what goes on the wire.
      expect(JSON.parse(JSON.stringify(value)), name).toEqual(f[name]!.json);
    }
  });

  it("refuses every invalid message the Worker is meant to check", () => {
    let n = 0;
    for (const [name, f] of entries(invalid)) {
      if (f.worker === false) continue;
      const parse =
        f.as === "register_request" ? parseRegisterRequest : f.as === "client" ? parseClientMessage : null;
      if (!parse) continue; // server-to-client messages: the Worker builds those
      expect(() => parse(f.json), name).toThrow(ProtocolError);
      n++;
    }
    expect(n).toBeGreaterThanOrEqual(10);
  });

  it("builds the same auth message as Rust and verifies Node's signature with WebCrypto", async () => {
    const nonce = hex(auth.nonce_hex);
    const msg = authMessage(auth.role as "viewer", auth.device_id, auth.target_id, nonce);
    expect([...msg]).toEqual([...hex(auth.message_hex)]);
    const sig = hex(auth.signature_hex);
    const key = hex(auth.public_key_hex);
    expect(await verifySignature(key, msg, sig)).toBe(true);
    expect(b64encode(sig)).toBe(auth.hello.signature);
    // The signature does not carry over to another target or role.
    expect(await verifySignature(key, authMessage("viewer", auth.device_id, "111111111", nonce), sig)).toBe(false);
    expect(await verifySignature(key, authMessage("host", auth.device_id, auth.target_id, nonce), sig)).toBe(false);
  });
});

describe("base64url", () => {
  it("round-trips every length and refuses padding, other alphabets and stray bits", () => {
    for (let n = 0; n < 70; n++) {
      const bytes = crypto.getRandomValues(new Uint8Array(n));
      expect([...b64decode(b64encode(bytes))!]).toEqual([...bytes]);
    }
    expect(b64decode("AA==")).toBeNull();
    expect(b64decode("a+b/")).toBeNull();
    expect(b64decode("A")).toBeNull();
    // "AB" has non-zero low bits in its last character ("AA" is canonical).
    expect(b64decode("AA")).not.toBeNull();
    expect(b64decode("AB")).toBeNull();
  });
});

describe("device IDs", () => {
  it("are 9 digits, first not zero, and spread over the whole range", () => {
    const seen = new Set<string>();
    const firstDigits = new Set<string>();
    for (let i = 0; i < 2000; i++) {
      const id = randomDeviceId();
      expect(id).toMatch(/^[1-9][0-9]{8}$/);
      seen.add(id);
      firstDigits.add(id[0]!);
    }
    // A repeat is possible (about 1 run in 450 has one), several are not.
    expect(seen.size).toBeGreaterThanOrEqual(1998);
    expect(firstDigits.size).toBe(9);
  });
});
