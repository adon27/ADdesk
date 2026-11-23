import { evictDurableObject, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MAX_VIEWERS, b64encode } from "../src/protocol";
import { register } from "../src/registry";
import { HELLO_TIMEOUT_MS } from "../src/room";
import { STUN_ONLY, iceServers } from "../src/turn";
import { BASE, connect, expectType, newDevice, open, registerKey, session } from "./helpers";

afterEach(() => vi.restoreAllMocks());

describe("registration", () => {
  it("gives a new key a new ID, and the same key the same ID again", async () => {
    const a = await newDevice();
    expect(a.id).toMatch(/^[1-9][0-9]{8}$/);
    const again = await registerKey(a.publicKey);
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual({ device_id: a.id });
    const b = await newDevice();
    expect(b.id).not.toBe(a.id);
  });

  it("picks another ID when the random one is taken", async () => {
    const first = await newDevice();
    const key = (await newDevice()).publicKey.map((x) => x ^ 0xff); // an unregistered key
    const ids = [first.id, first.id, "555444333"];
    const r = await register(env.DB, key, () => ids.shift()!);
    expect(r).toEqual({ deviceId: "555444333", created: true });
  });

  it("refuses malformed bodies and other methods", async () => {
    const post = (body: string) =>
      exports.default.fetch(`${BASE}/v1/devices`, { method: "POST", body, headers: { "Content-Type": "application/json" } });
    expect((await post("not json")).status).toBe(400);
    expect((await post(JSON.stringify({ public_key: b64encode(new Uint8Array(31)) }))).status).toBe(400);
    expect((await post(JSON.stringify({ public_key: "x".repeat(2000) }))).status).toBe(413);
    expect((await exports.default.fetch(`${BASE}/v1/devices`)).status).toBe(405);
  });

  it("refuses WebSocket requests to malformed IDs or without an upgrade", async () => {
    const ws = (id: string, upgrade = true) =>
      exports.default.fetch(`${BASE}/v1/devices/${id}/ws`, { headers: upgrade ? { Upgrade: "websocket" } : {} });
    expect((await ws("012345678")).status).toBe(400);
    expect((await ws("12345678")).status).toBe(400);
    expect((await ws("123456789", false)).status).toBe(426);
    expect((await exports.default.fetch(`${BASE}/nope`)).status).toBe(404);
    expect(await (await exports.default.fetch(`${BASE}/`)).text()).toBe("addesk-signal\n");
  });
});

describe("authentication", () => {
  it("welcomes a host that signs the challenge", async () => {
    const d = await newDevice();
    const host = await connect(d, "host");
    expectType(await host.nextJson(), "welcome");
  });

  it("refuses a wrong signature, an unregistered device, and a host using another ID", async () => {
    const d = await newDevice();
    const other = await newDevice();

    const { socket: bad } = await open(d.id);
    bad.send({ type: "hello", role: "host", device_id: d.id, signature: b64encode(new Uint8Array(64)) });
    expectType(await bad.nextJson(), "error", "unauthorized");
    expect((await bad.whenClosed()).code).toBe(1008);

    // Signs correctly, but with a key that was never registered.
    const { socket: unknown, nonce } = await open("987987987");
    const stranger = { ...d, id: "987987987" };
    const { authMessage } = await import("../src/protocol");
    const sig = await stranger.sign(authMessage("host", "987987987", "987987987", nonce));
    unknown.send({ type: "hello", role: "host", device_id: "987987987", signature: b64encode(sig) });
    expectType(await unknown.nextJson(), "error", "unauthorized");

    // A real device signing correctly, as host of someone else's ID.
    const squatter = await connect(other, "host", d.id);
    expectType(await squatter.nextJson(), "error", "unauthorized");
  });

  it("refuses a signature made for another connection's challenge", async () => {
    const d = await newDevice();
    const { socket: first, nonce } = await open(d.id);
    const { socket: second } = await open(d.id);
    const { authMessage } = await import("../src/protocol");
    const sig = b64encode(await d.sign(authMessage("host", d.id, d.id, nonce)));
    second.send({ type: "hello", role: "host", device_id: d.id, signature: sig });
    expectType(await second.nextJson(), "error", "unauthorized");
    first.send({ type: "hello", role: "host", device_id: d.id, signature: sig });
    expectType(await first.nextJson(), "welcome");
  });

  it("refuses anything but a hello first, and junk at any time", async () => {
    const d = await newDevice();
    const { socket } = await open(d.id);
    socket.send({ type: "relay", payload: { kind: "end_of_candidates" } });
    expectType(await socket.nextJson(), "error", "bad_request");
    expect((await socket.whenClosed()).code).toBe(1008);

    const host = await connect(d, "host");
    expectType(await host.nextJson(), "welcome");
    host.send("{not json");
    expectType(await host.nextJson(), "error", "bad_request");
  });

  it("closes a connection that never says hello", async () => {
    const d = await newDevice();
    const { socket } = await open(d.id);
    const stub = env.DEVICE.getByName(d.id);
    // Make the connection look old, rather than wait 10 s.
    await runInDurableObject(stub, (_instance, state) => {
      for (const ws of state.getWebSockets()) {
        const att = ws.deserializeAttachment();
        ws.serializeAttachment({ ...att, since: Date.now() - HELLO_TIMEOUT_MS - 1 });
      }
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expectType(await socket.nextJson(), "error", "bad_request");
    expect((await socket.whenClosed()).code).toBe(1008);
  });

  it("answers ping with pong", async () => {
    const d = await newDevice();
    const host = await connect(d, "host");
    expectType(await host.nextJson(), "welcome");
    host.send("ping");
    expect(await host.next()).toBe("pong");
  });
});

describe("sessions", () => {
  it("pairs a viewer with the host and hands both the ICE servers and each other's identity", async () => {
    const hostDevice = await newDevice();
    const viewerDevice = await newDevice();
    const host = await connect(hostDevice, "host");
    expectType(await host.nextJson(), "welcome");
    const viewer = await connect(viewerDevice, "viewer", hostDevice.id);
    expectType(await viewer.nextJson(), "welcome");
    const v = await viewer.nextJson();
    const h = await host.nextJson();
    expectType(v, "peer_joined");
    expect(v.ice_servers).toEqual(STUN_ONLY);
    expect(h.ice_servers).toEqual(v.ice_servers);
    // Each side is told who the other is: its ID and device key.
    expect(v.peer).toEqual({ device_id: hostDevice.id, public_key: b64encode(hostDevice.publicKey) });
    expect(h.peer).toEqual({ device_id: viewerDevice.id, public_key: b64encode(viewerDevice.publicKey) });
  });

  it("relays payloads both ways, untouched", async () => {
    const { host, viewer } = await session();
    const offer = { kind: "offer", sdp: "v=0\r\n", extra: { nested: [1, 2, 3] } };
    host.send({ type: "relay", payload: offer });
    expect(await viewer.nextJson()).toEqual({ type: "relay", payload: offer });
    const answer = { kind: "answer", sdp: "v=0\r\n" };
    viewer.send({ type: "relay", payload: answer });
    expect(await host.nextJson()).toEqual({ type: "relay", payload: answer });
  });

  it("tells a viewer when the host is offline or the ID unknown", async () => {
    const hostDevice = await newDevice();
    const viewerDevice = await newDevice();
    const offline = await connect(viewerDevice, "viewer", hostDevice.id);
    expectType(await offline.nextJson(), "error", "host_offline");
    expect((await offline.whenClosed()).code).toBe(1008);
    const nobody = await connect(viewerDevice, "viewer", "999999998");
    expectType(await nobody.nextJson(), "error", "unknown_device");
  });

  it("refuses a second viewer while one is connected", async () => {
    const { hostDevice, host } = await session();
    const second = await connect(await newDevice(), "viewer", hostDevice.id);
    expectType(await second.nextJson(), "error", "busy");
    expect(await host.quiet()).toBe(true);
  });

  it("tells the host when the viewer leaves, and takes the next viewer", async () => {
    const { host, viewer, hostDevice } = await session();
    viewer.close();
    expectType(await host.nextJson(), "peer_left");
    host.send({ type: "relay", payload: { kind: "end_of_candidates" } });
    expectType(await host.nextJson(), "error", "no_peer");
    expect(host.closed).toBeNull();

    const next = await connect(await newDevice(), "viewer", hostDevice.id);
    expectType(await next.nextJson(), "welcome");
    expectType(await next.nextJson(), "peer_joined");
    expectType(await host.nextJson(), "peer_joined");
  });

  it("tells the viewer and closes it when the host leaves", async () => {
    const { host, viewer } = await session();
    host.close();
    expectType(await viewer.nextJson(), "peer_left");
    expect((await viewer.whenClosed()).code).toBe(1000);
  });

  it("frees the viewer slot when the host ends the session (review finding 5)", async () => {
    const { host, viewer, hostDevice } = await session();
    // A viewer that would otherwise hold the slot for ever.
    const blocked = await connect(await newDevice(), "viewer", hostDevice.id);
    expectType(await blocked.nextJson(), "error", "busy");
    host.send({ type: "end_session" });
    expectType(await viewer.nextJson(), "peer_left");
    expect((await viewer.whenClosed()).code).toBe(1000);
    // The host stays online; the next viewer gets in.
    expect(host.closed).toBeNull();
    const next = await connect(await newDevice(), "viewer", hostDevice.id);
    expectType(await next.nextJson(), "welcome");
    expectType(await next.nextJson(), "peer_joined");
    expectType(await host.nextJson(), "peer_joined");
  });

  it("refuses end_session from a viewer", async () => {
    const { host, viewer } = await session();
    viewer.send({ type: "end_session" });
    expectType(await viewer.nextJson(), "error", "bad_request");
    expectType(await host.nextJson(), "peer_left");
  });

  it("lets a host's new connection replace its old one", async () => {
    const d = await newDevice();
    const old = await connect(d, "host");
    expectType(await old.nextJson(), "welcome");
    const fresh = await connect(d, "host");
    expectType(await fresh.nextJson(), "welcome");
    expectType(await old.nextJson(), "error", "unauthorized");
    expect((await old.whenClosed()).code).toBe(1000);
    const viewer = await connect(await newDevice(), "viewer", d.id);
    expectType(await viewer.nextJson(), "welcome");
    expectType(await viewer.nextJson(), "peer_joined");
    expectType(await fresh.nextJson(), "peer_joined");
  });

  it("gives a multi-viewer host several viewers, each relayed only within its own session (phase 6)", async () => {
    const hostDevice = await newDevice();
    const host = await connect(hostDevice, "host", hostDevice.id, { multi_viewer: true });
    expectType(await host.nextJson(), "welcome");
    const join = async () => {
      const device = await newDevice();
      const viewer = await connect(device, "viewer", hostDevice.id);
      expectType(await viewer.nextJson(), "welcome");
      expectType(await viewer.nextJson(), "peer_joined");
      const h = await host.nextJson();
      expectType(h, "peer_joined");
      expect(h.peer.device_id).toBe(device.id);
      expect(h.session).toMatch(/^[A-Za-z0-9_-]{12}$/);
      return { viewer, session: h.session as string };
    };
    const a = await join();
    const b = await join();
    expect(a.session).not.toBe(b.session);

    // Viewers send as before; the host learns whose it is.
    a.viewer.send({ type: "relay", payload: { kind: "answer", sdp: "from a" } });
    expect(await host.nextJson()).toEqual({ type: "relay", payload: { kind: "answer", sdp: "from a" }, session: a.session });
    b.viewer.send({ type: "relay", payload: { kind: "answer", sdp: "from b" } });
    expect(await host.nextJson()).toEqual({ type: "relay", payload: { kind: "answer", sdp: "from b" }, session: b.session });
    // The host names the session; only that viewer gets it, untagged.
    host.send({ type: "relay", payload: { kind: "offer", sdp: "to b" }, session: b.session });
    expect(await b.viewer.nextJson()).toEqual({ type: "relay", payload: { kind: "offer", sdp: "to b" } });
    expect(await a.viewer.quiet()).toBe(true);
    // An unknown session is no one to relay to, not fatal.
    host.send({ type: "relay", payload: { kind: "end_of_candidates" }, session: "nobody" });
    expectType(await host.nextJson(), "error", "no_peer");

    // A viewer leaving ends only its own session.
    a.viewer.close();
    expect(await host.nextJson()).toEqual({ type: "peer_left", session: a.session });
    host.send({ type: "relay", payload: { kind: "offer", sdp: "still b" }, session: b.session });
    expect(await b.viewer.nextJson()).toEqual({ type: "relay", payload: { kind: "offer", sdp: "still b" } });
    // So does the host ending one.
    const c = await join();
    host.send({ type: "end_session", session: b.session });
    expectType(await b.viewer.nextJson(), "peer_left");
    expect((await b.viewer.whenClosed()).code).toBe(1000);
    expect(await c.viewer.quiet()).toBe(true);
    host.send({ type: "relay", payload: { kind: "offer", sdp: "to c" }, session: c.session });
    expect(await c.viewer.nextJson()).toEqual({ type: "relay", payload: { kind: "offer", sdp: "to c" } });
  });

  it("caps a multi-viewer host at its limit, and holds every connection to its own rules", async () => {
    const hostDevice = await newDevice();
    const host = await connect(hostDevice, "host", hostDevice.id, { multi_viewer: true });
    expectType(await host.nextJson(), "welcome");
    for (let i = 0; i < MAX_VIEWERS; i++) {
      const v = await connect(await newDevice(), "viewer", hostDevice.id);
      expectType(await v.nextJson(), "welcome");
      expectType(await v.nextJson(), "peer_joined");
      expectType(await host.nextJson(), "peer_joined");
    }
    const over = await connect(await newDevice(), "viewer", hostDevice.id);
    expectType(await over.nextJson(), "error", "busy");
    // A multi host must name the session.
    host.send({ type: "relay", payload: { kind: "end_of_candidates" } });
    expectType(await host.nextJson(), "error", "bad_request");

    // A plain host may not name one, and a viewer may not ask for several.
    const plain = await session();
    plain.host.send({ type: "relay", payload: { kind: "end_of_candidates" }, session: "abc" });
    expectType(await plain.host.nextJson(), "error", "bad_request");
    const d = await newDevice();
    const greedy = await connect(d, "viewer", hostDevice.id, { multi_viewer: true });
    expectType(await greedy.nextJson(), "error", "bad_request");
  });

  it("keeps the session across eviction (hibernation)", async () => {
    const { host, viewer, hostDevice } = await session();
    await evictDurableObject(env.DEVICE.getByName(hostDevice.id));
    host.send({ type: "relay", payload: { kind: "answer", sdp: "after eviction" } });
    expect(await viewer.nextJson()).toEqual({ type: "relay", payload: { kind: "answer", sdp: "after eviction" } });
    viewer.close();
    expectType(await host.nextJson(), "peer_left");
  });
});

describe("TURN credentials", () => {
  it("are STUN only without a TURN key", async () => {
    expect(await iceServers({})).toEqual(STUN_ONLY);
  });

  it("come from Cloudflare when a key is set", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({
        iceServers: [
          { urls: ["stun:stun.cloudflare.com:3478"] },
          { urls: ["turn:turn.cloudflare.com:3478?transport=udp"], username: "u", credential: "c" },
        ],
      }),
    );
    const servers = await iceServers({ TURN_KEY_ID: "key-id", TURN_KEY_API_TOKEN: "token" });
    expect(servers[1]).toEqual({ urls: ["turn:turn.cloudflare.com:3478?transport=udp"], username: "u", credential: "c" });
    const [url, init] = fetchSpy.mock.calls[0]!;
    expect(String(url)).toBe("https://rtc.live.cloudflare.com/v1/turn/keys/key-id/credentials/generate-ice-servers");
    expect((init!.headers as Record<string, string>).Authorization).toBe("Bearer token");
    expect(JSON.parse(init!.body as string)).toEqual({ ttl: 43200 });
  });

  it("fall back to STUN only when Cloudflare fails or answers oddly", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("nope", { status: 500 }));
    expect(await iceServers({ TURN_KEY_ID: "k", TURN_KEY_API_TOKEN: "t" })).toEqual(STUN_ONLY);
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(Response.json({ iceServers: [{ urls: 5 }] }));
    expect(await iceServers({ TURN_KEY_ID: "k", TURN_KEY_API_TOKEN: "t" })).toEqual(STUN_ONLY);
  });
});
