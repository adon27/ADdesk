import { exports } from "cloudflare:workers";
import { authMessage, b64decode, b64encode, type Role } from "../src/protocol";

export const BASE = "https://signal.test";

/** A device with its own Ed25519 key, registered with the Worker. */
export interface Device {
  id: string;
  publicKey: Uint8Array;
  sign(message: Uint8Array): Promise<Uint8Array>;
}

export async function registerKey(publicKey: Uint8Array): Promise<Response> {
  return exports.default.fetch(`${BASE}/v1/devices`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ public_key: b64encode(publicKey) }),
  });
}

export async function newDevice(): Promise<Device> {
  const keys = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const publicKey = new Uint8Array((await crypto.subtle.exportKey("raw", keys.publicKey)) as ArrayBuffer);
  const res = await registerKey(publicKey);
  if (res.status !== 201) throw new Error(`register: ${res.status} ${await res.text()}`);
  const { device_id } = (await res.json()) as { device_id: string };
  return {
    id: device_id,
    publicKey,
    sign: async (m) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, keys.privateKey, m)),
  };
}

type Msg = Record<string, any>;

/** A client WebSocket that queues what it receives. */
export class TestSocket {
  private queue: (Msg | string)[] = [];
  private waiting: ((m: Msg | string) => void)[] = [];
  closed: { code: number; reason: string } | null = null;
  private onClose: (() => void)[] = [];

  constructor(readonly ws: WebSocket) {
    ws.accept();
    ws.addEventListener("message", (e) => {
      const text = e.data as string;
      const m = text === "pong" ? text : (JSON.parse(text) as Msg);
      const w = this.waiting.shift();
      if (w) w(m);
      else this.queue.push(m);
    });
    ws.addEventListener("close", (e) => {
      this.closed = { code: e.code, reason: e.reason };
      for (const f of this.onClose.splice(0)) f();
    });
  }

  /** The next message (JSON, or the raw text "pong"). */
  next(timeoutMs = 3000): Promise<Msg | string> {
    const m = this.queue.shift();
    if (m !== undefined) return Promise.resolve(m);
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("no message in time")), timeoutMs);
      this.waiting.push((m) => {
        clearTimeout(t);
        resolve(m);
      });
    });
  }

  async nextJson(): Promise<Msg> {
    const m = await this.next();
    if (typeof m === "string") throw new Error(`expected JSON, got ${m}`);
    return m;
  }

  /** Resolves when the server closes the socket. */
  whenClosed(timeoutMs = 3000): Promise<{ code: number; reason: string }> {
    if (this.closed) return Promise.resolve(this.closed);
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("not closed in time")), timeoutMs);
      this.onClose.push(() => {
        clearTimeout(t);
        resolve(this.closed!);
      });
    });
  }

  /** True if nothing arrives within `ms`. */
  async quiet(ms = 150): Promise<boolean> {
    if (this.queue.length) return false;
    await new Promise((r) => setTimeout(r, ms));
    return this.queue.length === 0;
  }

  send(m: unknown) {
    this.ws.send(typeof m === "string" ? m : JSON.stringify(m));
  }

  close() {
    this.ws.close(1000, "bye");
  }
}

/** Opens a WebSocket to `targetId`'s room and reads the challenge. */
export async function open(targetId: string): Promise<{ socket: TestSocket; nonce: Uint8Array }> {
  const res = await exports.default.fetch(`${BASE}/v1/devices/${targetId}/ws`, { headers: { Upgrade: "websocket" } });
  if (res.status !== 101 || !res.webSocket) throw new Error(`upgrade: ${res.status} ${await res.text()}`);
  const socket = new TestSocket(res.webSocket);
  const challenge = await socket.nextJson();
  if (challenge.type !== "challenge" || challenge.version !== 1) throw new Error(`not a challenge: ${JSON.stringify(challenge)}`);
  return { socket, nonce: b64decode(challenge.nonce)! };
}

/** Opens a connection and answers the challenge correctly. */
export async function connect(device: Device, role: Role, targetId = device.id, extra: Record<string, unknown> = {}): Promise<TestSocket> {
  const { socket, nonce } = await open(targetId);
  const signature = await device.sign(authMessage(role, device.id, targetId, nonce));
  socket.send({ type: "hello", role, device_id: device.id, signature: b64encode(signature), ...extra });
  return socket;
}

/** A host and a viewer, joined, with the welcome and peer_joined read. */
export async function session(): Promise<{ host: TestSocket; viewer: TestSocket; hostDevice: Device; viewerDevice: Device }> {
  const hostDevice = await newDevice();
  const viewerDevice = await newDevice();
  const host = await connect(hostDevice, "host");
  expectType(await host.nextJson(), "welcome");
  const viewer = await connect(viewerDevice, "viewer", hostDevice.id);
  expectType(await viewer.nextJson(), "welcome");
  expectType(await viewer.nextJson(), "peer_joined");
  expectType(await host.nextJson(), "peer_joined");
  return { host, viewer, hostDevice, viewerDevice };
}

export function expectType(m: Msg, type: string, code?: string) {
  if (m.type !== type || (code !== undefined && m.code !== code)) {
    throw new Error(`expected ${type}${code ? `/${code}` : ""}, got ${JSON.stringify(m)}`);
  }
}
