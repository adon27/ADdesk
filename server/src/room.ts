// One Durable Object per device ID: the host for that ID stays connected to
// it, and a viewer that wants the ID connects to it too. It checks who each
// connection is, pairs one viewer with the host, and relays between them.
//
// Uses WebSocket hibernation: all per-connection state lives in the socket
// attachment, so an idle host costs nothing and the object can be evicted
// and rebuilt at any time.

import { DurableObject } from "cloudflare:workers";
import {
  MAX_MESSAGE_BYTES,
  MAX_VIEWERS,
  ProtocolError,
  newSessionTag,
  authMessage,
  b64decode,
  b64encode,
  parseClientMessage,
  serverMessage,
  verifySignature,
  type ErrorCode,
  type Role,
} from "./protocol";
import { publicKeyOf } from "./registry";
import { iceServers, type TurnEnv } from "./turn";

/** A connection must say hello within this long of opening. */
export const HELLO_TIMEOUT_MS = 10_000;

/** Close codes: 1000 normal, 1008 policy (refused), 1011 server fault. */
const CLOSE_NORMAL = 1000;
const CLOSE_POLICY = 1008;
const CLOSE_INTERNAL = 1011;

type Attachment =
  // Waiting for the hello that answers `nonce`.
  | { state: "pending"; target: string; nonce: string; since: number }
  // A hello arrived and is being checked.
  | { state: "checking"; target: string; since: number }
  // `multi`: the host takes several viewers at once, each named by a session
  // tag (phase 6). A viewer's `session` is its tag (unused with a plain host).
  | { state: "host"; target: string; device: string; multi?: boolean }
  | { state: "viewer"; target: string; device: string; session?: string }
  // Closed by us or by the client; ignored from now on.
  | { state: "gone"; target: string };

type RoomEnv = Env & TurnEnv;

export class DeviceRoom extends DurableObject<RoomEnv> {
  constructor(ctx: DurableObjectState, env: RoomEnv) {
    super(ctx, env);
    // Keepalive that does not wake the object: a client may send the text
    // "ping" (not JSON) and gets "pong".
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  override async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("expected a WebSocket upgrade", { status: 426 });
    }
    // The Worker routed here by the ID in the path and has checked its format.
    const target = new URL(request.url).pathname.split("/")[3]!;
    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    this.ctx.acceptWebSocket(server);
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    this.attach(server, { state: "pending", target, nonce: b64encode(nonce), since: Date.now() });
    send(server, serverMessage.challenge(nonce));
    await this.scheduleTimeoutCheck();
    return new Response(null, { status: 101, webSocket: client });
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const att = this.attachment(ws);
    if (!att || att.state === "gone") return;
    try {
      if (typeof message !== "string") throw new ProtocolError("messages must be text");
      if (message.length > MAX_MESSAGE_BYTES) throw new ProtocolError("message too large");
      let json: unknown;
      try {
        json = JSON.parse(message);
      } catch {
        throw new ProtocolError("not JSON");
      }
      const msg = parseClientMessage(json);
      switch (att.state) {
        case "pending":
          if (msg.type !== "hello") throw new ProtocolError("say hello first");
          await this.hello(ws, att, msg.role, msg.device_id, msg.signature, msg.multi_viewer);
          return;
        case "checking":
          throw new ProtocolError("wait for the answer to your hello");
        case "host":
        case "viewer": {
          if (msg.type === "hello") throw new ProtocolError("already said hello");
          // Only a host with several viewers names sessions, and it must.
          const multi = att.state === "host" && att.multi === true;
          if (multi && msg.session === undefined) throw new ProtocolError("name the session");
          if (!multi && msg.session !== undefined) throw new ProtocolError("no sessions to name on this connection");
          if (msg.type === "end_session") {
            if (att.state !== "host") throw new ProtocolError("only the host ends a session");
            this.endSession(att.target, msg.session);
            return;
          }
          if (att.state === "host") this.relayFromHost(ws, msg.payload, msg.session);
          else this.relayFromViewer(ws, att, msg.payload);
          return;
        }
      }
    } catch (e) {
      if (e instanceof ProtocolError) this.refuse(ws, "bad_request", e.message);
      else {
        console.error("signaling fault:", e);
        this.refuse(ws, "internal", "server fault", CLOSE_INTERNAL);
      }
    }
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    // Complete the closing handshake (as the Cloudflare docs recommend).
    try {
      if (code >= 1000 && code < 5000 && ![1004, 1005, 1006, 1015].includes(code)) ws.close(code, reason);
      else ws.close();
    } catch {
      // Already closed.
    }
    this.left(ws);
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    this.left(ws);
  }

  /** RPC: whether this ID's host is connected (for the account's device list). */
  async hostOnline(): Promise<boolean> {
    return this.sockets("host").length > 0;
  }

  /** Closes connections that never said hello in time. */
  override async alarm(): Promise<void> {
    const now = Date.now();
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.attachment(ws);
      if ((att?.state === "pending" || att?.state === "checking") && now - att.since >= HELLO_TIMEOUT_MS) {
        this.refuse(ws, "bad_request", "no hello in time");
      }
    }
    await this.scheduleTimeoutCheck();
  }

  // ---- steps ----

  private async hello(
    ws: WebSocket,
    att: Extract<Attachment, { state: "pending" }>,
    role: Role,
    device: string,
    signature: Uint8Array,
    multi: boolean,
  ) {
    const { target, since } = att;
    // Mark it first: a second hello while this one is being checked is refused.
    this.attach(ws, { state: "checking", target, since });

    const nonce = b64decode(att.nonce)!;
    const key = await publicKeyOf(this.env.DB, device);
    const valid = key !== null && (await verifySignature(key, authMessage(role, device, target, nonce), signature));
    // Same answer for an unknown device and a bad signature.
    if (!valid) return this.refuse(ws, "unauthorized", "signature check failed");
    if (role === "host" && device !== target) return this.refuse(ws, "unauthorized", "a host can only use its own ID");
    if (role === "viewer" && device === target) return this.refuse(ws, "bad_request", "cannot view yourself");
    if (role === "viewer" && (await publicKeyOf(this.env.DB, target)) === null) {
      return this.refuse(ws, "unknown_device", "no device has this ID");
    }
    if (this.attachment(ws)?.state !== "checking") return; // closed meanwhile

    // From here to the pairing there is no await, so no other event can run
    // in between: two viewers can never both be paired.
    if (role === "host") {
      for (const old of this.sockets("host")) {
        // The newest host connection wins (the old one may be a dead link).
        this.refuse(old, "unauthorized", "replaced by a newer connection from this device", CLOSE_NORMAL);
      }
      this.attach(ws, multi ? { state: "host", target, device, multi: true } : { state: "host", target, device });
      send(ws, serverMessage.welcome());
      // For the account's device list: when this device was last online.
      // After the pairing step above, so the await cannot break it.
      try {
        await this.env.DB.prepare("UPDATE account_devices SET last_seen_at = ? WHERE device_id = ?").bind(Date.now(), device).run();
      } catch (e) {
        console.error("last-seen update failed:", e);
      }
      return;
    }

    const host = this.sockets("host")[0];
    if (!host) return this.refuse(ws, "host_offline", "host is not connected");
    const hostAtt = this.attachment(host);
    const multiHost = hostAtt?.state === "host" && hostAtt.multi === true;
    const viewers = this.sockets("viewer").length;
    if (!multiHost && viewers > 0) return this.refuse(ws, "busy", "host already has a viewer");
    if (multiHost && viewers >= MAX_VIEWERS) return this.refuse(ws, "busy", `host already has ${MAX_VIEWERS} viewers`);
    const session = multiHost ? newSessionTag() : undefined;
    this.attach(ws, session === undefined ? { state: "viewer", target, device } : { state: "viewer", target, device, session });
    send(ws, serverMessage.welcome());

    const servers = await iceServers(this.env);
    // Each side learns who the other is (ID and device key), which the other
    // must then prove inside the session. Both keys were checked above.
    const hostKey = await publicKeyOf(this.env.DB, target);
    // Either side may have left while these were fetched; then `left` has
    // told the other one already.
    if (hostKey && this.attachment(ws)?.state === "viewer" && this.attachment(host)?.state === "host") {
      send(host, serverMessage.peerJoined(servers, { device_id: device, public_key: b64encode(key!) }, session));
      send(ws, serverMessage.peerJoined(servers, { device_id: target, public_key: b64encode(hostKey) }));
    }
  }

  private relayFromViewer(ws: WebSocket, att: Extract<Attachment, { state: "viewer" }>, payload: Record<string, unknown>) {
    const host = this.sockets("host")[0];
    if (!host) {
      // Not fatal: the peer may have left a moment ago.
      send(ws, serverMessage.error("no_peer", "no one to relay to"));
      return;
    }
    send(host, serverMessage.relay(payload, att.session));
  }

  private relayFromHost(ws: WebSocket, payload: Record<string, unknown>, session: string | undefined) {
    const viewer = this.viewers(session)[0];
    if (!viewer) {
      send(ws, serverMessage.error("no_peer", "no one to relay to"));
      return;
    }
    send(viewer, serverMessage.relay(payload));
  }

  /**
   * The host's session is over: tell the viewer and free the slot. A host
   * with several viewers names the one; a plain host ends its only one.
   */
  private endSession(target: string, session: string | undefined) {
    for (const viewer of this.viewers(session)) {
      send(viewer, serverMessage.peerLeft());
      this.attach(viewer, { state: "gone", target });
      closeQuietly(viewer, CLOSE_NORMAL, "session ended");
    }
  }

  /** The viewer with this session tag, or every viewer when there is no tag. */
  private viewers(session: string | undefined): WebSocket[] {
    return this.sockets("viewer").filter((v) => {
      if (session === undefined) return true;
      const att = this.attachment(v);
      return att?.state === "viewer" && att.session === session;
    });
  }

  /** A connection has gone: tell its peer. Safe to call more than once. */
  private left(ws: WebSocket) {
    const att = this.attachment(ws);
    if (!att || att.state === "gone") return;
    this.attach(ws, { state: "gone", target: att.target });
    if (att.state === "viewer") {
      // A host with several viewers learns which one left.
      for (const host of this.sockets("host")) send(host, serverMessage.peerLeft(att.session));
    } else if (att.state === "host") {
      // No session without the host: tell the viewer and close it.
      for (const viewer of this.sockets("viewer")) {
        send(viewer, serverMessage.peerLeft());
        this.attach(viewer, { state: "gone", target: att.target });
        closeQuietly(viewer, CLOSE_NORMAL, "host left");
      }
    }
  }

  private refuse(ws: WebSocket, code: ErrorCode, message: string, closeCode = CLOSE_POLICY) {
    send(ws, serverMessage.error(code, message));
    this.left(ws);
    closeQuietly(ws, closeCode, code);
  }

  // ---- helpers ----

  private sockets(state: "host" | "viewer"): WebSocket[] {
    return this.ctx.getWebSockets().filter((ws) => this.attachment(ws)?.state === state);
  }

  private attachment(ws: WebSocket): Attachment | null {
    return ws.deserializeAttachment() as Attachment | null;
  }

  private attach(ws: WebSocket, att: Attachment) {
    ws.serializeAttachment(att);
  }

  /** Keeps an alarm set while any connection has yet to say hello. */
  private async scheduleTimeoutCheck() {
    let earliest = Infinity;
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.attachment(ws);
      if (att?.state === "pending" || att?.state === "checking") earliest = Math.min(earliest, att.since);
    }
    if (earliest === Infinity) return;
    const when = earliest + HELLO_TIMEOUT_MS;
    const current = await this.ctx.storage.getAlarm();
    if (current === null || current > when) await this.ctx.storage.setAlarm(when);
  }
}

function send(ws: WebSocket, msg: object) {
  try {
    ws.send(JSON.stringify(msg));
  } catch {
    // The socket closed underneath us; its close event cleans up.
  }
}

function closeQuietly(ws: WebSocket, code: number, reason: string) {
  try {
    ws.close(code, reason);
  } catch {
    // Already closed.
  }
}
