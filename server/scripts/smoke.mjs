// End-to-end check of a running Worker, from outside it, with real
// WebSockets: register two devices, connect one as host and one as viewer,
// relay a message each way, and check the host hears the viewer leave.
//
//   node scripts/smoke.mjs                      # local `wrangler dev`
//   node scripts/smoke.mjs https://<worker-url> # deployed Worker
//
// Needs Node 22 or later (global WebSocket). Registers two throwaway devices.

import { generateKeyPairSync, sign } from "node:crypto";

const base = (process.argv[2] ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const wsBase = base.replace(/^http/, "ws");
const b64 = (b) => Buffer.from(b).toString("base64url");

function step(s) {
  console.log(`  ok  ${s}`);
}

async function device() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const res = await fetch(`${base}/v1/devices`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ public_key: b64(raw) }),
  });
  if (res.status !== 201) throw new Error(`register: HTTP ${res.status} ${await res.text()}`);
  const { device_id } = await res.json();
  return { id: device_id, sign: (m) => sign(null, m, privateKey) };
}

function connect(dev, role, target) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${wsBase}/v1/devices/${target}/ws`);
    const queue = [];
    const waiting = [];
    const timer = setTimeout(() => reject(new Error(`${role}: no challenge`)), 5000);
    ws.addEventListener("error", () => reject(new Error(`${role}: WebSocket error`)));
    ws.addEventListener("message", (e) => {
      const m = JSON.parse(e.data);
      if (m.type === "challenge") {
        clearTimeout(timer);
        const nonce = Buffer.from(m.nonce, "base64url");
        const msg = Buffer.concat([Buffer.from(`addesk-signal-v1\n${role}\n${dev.id}\n${target}\n`), nonce]);
        ws.send(JSON.stringify({ type: "hello", role, device_id: dev.id, signature: b64(dev.sign(msg)) }));
        resolve({
          ws,
          next: () =>
            queue.length
              ? Promise.resolve(queue.shift())
              : new Promise((ok, fail) => {
                  const t = setTimeout(() => fail(new Error(`${role}: no message in time`)), 5000);
                  waiting.push((x) => (clearTimeout(t), ok(x)));
                }),
        });
        return;
      }
      const w = waiting.shift();
      w ? w(m) : queue.push(m);
    });
  });
}

async function expect(sock, type) {
  const m = await sock.next();
  if (m.type !== type) throw new Error(`expected ${type}, got ${JSON.stringify(m)}`);
  return m;
}

console.log(`smoke test against ${base}`);
const health = await fetch(`${base}/`);
if ((await health.text()) !== "addesk-signal\n") throw new Error("health check failed");
step("health check");

const hostDev = await device();
const viewerDev = await device();
step(`registered host ${hostDev.id} and viewer ${viewerDev.id}`);

const host = await connect(hostDev, "host", hostDev.id);
await expect(host, "welcome");
step("host authenticated");

const viewer = await connect(viewerDev, "viewer", hostDev.id);
await expect(viewer, "welcome");
const joined = await expect(viewer, "peer_joined");
await expect(host, "peer_joined");
const turn = joined.ice_servers.some((s) => s.username);
step(`paired; ICE servers: ${joined.ice_servers.flatMap((s) => s.urls).join(", ")} (TURN credentials: ${turn ? "yes" : "no"})`);

host.ws.send(JSON.stringify({ type: "relay", payload: { kind: "offer", sdp: "v=0\r\n" } }));
const offer = await expect(viewer, "relay");
if (offer.payload.sdp !== "v=0\r\n") throw new Error("offer changed in transit");
viewer.ws.send(JSON.stringify({ type: "relay", payload: { kind: "answer", sdp: "v=0\r\n" } }));
await expect(host, "relay");
step("relayed offer and answer");

viewer.ws.close(1000, "done");
await expect(host, "peer_left");
step("host told the viewer left");
host.ws.close(1000, "done");
console.log("smoke test passed");
