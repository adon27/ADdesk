// Device registry in D1: one random 9-digit ID per Ed25519 public key.

const ID_MIN = 100_000_000;
const ID_SPAN = 900_000_000;
// Largest multiple of ID_SPAN below 2^32, for unbiased sampling.
const SAMPLE_LIMIT = Math.floor(2 ** 32 / ID_SPAN) * ID_SPAN;
const MAX_ATTEMPTS = 8;

/** A random ID, every one of the 900 million equally likely. */
export function randomDeviceId(): string {
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    const x = buf[0]!;
    if (x < SAMPLE_LIMIT) return String(ID_MIN + (x % ID_SPAN));
  }
}

function blob(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer;
}

async function idForKey(db: D1Database, publicKey: Uint8Array): Promise<string | null> {
  const row = await db.prepare("SELECT id FROM devices WHERE public_key = ?").bind(blob(publicKey)).first<{ id: string }>();
  return row?.id ?? null;
}

/**
 * Returns the ID for `publicKey`, registering it first if it is new.
 * `created` says whether this call registered it.
 */
export async function register(
  db: D1Database,
  publicKey: Uint8Array,
  newId: () => string = randomDeviceId,
): Promise<{ deviceId: string; created: boolean }> {
  const existing = await idForKey(db, publicKey);
  if (existing) return { deviceId: existing, created: false };
  for (let i = 0; i < MAX_ATTEMPTS; i++) {
    const candidate = newId();
    // Does nothing if the ID is taken, or if a racing request just
    // registered the same key; the SELECT below tells the two apart.
    await db
      .prepare("INSERT INTO devices (id, public_key, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
      .bind(candidate, blob(publicKey), Date.now())
      .run();
    const id = await idForKey(db, publicKey);
    if (id) return { deviceId: id, created: id === candidate };
  }
  throw new Error(`no free device ID after ${MAX_ATTEMPTS} attempts`);
}

/** The public key registered for `deviceId`, or null. */
export async function publicKeyOf(db: D1Database, deviceId: string): Promise<Uint8Array | null> {
  const row = await db.prepare("SELECT public_key FROM devices WHERE id = ?").bind(deviceId).first<{ public_key: ArrayBuffer | number[] }>();
  if (!row) return null;
  // D1 returns BLOBs as arrays of numbers.
  return row.public_key instanceof ArrayBuffer ? new Uint8Array(row.public_key) : Uint8Array.from(row.public_key);
}
