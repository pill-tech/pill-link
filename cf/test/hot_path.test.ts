// The hot path of Phase 3b: a hub's fair-use byte bucket (4029, no timer),
// hub → device data forwarded without a copy (and only its own bytes), and a
// pump that keeps its fastest beat while a large frame drains mid-way.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { type Frame, HEADER_LEN, decode, encode } from "../src/frame.ts";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
Object.assign(globalThis, {
  WebSocketRequestResponsePair: class {
    constructor(_request: string, _response: string) {}
  },
});

type Relay = {
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
};
type ByteBucketLike = { take(bytes: number, now: number): boolean; tokens: number };
const relayModule = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  ByteBucket: new (burst: number, perSec: number, now: number) => ByteBucketLike;
  CODE: Record<string, number>;
  HUB_BYTES_BURST: number;
  HUB_BYTES_PER_SEC: number;
  HUB_RATE_LIMIT: string;
  PUMP_MIN_MS: number;
  MAX_FRAME: number;
};
const { HubRelay, ByteBucket, CODE, HUB_BYTES_BURST, HUB_BYTES_PER_SEC, HUB_RATE_LIMIT, PUMP_MIN_MS, MAX_FRAME } = relayModule;

const MiB = 1024 * 1024;
const WRITE_TIMEOUT_MS = 1_000;

class FakeSocket {
  readonly tags: string[];
  /** Exactly what was passed to send, uncopied. */
  readonly raw: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  unsent = 0;
  private att: unknown;
  constructor(tags: string[], att: unknown) {
    this.tags = tags;
    this.att = structuredClone(att);
  }
  get bufferedAmount(): number {
    return this.unsent;
  }
  send(data: string | Uint8Array): void {
    if (this.closed) throw new Error("closed");
    this.raw.push(data);
  }
  close(code: number, reason: string): void {
    this.closed ??= { code, reason };
  }
  serializeAttachment(att: unknown): void {
    this.att = structuredClone(att);
  }
  deserializeAttachment(): unknown {
    return structuredClone(this.att);
  }
  /** Binary messages, as the peer would receive them: only each view's own bytes. */
  received(): Uint8Array[] {
    return this.raw.filter((m): m is Uint8Array => typeof m !== "string").map((m) => m.slice());
  }
  frames(): Frame[] {
    return this.received().map((m) => decode(m));
  }
}

function setup(t: TestContext, env: Record<string, string> = {}, streams = 2) {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: "hub", o: "http://relay.test", ip: "ip", ch: "", at: now, sp: true, ns: streams + 1, hd: now, pr: 0,
  });
  const devices = Array.from(
    { length: streams },
    (_, i) => new FakeSocket(["dev", `s:${i + 1}`], { r: "dev", s: "open", id: i + 1, cr: 8 * MiB, ow: 0, dr: 0, ip: "ip", at: now }),
  );
  const sockets = [hub, ...devices];
  const ctx = {
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: () => {},
    storage: {
      getAlarm: async () => null,
      setAlarm: async () => {},
      deleteAlarm: async () => {},
      get: async () => undefined,
      put: async () => {},
      delete: async () => {},
    },
  };
  const relay = new HubRelay(ctx, { PILL_LINK_WRITE_TIMEOUT_MS: String(WRITE_TIMEOUT_MS), ...env });
  const internals = relay as unknown as { pumpTimer: unknown; pumpDelay: number; pumpDueAt: number };
  const fromDevice = (device: FakeSocket, size: number) => relay.webSocketMessage(device, new Uint8Array(size).buffer);
  const fromHub = (stream: number, payload: Uint8Array) =>
    relay.webSocketMessage(hub, encode({ kind: "data", stream, payload }).slice().buffer as ArrayBuffer);
  return { relay, hub, devices, internals, fromDevice, fromHub, tick: (ms: number) => t.mock.timers.tick(ms) };
}

// ------------------------------------------------------------ fair use

test("the byte bucket: a burst at once, then its rate, refilled lazily", () => {
  const b = new ByteBucket(4 * MiB, MiB, 0);
  assert.ok(b.take(4 * MiB, 0), "the whole burst at once");
  assert.ok(!b.take(1, 0), "then nothing");
  assert.ok(!b.take(MiB, 999));
  assert.ok(b.take(MiB, 1000), "a second refills its rate");
  assert.ok(b.take(4 * MiB, 1000 + 4 * 1000), "never more than the burst");
  assert.ok(!b.take(1, 1000 + 4 * 1000));
  // Time that goes backwards refills nothing.
  assert.ok(!b.take(1, 0));
});

test("fair-use defaults: 2 GiB at once and 100 MiB/s, past any real transfer", () => {
  assert.equal(HUB_BYTES_BURST, 2 * 1024 * MiB);
  assert.equal(HUB_BYTES_PER_SEC, 100 * MiB);
  const b = new ByteBucket(HUB_BYTES_BURST, HUB_BYTES_PER_SEC, 0);
  // A 2 GiB file at once, then a minute at 100 MiB/s.
  assert.ok(b.take(2 * 1024 * MiB, 0));
  for (let s = 1; s <= 60; s++) assert.ok(b.take(100 * MiB, s * 1000), `second ${s}`);
});

test("a hub past its burst: the stream that tips it closes 4029, the hub and other streams stay", async (t) => {
  const s = setup(t, { PILL_LINK_HUB_BYTES_BURST: String(MiB), PILL_LINK_HUB_BYTES_PER_SEC: String(64 * 1024) });
  const [a, b] = s.devices as [FakeSocket, FakeSocket];
  const frame = 64 * 1024;
  // The burst passes: 16 frames of 64 KiB, half each way.
  for (let i = 0; i < 8; i++) await s.fromDevice(a, frame);
  for (let i = 0; i < 8; i++) await s.fromHub(2, new Uint8Array(frame));
  assert.equal(s.hub.frames().filter((f) => f.kind === "data").length, 8);
  assert.equal(b.received().length, 8);
  assert.equal(a.closed, null);
  assert.equal(b.closed, null);
  // One byte more, either way, is over: that stream closes 4029.
  await s.fromDevice(a, 1);
  assert.deepEqual(a.closed, { code: CODE.LIMIT, reason: HUB_RATE_LIMIT });
  assert.deepEqual(s.hub.frames().filter((f) => f.kind === "close"), [
    { kind: "close", stream: 1, code: CODE.LIMIT, reason: HUB_RATE_LIMIT },
  ]);
  await s.fromHub(2, new Uint8Array(1));
  assert.deepEqual(b.closed, { code: CODE.LIMIT, reason: HUB_RATE_LIMIT });
  assert.equal(b.received().length, 8, "the frame past it never went");
  assert.equal(s.hub.closed, null, "the hub itself stays");
});

test("a hub past its burst gets its rate back as time passes: sustained refill, no timer", async (t) => {
  const s = setup(t, { PILL_LINK_HUB_BYTES_BURST: String(MiB), PILL_LINK_HUB_BYTES_PER_SEC: String(64 * 1024) }, 3);
  const [a, b, c] = s.devices as [FakeSocket, FakeSocket, FakeSocket];
  for (let i = 0; i < 16; i++) await s.fromDevice(a, 64 * 1024);
  assert.equal(a.closed, null);
  assert.equal(s.internals.pumpTimer, undefined, "the bucket keeps no timer");
  // A second later: 64 KiB more, and not a byte past it.
  s.tick(1_000);
  await s.fromDevice(b, 64 * 1024);
  assert.equal(b.closed, null);
  await s.fromDevice(c, 1);
  assert.deepEqual(c.closed, { code: CODE.LIMIT, reason: HUB_RATE_LIMIT });
  assert.equal(a.closed, null);
  assert.equal(b.closed, null);
});

// ------------------------------------------------------------ zero copy

test("hub → device data goes uncopied, and only its own bytes: never the frame header before it", async (t) => {
  const s = setup(t);
  const payload = new Uint8Array(1000).map((_, i) => (i * 7 + 3) & 255);
  // A header that would show if the view's buffer were sent whole.
  await s.fromHub(1, payload);
  const sent = s.devices[0]!.raw[0];
  assert.ok(sent instanceof Uint8Array);
  // A view into the hub's message, past its header: no copy was made.
  assert.equal(sent.byteOffset, HEADER_LEN);
  assert.equal(sent.byteLength, payload.length);
  assert.ok(sent.buffer.byteLength > sent.byteLength, "the hub's whole message is behind the view");
  // What the view shows (and what workerd sends: the view's range) is exactly the payload.
  assert.deepEqual(new Uint8Array(sent.buffer, sent.byteOffset, sent.byteLength), payload);
  assert.deepEqual(s.devices[0]!.received(), [payload]);
  // The header bytes are in the buffer, outside the view.
  const header = new Uint8Array(sent.buffer, 0, HEADER_LEN);
  assert.equal(header[0], 2, "the Data kind sits before the view, never in it");
});

test("a 512 KiB fragment's frame passes the relay; one byte past MAX_FRAME does not", async (t) => {
  const s = setup(t);
  await s.fromHub(1, new Uint8Array(512 * 1024 + 17));
  assert.equal(s.devices[0]!.received().length, 1);
  assert.ok(MAX_FRAME >= 512 * 1024 + 17);
  await s.fromHub(2, new Uint8Array(MAX_FRAME + 1));
  assert.equal(s.hub.closed?.code, CODE.PROTOCOL);
});

// ------------------------------------------------------------ the pump

test("a large frame draining mid-way keeps the pump at its fastest beat and the stream alive", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  const size = 512 * 1024;
  device.unsent = size;
  await s.fromHub(1, new Uint8Array(size));
  // The device drains 512 bytes every beat: never a whole frame within the write timeout, but always moving.
  for (let ms = 0; ms < 3 * WRITE_TIMEOUT_MS; ms += PUMP_MIN_MS) {
    device.unsent -= 512;
    s.tick(PUMP_MIN_MS);
    assert.equal(s.internals.pumpDelay, PUMP_MIN_MS, `beat at ${ms} ms`);
  }
  assert.equal(device.closed, null, "a device that reads, however slowly, is reading");
  // It stops reading altogether: 4008 after the write timeout.
  for (let ms = 0; ms < WRITE_TIMEOUT_MS + 200; ms += 10) s.tick(10);
  assert.deepEqual(device.closed, { code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" });
});

test("new bytes in flight bring a backed-off pump beat forward", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  device.unsent = Number.MAX_SAFE_INTEGER;
  await s.fromHub(1, new Uint8Array(16 * 1024));
  // Nothing drains: the beat backs off.
  for (let ms = 0; ms < 500; ms += 1) s.tick(1);
  assert.ok(s.internals.pumpDelay > PUMP_MIN_MS, `${s.internals.pumpDelay}`);
  // The other stream gets data: its bytes are looked at within PUMP_MIN_MS, not a backed-off beat later.
  s.devices[1]!.unsent = 16 * 1024;
  await s.fromHub(2, new Uint8Array(16 * 1024));
  assert.ok(s.internals.pumpDueAt - Date.now() <= PUMP_MIN_MS, `${s.internals.pumpDueAt - Date.now()} ms`);
});
