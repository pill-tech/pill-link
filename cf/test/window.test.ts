// The hot path: what a frame costs this object, and how fast credit comes back.
//
// - No attachment is written per frame: credit and counts changed by traffic are written at once by the first event
//   after a pause (so a lone frame leaves no timer keeping the object up, and billed), then once each time the burst
//   pauses for QUIET_MS (within FLUSH_MS however long it runs), always before the object could hibernate.
// - Credit for what drained to a device goes back as the hub's frame is forwarded, not a pump beat later, and no
//   pump runs while nothing is left in flight.
// - A stream's hub → device window starts at OPEN_WINDOW and grows fourfold at a grant, up to MAX_STREAM_WINDOW,
//   within the hub's WINDOW_GROWTH; data past the grown window still ends the stream.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { type Frame, dataCost, decode, encode } from "../src/frame.ts";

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

type Relay = { webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void> };
const relayModule = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  CODE: Record<string, number>;
  WINDOW: number;
  OPEN_WINDOW: number;
  MAX_STREAM_WINDOW: number;
  WINDOW_GROWTH: number;
  MAX_FRAME: number;
  STREAM_IDLE_MS: number;
  FLUSH_MS: number;
  QUIET_MS: number;
};
const { HubRelay, CODE, WINDOW, OPEN_WINDOW, MAX_STREAM_WINDOW, WINDOW_GROWTH, MAX_FRAME, STREAM_IDLE_MS, FLUSH_MS, QUIET_MS } = relayModule;
const MiB = 1024 * 1024;

class FakeSocket {
  readonly tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  writes = 0;
  /** Unsent bytes: 0 drains at once; a number holds that many. */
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
    this.sent.push(typeof data === "string" ? data : data.slice());
  }
  close(code: number, reason: string): void {
    this.closed ??= { code, reason };
  }
  serializeAttachment(att: unknown): void {
    this.writes++;
    this.att = structuredClone(att);
  }
  deserializeAttachment(): unknown {
    return structuredClone(this.att);
  }
  frames(): Frame[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string").map((m) => decode(m));
  }
  windows(): number[] {
    return this.frames().flatMap((f) => (f.kind === "window" ? [f.credit] : []));
  }
}

function setup(t: TestContext, streams = 1) {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: "hub", o: "http://relay.test", ip: "ip", ch: "", at: now, sp: true, ns: streams + 1, hd: now, pr: 0,
  });
  const devices = Array.from(
    { length: streams },
    (_, i) =>
      new FakeSocket(["dev", `s:${i + 1}`], { r: "dev", s: "open", id: i + 1, cr: WINDOW, ow: 0, dr: 0, w: OPEN_WINDOW, ip: "ip", at: now }),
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
  const relay = new HubRelay(ctx, {});
  const internals = relay as unknown as { pumpTimer: unknown; flushTimer: unknown };
  const fromHub = (stream: number, size: number) =>
    relay.webSocketMessage(hub, encode({ kind: "data", stream, payload: new Uint8Array(size) }).slice().buffer as ArrayBuffer);
  const fromDevice = (device: FakeSocket, size: number) => relay.webSocketMessage(device, new Uint8Array(size).buffer);
  const writes = () => sockets.reduce((n, ws) => n + ws.writes, 0);
  const att = (ws: FakeSocket) => ws.deserializeAttachment() as Record<string, number> & { w?: number; sh?: number };
  const flush = () => (relay as unknown as { flush(): void }).flush();
  return { relay, hub, devices, fromHub, fromDevice, writes, att, internals, flush, tick: (ms: number) => t.mock.timers.tick(ms) };
}

const FRAG = 256 * 1024;

test("limits: 256 KiB fragments fit a frame; the Open window holds two; WINDOW keeps a 160 ms leg full", () => {
  assert.ok(MAX_FRAME >= 1 + FRAG + 16);
  assert.ok(MAX_FRAME < MiB, "under Cloudflare's 1 MiB message");
  assert.ok(OPEN_WINDOW >= 2 * dataCost(MAX_FRAME));
  assert.equal(WINDOW, 4 * MiB);
  assert.equal(MAX_STREAM_WINDOW, 4 * MiB);
});

test("no attachment is written per frame while bytes are in flight; once the pump finds none, all of it at once, no timer left", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  // The device reads slowly: bytes stay in flight, the pump watches them.
  device.unsent = Number.MAX_SAFE_INTEGER;
  for (let i = 0; i < 50; i++) {
    await s.fromHub(1, 16 * 1024);
    await s.fromDevice(device, 16 * 1024);
  }
  assert.equal(s.writes(), 2, "100 frames in flight: only the first, after a pause, wrote the hub's and the device's");
  assert.equal(device.sent.length, 50);
  assert.equal(s.hub.frames().filter((f) => f.kind === "data").length, 50);
  assert.notEqual(s.internals.flushTimer, undefined, "the burst's changes wait while bytes are in flight");
  // It drains: the pump hands the credit back, finds nothing in flight, and writes at once.
  device.unsent = 0;
  s.tick(10);
  assert.equal(s.internals.pumpTimer, undefined, "nothing in flight: no pump");
  assert.equal(s.writes(), 4, "the hub's and the device's, once each, as the pump stopped");
  assert.equal(s.internals.flushTimer, undefined, "written at once: no timer keeps the object awake");
  const att = s.att(device) as { cr: number; ow: number; dr: number; w: number };
  assert.equal(att.cr, WINDOW - 50 * dataCost(16 * 1024));
  assert.equal(att.ow, att.dr, "all of it drained: only the coalesced remainder is owed");
  const granted = s.hub.windows().reduce((n, c) => n + c, 0);
  assert.equal(granted, 50 * dataCost(16 * 1024) - att.dr + (att.w - OPEN_WINDOW), "the rest went back, with the growth");
});

test("a burst that drains at once (nothing for the pump) is written once it pauses, never once per frame, kept up QUIET_MS at most", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  for (let i = 0; i < 20; i++) {
    await s.fromHub(1, 16 * 1024);
    await s.fromDevice(device, 16 * 1024);
  }
  assert.equal(s.internals.pumpTimer, undefined);
  assert.equal(s.writes(), 2, "the first event's, after a pause; none per frame since");
  s.tick(QUIET_MS);
  assert.equal(s.internals.flushTimer, undefined, "no timer left pending");
  assert.equal(s.writes(), 4);
  assert.equal(s.att(device).cr, WINDOW - 20 * dataCost(16 * 1024));
});

test("a lone frame after a pause is written as it goes and leaves no timer behind", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  await s.fromDevice(device, 100);
  assert.equal(s.writes(), 1, "the device's credit, at once");
  assert.equal(s.internals.flushTimer, undefined);
  assert.equal(s.internals.pumpTimer, undefined);
  s.tick(QUIET_MS);
  await s.fromHub(1, 100);
  assert.equal(s.writes(), 3, "the hub's liveness and the device's window, at once again");
  assert.equal(s.internals.flushTimer, undefined, "nothing keeps the object from hibernating");
  assert.equal(s.att(device).cr, WINDOW - dataCost(100));
});

test("a burst that never pauses is still written every FLUSH_MS, and its last changes QUIET_MS after it ends", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  await s.fromDevice(device, 100);
  const first = s.writes();
  const step = QUIET_MS / 2;
  for (let at = 0; at < FLUSH_MS + step; at += step) {
    s.tick(step);
    await s.fromDevice(device, 100);
  }
  assert.equal(s.writes(), first + 1, "one write of the device's, FLUSH_MS into the burst");
  const sent = s.hub.frames().filter((f) => f.kind === "data").length;
  s.tick(QUIET_MS);
  assert.equal(s.writes(), first + 2, "and its last changes once it paused");
  assert.equal(s.att(device).cr, WINDOW - sent * dataCost(100), "what was written is what was spent");
  assert.equal(s.internals.flushTimer, undefined);
});

test("credit for what drained goes back with the hub's frame: no pump beat, no pump left running", async (t) => {
  const s = setup(t);
  const frames = OPEN_WINDOW / 4 / FRAG;
  for (let i = 0; i < frames; i++) await s.fromHub(1, FRAG);
  // A quarter of the window drained: granted at once, with the window grown fourfold.
  assert.deepEqual(s.hub.windows(), [frames * dataCost(FRAG) + 3 * OPEN_WINDOW]);
  assert.equal(s.internals.pumpTimer, undefined, "nothing in flight: no pump");
});

test("bytes that have not drained are still handed back by the pump, once they do", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  device.unsent = 2 * FRAG;
  await s.fromHub(1, FRAG);
  await s.fromHub(1, FRAG);
  assert.deepEqual(s.hub.windows(), []);
  assert.notEqual(s.internals.pumpTimer, undefined, "the pump watches the device socket");
  device.unsent = 0;
  s.tick(10);
  assert.deepEqual(s.hub.windows(), [2 * dataCost(FRAG) + 3 * OPEN_WINDOW]);
});

test("a stream's window grows to MAX_STREAM_WINDOW, and data past the grown window still ends it", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  // Fill the Open window, drained: grant + growth to 4 MiB.
  for (let i = 0; i < OPEN_WINDOW / 4 / FRAG; i++) await s.fromHub(1, FRAG);
  s.tick(FLUSH_MS);
  assert.equal(s.att(device).w, MAX_STREAM_WINDOW);
  // Now 4 MiB may be in flight to a device that stops reading.
  device.unsent = Number.MAX_SAFE_INTEGER;
  const fits = Math.floor(MAX_STREAM_WINDOW / dataCost(FRAG));
  for (let i = 0; i < fits; i++) await s.fromHub(1, FRAG);
  assert.equal(device.closed, null, "a whole grown window is the hub's to use");
  await s.fromHub(1, FRAG);
  assert.deepEqual(device.closed, { code: CODE.PROTOCOL, reason: "data beyond the window" });
});

test("windows grow only within the hub's WINDOW_GROWTH, together", async (t) => {
  const streams = 4;
  const s = setup(t, streams);
  for (let id = 1; id <= streams; id++) {
    for (let i = 0; i < OPEN_WINDOW / 4 / FRAG; i++) await s.fromHub(id, FRAG);
  }
  s.tick(FLUSH_MS);
  const grown = s.devices.map((d) => s.att(d).w! - OPEN_WINDOW);
  // 8 MiB of growth: the first two streams grow 3 MiB each, the third the 2 MiB left, the fourth none.
  assert.deepEqual(grown, [3 * MiB, 3 * MiB, 2 * MiB, 0]);
  assert.equal(grown.reduce((a, b) => a + b, 0), WINDOW_GROWTH);
});

test("streams that went idle give their growth back: a later stream grows to 4 MiB, and an idle one shrinks as it pays it off", async (t) => {
  const streams = 4;
  const s = setup(t, streams);
  const growOnce = async (id: number) => {
    for (let i = 0; i < OPEN_WINDOW / 4 / FRAG; i++) await s.fromHub(id, FRAG);
  };
  for (let id = 1; id <= 3; id++) await growOnce(id);
  const w = () => s.devices.map((d) => (s.att(d).w ?? OPEN_WINDOW) - OPEN_WINDOW);
  s.flush();
  assert.deepEqual(w(), [3 * MiB, 3 * MiB, 2 * MiB, 0], "the budget spent first come");
  // Streams 1-3 send nothing for longer than STREAM_IDLE_MS; stream 4 starts moving bytes.
  s.tick(STREAM_IDLE_MS + 1);
  await growOnce(4);
  s.flush();
  assert.deepEqual(w(), [0, 0, 0, 3 * MiB], "the idle streams' growth is back in the budget: the new one grows to 4 MiB");
  // Stream 1 still may use the credit it holds (its old 4 MiB): taken, and its grants withhold the excess until paid off.
  const one = s.devices[0]!;
  one.unsent = Number.MAX_SAFE_INTEGER;
  const before = s.hub.windows().length;
  const fits = Math.floor(MAX_STREAM_WINDOW / dataCost(FRAG));
  for (let i = 0; i < fits; i++) await s.fromHub(1, FRAG);
  assert.equal(one.closed, null, "the credit it was given is still good");
  one.unsent = 0;
  s.tick(10);
  const back = s.hub.windows().slice(before).reduce((n, c) => n + c, 0);
  s.flush();
  const now = s.att(one);
  assert.equal(now.sh ?? 0, 0, "paid off");
  // The hub held its old 4 MiB; it spent `fits` frames and got `back`: what it holds now is exactly the window the
  // relay counts (moving again, it grew back within the budget). Without the withholding it would hold 3 MiB more.
  assert.equal(MAX_STREAM_WINDOW - fits * dataCost(FRAG) + back, now.w);
  const grown = s.devices.map((d) => (s.att(d).w ?? OPEN_WINDOW) - OPEN_WINDOW).reduce((x, y) => x + y, 0);
  assert.ok(grown <= WINDOW_GROWTH, `${grown} grown in all`);
});
