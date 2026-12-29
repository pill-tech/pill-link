// The hot path: what a frame costs this object, and how fast credit comes back.
//
// - No attachment is written per frame: credit and counts changed by traffic are written once, within FLUSH_MS, and
//   always before the object could hibernate (its timer keeps it awake until then).
// - Credit for what drained to a device goes back as the hub's frame is forwarded, not a pump beat later, and no
//   pump runs while nothing is left in flight.
// - A stream's hub → device window starts at OPEN_WINDOW (as far as the hub's budgets have room over BASE_WINDOW) and
//   grows up to fourfold at a grant, up to MAX_STREAM_WINDOW, within the hub's WINDOW_GROWTH; data past the grown
//   window still ends the stream.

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
  BASE_WINDOW: number;
  MAX_HELD_TO_DEVICES: number;
  MAX_STREAM_WINDOW: number;
  WINDOW_GROWTH: number;
  MAX_FRAME: number;
  STREAM_IDLE_MS: number;
  PUMP_MAX_MS: number;
};
const { HubRelay, CODE, WINDOW, OPEN_WINDOW, BASE_WINDOW, MAX_HELD_TO_DEVICES, MAX_STREAM_WINDOW, WINDOW_GROWTH, MAX_FRAME, STREAM_IDLE_MS, PUMP_MAX_MS } = relayModule;

const FLUSH_MS = 2_000;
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

const FRAG = 512 * 1024;
/** What a lone stream's window grows by at its first grant: 4 → 8 MiB. */
const GROWS = MAX_STREAM_WINDOW - OPEN_WINDOW;

test("limits: 512 KiB fragments fit a frame; the Open window holds two; WINDOW keeps a 160 ms leg full", () => {
  assert.ok(MAX_FRAME >= 1 + FRAG + 16);
  assert.ok(MAX_FRAME < MiB, "under Cloudflare's 1 MiB message");
  assert.ok(BASE_WINDOW >= 2 * dataCost(MAX_FRAME));
  // A hub agrees 512 KiB only when two of its sealed frames fit the window a stream opens with: 1 MiB would not (2 × 524,433).
  assert.ok(2 * dataCost(1 + FRAG + 16) > MiB);
  assert.equal(BASE_WINDOW, 2 * MiB);
  assert.equal(OPEN_WINDOW, 4 * MiB);
  assert.equal(WINDOW, 8 * MiB);
  assert.equal(MAX_STREAM_WINDOW, 8 * MiB);
  assert.equal(WINDOW_GROWTH, 12 * MiB);
});

test("no attachment is written per frame while bytes are in flight; once nothing is, all of it at once, no timer left", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  // The device reads slowly: bytes stay in flight, the pump watches them.
  device.unsent = Number.MAX_SAFE_INTEGER;
  for (let i = 0; i < 50; i++) {
    await s.fromHub(1, 16 * 1024);
    await s.fromDevice(device, 16 * 1024);
  }
  assert.equal(s.writes(), 0, "100 frames in flight, no attachment written");
  assert.equal(device.sent.length, 50);
  assert.equal(s.hub.frames().filter((f) => f.kind === "data").length, 50);
  assert.notEqual(s.internals.flushTimer, undefined, "the backstop is armed while bytes are in flight");
  // It drains: the pump hands the credit back, finds nothing in flight, and writes at once.
  device.unsent = 0;
  s.tick(10);
  assert.equal(s.internals.pumpTimer, undefined, "nothing in flight: no pump");
  assert.equal(s.writes(), 2, "the hub's and the device's, once each");
  assert.equal(s.internals.flushTimer, undefined, "written at once: no timer keeps the object awake");
  const att = s.att(device) as { cr: number; ow: number; dr: number; w: number };
  assert.equal(att.cr, WINDOW - 50 * dataCost(16 * 1024));
  assert.equal(att.ow, att.dr, "all of it drained: only the coalesced remainder is owed");
  const granted = s.hub.windows().reduce((n, c) => n + c, 0);
  assert.equal(granted, 50 * dataCost(16 * 1024) - att.dr + (att.w - OPEN_WINDOW), "the rest went back, with the growth");
});

test("a burst that drains at once is written as it ends: the object is never kept awake for its writes", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  await s.fromHub(1, 16 * 1024);
  await s.fromDevice(device, 16 * 1024);
  assert.equal(s.internals.flushTimer, undefined, "no backstop left pending");
  assert.equal(s.internals.pumpTimer, undefined);
  assert.ok(s.writes() > 0, "written as the burst ended");
  assert.equal(s.att(device).cr, WINDOW - dataCost(16 * 1024));
});

test("credit for what drained goes back with the hub's frame: no pump beat, no pump left running", async (t) => {
  const s = setup(t);
  const frames = OPEN_WINDOW / 4 / FRAG;
  for (let i = 0; i < frames; i++) await s.fromHub(1, FRAG);
  // A quarter of the window drained: granted at once, with the window grown.
  assert.deepEqual(s.hub.windows(), [frames * dataCost(FRAG) + GROWS]);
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
  assert.deepEqual(s.hub.windows(), [2 * dataCost(FRAG) + GROWS]);
});

test("a stream's window grows to MAX_STREAM_WINDOW, and data past the grown window still ends it", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  // Fill the Open window, drained: grant + growth to 8 MiB.
  for (let i = 0; i < OPEN_WINDOW / 4 / FRAG; i++) await s.fromHub(1, FRAG);
  s.tick(FLUSH_MS);
  assert.equal(s.att(device).w, MAX_STREAM_WINDOW);
  // Now 8 MiB may be in flight to a device that stops reading.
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
  const grown = s.devices.map((d) => s.att(d).w! - BASE_WINDOW);
  // 12 MiB past the 2 MiB each has: the first two streams take 6 MiB each (→ 8 MiB). The others, sent nothing yet, gave
  // up the 2 MiB they opened with for it.
  assert.deepEqual(grown, [6 * MiB, 6 * MiB, 0, 0]);
  assert.equal(grown.reduce((a, b) => a + b, 0), WINDOW_GROWTH);
});

test("streams that went idle give their growth back: a later stream grows to 8 MiB, and an idle one shrinks as it pays it off", async (t) => {
  const streams = 4;
  const s = setup(t, streams);
  const growOnce = async (id: number) => {
    for (let i = 0; i < OPEN_WINDOW / 4 / FRAG; i++) await s.fromHub(id, FRAG);
  };
  for (let id = 1; id <= 3; id++) await growOnce(id);
  const w = () => s.devices.map((d) => s.att(d).w! - BASE_WINDOW);
  s.flush();
  assert.deepEqual(w(), [6 * MiB, 6 * MiB, 0, 0], "the budget spent first come");
  // Streams 1-3 send nothing for longer than STREAM_IDLE_MS; stream 4 starts moving bytes.
  s.tick(STREAM_IDLE_MS + 1);
  await growOnce(4);
  s.flush();
  assert.deepEqual(w(), [0, 0, 0, 6 * MiB], "the idle streams' growth is back in the budget: the new one grows to 8 MiB");
  // Stream 1 still may use the credit it holds (its old 8 MiB): taken, and its grants withhold the excess until paid off.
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
  // The hub held its old 8 MiB; it spent `fits` frames and got `back`: what it holds now is exactly the window the
  // relay counts (moving again, it grew back within the budget). Without the withholding it would hold 6 MiB more.
  assert.equal(MAX_STREAM_WINDOW - fits * dataCost(FRAG) + back, now.w);
  const grown = s.devices.map((d) => s.att(d).w! - BASE_WINDOW).reduce((x, y) => x + y, 0);
  assert.ok(grown <= WINDOW_GROWTH, `${grown} grown in all`);
});

test("a pump waiting on a slow device sees its last bytes drain within PUMP_MAX_MS, writes at once, and stops", async (t) => {
  const s = setup(t);
  const device = s.devices[0]!;
  assert.equal(PUMP_MAX_MS, 64);
  device.unsent = 2 * FRAG;
  await s.fromHub(1, FRAG);
  await s.fromHub(1, FRAG);
  // Nothing drains for a while: the pump backs off, never past PUMP_MAX_MS.
  s.tick(2_000);
  assert.notEqual(s.internals.pumpTimer, undefined);
  device.unsent = 0;
  s.tick(PUMP_MAX_MS);
  assert.equal(s.internals.pumpTimer, undefined, "seen within one slowest beat, and stopped");
  assert.equal(s.internals.flushTimer, undefined, "written at once: no timer left keeping the object up");
  assert.deepEqual(s.hub.windows(), [2 * dataCost(FRAG) + GROWS]);
});

test("a tunnel left idle for a while moves a full burst at once: the window it opened with is its own again", async (t) => {
  const s = setup(t, 2);
  s.tick(STREAM_IDLE_MS + 1);
  // Stream 2's first grants look for idle growth: stream 1's opening credit goes back to the budget.
  for (let i = 0; i < OPEN_WINDOW / 4 / FRAG; i++) await s.fromHub(2, FRAG);
  s.flush();
  assert.equal(s.att(s.devices[0]!).w, BASE_WINDOW);
  assert.equal(s.att(s.devices[0]!).sh, OPEN_WINDOW - BASE_WINDOW);
  const before = s.hub.windows().length;
  await s.fromHub(1, FRAG);
  s.flush();
  const one = s.att(s.devices[0]!);
  assert.equal(one.w, MAX_STREAM_WINDOW, "there is room: it takes it back, and grows");
  assert.equal(one.sh, 0);
  assert.deepEqual(s.hub.windows().slice(before), [dataCost(FRAG) + GROWS], "nothing is withheld");
});

type Opened = { fetch(request: Request): Promise<unknown> };

/** Opens `n` tunnels, each from its own address, on a relay with one hub: the windows their Open frames gave. */
async function openTunnels(t: TestContext, n: number) {
  const s = setup(t, 0);
  Object.assign(globalThis, {
    WebSocketPair: class {
      0 = new FakeSocket([], null);
      1 = new FakeSocket([], null);
    },
    Response: class {},
  });
  const relay = s.relay as unknown as Opened;
  const windows: number[] = [];
  for (let i = 0; i < n; i++) {
    await relay.fetch(new Request("https://do/v1/tunnel/hub", { headers: { "CF-Connecting-IP": `192.0.2.${i + 1}` } }));
    const open = s.hub.frames().filter((f) => f.kind === "open").at(-1)!;
    windows.push(open.window);
  }
  return { ...s, windows, sum: () => windows.reduce((a, b) => a + b, 0) };
}

test("strangers' tunnels, a handshake answered on each, never keep a real device's window under 8 MiB", async (t) => {
  const s = setup(t, 7);
  // Six tunnels anyone could open hold all the growth there is, and keep it fresh with small answers.
  for (let round = 0; round < 3; round++) {
    for (let id = 2; id <= 7; id++) await s.fromHub(id, 200);
    s.tick(STREAM_IDLE_MS / 2);
  }
  for (let i = 0; i < OPEN_WINDOW / 4 / FRAG; i++) await s.fromHub(1, FRAG);
  s.flush();
  assert.equal(s.att(s.devices[0]!).w, MAX_STREAM_WINDOW);
  const grown = s.devices.map((d) => s.att(d).w! - BASE_WINDOW).reduce((a, b) => a + b, 0);
  assert.ok(grown <= WINDOW_GROWTH, `${grown}`);
  // One that carried a real transfer keeps its own.
  const u = (id: number) => s.att(s.devices[id - 1]!).w;
  for (let i = 0; i < OPEN_WINDOW / 4 / FRAG; i++) await s.fromHub(2, FRAG);
  await s.fromHub(3, FRAG);
  s.flush();
  assert.equal(u(1), MAX_STREAM_WINDOW);
  assert.equal(u(2), MAX_STREAM_WINDOW);
});

test("tunnels open with 4 MiB while the hub's budgets have room, never under 2 MiB, and never past what may be held in all", async (t) => {
  const node = globalThis.Response;
  try {
    const s = await openTunnels(t, 14);
    assert.deepEqual(s.windows.slice(0, 6), Array(6).fill(OPEN_WINDOW), "six take all the growth there is");
    assert.equal(6 * (OPEN_WINDOW - BASE_WINDOW), WINDOW_GROWTH);
    assert.deepEqual(s.windows.slice(6), Array(8).fill(BASE_WINDOW));
    // Eight in full flight at once fit, as the budget promises.
    assert.equal(s.windows.slice(0, 8).reduce((a, b) => a + b, 0), MAX_HELD_TO_DEVICES);
  } finally {
    globalThis.Response = node;
  }
});
