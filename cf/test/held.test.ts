// What the real HubRelay holds for one hub, per direction: device → hub
// (queued for the hub's credit) and hub → device (written, not yet drained)
// each have a budget of their own, so devices flooding a hub that grants
// nothing can never end the hub's streams to other devices; and a full
// device budget gives up its largest queue, not a well-behaved sender.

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

type Relay = {
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
  webSocketClose(ws: FakeSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
};
const relayModule = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  MAX_HELD_FROM_DEVICES: number;
  MAX_HELD_TO_DEVICES: number;
  MAX_QUEUED_PER_STREAM: number;
  MAX_HUB_BUFFERED: number;
  MAX_HELD_TOTAL: number;
  OPEN_WINDOW: number;
  BASE_WINDOW: number;
  WINDOW_GROWTH: number;
};
const { HubRelay, MAX_HELD_FROM_DEVICES, MAX_HELD_TO_DEVICES, MAX_QUEUED_PER_STREAM, MAX_HUB_BUFFERED, MAX_HELD_TOTAL, OPEN_WINDOW, BASE_WINDOW, WINDOW_GROWTH } =
  relayModule;
/** The hub's window toward a device on a stream that has not grown (nothing drains here, so none grows). */
const WINDOW = OPEN_WINDOW;
const FULL = { code: 4029, reason: "relay buffer full" };
/** A device frame: 16,000 bytes. */
const PAYLOAD = 16_000;
const COST = dataCost(PAYLOAD);

class FakeSocket {
  readonly tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  /** Never drains: everything sent stays unsent (and the pump does not run here: timers are mocked, never ticked). */
  get bufferedAmount(): number {
    return this.sent.reduce((n, m) => n + (typeof m === "string" ? m.length : m.byteLength), 0);
  }
  private att: unknown;
  constructor(tags: string[], att: unknown) {
    this.tags = tags;
    this.att = structuredClone(att);
  }
  send(data: string | Uint8Array): void {
    if (this.closed) throw new Error("closed");
    this.sent.push(typeof data === "string" ? data : data.slice());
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
  frames(): Frame[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string").map((m) => decode(m));
  }
  /** Binary messages this (device) socket was sent. */
  payloads(): Uint8Array[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string");
  }
}

/** A relay with one authenticated hub and `n` open streams (1..n), none holding the hub's credit. */
function setup(t: TestContext, n: number) {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: "hub", o: "http://relay.test", ip: "ip", ch: "", at: now, sp: true, ns: n + 1, hd: now, pr: 0,
  });
  const devices = Array.from(
    { length: n },
    (_, i) => new FakeSocket(["dev", `s:${i + 1}`], { r: "dev", s: "open", id: i + 1, cr: 0, ow: 0, dr: 0, w: OPEN_WINDOW, ip: "ip", at: now }),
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
  const held = () => {
    const r = relay as unknown as { heldFromDevices: number; heldToDevices: number };
    return { from: r.heldFromDevices, to: r.heldToDevices };
  };
  /** `device` sends one frame of `size` bytes toward the hub. */
  const fromDevice = (device: FakeSocket, size = PAYLOAD) => relay.webSocketMessage(device, new Uint8Array(size).buffer);
  /** The hub sends `size` bytes to stream `stream`. */
  const fromHub = (stream: number, size: number) =>
    relay.webSocketMessage(hub, encode({ kind: "data", stream, payload: new Uint8Array(size) }).slice().buffer as ArrayBuffer);
  return { relay, hub, devices, held, fromDevice, fromHub };
}

/** Frames of PAYLOAD that one stream may queue. */
const PER_STREAM = Math.floor(MAX_QUEUED_PER_STREAM / COST);

/** Streams that fill the device budget between them, each well under its own cap. */
const FILLERS = 3;
/** Frames of PAYLOAD each filler's share of the budget holds. */
const PER_FILLER = Math.floor(MAX_HELD_FROM_DEVICES / FILLERS / COST);

test("the budgets: 12 MiB from devices, 8 MiB per stream, 28 MiB to devices, 8 MiB in the hub socket: 48 MiB in all", () => {
  assert.equal(MAX_QUEUED_PER_STREAM, 8 * 1024 * 1024);
  assert.equal(MAX_HELD_FROM_DEVICES, 12 * 1024 * 1024);
  assert.equal(MAX_HELD_TO_DEVICES, 28 * 1024 * 1024);
  assert.equal(MAX_HUB_BUFFERED, 8 * 1024 * 1024);
  // Unsent socket bytes count toward the 128 MiB isolate (workerd#8477): the three stay within 48 MiB.
  assert.equal(MAX_HELD_TO_DEVICES + MAX_HELD_FROM_DEVICES + MAX_HUB_BUFFERED, 48 * 1024 * 1024);
  assert.ok(MAX_HELD_TO_DEVICES + MAX_HELD_FROM_DEVICES + MAX_HUB_BUFFERED <= MAX_HELD_TOTAL);
  assert.equal(MAX_HELD_TOTAL, 48 * 1024 * 1024);
  assert.ok(PER_FILLER * COST < MAX_QUEUED_PER_STREAM);
});

test("a full device budget evicts the largest queue, not the small sender", async (t) => {
  const { hub, devices, held, fromDevice } = setup(t, FILLERS + 1);
  const big = devices.slice(0, FILLERS);
  const c = devices[FILLERS]!;
  // All but one frame of each share: the budget is all but FILLERS frames full, and no stream is at its own cap.
  for (const d of big) for (let i = 0; i < PER_FILLER - 1; i++) await fromDevice(d);
  assert.equal(held().from, FILLERS * (PER_FILLER - 1) * COST);
  for (const d of big) assert.equal(d.closed, null);
  // The small stream keeps sending; once the budget is full, the largest (the first of equals) goes.
  const a = big[0]!;
  let sent = 0;
  while (a.closed === null && sent < 1000) {
    await fromDevice(c);
    sent++;
    assert.ok(held().from <= MAX_HELD_FROM_DEVICES, `${held().from}`);
  }
  assert.deepEqual(a.closed, FULL);
  for (const d of big.slice(1)) assert.equal(d.closed, null);
  assert.equal(c.closed, null, "the well-behaved sender is never the one closed");
  assert.equal(held().from, ((FILLERS - 1) * (PER_FILLER - 1) + sent) * COST);
  const closes = hub.frames().filter((f) => f.kind === "close");
  assert.deepEqual(closes, [{ kind: "close", stream: 1, code: FULL.code, reason: FULL.reason }]);
});

test("the stream holding the most, when it is the sender, closes itself and nobody else", async (t) => {
  const n = FILLERS + 1;
  const { devices, held, fromDevice } = setup(t, n);
  // Round robin: whoever tips the budget over holds one frame more than the others.
  let closed: FakeSocket | undefined;
  let tipper: FakeSocket | undefined;
  let frames = 0;
  for (let i = 0; i < 10_000 && !closed; i++) {
    frames++;
    tipper = devices[i % n]!;
    await fromDevice(tipper);
    closed = devices.find((d) => d.closed !== null);
    assert.ok(held().from <= MAX_HELD_FROM_DEVICES);
  }
  assert.ok(closed);
  assert.equal(closed, tipper);
  assert.deepEqual(closed.closed, FULL);
  assert.equal(devices.filter((d) => d.closed !== null).length, 1);
  // The budget tipped it, not the per-stream cap: no stream held anywhere near its own cap.
  assert.ok(frames * COST > MAX_HELD_FROM_DEVICES);
  assert.ok(Math.ceil(frames / n) * COST < MAX_QUEUED_PER_STREAM);
  // What the others hold is still held; the closed stream's queue is let go.
  assert.equal(held().from, (frames - Math.ceil(frames / n)) * COST);
});

test("a stream past its own 8 MiB closes itself, whatever the budget", async (t) => {
  const { devices, held, fromDevice } = setup(t, 1);
  const a = devices[0]!;
  for (let i = 0; i < PER_STREAM; i++) await fromDevice(a);
  assert.equal(a.closed, null);
  await fromDevice(a);
  assert.deepEqual(a.closed, FULL);
  assert.equal(held().from, 0, "its queue is let go");
});

test("devices flooding the hub cannot end the hub's streams to other devices", async (t) => {
  // Four flooders each queue a third of the budget (more than it in all: the fourth evicts the first),
  // then the hub writes a window's worth to a fifth device.
  const { devices, held, fromDevice, fromHub } = setup(t, 5);
  const flooders = devices.slice(0, 4);
  for (const d of flooders) for (let i = 0; i < PER_FILLER && d.closed === null; i++) await fromDevice(d);
  assert.deepEqual(flooders[0]!.closed, FULL, "the largest queue gave way");
  assert.ok(held().from <= MAX_HELD_FROM_DEVICES);
  assert.ok(held().from > MAX_HELD_FROM_DEVICES - 2 * COST, "the device budget is full");
  const innocent = devices[4]!;
  const size = WINDOW / 8 - dataCost(0);
  for (let i = 0; i < 8; i++) await fromHub(5, size);
  assert.equal(innocent.closed, null);
  assert.equal(innocent.payloads().length, 8);
  assert.equal(held().to, WINDOW);
});

test("the hub → device budget is its own: the stream that would pass it closes, device data still queues", async (t) => {
  const streams = MAX_HELD_TO_DEVICES / WINDOW;
  const { devices, held, fromDevice, fromHub } = setup(t, streams + 2);
  const size = WINDOW / 8 - dataCost(0);
  // An Open window on each of 7 streams that never drain: exactly the budget.
  for (let s = 1; s <= streams; s++) for (let i = 0; i < 8; i++) await fromHub(s, size);
  assert.equal(held().to, MAX_HELD_TO_DEVICES);
  for (const d of devices.slice(0, streams)) assert.equal(d.closed, null);
  // One more byte toward another device is over.
  await fromHub(streams + 1, 1);
  assert.deepEqual(devices[streams]!.closed, FULL);
  assert.equal(held().to, MAX_HELD_TO_DEVICES);
  // The other direction has its whole budget.
  const sender = devices[streams + 1]!;
  for (let i = 0; i < PER_STREAM; i++) await fromDevice(sender);
  assert.equal(sender.closed, null);
  assert.equal(held().from, PER_STREAM * COST);
});

test("neither budget drifts: every stream closing gives back exactly what it held", async (t) => {
  const { relay, hub, devices, held, fromDevice, fromHub } = setup(t, 4);
  const size = WINDOW / 8 - dataCost(0);
  for (const [i, d] of devices.entries()) {
    for (let k = 0; k < 10; k++) await fromDevice(d);
    for (let k = 0; k < 4; k++) await fromHub(i + 1, size);
  }
  assert.equal(held().from, 40 * COST);
  assert.equal(held().to, 4 * 2 * WINDOW / 4);
  // Closed every way the relay knows: by the device, by the hub, and by a limit.
  await relay.webSocketClose(devices[0]!, 1000, "bye", true);
  assert.deepEqual(held(), { from: 30 * COST, to: 3 * 2 * WINDOW / 4 });
  await relay.webSocketMessage(hub, encode({ kind: "close", stream: 2, code: 1000, reason: "done" }).slice().buffer as ArrayBuffer);
  assert.deepEqual(devices[1]!.closed, { code: 1000, reason: "done" });
  assert.deepEqual(held(), { from: 20 * COST, to: 2 * 2 * WINDOW / 4 });
  await relay.webSocketMessage(devices[2]!, "text");
  assert.equal(devices[2]!.closed?.code, 1003);
  assert.deepEqual(held(), { from: 10 * COST, to: 1 * 2 * WINDOW / 4 });
  await relay.webSocketClose(devices[3]!, 1006, "", false);
  assert.deepEqual(held(), { from: 0, to: 0 });
});

test("8 slow downloaders in full flight (two grown to 8 MiB) and 3 uploaders with 6 MiB each unanswered: nobody is refused", async (t) => {
  const MiB = 1024 * 1024;
  const GROWN = 8 * MiB;
  const downloaders = 8;
  const uploaders = 3;
  const { hub, devices, held, fromDevice, fromHub } = setup(t, downloaders + uploaders + 1);
  // Two streams already grew their window to 8 MiB (growth is the hub's to hand out, 12 MiB in all); six are at 2 MiB.
  for (const [i, d] of devices.entries()) {
    const att = d.deserializeAttachment() as Record<string, unknown>;
    d.serializeAttachment({ ...att, w: i < 2 ? GROWN : BASE_WINDOW });
  }
  assert.equal(2 * (GROWN - BASE_WINDOW), WINDOW_GROWTH, "all the growth there is");
  // Uploaders hold the hub's credit (welcome's window), as a line does.
  for (const d of devices.slice(downloaders, downloaders + uploaders)) {
    const att = d.deserializeAttachment() as Record<string, unknown>;
    d.serializeAttachment({ ...att, cr: 8 * MiB });
  }
  const frame = 512 * 1024 - dataCost(0); // one 512 KiB frame's cost
  // Every downloader's window, to devices that read nothing.
  for (let s = 1; s <= downloaders; s++) {
    const window = s <= 2 ? GROWN : BASE_WINDOW;
    for (let i = 0; i < window / (512 * 1024); i++) await fromHub(s, frame);
  }
  assert.equal(held().to, 2 * GROWN + 6 * BASE_WINDOW);
  assert.equal(held().to, MAX_HELD_TO_DEVICES, "eight streams in full flight: exactly the budget");
  // Three uploaders, 6 MiB of 512 KiB pieces each (18 MiB), toward a hub whose socket fills at 8 MiB and is never
  // read: the rest waits here, within the 12 MiB device budget (20 MiB in all).
  for (let k = 0; k < 12; k++) {
    for (const d of devices.slice(downloaders, downloaders + uploaders)) await fromDevice(d, 512 * 1024);
  }
  for (const d of devices.slice(0, downloaders + uploaders)) assert.equal(d.closed, null);
  assert.ok(held().from > 0, "what the hub socket could not take waits here");
  assert.ok(held().from <= MAX_HELD_FROM_DEVICES);
  assert.equal(hub.closed, null);
  // One more downloader frame anywhere is past the hub → device budget: only that stream closes.
  const extra = devices[downloaders + uploaders]!;
  await fromHub(downloaders + uploaders + 1, 1);
  assert.deepEqual(extra.closed, FULL);
  for (const d of devices.slice(0, downloaders + uploaders)) assert.equal(d.closed, null);
});
