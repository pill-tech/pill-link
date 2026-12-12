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
  WINDOW: number;
};
const { HubRelay, MAX_HELD_FROM_DEVICES, MAX_HELD_TO_DEVICES, WINDOW } = relayModule;

/** The relay's per-stream queue cap (1 MiB). */
const MAX_QUEUED_PER_STREAM = 1024 * 1024;
const FULL = { code: 4029, reason: "relay buffer full" };
/** A device frame: 16,000 bytes. */
const PAYLOAD = 16_000;
const COST = dataCost(PAYLOAD);

class FakeSocket {
  readonly tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  /** Never drains (the pump does not run here anyway: timers are mocked and never ticked). */
  readonly bufferedAmount = 0;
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
    (_, i) => new FakeSocket(["dev", `s:${i + 1}`], { r: "dev", s: "open", id: i + 1, cr: 0, ow: 0, dr: 0, ip: "ip", at: now }),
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

test("the budgets: 2 MiB each way", () => {
  assert.equal(MAX_HELD_FROM_DEVICES, 2 * 1024 * 1024);
  assert.equal(MAX_HELD_TO_DEVICES, 2 * 1024 * 1024);
});

test("a full device budget evicts the largest queue, not the small sender", async (t) => {
  const { hub, devices, held, fromDevice } = setup(t, 3);
  const [a, b, c] = devices as [FakeSocket, FakeSocket, FakeSocket];
  for (let i = 0; i < PER_STREAM; i++) await fromDevice(a);
  for (let i = 0; i < PER_STREAM; i++) await fromDevice(b);
  assert.equal(held().from, 2 * PER_STREAM * COST);
  assert.equal(a.closed, null);
  assert.equal(b.closed, null);
  // The small stream keeps sending; once the budget is full, the largest (A, first of two equal) goes.
  let sent = 0;
  while (a.closed === null && sent < 100) {
    await fromDevice(c);
    sent++;
    assert.ok(held().from <= MAX_HELD_FROM_DEVICES, `${held().from}`);
  }
  assert.deepEqual(a.closed, FULL);
  assert.equal(b.closed, null);
  assert.equal(c.closed, null, "the well-behaved sender is never the one closed");
  assert.equal(held().from, (PER_STREAM + sent) * COST);
  const closes = hub.frames().filter((f) => f.kind === "close");
  assert.deepEqual(closes, [{ kind: "close", stream: 1, code: FULL.code, reason: FULL.reason }]);
});

test("the stream holding the most, when it is the sender, closes itself and nobody else", async (t) => {
  const { devices, held, fromDevice } = setup(t, 3);
  // Round robin: whoever tips the budget over holds one frame more than the others.
  let closed: FakeSocket | undefined;
  let tipper: FakeSocket | undefined;
  let frames = 0;
  for (let i = 0; i < 1000 && !closed; i++) {
    frames++;
    tipper = devices[i % 3]!;
    await fromDevice(tipper);
    closed = devices.find((d) => d.closed !== null);
    assert.ok(held().from <= MAX_HELD_FROM_DEVICES);
  }
  assert.ok(closed);
  assert.equal(closed, tipper);
  assert.deepEqual(closed.closed, FULL);
  assert.equal(devices.filter((d) => d.closed !== null).length, 1);
  // The budget tipped it, not the per-stream cap: no stream held anywhere near 1 MiB.
  assert.ok(frames * COST > MAX_HELD_FROM_DEVICES);
  assert.ok(Math.ceil(frames / 3) * COST < MAX_QUEUED_PER_STREAM);
  // What the other two hold is still held; the closed stream's queue is let go.
  assert.equal(held().from, (frames - Math.ceil(frames / 3)) * COST);
});

test("a stream past its own 1 MiB closes itself, whatever the budget", async (t) => {
  const { devices, held, fromDevice } = setup(t, 1);
  const a = devices[0]!;
  for (let i = 0; i < PER_STREAM; i++) await fromDevice(a);
  assert.equal(a.closed, null);
  await fromDevice(a);
  assert.deepEqual(a.closed, FULL);
  assert.equal(held().from, 0, "its queue is let go");
});

test("devices flooding the hub cannot end the hub's streams to other devices", async (t) => {
  // Four flooders each try to queue a full 1 MiB (4 MiB: the old shared
  // per-hub budget), then the hub writes a window's worth to a fifth device.
  const { devices, held, fromDevice, fromHub } = setup(t, 5);
  const flooders = devices.slice(0, 4);
  for (const d of flooders) for (let i = 0; i < PER_STREAM && d.closed === null; i++) await fromDevice(d);
  assert.ok(held().from <= MAX_HELD_FROM_DEVICES);
  assert.ok(held().from > MAX_HELD_FROM_DEVICES - 2 * COST, "the device budget is full");
  const innocent = devices[4]!;
  const size = WINDOW / 4 - dataCost(0);
  for (let i = 0; i < 4; i++) await fromHub(5, size);
  assert.equal(innocent.closed, null);
  assert.equal(innocent.payloads().length, 4);
  assert.equal(held().to, WINDOW);
});

test("the hub → device budget is its own 2 MiB: the stream that would pass it closes, device data still queues", async (t) => {
  const streams = MAX_HELD_TO_DEVICES / WINDOW;
  const { devices, held, fromDevice, fromHub } = setup(t, streams + 2);
  const size = WINDOW / 4 - dataCost(0);
  // A window on each of 32 streams that never drain: exactly 2 MiB.
  for (let s = 1; s <= streams; s++) for (let i = 0; i < 4; i++) await fromHub(s, size);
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
  const size = WINDOW / 4 - dataCost(0);
  for (const [i, d] of devices.entries()) {
    for (let k = 0; k < 10; k++) await fromDevice(d);
    for (let k = 0; k < 2; k++) await fromHub(i + 1, size);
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
