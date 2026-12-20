// The relay fails closed when a socket's `bufferedAmount` cannot be read:
// not a finite number of zero or more, or a getter that throws. Toward a
// device nothing counts as drained (no credit back to the hub, the stream
// ends 4008); toward the hub there is no room (device data waits, a hub that
// stays full ends 4014). Each case runs the real HubRelay pump on fake
// sockets, with a control proving the same flow moves when the count is good.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { type Frame, dataCost, decode, encode } from "../src/frame.ts";

// The Workers runtime is not here: `cloudflare:workers` becomes a stub, and
// the one runtime global the relay's constructor uses is stubbed too.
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

// Imported by URL so the test's type check does not pull in the Workers
// types; what the test uses of it is typed here.
type Relay = { webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void> };
const relayModule = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  buffered: (ws: { bufferedAmount: unknown }) => number;
  UNKNOWN_BUFFERED: number;
  CODE: Record<string, number>;
  WINDOW: number;
  OPEN_WINDOW: number;
};
const { HubRelay, buffered, UNKNOWN_BUFFERED, CODE, WINDOW, OPEN_WINDOW } = relayModule;

const WRITE_TIMEOUT_MS = 1_000;
const IDLE_TIMEOUT_MS = 5_000;
/** A hub backlog over the relay's 8 MiB room: a hub that is not reading. */
const HUB_STALLED = 16 * 1024 * 1024;
/** 16 KiB frames enough to drain a quarter of a stream's Open window: what earns the hub a Window back. */
const TO_GRANT = Math.ceil(OPEN_WINDOW / 4 / dataCost(16 * 1024));

/** Close reasons: a real stall, and a count the relay cannot read (same codes). */
const DEVICE_STALLED = "the device is not reading";
const DEVICE_UNREADABLE = "the relay cannot read the device socket's buffer";
const HUB_NOT_READING = "the hub is not reading";
const HUB_UNREADABLE = "the relay cannot read the hub socket's buffer";

/** The bufferedAmount readings that cannot be trusted, each a getter. */
const BAD_READINGS: [string, () => unknown][] = [
  ["undefined", () => undefined],
  ["NaN", () => Number.NaN],
  ["Infinity", () => Number.POSITIVE_INFINITY],
  ["negative", () => -1],
  ["a throwing getter", () => {
    throw new Error("bufferedAmount unavailable");
  }],
];

class FakeSocket {
  readonly tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  private att: unknown = null;
  private reading: () => unknown = () => 0;
  constructor(tags: string[], att: unknown) {
    this.tags = tags;
    this.serializeAttachment(att);
  }
  get bufferedAmount(): unknown {
    return this.reading();
  }
  setBuffered(reading: () => unknown): void {
    this.reading = reading;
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
  /** The binary frames this socket was sent, decoded. */
  frames(): Frame[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string").map((m) => decode(m));
  }
}

/** A relay holding one authenticated hub and one open stream (1), with fake timers. */
function setup(t: TestContext) {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: "hub", o: "http://relay.test", ip: "ip", ch: "", at: now, sp: true, ns: 2, hd: now, pr: 0,
  });
  const device = new FakeSocket(["dev", "s:1"], { r: "dev", s: "open", id: 1, cr: WINDOW, ow: 0, dr: 0 });
  const sockets = [hub, device];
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
  const relay = new HubRelay(ctx, {
    PILL_LINK_WRITE_TIMEOUT_MS: String(WRITE_TIMEOUT_MS),
    PILL_LINK_IDLE_TIMEOUT_MS: String(IDLE_TIMEOUT_MS),
  });
  /** Runs the pump for `ms`, in small steps (its beat backs off to PUMP_MAX_MS, 64 ms). */
  const run = (ms: number) => {
    for (let left = ms; left > 0; left -= 10) t.mock.timers.tick(10);
  };
  return { relay, hub, device, run };
}

const asMessage = (bytes: Uint8Array): ArrayBuffer => bytes.slice().buffer as ArrayBuffer;

/** The hub sends three 16 KiB Data frames on stream 1: within its window, and enough that a drained device earns a Window back. */
async function hubSendsData(relay: Relay, hub: FakeSocket, count = 3): Promise<void> {
  for (let i = 0; i < count; i++) {
    await relay.webSocketMessage(hub, asMessage(encode({ kind: "data", stream: 1, payload: new Uint8Array(16 * 1024) })));
  }
}

test("buffered: a finite count of zero or more is taken as is", () => {
  for (const n of [0, 1, 17 * 1024, 1024 * 1024]) assert.equal(buffered({ bufferedAmount: n }), n);
});

test("buffered: anything else, or a throwing getter, reads as full", () => {
  assert.equal(UNKNOWN_BUFFERED, Number.POSITIVE_INFINITY);
  for (const [name, reading] of BAD_READINGS) {
    const ws = {
      get bufferedAmount() {
        return reading();
      },
    };
    assert.equal(buffered(ws), UNKNOWN_BUFFERED, name);
  }
  for (const value of [null, "0", -0.5, Number.NEGATIVE_INFINITY, 1n, {}]) {
    assert.equal(buffered({ bufferedAmount: value }), UNKNOWN_BUFFERED, String(value));
  }
});

test("control: a device socket that drains hands the hub its credit back", async (t) => {
  const { relay, hub, device, run } = setup(t);
  device.setBuffered(() => 0);
  await hubSendsData(relay, hub, TO_GRANT);
  run(100);
  const windows = hub.frames().filter((f) => f.kind === "window");
  assert.ok(windows.length > 0, "a Window frame went back to the hub");
  assert.equal(device.closed, null);
});

test("control: a device that really stops reading ends 4008 \"the device is not reading\"", async (t) => {
  const { relay, hub, device, run } = setup(t);
  device.setBuffered(() => 3 * 16 * 1024);
  await hubSendsData(relay, hub);
  run(WRITE_TIMEOUT_MS + 400);
  // Alone on its hub, the device is sent no close behind what it never read (the object resets instead): the hub is told why.
  assert.deepEqual(hub.frames().filter((f) => f.kind === "close"), [
    { kind: "close", stream: 1, code: CODE.IDLE_TIMEOUT, reason: DEVICE_STALLED },
  ]);
  assert.equal(device.closed, null);
  assert.deepEqual(hub.frames().filter((f) => f.kind === "window"), []);
});

for (const [name, reading] of BAD_READINGS) {
  test(`device bufferedAmount ${name}: nothing counts as drained, no credit back, the stream ends 4008`, async (t) => {
    const { relay, hub, device, run } = setup(t);
    device.setBuffered(reading);
    await hubSendsData(relay, hub);
    assert.equal(device.sent.length, 3, "the data went to the device");

    // Within the write timeout: still open, and no credit handed back.
    run(WRITE_TIMEOUT_MS - 200);
    assert.equal(device.closed, null);
    assert.deepEqual(hub.frames().filter((f) => f.kind === "window"), []);

    // Past it: the stall ends the stream, still with no credit back. The hub is told why; the device, alone on its
    // hub, is sent no close behind what it never read (the object resets instead).
    run(600);
    assert.equal(device.closed, null);
    assert.equal((device.deserializeAttachment() as { s: string }).s, "done");
    const frames = hub.frames();
    assert.deepEqual(frames.filter((f) => f.kind === "window"), []);
    assert.deepEqual(frames.filter((f) => f.kind === "close"), [
      { kind: "close", stream: 1, code: CODE.IDLE_TIMEOUT, reason: DEVICE_UNREADABLE },
    ]);
    assert.equal(hub.closed, null, "the hub itself stays");
  });
}

test("control: a hub socket with room gets device data at once", async (t) => {
  const { relay, hub, device } = setup(t);
  hub.setBuffered(() => 0);
  await relay.webSocketMessage(device, asMessage(new Uint8Array(100)));
  assert.deepEqual(hub.frames().map((f) => f.kind), ["data"]);
});

test("control: a hub that really stops reading ends 4014 \"the hub is not reading\"", async (t) => {
  const { relay, hub, device, run } = setup(t);
  hub.setBuffered(() => HUB_STALLED);
  await relay.webSocketMessage(device, asMessage(new Uint8Array(100)));
  run(WRITE_TIMEOUT_MS + 400);
  assert.deepEqual(hub.frames(), []);
  assert.deepEqual(hub.closed, { code: CODE.HEARTBEAT_TIMEOUT, reason: HUB_NOT_READING });
});

for (const [name, reading] of BAD_READINGS) {
  test(`hub bufferedAmount ${name}: the hub socket counts as full, device data waits, the hub ends 4014`, async (t) => {
    const { relay, hub, device, run } = setup(t);
    hub.setBuffered(reading);
    await relay.webSocketMessage(device, asMessage(new Uint8Array(100)));

    // Within the write timeout: nothing forwarded, nothing closed.
    run(WRITE_TIMEOUT_MS - 200);
    assert.deepEqual(hub.frames(), []);
    assert.equal(hub.closed, null);
    assert.equal(device.closed, null);

    // Past it: a hub that never had room is dropped, its streams with it.
    run(600);
    assert.deepEqual(hub.frames(), [], "the waiting data never went out");
    // Timed out on its writes: told nothing (a bye would only queue behind what it never took).
    assert.deepEqual(hub.sent, []);
    assert.deepEqual(hub.closed, { code: CODE.HEARTBEAT_TIMEOUT, reason: HUB_UNREADABLE });
    assert.deepEqual(device.closed, { code: CODE.HUB_GONE, reason: "hub disconnected" });
  });
}

test("a stalled hub whose getter fails now and then still ends 4014 just past the write timeout", async (t) => {
  const { relay, hub, device, run } = setup(t);
  const start = Date.now();
  // Stuck at 2 MiB, the getter throwing in every other 100 ms window: a count
  // that becomes readable again is not the hub draining.
  hub.setBuffered(() => {
    if (Math.floor((Date.now() - start) / 100) % 2 === 1) throw new Error("bufferedAmount unavailable");
    return HUB_STALLED;
  });
  await relay.webSocketMessage(device, asMessage(new Uint8Array(100)));

  run(WRITE_TIMEOUT_MS - 200);
  assert.equal(hub.closed, null);

  run(600);
  assert.deepEqual(hub.frames(), [], "the waiting data never went out");
  // Read afresh: the earlier assert narrowed `hub.closed` to null.
  const closed = hub.closed as { code: number; reason: string } | null;
  assert.equal(closed?.code, CODE.HEARTBEAT_TIMEOUT);
  assert.ok([HUB_NOT_READING, HUB_UNREADABLE].includes(closed?.reason ?? ""), closed?.reason);
  assert.deepEqual(device.closed, { code: CODE.HUB_GONE, reason: "hub disconnected" });
});

test("recovery: a hub count unreadable for 500 ms, then 0, lets the waiting data out with no 4014", async (t) => {
  const { relay, hub, device, run } = setup(t);
  const start = Date.now();
  hub.setBuffered(() => {
    if (Date.now() - start < 500) throw new Error("bufferedAmount unavailable");
    return 0;
  });
  await relay.webSocketMessage(device, asMessage(new Uint8Array(100)));
  run(400);
  assert.deepEqual(hub.frames(), [], "nothing goes out while the count is unknown");

  run(WRITE_TIMEOUT_MS * 3);
  assert.deepEqual(hub.frames().map((f) => f.kind), ["data"]);
  assert.equal(hub.closed, null);
  assert.equal(device.closed, null);
});

test("recovery: a device count NaN for 500 ms, then 0, hands the credit back with no 4008", async (t) => {
  const { relay, hub, device, run } = setup(t);
  const start = Date.now();
  device.setBuffered(() => (Date.now() - start < 500 ? Number.NaN : 0));
  await hubSendsData(relay, hub, TO_GRANT);
  run(400);
  assert.deepEqual(hub.frames().filter((f) => f.kind === "window"), [], "no credit while the count is unknown");

  run(WRITE_TIMEOUT_MS * 3);
  // What drained, and the window grown fourfold (2 MiB to 8 MiB) on the first grant.
  assert.deepEqual(hub.frames().filter((f) => f.kind === "window"), [
    { kind: "window", stream: 1, credit: TO_GRANT * dataCost(16 * 1024) + 3 * OPEN_WINDOW },
  ]);
  assert.equal(device.closed, null);
  assert.equal(hub.closed, null);
});
