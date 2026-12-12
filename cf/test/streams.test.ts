// The open-tunnel caps of the real HubRelay, driven with chosen client
// addresses (local workerd has one loopback address, so the live suite can
// only check one caller): per address (IPv4 or IPv6 /64 32, /56 64, /48
// 128, never above maxStreams), and a hub at maxStreams giving up the oldest
// tunnel of the most crowded group to a caller from a less crowded one.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { type Frame, decode } from "../src/frame.ts";

// The Workers runtime is not here: `cloudflare:workers` becomes a stub, and
// the runtime globals the relay uses on this path are stubbed too.
registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

class FakeSocket {
  tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  readonly bufferedAmount = 0;
  private att: unknown = null;
  constructor(tags: string[] = [], att: unknown = null) {
    this.tags = tags;
    this.att = att;
  }
  accept(): void {}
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
}

// Node's Response refuses status 101; the Workers one carries the client
// socket of an accepted upgrade.
const NodeResponse = globalThis.Response;
class UpgradeResponse extends NodeResponse {
  readonly #status: number;
  constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
    super(body, init?.status === 101 ? { ...init, status: 200 } : init);
    this.#status = init?.status ?? 200;
  }
  override get status(): number {
    return this.#status;
  }
}
/** The server side of the last WebSocketPair the relay made (accepted or refused). */
let lastServer: FakeSocket | null = null;
Object.assign(globalThis, {
  Response: UpgradeResponse,
  WebSocketRequestResponsePair: class {
    constructor(_request: string, _response: string) {}
  },
  WebSocketPair: class {
    0 = new FakeSocket();
    1 = (lastServer = new FakeSocket());
  },
});

// Imported by URL so the test's type check does not pull in the Workers types.
type Relay = {
  fetch(request: Request): Promise<Response>;
  webSocketClose(ws: FakeSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
};
const relayModule = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  MAX_STREAMS_PER_ADDRESS: number;
};
const { HubRelay, MAX_STREAMS_PER_ADDRESS } = relayModule;

const LIMIT = 4029;
const HUB_FULL = "too many streams to this hub";
const ADDRESS_FULL = "too many streams to this hub from this address";
const EVICTED = "evicted: hub at stream limit";
const RATE = "too many new streams to this hub from this address";

/** A relay holding one authenticated hub; `maxStreams` as PILL_LINK_MAX_STREAMS. */
function setup(t: TestContext, maxStreams?: number) {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: "hub", o: "http://relay.test", ip: "ip", ch: "", at: now, sp: true, ns: 1, hd: now, pr: 0,
  });
  const sockets: FakeSocket[] = [hub];
  const ctx = {
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
      ws.tags = tags;
      sockets.push(ws);
    },
    storage: {
      getAlarm: async () => null,
      setAlarm: async () => {},
      deleteAlarm: async () => {},
      get: async () => undefined,
      put: async () => {},
      delete: async () => {},
    },
  };
  const relay = new HubRelay(ctx, maxStreams === undefined ? {} : { PILL_LINK_MAX_STREAMS: String(maxStreams) });
  /** A tunnel open from `ip`, a millisecond after the last: its server-side socket, open or refused. */
  const open = async (ip: string): Promise<FakeSocket> => {
    t.mock.timers.tick(1);
    lastServer = null;
    const answer = await relay.fetch(
      new Request("http://relay.test/v1/tunnel/hub", { headers: { Upgrade: "websocket", "CF-Connecting-IP": ip } }),
    );
    assert.equal(answer.status, 101);
    assert.ok(lastServer);
    return lastServer;
  };
  const openMany = async (ip: string, n: number): Promise<FakeSocket[]> => {
    const out: FakeSocket[] = [];
    for (let i = 0; i < n; i++) out.push(await open(ip));
    return out;
  };
  const live = () => sockets.filter((ws) => ws.tags.includes("dev") && !ws.closed);
  return { relay, hub, open, openMany, live };
}

function assertOpen(ws: FakeSocket, what: string): void {
  assert.equal(ws.closed, null, what);
}

test("the per-address share is 32", () => {
  assert.equal(MAX_STREAMS_PER_ADDRESS, 32);
});

test("one address at the hub's cap is refused, and evicts nobody (the live suite's single-IP cap)", async (t) => {
  const { hub, open, openMany, live } = setup(t, 8);
  const mine = await openMany("127.0.0.1", 8);
  for (const ws of mine) assertOpen(ws, "within the cap");
  const over = await open("127.0.0.1");
  assert.deepEqual(over.closed, { code: LIMIT, reason: HUB_FULL });
  assert.equal(live().length, 8);
  assert.deepEqual(hub.frames().map((f) => f.kind), Array(8).fill("open"));
});

test("an IPv4 address holds 32 tunnels; the 33rd is refused while others still get in", async (t) => {
  const { hub, open, openMany, live } = setup(t);
  for (const ws of await openMany("203.0.113.9", 32)) assertOpen(ws, "within the share");
  const over = await open("203.0.113.9");
  assert.deepEqual(over.closed, { code: LIMIT, reason: ADDRESS_FULL });
  assertOpen(await open("198.51.100.7"), "another address");
  assert.equal(live().length, 33);
  assert.equal(hub.frames().filter((f) => f.kind === "close").length, 0, "nobody evicted");
});

test("IPv6: 32 per /64, 64 per /56 and 128 per /48, however the /64s rotate", async (t) => {
  const { open, openMany } = setup(t);
  // One /64.
  await openMany("2001:db8:1:100::1", 32);
  assert.deepEqual((await open("2001:db8:1:100::2")).closed, { code: LIMIT, reason: ADDRESS_FULL });
  // A second /64 of the same /56 fills the /56 at 64.
  for (const ws of await openMany("2001:db8:1:1ff::1", 32)) assertOpen(ws, "the /56's second /64");
  assert.deepEqual((await open("2001:db8:1:1fe::1")).closed, { code: LIMIT, reason: ADDRESS_FULL });
  // Two more /56s of the /48 fill it at 128.
  for (const ws of await openMany("2001:db8:1:200::1", 32)) assertOpen(ws, "the /48's third /56");
  for (const ws of await openMany("2001:db8:1:300::1", 32)) assertOpen(ws, "the /48's fourth /56");
  assert.deepEqual((await open("2001:db8:1:ff00::1")).closed, { code: LIMIT, reason: ADDRESS_FULL });
  // Another /48 is not affected.
  assertOpen(await open("2001:db8:2::1"), "another /48");
});

test("a hub at its cap gives up the flood's oldest tunnel to a newcomer, until the two are even", async (t) => {
  const { hub, open, openMany, live } = setup(t, 8);
  const flood = await openMany("203.0.113.9", 8);
  const mine: FakeSocket[] = [];
  for (let i = 0; i < 4; i++) {
    const ws = await open("198.51.100.7");
    assertOpen(ws, `newcomer ${i}`);
    mine.push(ws);
    assert.deepEqual(flood[i]!.closed, { code: LIMIT, reason: EVICTED }, `flood ${i} evicted, oldest first`);
    assert.equal(live().length, 8);
  }
  for (const ws of flood.slice(4)) assertOpen(ws, "the flood keeps its fair half");
  // Four each: neither holds more than the other, so the next is refused.
  assert.deepEqual((await open("198.51.100.7")).closed, { code: LIMIT, reason: HUB_FULL });
  assert.deepEqual((await open("203.0.113.9")).closed, { code: LIMIT, reason: HUB_FULL });
  for (const ws of [...mine, ...flood.slice(4)]) assertOpen(ws, "after the refusals");
  // The hub was told of each eviction with Close 4029.
  const closes = hub.frames().filter((f) => f.kind === "close");
  assert.equal(closes.length, 4);
  for (const c of closes) assert.ok(c.kind === "close" && c.code === LIMIT && c.reason === EVICTED, JSON.stringify(c));
  const firstStreams = hub.frames().filter((f) => f.kind === "open").slice(0, 4).map((f) => (f.kind === "open" ? f.stream : -1));
  assert.deepEqual(closes.map((c) => (c.kind === "close" ? c.stream : -1)), firstStreams);
});

test("a /48 rotating through its /64s cannot evict a tunnel from elsewhere, and is evicted as one group", async (t) => {
  const { open, live } = setup(t, 8);
  const real = await open("198.51.100.7");
  const flood: FakeSocket[] = [];
  for (let i = 0; i < 7; i++) flood.push(await open(`2001:db8:1:${i.toString(16)}::1`));
  assert.equal(live().length, 8);
  // Fresh /64s of the same /48 are refused; the real device keeps its tunnel.
  for (let i = 0; i < 20; i++) {
    assert.deepEqual((await open(`2001:db8:1:${(0x100 + i).toString(16)}::1`)).closed, { code: LIMIT, reason: HUB_FULL });
  }
  assertOpen(real, "the real device");
  // A second real device evicts the /48's oldest.
  assertOpen(await open("192.0.2.1"), "second device");
  assert.deepEqual(flood[0]!.closed, { code: LIMIT, reason: EVICTED });
  assertOpen(real, "the real device, still");
});

test("a caller refused by its address rate evicts nobody", async (t) => {
  const { relay, open, openMany, live } = setup(t, 64);
  // Spend the newcomer's per-address opens (a burst of 120) with the hub
  // below its cap: each tunnel opens and its device leaves at once.
  let refused: FakeSocket | null = null;
  for (let i = 0; i < 400 && !refused; i++) {
    const ws = await open("198.51.100.7");
    if (ws.closed) refused = ws;
    else await relay.webSocketClose(ws, 1000, "done", true);
  }
  assert.deepEqual(refused?.closed, { code: LIMIT, reason: RATE });
  assert.equal(live().length, 0);
  // Two floods fill the hub, each at its share.
  const flood = [...(await openMany("203.0.113.9", 32)), ...(await openMany("203.0.113.10", 32))];
  assert.equal(live().length, 64);
  // The newcomer's group holds fewer, so it would evict, but its rate is
  // spent: refused, and every flood tunnel stays.
  assert.deepEqual((await open("198.51.100.7")).closed, { code: LIMIT, reason: RATE });
  for (const ws of flood) assertOpen(ws, "no eviction for a refused caller");
  // Control: a caller with rate left does evict.
  assertOpen(await open("192.0.2.1"), "a fresh address");
  assert.deepEqual(flood[0]!.closed, { code: LIMIT, reason: EVICTED });
});
