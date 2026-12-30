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
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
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

interface Options {
  /** PILL_LINK_MAX_STREAMS. */
  maxStreams?: number;
  /** More of the relay's environment (metrics). */
  env?: Record<string, unknown>;
  /** More of the hub's attachment (metrics fields). */
  hub?: Record<string, unknown>;
  /** Device attachments already open when the relay starts (as after a deploy). */
  devices?: Record<string, unknown>[];
}

/** A relay holding one authenticated hub; `maxStreams` as PILL_LINK_MAX_STREAMS. */
function setup(t: TestContext, options: number | Options = {}) {
  const { maxStreams, env = {}, hub: hubExtra = {}, devices = [] } = typeof options === "number" ? { maxStreams: options } : options;
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: "hub", o: "http://relay.test", ip: "ip", ch: "", at: now, sp: true, ns: 1, hd: now, pr: 0, ...hubExtra,
  });
  const sockets: FakeSocket[] = [hub];
  for (const att of devices) sockets.push(new FakeSocket(["dev", `s:${String(att.id)}`], structuredClone(att)));
  const ctx = {
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
      ws.tags = tags;
      sockets.push(ws);
    },
    waitUntil: () => {},
    storage: {
      getAlarm: async () => null,
      setAlarm: async () => {},
      deleteAlarm: async () => {},
      get: async () => undefined,
      put: async () => {},
      delete: async () => {},
    },
  };
  const relayEnv = { ...env, ...(maxStreams === undefined ? {} : { PILL_LINK_MAX_STREAMS: String(maxStreams) }) } as Record<string, string>;
  const relay = new HubRelay(ctx, relayEnv);
  let current = relay;
  /** A fresh HubRelay over the same sockets, as after hibernation: nothing in memory, only attachments. */
  const wake = (): Relay => (current = new HubRelay(ctx, relayEnv));
  /** A tunnel open from `ip` (no header when null), `tick` ms after the last: its server-side socket, open or refused. */
  const open = async (ip: string | null, tick = 1): Promise<FakeSocket> => {
    if (tick > 0) t.mock.timers.tick(tick);
    lastServer = null;
    const headers: Record<string, string> = { Upgrade: "websocket" };
    if (ip !== null) headers["CF-Connecting-IP"] = ip;
    const answer = await current.fetch(new Request("http://relay.test/v1/tunnel/hub", { headers }));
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
  const hubAtt = () => hub.deserializeAttachment() as Record<string, unknown>;
  return { relay, hub, open, openMany, live, wake, hubAtt, sockets };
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

// ------------------------------------------------------------ eviction: traffic data points and address shares

type Point = { indexes: string[]; blobs: string[]; doubles: number[] };
const HUB_ID = "abcdefghijklmnopqrstuvwxyz234567";
const PEPPER = "test-pepper-0123456789abcdef-0123456789";
const HEARTBEAT_INTERVAL_MS = 15 * 60 * 1000;

test("an evicted tunnel's unreported traffic stays on the hub, and reaches its next heartbeat", async (t) => {
  const points: Point[] = [];
  const now = 1_000_000;
  const { relay, open, hubAtt } = setup(t, {
    maxStreams: 2,
    env: { RELAY_ANALYTICS: { writeDataPoint: (p: Point) => points.push(p) }, RELAY_METRICS_PEPPER: PEPPER },
    hub: { id: HUB_ID, ma: now, mh: now, mf: 0, mb: 0 },
  });
  const busy = await open("203.0.113.9");
  await open("203.0.113.9");
  // Ten frames of 2,000 bytes from the first tunnel, forwarded to the hub at once.
  for (let i = 0; i < 10; i++) await relay.webSocketMessage(busy, new Uint8Array(2_000).buffer);
  assert.deepEqual([hubAtt().mf, hubAtt().mb], [0, 0], "not reported yet: still on the tunnel");
  // A newcomer at the cap evicts it.
  assertOpen(await open("198.51.100.7"), "newcomer");
  assert.deepEqual(busy.closed, { code: LIMIT, reason: EVICTED });
  assert.deepEqual([hubAtt().mf, hubAtt().mb], [10, 20_000], "handed to the hub's next heartbeat, not lost");
  // That heartbeat carries it.
  t.mock.timers.tick(HEARTBEAT_INTERVAL_MS);
  await relay.fetch(new Request(`http://relay.test/v1/hub/${HUB_ID}/status`));
  let heartbeat: Point | undefined;
  for (let i = 0; i < 100 && !heartbeat; i++) {
    await new Promise((resolve) => setImmediate(resolve));
    heartbeat = points.find((p) => p.blobs[0] === "hub_heartbeat");
  }
  assert.ok(heartbeat, JSON.stringify(points.map((p) => p.blobs[0])));
  // [duration, active clients, frames bucket, bytes bucket]: 10 frames, 20,000 bytes (the 16 KiB bucket).
  assert.equal(heartbeat.doubles[1], 2);
  assert.equal(heartbeat.doubles[2], 10);
  assert.equal(heartbeat.doubles[3], 16 * 1024);
  assert.deepEqual([hubAtt().mf, hubAtt().mb], [0, 0], "reported once");
});

test("a caller refused by the hub's open rate evicts nobody", async (t) => {
  const { relay, open, live } = setup(t, 8);
  // Spend the hub's burst (1,200) below its cap, from addresses that each
  // open once and leave, with no time passing (no refill).
  for (let i = 0; i < 1192; i++) {
    const ws = await open(`10.${i >> 8}.${i & 0xff}.1`, 0);
    assert.equal(ws.closed, null, `open ${i}`);
    await relay.webSocketClose(ws, 1000, "done", true);
  }
  assert.equal(live().length, 0);
  // The flood takes the last 8 and fills the hub.
  const flood: FakeSocket[] = [];
  for (let i = 0; i < 8; i++) flood.push(await open("203.0.113.9", 0));
  for (const ws of flood) assertOpen(ws, "the flood's tunnels");
  assert.equal(live().length, 8);
  // A newcomer would evict, but the hub's rate is spent: refused, nobody evicted.
  assert.deepEqual((await open("198.51.100.7", 0)).closed, { code: LIMIT, reason: "too many new streams to this hub" });
  for (const ws of flood) assertOpen(ws, "no eviction for a refused caller");
  // Control: one token back (10 ms) and the same newcomer evicts the flood's oldest.
  assertOpen(await open("198.51.100.7", 10), "the newcomer, once the rate allows");
  assert.deepEqual(flood[0]!.closed, { code: LIMIT, reason: EVICTED });
});

test("after hibernation a fresh relay still enforces the share and evicts by the stored address and age", async (t) => {
  const { open, openMany, wake } = setup(t, 64);
  const flood = await openMany("203.0.113.9", 32);
  const other = await openMany("198.51.100.1", 16);
  const ipv6 = await openMany("2001:db8:1:100::1", 16);
  // Nothing survives in memory: only the sockets' attachments.
  wake();
  // The share: the flood's 33rd is refused by what its attachments say.
  // (The hub is full at 64 now, so the reason is the hub's.)
  assert.deepEqual((await open("203.0.113.9")).closed, { code: LIMIT, reason: HUB_FULL });
  for (const ws of [...flood, ...other, ...ipv6]) assertOpen(ws, "refusal evicts nobody");
  // A newcomer evicts the oldest of the most crowded group: the flood's first.
  assertOpen(await open("192.0.2.1"), "newcomer after the wake");
  assert.deepEqual(flood[0]!.closed, { code: LIMIT, reason: EVICTED });
  for (const ws of [...flood.slice(1), ...other, ...ipv6]) assertOpen(ws, "only the oldest of the crowd goes");
});

test("after hibernation the per-address share holds below the hub's cap too", async (t) => {
  const { open, openMany, wake } = setup(t, 256);
  await openMany("203.0.113.9", 32);
  wake();
  assert.deepEqual((await open("203.0.113.9")).closed, { code: LIMIT, reason: ADDRESS_FULL });
  assertOpen(await open("198.51.100.1"), "another address");
});

test("tunnels from before addresses were kept count as one group, oldest first", async (t) => {
  // Eight legacy tunnels (no ip, no at) fill the hub, as after a deploy.
  const legacy = Array.from({ length: 8 }, (_, i) => ({ r: "dev", s: "open", id: i + 1, cr: 65536, ow: 0, dr: 0 }));
  const { open, sockets, live } = setup(t, { maxStreams: 8, hub: { ns: 9 }, devices: legacy });
  const old = sockets.slice(1);
  assert.equal(live().length, 8);
  // A real address evicts them one by one, in order (all "opened at 0"), until even.
  for (let i = 0; i < 4; i++) {
    assertOpen(await open("203.0.113.9"), `newcomer ${i}`);
    assert.deepEqual(old[i]!.closed, { code: LIMIT, reason: EVICTED }, `legacy ${i}`);
  }
  assert.deepEqual((await open("203.0.113.9")).closed, { code: LIMIT, reason: HUB_FULL });
  // A caller with no address header is the "unknown" group itself: it evicts nobody.
  assert.deepEqual((await open(null)).closed, { code: LIMIT, reason: HUB_FULL });
  for (const ws of old.slice(4)) assertOpen(ws, "the rest of the legacy tunnels");
});

test("an IPv4-mapped IPv6 address shares its IPv4 address's 32", async (t) => {
  const { open, openMany } = setup(t);
  for (const ws of await openMany("203.0.113.9", 16)) assertOpen(ws, "as IPv4");
  for (const ws of await openMany("::ffff:203.0.113.9", 16)) assertOpen(ws, "as IPv4-mapped IPv6");
  assert.deepEqual((await open("::ffff:203.0.113.9")).closed, { code: LIMIT, reason: ADDRESS_FULL });
  assert.deepEqual((await open("203.0.113.9")).closed, { code: LIMIT, reason: ADDRESS_FULL });
  assertOpen(await open("::ffff:203.0.113.10"), "the next IPv4 address");
});

// ------------------------------------------------------------ a hello carried in the upgrade (src/upgrade.ts)

const HELLO = new Uint8Array(41).fill(9);
HELLO.set(new TextEncoder().encode("PLK2"));
const CARRY = `pill-link, plk2.${Buffer.from(HELLO).toString("base64url")}`;
const tunnel = (offer?: string) =>
  new Request("http://relay.test/v1/tunnel/hub", {
    headers: { Upgrade: "websocket", "CF-Connecting-IP": "203.0.113.9", ...(offer ? { "Sec-WebSocket-Protocol": offer } : {}) },
  });

test("a carried hello goes to the hub with the stream's opening, and costs it credit as a message does", async (t) => {
  const { relay, hub, sockets } = setup(t);
  const answer = await relay.fetch(tunnel(CARRY));
  assert.equal(answer.status, 101);
  assert.equal(answer.headers.get("Sec-WebSocket-Protocol"), "pill-link");
  assert.equal(answer.headers.get("X-Pill-Relay-Hello"), "1");
  const [open, data, ...rest] = hub.frames();
  assert.ok(open?.kind === "open" && data?.kind === "data");
  assert.equal(data.stream, open.stream);
  assert.deepEqual(new Uint8Array(data.payload), HELLO);
  assert.equal(rest.length, 0);

  // The same hello as another tunnel's first message costs the same.
  const none = await relay.fetch(tunnel());
  assert.equal(none.headers.get("Sec-WebSocket-Protocol"), null);
  assert.equal(none.headers.get("X-Pill-Relay-Hello"), "1");
  assert.deepEqual(hub.frames().slice(2).map((f) => f.kind), ["open"]);
  await relay.webSocketMessage(sockets[2]!, HELLO.slice().buffer);
  const credit = sockets.slice(1).map((ws) => (ws.deserializeAttachment() as { cr: number }).cr);
  assert.equal(credit[0], credit[1]);
  const later = hub.frames()[3];
  assert.ok(later?.kind === "data");
  assert.deepEqual(new Uint8Array(later.payload), HELLO);
});

test("a tunnel refused answers the subprotocol too, or a browser would never read why", async (t) => {
  const { relay, hub, openMany } = setup(t, 2);
  await openMany("203.0.113.9", 2);
  const before = hub.frames().length;
  const answer = await relay.fetch(tunnel(CARRY));
  assert.deepEqual(lastServer?.closed, { code: LIMIT, reason: HUB_FULL });
  assert.equal(answer.headers.get("Sec-WebSocket-Protocol"), "pill-link");
  assert.equal(hub.frames().length, before, "its hello went nowhere");
});
