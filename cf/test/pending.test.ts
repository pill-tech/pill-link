// The pending room of the real HubRelay, driven with chosen client addresses.
// The live test "silent pending connects cannot keep the real hub out"
// (live.test.ts) runs from one loopback address; this one rotates IPv6 /64s and
// /56s inside one /48, which local workerd cannot fake.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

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
  tags: string[] = [];
  readonly sent: string[] = [];
  closed: { code: number; reason: string } | null = null;
  readonly bufferedAmount = 0;
  private att: unknown = null;
  accept(): void {}
  send(data: string | Uint8Array): void {
    if (this.closed) throw new Error("closed");
    if (typeof data === "string") this.sent.push(data);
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
Object.assign(globalThis, {
  Response: UpgradeResponse,
  WebSocketRequestResponsePair: class {
    constructor(_request: string, _response: string) {}
  },
  WebSocketPair: class {
    0 = new FakeSocket();
    1 = new FakeSocket();
  },
});

// Imported by URL so the test's type check does not pull in the Workers types.
type Relay = { fetch(request: Request): Promise<Response> };
const { HubRelay } = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
};

const HUB_ID = "hub";

function setup(t: TestContext) {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const sockets: FakeSocket[] = [];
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
  const relay = new HubRelay(ctx, {});
  /** A hub connect from `ip`, a millisecond after the last: its server-side socket. */
  const connect = async (ip: string): Promise<FakeSocket> => {
    t.mock.timers.tick(1);
    const answer = await relay.fetch(
      new Request(`http://relay.test/v1/hub/connect/${HUB_ID}`, { headers: { Upgrade: "websocket", "CF-Connecting-IP": ip } }),
    );
    assert.equal(answer.status, 101);
    const ws = sockets.at(-1);
    assert.ok(ws);
    assert.equal(JSON.parse(ws.sent[0] ?? "{}").t, "challenge");
    return ws;
  };
  const pending = () => sockets.filter((ws) => !ws.closed);
  return { connect, pending };
}

/** The flood's next address: a fresh /64 and /56 of 2001:db8:1::/48 every time. */
function flood(): () => string {
  let n = 0;
  return () => {
    n++;
    return `2001:db8:1:${(((n & 0xff) << 8) | ((n >> 8) & 0xff)).toString(16)}::${n}`;
  };
}

/** Told why: bye 4029 "too many hubs authenticating", then closed with it. */
function assertEvicted(ws: FakeSocket): void {
  assert.deepEqual(ws.closed, { code: 4029, reason: "too many hubs authenticating" });
  assert.deepEqual(JSON.parse(ws.sent.at(-1) ?? "{}"), { t: "bye", code: 4029, reason: "too many hubs authenticating" });
}

test("a /48 rotating through its /64s and /56s cannot evict a pending hub from elsewhere", async (t) => {
  const { connect, pending } = setup(t);
  const next = flood();
  const early: FakeSocket[] = [];
  for (let i = 0; i < 15; i++) early.push(await connect(next()));
  // The real hub connects into a room of fifteen, then 500 more arrive.
  const hub = await connect("198.51.100.7");
  for (let i = 0; i < 500; i++) await connect(next());
  assert.equal(hub.closed, null, "the real hub is still pending");
  assert.equal(pending().length, 16);
  for (const ws of early) assertEvicted(ws);
});

test("the real hub arriving into a room full of one /48 evicts the flood", async (t) => {
  const { connect, pending } = setup(t);
  const next = flood();
  // Fifteen fill the room up to one short of the /48's share (16)...
  const room: FakeSocket[] = [];
  for (let i = 0; i < 15; i++) room.push(await connect(next()));
  // ...and one IPv4 neighbour takes the last seat.
  const neighbour = await connect("203.0.113.1");
  const hub = await connect("198.51.100.7");
  assert.equal(hub.closed, null);
  assert.equal(neighbour.closed, null, "a lone address is not the most crowded");
  assertEvicted(room[0] as FakeSocket);
  assert.equal(pending().length, 16);
});

test("per address the oldest of that address still goes first, IPv4 and /64 alike", async (t) => {
  const { connect } = setup(t);
  const other = await connect("198.51.100.7");
  const v4 = [];
  for (let i = 0; i < 4; i++) v4.push(await connect("203.0.113.5"));
  await connect("203.0.113.5");
  assertEvicted(v4[0] as FakeSocket);
  const v6 = [];
  for (let i = 1; i <= 4; i++) v6.push(await connect(`2001:db8:5:6::${i}`));
  // Another address in the same /64, spelt differently.
  await connect("2001:0DB8:5:6:0:0:0:99");
  assertEvicted(v6[0] as FakeSocket);
  assert.equal(other.closed, null);
});

test("eight in one /56 is its share: the ninth evicts that /56's oldest", async (t) => {
  const { connect } = setup(t);
  const other = await connect("2001:db8:9::1");
  const in56: FakeSocket[] = [];
  for (let n = 0; n < 4; n++) for (const m of [1, 2]) in56.push(await connect(`2001:db8:1:2a0${n}::${m}`));
  assert.ok(in56.every((ws) => ws.closed === null));
  await connect("2001:db8:1:2aff::1");
  assertEvicted(in56[0] as FakeSocket);
  assert.ok(in56.slice(1).every((ws) => ws.closed === null));
  assert.equal(other.closed, null);
});
