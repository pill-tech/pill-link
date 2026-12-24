// Cards through the real HubRelay with a hand-driven hub socket: `?cards=1`
// recorded, CardOpen sent with the Worker's head, the hub's head and body
// streamed back (x-pill-* stripped, card headers on), 502 on an early close or
// out-of-order frames (the stream ends, never the hub), HEAD's body dropped,
// 504 when no head comes, offline and busy pages, and the unlock guard: 429
// with Retry-After at the edge, never forwarded, parallel guesses pre-charged,
// records swept by the alarm.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { type Frame, decode, encode } from "../src/frame.ts";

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

const NodeResponse = globalThis.Response;
// Node's Response reads `status` while it is being built (null-body checks): the upgrade status is only answered once set.
const upgraded = new WeakSet<object>();
class UpgradeResponse extends NodeResponse {
  constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
    super(body, init?.status === 101 ? { ...init, status: 200 } : init);
    if (init?.status === 101) upgraded.add(this);
  }
  override get status(): number {
    return upgraded.has(this) ? 101 : super.status;
  }
}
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

type Relay = {
  fetch(request: Request): Promise<Response>;
  alarm(): Promise<void>;
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
  webSocketClose(ws: FakeSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
};
const hubRelay = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  CARD_WINDOW: number;
  GUARD_SWEEP_KEY: string;
  GUARD_SWEEP_PAGE: number;
  GUARD_SWEEP_PAGES: number;
  GUARD_PASS_KEY: string;
  GUARD_COUNT_KEY: string;
  GUARD_MAX_RECORDS: number;
  PROBE_TIMEOUT_MS: number;
  MAX_HELD_TO_CARDS: number;
  MAX_HELD_TOTAL: number;
  CARD_DRAIN_TIMEOUT_MS: number;
  CARD_LIFETIME_MS: number;
};
const { HubRelay, CARD_WINDOW, GUARD_SWEEP_KEY } = hubRelay;
const card = (await import(new URL("../src/card.ts", import.meta.url).href)) as typeof import("../src/card.ts");

const HUB = "a".repeat(32);
const TOKEN = "Q2FyZHNBcmVQdWJsaWNMaW5r";
const APP = "https://app.pill.link";
const utf8 = new TextEncoder();

interface Options {
  cards?: boolean;
  maxStreams?: number;
}

function setup(t: TestContext, options: Options = {}) {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: HUB, o: "https://pill.link", ip: "ip", ch: "", at: now, sp: true, ns: 1, hd: now, pr: 0,
    ...(options.cards === false ? {} : { cd: true }),
  });
  const sockets: FakeSocket[] = [hub];
  const stored = new Map<string, unknown>();
  const lists: { prefix: string; limit?: number; startAfter?: string }[] = [];
  const puts: string[] = [];
  const deletes: string[] = [];
  const aborts: string[] = [];
  /** The guard records stored when each reset (abort) came: what a real reset would keep. */
  const guardsAtAbort: string[][] = [];
  let alarmAt: number | null = null;
  const ctx = {
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
      ws.tags = tags;
      sockets.push(ws);
    },
    waitUntil: () => {},
    storage: {
      getAlarm: async () => alarmAt,
      setAlarm: async (at: number) => {
        alarmAt = at;
      },
      deleteAlarm: async () => {
        alarmAt = null;
      },
      get: async (key: string) => structuredClone(stored.get(key)),
      put: async (key: string, value: unknown) => {
        puts.push(key);
        stored.set(key, structuredClone(value));
      },
      delete: async (key: string) => {
        deletes.push(key);
        return stored.delete(key);
      },
      list: async ({ prefix, limit, startAfter }: { prefix: string; limit?: number; startAfter?: string }) => {
        lists.push({ prefix, limit, startAfter });
        const keys = [...stored.keys()].filter((key) => key.startsWith(prefix) && (startAfter === undefined || key > startAfter)).sort();
        return new Map(keys.slice(0, limit ?? keys.length).map((k) => [k, structuredClone(stored.get(k))]));
      },
    },
    abort: (reason: string) => {
      aborts.push(reason);
      guardsAtAbort.push([...stored.keys()].filter((key) => key.startsWith("cg:")));
    },
  };
  const env: Record<string, string> = { PILL_LINK_APP_URL: APP };
  if (options.maxStreams !== undefined) env.PILL_LINK_MAX_STREAMS = String(options.maxStreams);
  let relay = new HubRelay(ctx, env);

  /** A card request as the Worker hands it over. */
  const ask = (
    init: {
      method?: string;
      path?: string;
      query?: string;
      headers?: [string, string][];
      body?: string;
      ip?: string;
      /** The Worker's X-Pill-Card-Origin (default `https://pill.link`; null: none). */
      servedAt?: string | null;
    } = {},
  ): Promise<Response> => {
    const head = card.encodeRequestHead({
      method: init.method ?? "GET",
      token: TOKEN,
      path: init.path ?? "/",
      query: init.query ?? "",
      origin: "https://pill.link",
      headers: init.headers ?? [],
    });
    const body = card.encodeCardEnvelope(head, utf8.encode(init.body ?? ""));
    const headers: Record<string, string> = {};
    if (init.ip) headers["CF-Connecting-IP"] = init.ip;
    const servedAt = init.servedAt === undefined ? "https://pill.link" : init.servedAt;
    if (servedAt !== null) headers[card.CARD_ORIGIN_HEADER] = servedAt;
    return relay.fetch(new Request(`https://do/c/${HUB}`, { method: "POST", body, headers }));
  };
  /** The hub sends `frame`. */
  const send = (frame: Frame) => {
    const bytes = encode(frame);
    return relay.webSocketMessage(hub, bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer);
  };
  const head = (stream: number, status: number, headers: [string, string][] = []) =>
    send({ kind: "card-head", stream, status, head: utf8.encode(JSON.stringify({ headers })) });
  const opens = () => hub.frames().filter((f) => f.kind === "card-open");
  return {
    get relay() {
      return relay;
    },
    /** A new object over the same storage and sockets, as after a hibernation: nothing in memory survives. */
    revive: () => {
      relay = new HubRelay(ctx, env);
    },
    hub,
    ask,
    send,
    head,
    opens,
    stored,
    alarm: () => alarmAt,
    sockets,
    lists,
    aborts,
    guardsAtAbort,
    puts,
    deletes,
  };
}

/** Lets the relay's awaits (the guard's digest and storage) run. */
async function settle(rounds = 20): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((resolve) => setImmediate(resolve));
}

/** The card's own scope on its served origin, where a hub's answer lets its scripts connect. */
const SCOPE = `https://pill.link/c/${HUB}/${TOKEN}/`;

/** The card headers: `scope` on a hub's answer, `connect-src 'none'` (null) on the relay's own pages. */
function assertCardHeaders(answer: Response, scope: string | null = null): void {
  assert.equal(
    answer.headers.get("content-security-policy"),
    `sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src ${scope ? `${scope} data: blob:` : "'none'"}; form-action ${scope ? `${scope.slice(0, -1)} ${scope}` : "'none'"}; frame-ancestors 'self' ${APP}; base-uri 'none'`,
  );
  assert.equal(answer.headers.get("referrer-policy"), "no-referrer");
  assert.equal(answer.headers.get("x-robots-tag"), "noindex, nofollow");
}

test("a hub that dials ?cards=1 is recorded as answering cards; one that does not is not", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  for (const [query, expected] of [["?cards=1", true], ["", undefined]] as const) {
    const sockets: FakeSocket[] = [];
    const ctx = {
      getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
      setWebSocketAutoResponse: () => {},
      acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
        ws.tags = tags;
        sockets.push(ws);
      },
      storage: { getAlarm: async () => null, setAlarm: async () => {}, deleteAlarm: async () => {}, get: async () => undefined, put: async () => {} },
    };
    const relay = new HubRelay(ctx, {});
    lastServer = null;
    await relay.fetch(new Request(`https://pill.link/v1/hub/connect/${HUB}${query}`, { headers: { Upgrade: "websocket" } }));
    // Set by the fetch above (TypeScript cannot see it through the call).
    const server = lastServer as FakeSocket | null;
    assert.ok(server);
    assert.equal((server.deserializeAttachment() as { cd?: boolean }).cd, expected, query || "no query");
  }
});

test("offline: no card-capable hub is a 503 page, Retry-After 30, no-store, and nothing sent", async (t) => {
  const { ask, hub } = setup(t, { cards: false });
  const answer = await ask();
  assert.equal(answer.status, 503);
  assert.equal(answer.headers.get("retry-after"), "30");
  assert.equal(answer.headers.get("cache-control"), "no-store");
  assert.match(await answer.text(), /This Pill Hub is offline — try again shortly/);
  assertCardHeaders(answer);
  assert.equal(hub.sent.length, 0);
});

test("a card streams: CardOpen with the head, then the hub's head and body; x-pill-* stripped, card headers on", async (t) => {
  const { ask, opens, head, send, hub } = setup(t);
  const pending = ask({ path: "/assets/clip.mp4", query: "v=3", headers: [["range", "bytes=0-10"]] });
  await settle();
  const [open] = opens();
  assert.ok(open && open.kind === "card-open");
  assert.equal(open.window, CARD_WINDOW);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(open.head)), {
    method: "GET",
    token: TOKEN,
    path: "/assets/clip.mp4",
    query: "v=3",
    origin: "https://pill.link",
    headers: [["range", "bytes=0-10"]],
  });
  await head(open.stream, 206, [
    ["content-type", "video/mp4"],
    ["content-range", "bytes 0-10/100"],
    ["cache-control", "public, max-age=60"],
    ["x-pill-card-auth", "ok"],
    ["x-frame-options", "ALLOWALL"],
  ]);
  const answer = await pending;
  assert.equal(answer.status, 206);
  assert.equal(answer.headers.get("content-range"), "bytes 0-10/100");
  assert.equal(answer.headers.get("x-pill-card-auth"), null);
  assert.equal(answer.headers.get("x-frame-options"), null);
  assert.equal(answer.headers.get("cache-control"), "no-store", "a password verdict is never cached");
  assertCardHeaders(answer, SCOPE);
  const body = answer.text();
  await send({ kind: "data", stream: open.stream, payload: utf8.encode("hello ") });
  await send({ kind: "data", stream: open.stream, payload: utf8.encode("world") });
  await send({ kind: "close", stream: open.stream, code: 1000, reason: "" });
  assert.equal(await body, "hello world");
  assert.equal(hub.closed, null);
});

test("a hub's answer names its own card in connect-src; a missing or malformed served origin names nothing", async (t) => {
  const { ask, opens, head, send } = setup(t);
  const cases: [string | null, string | null][] = [
    ["https://cards.pill.link", `https://cards.pill.link/c/${HUB}/${TOKEN}/`],
    ["http://127.0.0.1:8787", `http://127.0.0.1:8787/c/${HUB}/${TOKEN}/`],
    [null, null],
    ["", null],
    ["https://cards.pill.link; script-src *", null],
    ["https://cards.pill.link 'unsafe-eval'", null],
    ["https://cards.pill.link/x", null],
    ["https://Cards.pill.link", null],
    ["javascript:alert(1)", null],
    ["https://cards.pill.link:99999", null],
    ["https://*.pill.link", null],
  ];
  for (const [i, [servedAt, scope]] of cases.entries()) {
    const pending = ask({ path: "/action", method: "POST", body: "{}", servedAt });
    await settle();
    const stream = opens()[i]!.stream;
    await head(stream, 200, [["content-type", "text/plain"], ["content-security-policy", "connect-src *"]]);
    const answer = await pending;
    assert.equal(answer.status, 200, JSON.stringify(servedAt));
    assertCardHeaders(answer, scope);
    assert.equal(answer.headers.get("content-security-policy")!.includes("allow-same-origin"), false);
    const body = answer.text();
    await send({ kind: "close", stream, code: 1000, reason: "" });
    assert.equal(await body, "");
  }
});

test("a hub's redirect goes out only within its own card, as a path, and its link never", async (t) => {
  const { ask, opens, head } = setup(t);
  const base = `/c/${HUB}/${TOKEN}`;
  const cases: [string, string | null, string | null][] = [
    // What a hub answers an unlock with: a full URL on the origin the card is served at.
    [`https://cards.pill.link${base}/`, "https://cards.pill.link", `${base}/`],
    [`${base}/`, "https://cards.pill.link", `${base}/`],
    [`https://pill.link${base}/`, "https://cards.pill.link", null],
    ["https://evil.example/", "https://cards.pill.link", null],
    ["//evil.example/", "https://cards.pill.link", null],
    [`/c/${HUB}/AnotherCardsTokenNotThisOne/`, "https://cards.pill.link", null],
    [`/pair/${HUB}`, "https://cards.pill.link", null],
    [`https://cards.pill.link${base}/`, null, null],
  ];
  for (const [i, [to, servedAt, want]] of cases.entries()) {
    const pending = ask({ path: "/action", method: "POST", body: "{}", servedAt });
    await settle();
    await head(opens()[i]!.stream, 303, [["Location", to], ["Link", "<https://evil.example>; rel=preconnect"]]);
    const answer = await pending;
    assert.equal(answer.status, 303, to);
    assert.equal(answer.headers.get("location"), want, to);
    assert.equal(answer.headers.get("link"), null, to);
  }
});

test("/connected says whether the hub is, and neither probes nor stores anything", async (t) => {
  const it = setup(t);
  const { hub, sockets, puts, alarm } = it;
  const ask = async () => (await it.relay.fetch(new Request(`https://do/v1/hub/${HUB}/connected`))).json();
  // Quiet for longer than a ping interval: a status lookup would probe it.
  t.mock.timers.tick(60_000);
  assert.deepEqual(await ask(), { connected: true });
  assert.equal(hub.sent.length, 0);
  // A hub that has not proved its key is not connected.
  hub.serializeAttachment({ ...(hub.deserializeAttachment() as object), s: "pending" });
  it.revive();
  assert.deepEqual(await ask(), { connected: false });
  sockets.length = 0;
  assert.deepEqual(await ask(), { connected: false });
  assert.deepEqual([puts, alarm()], [[], null]);
});

test("credit goes back to the hub as the caller reads, coalesced", async (t) => {
  const { ask, opens, head, send, hub } = setup(t);
  const pending = ask();
  await settle();
  const stream = opens()[0]!.stream;
  await head(stream, 200, [["content-type", "application/octet-stream"]]);
  const reader = (await pending).body!.getReader();
  const chunk = new Uint8Array(200 * 1024);
  await send({ kind: "data", stream, payload: chunk });
  assert.equal((await reader.read()).value?.length, chunk.length);
  const windows = hub.frames().filter((f) => f.kind === "window");
  assert.deepEqual(windows, [{ kind: "window", stream, credit: chunk.length + 128 }]);
  await send({ kind: "close", stream, code: 1000, reason: "" });
  assert.equal((await reader.read()).done, true);
});

test("an early close is a 502; data before the head and a bad head end the stream (4000), never the hub", async (t) => {
  const { ask, opens, head, send, hub } = setup(t);
  const early = ask();
  await settle();
  await send({ kind: "close", stream: opens()[0]!.stream, code: 1011, reason: "boom" });
  assert.equal((await early).status, 502);

  const eager = ask();
  await settle();
  const second = opens()[1]!.stream;
  await send({ kind: "data", stream: second, payload: utf8.encode("x") });
  const answer = await eager;
  assert.equal(answer.status, 502);
  assertCardHeaders(answer);
  assert.deepEqual(hub.frames().filter((f) => f.kind === "close").at(-1), { kind: "close", stream: second, code: 4000, reason: "card data before its head" });

  const odd = ask();
  await settle();
  await head(opens()[2]!.stream, 700);
  assert.equal((await odd).status, 502);

  const garbled = ask();
  await settle();
  await send({ kind: "card-head", stream: opens()[3]!.stream, status: 200, head: utf8.encode("not json") });
  assert.equal((await garbled).status, 502);
  assert.equal(hub.closed, null, "the hub stays connected");
});

test("HEAD: the head only; the relay ends the stream itself (1000), whatever the hub sends after is dropped", async (t) => {
  const { ask, opens, head, send, hub } = setup(t);
  const pending = ask({ method: "HEAD" });
  await settle();
  const stream = opens()[0]!.stream;
  await head(stream, 200, [["content-type", "text/html"], ["content-length", "5"]]);
  const answer = await pending;
  assert.equal(answer.status, 200);
  assert.equal(answer.body, null);
  assert.equal(answer.headers.get("content-length"), "5");
  assert.deepEqual(hub.frames().filter((f) => f.kind === "close"), [{ kind: "close", stream, code: 1000, reason: "" }]);
  await send({ kind: "data", stream, payload: utf8.encode("hello") });
  await send({ kind: "close", stream, code: 1000, reason: "" });
  assert.equal(hub.closed, null, "late frames on an ended card never end the hub");
});

test("bodyless answers (204, 304) never hold a card slot, even from a hub that never closes them", async (t) => {
  const { ask, opens, head, hub } = setup(t, { maxStreams: 1 });
  for (const status of [204, 304, 204]) {
    const pending = ask();
    await settle();
    const stream = opens().at(-1)!.stream;
    await head(stream, status);
    assert.equal((await pending).status, status);
    assert.deepEqual(hub.frames().filter((f) => f.kind === "close").at(-1), { kind: "close", stream, code: 1000, reason: "" });
  }
  assert.equal(opens().length, 3, "each one freed the hub's only slot");
});

test("no head within 30 s: 504, and the hub is told 4008", async (t) => {
  const { ask, opens, hub } = setup(t);
  const pending = ask();
  await settle();
  const stream = opens()[0]!.stream;
  t.mock.timers.tick(30_000);
  const answer = await pending;
  assert.equal(answer.status, 504);
  assert.deepEqual(hub.frames().at(-1), { kind: "close", stream, code: 4008, reason: "no answer from the hub" });
});

test("the hub going away fails its cards with 502", async (t) => {
  const { ask, relay, hub } = setup(t);
  const pending = ask();
  await settle();
  await relay.webSocketClose(hub, 1006, "", false);
  assert.equal((await pending).status, 502);
});

test("busy: cards hold the hub's stream slots, and past them the answer is 503 busy", async (t) => {
  const { ask, opens } = setup(t, { maxStreams: 1 });
  void ask();
  await settle();
  assert.equal(opens().length, 1);
  const busy = await ask();
  assert.equal(busy.status, 503);
  assert.match(await busy.text(), /busy/);
  assert.equal(opens().length, 1);
});

/** An unlock from `ip`, answered by the hub with `verdict` (or 429 at the edge). */
async function unlock(
  s: ReturnType<typeof setup>,
  ip: string,
  verdict: "ok" | "fail" | null,
): Promise<Response> {
  const before = s.opens().length;
  let answered = false;
  const pending = s.ask({ method: "POST", path: "/unlock", body: "password=x", ip }).finally(() => {
    answered = true;
  });
  // The guard's digest runs off the thread: wait until the hub is asked or the edge answers.
  for (let i = 0; i < 10_000 && !answered && s.opens().length === before; i++) await settle(1);
  if (s.opens().length === before) return pending;
  const stream = s.opens().at(-1)!.stream;
  await s.head(stream, verdict === "ok" ? 303 : 401, verdict ? [["x-pill-card-auth", verdict]] : []);
  await s.send({ kind: "close", stream, code: 1000, reason: "" });
  const answer = await pending;
  await settle();
  return answer;
}

test("the unlock guard: five failures lock the address for 60 s at the edge; the hub never sees the sixth", async (t) => {
  const s = setup(t);
  for (let i = 0; i < 5; i++) {
    const answer = await unlock(s, "203.0.113.9", "fail");
    assert.equal(answer.status, 401, `attempt ${i + 1}`);
    assert.equal(answer.headers.get("cache-control"), "no-store");
    assert.equal(answer.headers.get("x-pill-card-auth"), null);
  }
  const held = await unlock(s, "203.0.113.9", "fail");
  assert.equal(held.status, 429);
  assert.equal(held.headers.get("retry-after"), "60");
  assert.equal(held.headers.get("cache-control"), "no-store");
  assertCardHeaders(held);
  assert.equal(s.opens().length, 5, "not forwarded");
  // Another address is not held back; the token is never stored.
  assert.equal((await unlock(s, "198.51.100.7", "fail")).status, 401);
  for (const key of s.stored.keys()) assert.ok(!key.includes(TOKEN));
  t.mock.timers.tick(60_000);
  assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 401, "the lock ended");
});

test("parallel guesses are counted as they go: the sixth in flight is held back", async (t) => {
  const s = setup(t);
  let refused = 0;
  const pending = Array.from({ length: 6 }, () =>
    s.ask({ method: "POST", path: "/unlock", body: "x", ip: "203.0.113.9" }).then((answer) => {
      if (answer.status === 429) refused += 1;
      return answer;
    }),
  );
  for (let i = 0; i < 10_000 && s.opens().length + refused < 6; i++) await settle(1);
  assert.equal(s.opens().length, 5, "five went to the hub at once");
  assert.equal(refused, 1, "the sixth, charged against the five in flight, was held back");
  void pending;
});

test("ok clears the address; an answer with no verdict does not count", async (t) => {
  const s = setup(t);
  for (let i = 0; i < 4; i++) await unlock(s, "203.0.113.9", "fail");
  await unlock(s, "203.0.113.9", "ok");
  for (let i = 0; i < 4; i++) assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 401);
  for (let i = 0; i < 3; i++) assert.equal((await unlock(s, "203.0.113.9", null)).status, 401);
  assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 401, "the fifth failure");
  assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 429);
});

test("30 failures from anywhere cool the card down; the alarm sweeps records once they expire", async (t) => {
  const s = setup(t);
  for (let i = 0; i < 30; i++) assert.equal((await unlock(s, `198.51.100.${i + 1}`, "fail")).status, 401);
  const held = await unlock(s, "192.0.2.1", "fail");
  assert.equal(held.status, 429);
  assert.equal(held.headers.get("retry-after"), "900");
  const sweep = s.stored.get(GUARD_SWEEP_KEY) as number;
  assert.equal(typeof sweep, "number");
  assert.ok(s.alarm() !== null && s.alarm()! <= sweep);
  // A day and a quarter hour on, nothing in the record matters: the alarm deletes it.
  t.mock.timers.setTime(sweep + 1);
  await s.relay.alarm();
  assert.deepEqual([...s.stored.keys()].filter((k) => k.startsWith("cg")), []);
});

test("an answer with no verdict lifts the lock its own attempt set: four failures and a 404 leave the address free", async (t) => {
  const s = setup(t);
  for (let i = 0; i < 4; i++) await unlock(s, "203.0.113.9", "fail");
  // The fifth, while in flight, locks the address (pre-charged)...
  let answered = false;
  const fifth = s.ask({ method: "POST", path: "/unlock", body: "x", ip: "203.0.113.9" }).finally(() => {
    answered = true;
  });
  for (let i = 0; i < 10_000 && s.opens().length < 5; i++) await settle(1);
  const stream = s.opens().at(-1)!.stream;
  const during = await unlock(s, "203.0.113.9", "fail");
  assert.equal(during.status, 429, "held back while the fifth is in flight");
  // ...but its answer is no password verdict: the failure and its lock are given back.
  await s.head(stream, 404);
  await s.send({ kind: "close", stream, code: 1000, reason: "" });
  assert.equal((await fifth).status, 404);
  assert.ok(answered);
  await settle();
  assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 401, "allowed again: a real fifth failure");
  assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 429, "which locks");
});

/** A card answered 200 with `bytes` of body (left unread), its stream id and the caller's answer. */
async function unreadCard(s: ReturnType<typeof setup>, bytes: number): Promise<{ stream: number; answer: Response }> {
  const pending = s.ask();
  await settle();
  const stream = s.opens().at(-1)!.stream;
  await s.head(stream, 200, [["content-type", "application/octet-stream"]]);
  const answer = await pending;
  if (bytes > 0) await s.send({ kind: "data", stream, payload: new Uint8Array(bytes) });
  return { stream, answer };
}

function held(relay: Relay): { toDevices: number; toCards: number } {
  const r = relay as unknown as { heldToDevices: number; heldToCards: number };
  return { toDevices: r.heldToDevices, toCards: r.heldToCards };
}

test("card bodies have a budget of their own: callers that never read cut off only their own cards, never a tunnel's room", async (t) => {
  const s = setup(t);
  assert.ok(hubRelay.MAX_HELD_TOTAL + hubRelay.MAX_HELD_TO_CARDS <= 56 * 1024 * 1024, "within the isolate");
  const full = hubRelay.MAX_HELD_TO_CARDS / CARD_WINDOW;
  for (let i = 0; i < full; i++) await unreadCard(s, CARD_WINDOW - 128);
  assert.deepEqual(held(s.relay), { toDevices: 0, toCards: hubRelay.MAX_HELD_TO_CARDS });
  const { stream } = await unreadCard(s, 1000);
  assert.deepEqual(
    s.hub.frames().filter((f) => f.kind === "close").at(-1),
    { kind: "close", stream, code: 4029, reason: "card buffer full" },
    "the card past the budget is cut off",
  );
  assert.equal(held(s.relay).toDevices, 0, "the tunnels' budget was never touched");
  assert.equal(s.hub.closed, null);
});

test("a body the caller never reads is cut off after 30 s, even once the hub finished it; until then it holds its slot", async (t) => {
  const s = setup(t, { maxStreams: 1 });
  const { stream, answer } = await unreadCard(s, 10);
  await s.send({ kind: "close", stream, code: 1000, reason: "" });
  // Complete at the hub, unread by the caller: still a card, so the hub's only slot is taken.
  const busy = await s.ask();
  assert.equal(busy.status, 503);
  t.mock.timers.tick(hubRelay.CARD_DRAIN_TIMEOUT_MS);
  await assert.rejects(answer.text(), "the body is cut off");
  assert.equal(held(s.relay).toCards, 0);
  // The hub's stream had ended already: nothing more is said to it.
  assert.equal(s.hub.frames().filter((f) => f.kind === "close").length, 0);
  const next = s.ask();
  await settle();
  assert.equal(s.opens().length, 2, "the slot is free again");
  void next;
});

test("a body the caller stops reading mid-way is cut off after 30 s, and the hub is told 4008", async (t) => {
  const s = setup(t);
  const { stream } = await unreadCard(s, 10);
  // The hub keeps sending (its idle clock starts again); the caller's clock does not, as it reads nothing.
  t.mock.timers.tick(15_000);
  await s.send({ kind: "data", stream, payload: utf8.encode("more") });
  t.mock.timers.tick(hubRelay.CARD_DRAIN_TIMEOUT_MS - 15_000 - 1);
  assert.equal(s.hub.frames().filter((f) => f.kind === "close").length, 0);
  t.mock.timers.tick(1);
  assert.deepEqual(s.hub.frames().filter((f) => f.kind === "close").at(-1), {
    kind: "close",
    stream,
    code: 4008,
    reason: "the caller is not reading",
  });
});

test("a card lives at most 300 s, however steadily its hub trickles and its caller reads", async (t) => {
  const s = setup(t);
  const { stream, answer } = await unreadCard(s, 0);
  const reader = answer.body!.getReader();
  let at = 0;
  while (at + 20_000 < hubRelay.CARD_LIFETIME_MS) {
    t.mock.timers.tick(20_000);
    at += 20_000;
    await s.send({ kind: "data", stream, payload: utf8.encode("x") });
    assert.equal((await reader.read()).value?.length, 1);
  }
  t.mock.timers.tick(hubRelay.CARD_LIFETIME_MS - at);
  await assert.rejects(reader.read());
  assert.deepEqual(s.hub.frames().filter((f) => f.kind === "close").at(-1), { kind: "close", stream, code: 4008, reason: "card lifetime" });
});

test("unlocks answered without a verdict (a random token's 404) leave no guard record behind", async (t) => {
  const s = setup(t);
  for (let i = 0; i < 3; i++) assert.equal((await unlock(s, `198.51.100.${i}`, null)).status, 401);
  await settle();
  assert.deepEqual([...s.stored.keys()].filter((k) => k.startsWith("cg:")), []);
});

/** An unlock from `ip` sent to the hub and left in flight (pre-charged): its stream and the caller's answer. */
async function inFlight(s: ReturnType<typeof setup>, ip: string): Promise<{ stream: number; answer: Promise<Response> }> {
  const before = s.opens().length;
  const answer = s.ask({ method: "POST", path: "/unlock", body: "password=x", ip });
  for (let i = 0; i < 10_000 && s.opens().length === before; i++) await settle(1);
  assert.equal(s.opens().length, before + 1, "sent to the hub");
  return { stream: s.opens().at(-1)!.stream, answer };
}

/** The hub answers an unlock in flight with `verdict` (none: a 404). */
async function answerUnlock(s: ReturnType<typeof setup>, stream: number, verdict: "ok" | "fail" | null): Promise<void> {
  const status = verdict === "ok" ? 303 : verdict === "fail" ? 401 : 404;
  await s.head(stream, status, verdict ? [["x-pill-card-auth", verdict]] : []);
  await s.send({ kind: "close", stream, code: 1000, reason: "" });
  await settle();
}

const guardWrites = (s: ReturnType<typeof setup>) => [...s.puts, ...s.deletes].filter((k) => k.startsWith("cg"));

test("charges wait in memory for their verdict: no verdict writes nothing; parallel guesses are still held back; fail persists", async (t) => {
  const s = setup(t);
  // Unlocks of random tokens (404, no verdict): no guard write at all, not even a record put then deleted.
  for (let i = 0; i < 3; i++) assert.equal((await unlock(s, `198.51.100.${i}`, null)).status, 401);
  assert.deepEqual(guardWrites(s), [], "no storage write for answers without a verdict");
  assert.equal(s.alarm(), null);

  // Five in flight at once from one address: all charged (in memory only), so a sixth is held back at the edge.
  const five = [];
  for (let i = 0; i < 5; i++) five.push(await inFlight(s, "203.0.113.9"));
  assert.deepEqual(guardWrites(s), [], "nothing written before a verdict");
  assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 429, "the in-flight charges hold the sixth back");
  // Four come back with no verdict: still nothing written. The fifth fails: that failure is written.
  for (const { stream } of five.slice(0, 4)) await answerUnlock(s, stream, null);
  assert.deepEqual(guardWrites(s), []);
  await answerUnlock(s, five[4]!.stream, "fail");
  assert.ok(guardWrites(s).some((k) => k.startsWith("cg:")), "a failure that stands is stored");
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), 1);

  // The lock the fifth's charge set stands with its failure, and outlives the object (a hibernation loses memory,
  // never a lock that was written).
  const opened = s.opens().length;
  assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 429);
  s.revive();
  const held = await unlock(s, "203.0.113.9", "fail");
  assert.equal(held.status, 429, "locked after a hibernation");
  assert.equal(held.headers.get("retry-after"), "60");
  assert.equal(s.opens().length, opened, "neither reached the hub");
  void five;
});

test("a verdict written while other unlocks are in flight is corrected by the last of them, if it had no verdict", async (t) => {
  const s = setup(t);
  const a = await inFlight(s, "198.51.100.1");
  const b = await inFlight(s, "198.51.100.2");
  // B fails while A is still in flight: the record is written, A's charge in it for now.
  await answerUnlock(s, b.stream, "fail");
  const [key] = [...s.stored.keys()].filter((k) => k.startsWith("cg:"));
  assert.ok(key);
  assert.equal(Object.keys((s.stored.get(key!) as { t: object }).t).length, 2);
  // A comes back with no verdict, the last in flight: its charge is taken back in storage too.
  await answerUnlock(s, a.stream, null);
  const record = s.stored.get(key!) as { g: number[]; t: Record<string, { f: number }> };
  assert.equal(Object.keys(record.t).length, 1, "only B's tier is left");
  assert.equal(Object.values(record.t)[0]!.f, 1);
  assert.equal(record.g.length, 1, "one failure in the burst history");
  // Nothing in flight, nothing stands for A: a further no-verdict answer writes nothing.
  const writes = guardWrites(s).length;
  assert.equal((await unlock(s, "198.51.100.3", null)).status, 401);
  assert.equal(guardWrites(s).length, writes);
  void a.answer;
  void b.answer;
});

test("the alarm sweeps guard records a page at a time, and comes back soon for the rest", async (t) => {
  const s = setup(t);
  const count = hubRelay.GUARD_SWEEP_PAGE * hubRelay.GUARD_SWEEP_PAGES + 10;
  const long = Date.now() - 2 * 24 * 3_600_000;
  for (let i = 0; i < count; i++) {
    s.stored.set(`cg:${String(i).padStart(64, "0")}`, { g: [], gl: 0, t: { ip: { f: 1, l: long, at: long } } });
  }
  s.stored.set(GUARD_SWEEP_KEY, long);
  await s.relay.alarm();
  assert.ok(s.lists.every((l) => l.limit === hubRelay.GUARD_SWEEP_PAGE), "never one unbounded list");
  assert.equal(s.lists.length, hubRelay.GUARD_SWEEP_PAGES);
  assert.equal([...s.stored.keys()].filter((k) => k.startsWith("cg:")).length, 10);
  const again = s.stored.get(GUARD_SWEEP_KEY) as number;
  assert.ok(again - Date.now() <= 10_000, "the rest are swept soon");
  assert.ok(s.alarm() !== null && s.alarm()! <= again);
  t.mock.timers.setTime(again);
  await s.relay.alarm();
  assert.deepEqual([...s.stored.keys()].filter((k) => k.startsWith("cg")), []);
});

test("a dead socket's reset waits for a live card, and goes once the card has ended", async (t) => {
  const s = setup(t);
  const { stream, answer } = await unreadCard(s, 5);
  const relay = s.relay as unknown as { deadSocket: boolean; shedIfDrained(reason?: string): void };
  relay.deadSocket = true;
  relay.shedIfDrained();
  await settle();
  assert.deepEqual(s.aborts, [], "never while a card is in flight");
  await s.send({ kind: "close", stream, code: 1000, reason: "" });
  await settle();
  assert.deepEqual(s.aborts, [], "nor while its caller has the body's tail to read");
  assert.equal((await answer.arrayBuffer()).byteLength, 5);
  await settle(50);
  assert.equal(s.aborts.length, 1, "the reset goes once the card has ended");
});

/** The relay's guard queue and dead-socket paths, as tests reach them. */
type DeadSocketRelay = {
  deadSocket: boolean;
  shedIfDrained(reason?: string): void;
  afterDeadSocket(reason: string): Promise<void>;
  guarded<T>(work: () => Promise<T>): Promise<T>;
};

/** Holds the relay's guard queue busy until `release` is called: whatever is queued after waits for it. */
function holdGuards(relay: Relay, work: () => void = () => {}): () => void {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  void (relay as unknown as DeadSocketRelay).guarded(async () => {
    await gate;
    work();
  });
  return release;
}

test("a dead socket's reset waits for a card's fail still queued behind other guard work, and keeps it", async (t) => {
  const s = setup(t);
  const { stream, answer } = await inFlight(s, "203.0.113.9");
  const relay = s.relay as unknown as DeadSocketRelay;
  // Other guard work (a sweep, another settle) holds the queue: the card's verdict settles behind it.
  const release = holdGuards(s.relay);
  relay.deadSocket = true;
  // A bodyless answer ends the card with its head: the card is gone, its fail still queued.
  await s.head(stream, 204, [["x-pill-card-auth", "fail"]]);
  assert.equal((await answer).status, 204);
  await settle(50);
  assert.deepEqual(s.aborts, [], "no reset while a verdict waits to be written");
  release();
  await settle(50);
  assert.equal(s.aborts.length, 1, "the reset goes once the verdict is written");
  assert.equal(s.guardsAtAbort[0]!.length, 1, "the fail was stored before the reset");
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), 1);
});

test("the pump's dead-socket reset waits for guard work queued before it", async (t) => {
  // The pump's teardown, no peer left: the hub socket is done.
  const s = setup(t);
  s.hub.serializeAttachment({ ...(s.hub.deserializeAttachment() as object), s: "done" });
  const release = holdGuards(s.relay, () => s.stored.set("cg:queued", { g: [], gl: 0, t: {} }));
  const done = (s.relay as unknown as DeadSocketRelay).afterDeadSocket("dead socket");
  await settle(50);
  assert.deepEqual(s.aborts, [], "the pump's reset waits");
  release();
  await done;
  assert.deepEqual(s.guardsAtAbort, [["cg:queued"]]);
});

test("the alarm's dead-hub reset waits for guard work queued before it", async (t) => {
  // The alarm finds the hub dead (its probe unanswered), no peer left.
  const a = setup(t);
  const att = a.hub.deserializeAttachment() as { pr: number };
  a.hub.serializeAttachment({ ...att, pr: Date.now() - hubRelay.PROBE_TIMEOUT_MS - 1 });
  const releaseAlarm = holdGuards(a.relay, () => a.stored.set("cg:queued", { g: [], gl: 0, t: {} }));
  const alarm = a.relay.alarm();
  await settle(50);
  assert.deepEqual(a.aborts, [], "the alarm's reset waits");
  releaseAlarm();
  await alarm;
  assert.deepEqual(a.guardsAtAbort, [["cg:queued"]]);
});

test("a record swept while an unlock of its card is in flight is stored and counted again if that unlock fails", async (t) => {
  const s = setup(t);
  assert.equal((await unlock(s, "198.51.100.1", "fail")).status, 401);
  const [key] = [...s.stored.keys()].filter((k) => k.startsWith("cg:"));
  assert.ok(key);
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), 1);
  // The record expired long ago, and its sweep is due.
  const long = Date.now() - 2 * 24 * 3_600_000;
  s.stored.set(key!, { g: [], gl: 0, t: { ip: { f: 1, l: long, at: long } } });
  s.stored.set(GUARD_SWEEP_KEY, long);
  // A new unlock of the same card reads it (stored), then the sweep deletes it while that unlock is in flight.
  const { stream, answer } = await inFlight(s, "198.51.100.2");
  await s.relay.alarm();
  assert.equal(s.stored.has(key!), false, "swept");
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), undefined, "counted out");
  await answerUnlock(s, stream, "fail");
  assert.equal((await answer).status, 401);
  assert.ok(s.stored.has(key!), "the failure is stored again");
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), 1, "and counted once");
});

test("ok from one address while another's unlock is in flight, then no verdict for it: no record left, none counted", async (t) => {
  const s = setup(t);
  const a = await inFlight(s, "198.51.100.1");
  const b = await inFlight(s, "198.51.100.2");
  // A's ok stands and is written: B's charge is in the record for now.
  await answerUnlock(s, a.stream, "ok");
  const [key] = [...s.stored.keys()].filter((k) => k.startsWith("cg:"));
  assert.ok(key, "written with B's charge still in it");
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), 1);
  // B comes back with no verdict, the last in flight: its charge is taken back, leaving nothing.
  await answerUnlock(s, b.stream, null);
  assert.deepEqual([...s.stored.keys()].filter((k) => k.startsWith("cg:")), []);
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY) ?? 0, 0);
  void a.answer;
  void b.answer;
});

test("live records: a pass resumes where it stopped, writes back nothing unchanged, and ends armed for the earliest expiry", async (t) => {
  const s = setup(t);
  const count = hubRelay.GUARD_SWEEP_PAGE * hubRelay.GUARD_SWEEP_PAGES + 10;
  const now = Date.now();
  // Every record failed an hour ago, some a little longer: none expires for ~23 h.
  const keys: string[] = [];
  for (let i = 0; i < count; i++) {
    const key = `cg:${String(i).padStart(64, "0")}`;
    keys.push(key);
    const at = now - 3_600_000 - i;
    s.stored.set(key, { g: [], gl: 0, t: { ip: { f: 1, l: at, at } } });
  }
  const earliest = now - 3_600_000 - (count - 1) + 24 * 3_600_000;
  s.stored.set(GUARD_SWEEP_KEY, now);
  await s.relay.alarm();
  assert.equal(s.lists.length, hubRelay.GUARD_SWEEP_PAGES, "one alarm reads at most its pages");
  assert.deepEqual(s.puts.filter((k) => k.startsWith("cg:")), [], "nothing unchanged is written back");
  const pass = s.stored.get(hubRelay.GUARD_PASS_KEY) as { cursor: string };
  assert.equal(pass.cursor, keys[hubRelay.GUARD_SWEEP_PAGE * hubRelay.GUARD_SWEEP_PAGES - 1], "it keeps where it stopped");
  const again = s.stored.get(GUARD_SWEEP_KEY) as number;
  assert.ok(again - Date.now() <= 10_000, "the rest of the pass comes soon");

  t.mock.timers.setTime(again);
  await s.relay.alarm();
  const resumed = s.lists.slice(hubRelay.GUARD_SWEEP_PAGES);
  assert.equal(resumed[0]?.startAfter, pass.cursor, "the next alarm resumes there, never from the first record");
  assert.equal(resumed.length, 1);
  assert.deepEqual(s.puts.filter((k) => k.startsWith("cg:")), []);
  assert.equal([...s.stored.keys()].filter((k) => k.startsWith("cg:")).length, count, "every live record kept");
  assert.equal(s.stored.get(hubRelay.GUARD_PASS_KEY), undefined, "the finished pass forgets its cursor");
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), count, "and recounts the records");
  // Done: the next sweep is the earliest expiry, not another pass 5 s on.
  assert.equal(s.stored.get(GUARD_SWEEP_KEY), earliest);
  assert.ok(s.alarm() !== null && s.alarm()! - Date.now() > 3_600_000, "no quick re-arm once the pass is done");
  const lists = s.lists.length;
  await s.relay.alarm();
  assert.equal(s.lists.length, lists, "an early alarm sweeps nothing");
});

test("past 1,000 stored records a new card is still guarded, in memory: never refused, never stored", async (t) => {
  const s = setup(t);
  s.stored.set(hubRelay.GUARD_COUNT_KEY, hubRelay.GUARD_MAX_RECORDS);
  for (let i = 0; i < 5; i++) assert.equal((await unlock(s, "203.0.113.9", "fail")).status, 401);
  assert.deepEqual([...s.stored.keys()].filter((k) => k.startsWith("cg:")), [], "no record past the cap");
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), hubRelay.GUARD_MAX_RECORDS);
  const held = await unlock(s, "203.0.113.9", "fail");
  assert.equal(held.status, 429, "the address is locked all the same");
});

test("under the cap a new card's record is stored and counted; forgotten, it is counted out again", async (t) => {
  const s = setup(t);
  s.stored.set(hubRelay.GUARD_COUNT_KEY, 3);
  assert.equal((await unlock(s, "198.51.100.1", "fail")).status, 401);
  assert.equal([...s.stored.keys()].filter((k) => k.startsWith("cg:")).length, 1);
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), 4);
  // Another address's attempt with no verdict is taken back: the record (and so the count) is as it was.
  assert.equal((await unlock(s, "198.51.100.2", null)).status, 401);
  assert.equal(s.stored.get(hubRelay.GUARD_COUNT_KEY), 4);
});

test("a hub's cards never take more than a quarter of its stream cap", async (t) => {
  const { ask, opens } = setup(t, { maxStreams: 8 });
  const first = ask();
  const second = ask();
  await settle();
  assert.equal(opens().length, 2);
  const third = await ask();
  assert.equal(third.status, 503, "a third card on an 8-stream hub");
  assert.match(await third.text(), /busy/);
  void first;
  void second;
});
