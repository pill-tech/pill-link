// Where a hub's Durable Object lives (src/region.ts, src/locate.ts and the
// directory in src/hub_relay.ts): the Worker over real HubRelay objects, one
// per name, with hubs that prove real keys.
//
// - A hub's connection lives in the object of the region it dials from; its
//   directory learns of it only once the hub has proved its key.
// - Callers reach it with no lookup when they (or the isolate) know where it
//   is, and still reach it when what they know is stale.
// - A hub is never served from two regions, whatever order the news arrives
//   in, and hubs connected before regions keep working.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { authMessage, base64urlDecode, base64urlEncode } from "../src/auth.ts";
import { type Frame, decode, encode } from "../src/frame.ts";
import {
  DEFAULT_REGION, OFFLINE_HEADER, REGIONS, REGION_CACHE_MAX, REGION_CACHE_TTL_MS, REGION_HEADER, type Region, RegionCache,
  isValidRegion, regionOf, requestedRegion,
} from "../src/region.ts";
import { type HubKeys, newHubKeys } from "./peers.ts";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

// ------------------------------------------------------------ the mapper

test("regionOf: each of the nine regions, from what Cloudflare says of a request", () => {
  const cases: [Region, { continent?: string; country?: string; longitude?: string | number }][] = [
    ["wnam", { continent: "NA", country: "US", longitude: "-122.41" }],
    ["wnam", { continent: "NA", country: "CA", longitude: -123.1 }],
    ["enam", { continent: "NA", country: "US", longitude: "-74.00" }],
    ["enam", { continent: "NA", country: "US", longitude: "-100" }],
    ["enam", { continent: "NA", country: "US" }],
    ["enam", { continent: "NA", country: "US", longitude: "" }],
    ["enam", { continent: "NA", country: "US", longitude: "west" }],
    ["sam", { continent: "SA", country: "BR", longitude: "-46.6" }],
    ["weur", { continent: "EU", country: "DE" }],
    ["weur", { continent: "EU", country: "GB" }],
    ["weur", { continent: "AF", country: "MA" }],
    ["eeur", { continent: "EU", country: "PL" }],
    ["eeur", { continent: "EU", country: "EE" }],
    ["eeur", { continent: "AS", country: "TR" }],
    ["apac", { continent: "AS", country: "JP" }],
    ["apac", { continent: "AS", country: "IN" }],
    ["oc", { continent: "OC", country: "AU" }],
    ["oc", { continent: "AN", country: "AQ" }],
    ["afr", { continent: "AF", country: "ZA" }],
    ["me", { continent: "AS", country: "AE" }],
    ["me", { continent: "AS", country: "SA" }],
  ];
  for (const [region, cf] of cases) assert.equal(regionOf(cf), region, JSON.stringify(cf));
  assert.deepEqual([...new Set(cases.map(([region]) => region))].sort(), [...REGIONS].sort(), "all nine are reached");
  assert.equal(REGIONS.length, 9);
});

test("regionOf: nothing usable is the default region, and the same place is always the same region", () => {
  for (const cf of [undefined, null, {}, { country: "T1" }, { country: "XX", continent: "T1" }, { continent: 7, country: {}, longitude: [] }]) {
    assert.equal(regionOf(cf), DEFAULT_REGION, JSON.stringify(cf));
  }
  assert.equal(regionOf({ continent: "as", country: "ae" }), "me");
});

test("isValidRegion takes the nine codes exactly, and ?r= anything else as absent", () => {
  for (const region of REGIONS) {
    assert.ok(isValidRegion(region));
    assert.equal(requestedRegion(new URL(`https://pill.link/x?r=${region}`)), region);
  }
  for (const bad of ["", "ME", " me", "me ", "me:x", "useast", "constructor", "__proto__", "me,weur"]) {
    assert.ok(!isValidRegion(bad), bad);
    assert.equal(requestedRegion(new URL(`https://pill.link/x?r=${encodeURIComponent(bad)}`)), null, bad);
  }
  for (const bad of [null, undefined, 1, {}, ["me"]]) assert.ok(!isValidRegion(bad));
  assert.equal(requestedRegion(new URL("https://pill.link/x")), null);
});

test("the isolate's cache: bounded, least recently used out first, a minute at most", () => {
  assert.equal(REGION_CACHE_MAX, 4096);
  assert.equal(REGION_CACHE_TTL_MS, 60_000);
  const cache = new RegionCache(2, 1_000);
  cache.set("a", "me", 0);
  cache.set("b", "weur", 0);
  assert.equal(cache.get("a", 1), "me");
  cache.set("c", "oc", 1);
  assert.equal(cache.size, 2);
  assert.equal(cache.get("b", 1), null, "the least recently used went");
  assert.equal(cache.get("a", 999), "me");
  assert.equal(cache.get("a", 1_000), null, "past its time");
  cache.set("c", "apac", 5_000);
  assert.equal(cache.get("c", 10), null, "a clock that went back keeps nothing");
  cache.set("c", "apac", 10);
  cache.drop("c", "me");
  assert.equal(cache.get("c", 10), "apac", "only the region that was wrong is forgotten");
  cache.drop("c", "apac");
  assert.equal(cache.get("c", 10), null);
  // Its age counts from when it was learned, however often it is read, and older news never replaces newer.
  cache.set("d", "me", 0);
  for (let now = 100; now < 1_000; now += 100) assert.equal(cache.get("d", now), "me");
  cache.set("d", "oc", 500);
  cache.set("d", "me", 400);
  assert.equal(cache.get("d", 1_499), "oc");
  assert.equal(cache.get("d", 1_500), null);
});

// ------------------------------------------------------------ the relay

class FakeSocket {
  tags: string[] = [];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  readyState = 1;
  readonly bufferedAmount = 0;
  private att: unknown = null;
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
  state(): string | undefined {
    return (this.att as { s?: string } | null)?.s;
  }
  texts(): Record<string, unknown>[] {
    return this.sent.filter((m): m is string => typeof m === "string").map((m) => JSON.parse(m));
  }
  frames(): Frame[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string").map((m) => decode(m));
  }
}

// Node's Response refuses status 101; the Workers one carries the client
// socket of an accepted upgrade.
class UpgradeResponse extends globalThis.Response {
  readonly webSocket: unknown;
  constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
    super(body, init?.status === 101 ? { headers: init.headers } : init);
    if (init?.status === 101) Object.defineProperty(this, "status", { value: 101 });
    this.webSocket = init?.webSocket ?? null;
  }
}
/** The relay's end of the last socket pair made. */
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
type Worker = { fetch(request: Request, env: Record<string, unknown>, ctx: unknown): Promise<Response> };
// Imported by URL so the test's type check does not pull in the Workers types.
const index = (await import(new URL("../src/index.ts", import.meta.url).href)) as {
  default: Worker;
  HubRelay: new (ctx: unknown, env: unknown) => Relay;
};
const { knownRegions } = (await import(new URL("../src/locate.ts", import.meta.url).href)) as { knownRegions: RegionCache };
const { CODE, REGION_KEY, EVICT_KEY, GUARD_SWEEP_KEY, PUBLISH_RETRY_MS, EVICT_RETRY_MAX_MS, evictRetryMs } = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  CODE: Record<string, number>;
  REGION_KEY: string;
  EVICT_KEY: string;
  GUARD_SWEEP_KEY: string;
  PUBLISH_RETRY_MS: number;
  EVICT_RETRY_MAX_MS: number;
  evictRetryMs(tries: number): number;
};

const ORIGIN = "https://pill.link";
const PLACES: Record<string, { continent: string; country: string }> = {
  me: { continent: "AS", country: "AE" },
  weur: { continent: "EU", country: "DE" },
  apac: { continent: "AS", country: "JP" },
};

interface Obj {
  relay: Relay;
  /** Forgotten from memory: a new object over the same storage and sockets. */
  restart(): void;
  sockets: FakeSocket[];
  stored: Map<string, unknown>;
  alarm: { at: number | null };
  /** What the object calls, to be held or failed by a test. */
  storage: { getAlarm(): Promise<number | null> };
}

/** A relay: the Worker, and a real HubRelay for every name asked for. */
function world(t: TestContext) {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1_800_000_000_000 });
  knownRegions.clear();
  const objects = new Map<string, Obj>();
  /** Every request an object was handed: `<name> <method> <path>`. */
  const asked: string[] = [];
  const hints = new Map<string, unknown>();
  const hook: { before: ((name: string, request: Request) => Promise<void> | void) | null } = { before: null };
  const env: Record<string, unknown> = { PILL_LINK_PUBLIC_URL: ORIGIN, PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: "1" };
  const object = (name: string): Obj => {
    const known = objects.get(name);
    if (known) return known;
    const sockets: FakeSocket[] = [];
    const stored = new Map<string, unknown>();
    const alarm: { at: number | null } = { at: null };
    const ctx = {
      getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
      setWebSocketAutoResponse: () => {},
      acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
        ws.tags = tags;
        sockets.push(ws);
      },
      waitUntil: () => {},
      storage: {
        getAlarm: async () => alarm.at,
        setAlarm: async (at: number) => void (alarm.at = at),
        deleteAlarm: async () => void (alarm.at = null),
        get: async (key: string) => structuredClone(stored.get(key)),
        put: async (key: string, value: unknown) => void stored.set(key, structuredClone(value)),
        delete: async (key: string) => stored.delete(key),
        list: async () => new Map(),
      },
    };
    const made: Obj = { relay: new index.HubRelay(ctx, env), restart: () => void (made.relay = new index.HubRelay(ctx, env)), sockets, stored, alarm, storage: ctx.storage };
    objects.set(name, made);
    return made;
  };
  env.HUB_RELAY = {
    idFromName: (name: string) => name,
    idFromString: (id: string) => id,
    get: (name: string, options?: { locationHint?: string }) => ({
      fetch: async (request: Request) => {
        asked.push(`${name} ${request.method} ${new URL(request.url).pathname}`);
        if (!hints.has(name)) hints.set(name, options?.locationHint);
        await hook.before?.(name, request);
        return object(name).relay.fetch(request);
      },
    }),
  };
  const ask = (path: string, init: RequestInit & { duplex?: "half" } = {}, cf?: object) => {
    const request = new Request(`${ORIGIN}${path}`, init);
    if (cf) Object.defineProperty(request, "cf", { value: cf });
    return index.default.fetch(request, env, { waitUntil: () => {} });
  };
  const upgrade = (path: string, cf?: object, headers: Record<string, string> = {}) =>
    ask(path, { headers: { Upgrade: "websocket", "CF-Connecting-IP": "192.0.2.1", ...headers } }, cf);

  /** A hub dials and is challenged; `answer` proves its key (with `keys`, another's when they are not its own). */
  const dial = async (hubId: string, from: string, query = "", headers: Record<string, string> = {}) => {
    const response = await upgrade(`/v1/hub/connect/${hubId}${query}`, PLACES[from], headers);
    const ws = lastServer!;
    const name = [...objects].find(([, o]) => o.sockets.includes(ws))![0];
    const answer = async (keys: HubKeys) => {
      const challenge = base64urlDecode(ws.texts()[0]!.challenge as string)!;
      const nonce = crypto.getRandomValues(new Uint8Array(16));
      const ts = Date.now();
      const message = authMessage(ORIGIN, challenge, nonce, ts, keys.publicKey);
      const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, keys.privateKey, new Uint8Array(message)));
      const auth = {
        t: "auth", v: 1, origin: ORIGIN, hub_key: keys.hubKey, challenge: base64urlEncode(challenge),
        nonce: base64urlEncode(nonce), ts, sig: base64urlEncode(sig),
      };
      await object(name).relay.webSocketMessage(ws, JSON.stringify(auth));
    };
    return { response, ws, name, answer };
  };
  /** A hub connected from `from`, everyone told. */
  const connect = async (keys: HubKeys, from: string, query = "", headers: Record<string, string> = {}) => {
    const hub = await dial(keys.hubId, from, query, headers);
    await hub.answer(keys);
    await settle();
    return hub;
  };
  const tunnel = async (hubId: string, query = "") => {
    const response = await upgrade(`/v1/tunnel/${hubId}${query}`);
    return { response, ws: lastServer!, region: response.headers.get(REGION_HEADER) };
  };
  const record = (hubId: string) => objects.get(hubId)?.stored.get(REGION_KEY);
  /** The names of the objects with this hub authenticated. */
  const serving = () =>
    [...objects].flatMap(([name, o]) => o.sockets.filter((ws) => ws.tags.includes("hub") && ws.state() === "authed").map(() => name));
  const since = <T>(run: () => Promise<T>) => async (): Promise<{ value: T; asked: string[] }> => {
    const from = asked.length;
    const value = await run();
    return { value, asked: asked.slice(from) };
  };
  return { env, objects, object, asked, hints, hook, ask, upgrade, dial, connect, tunnel, record, serving, since, tick: (ms: number) => t.mock.timers.tick(ms), setTime: (at: number) => t.mock.timers.setTime(at) };
}

async function settle(): Promise<void> {
  for (let i = 0; i < 20; i++) await new Promise((resolve) => setImmediate(resolve));
}
/** What an object still has to tell the regions its hub left. */
const owed = (object: Obj) => object.stored.get(EVICT_KEY) as { due: number; left: { region: string; rev: number }[] } | undefined;
const closeCode = (ws: FakeSocket) => ws.closed?.code;
const opens = (ws: FakeSocket) => ws.frames().filter((f) => f.kind === "open").length;

test("a hub lives in the object of the region it dials from, is told it, and its directory keeps that and nothing else", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const hub = await w.connect(keys, "me", "?cards=1", { [REGION_HEADER]: "oc" });
  assert.equal(hub.name, `me:${keys.hubId}`, "a caller's own region header counts for nothing");
  assert.equal(w.hints.get(hub.name), "me");
  assert.equal(hub.response.status, 101);
  assert.equal(hub.response.headers.get(REGION_HEADER), "me");
  assert.deepEqual(hub.ws.texts()[1], {
    t: "welcome", v: 1, hub_id: keys.hubId, replaced: false, region: "me",
    limits: { max_frame: 512 * 1024 + 64, window: 8 * 1024 * 1024, max_streams: 256, ping_interval_ms: 20_000, idle_timeout_ms: 300_000 },
  });
  assert.deepEqual([...w.object(keys.hubId).stored], [[REGION_KEY, { region: "me", rev: 1, updatedAt: Date.now() }]]);
  assert.equal(w.object(keys.hubId).alarm.at, null, "the directory costs nothing while idle");
  assert.equal(w.hints.get(keys.hubId), "me", "and is made near the hub");

  // It reconnects from the same place: no move, but the directory knows which connection is its newest.
  w.tick(60_000);
  await w.connect(keys, "me");
  assert.deepEqual(w.record(keys.hubId), { region: "me", rev: 1, updatedAt: Date.now() });
  assert.deepEqual(w.serving(), [`me:${keys.hubId}`]);
});

test("?r= places a connecting hub, when it names a region", async (t) => {
  const w = world(t);
  assert.equal((await w.connect(await newHubKeys(), "me", "?r=apac")).response.headers.get(REGION_HEADER), "apac");
  assert.equal((await w.connect(await newHubKeys(), "me", "?r=mars")).response.headers.get(REGION_HEADER), "me");
});

test("dialing a hub's id without its key moves nothing: no record, no eviction, its devices still reach it", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const real = await w.connect(keys, "me");
  const before = w.asked.length;
  const silent = await w.dial(keys.hubId, "weur");
  const wrong = await w.dial(keys.hubId, "apac", "?r=apac");
  await wrong.answer(await newHubKeys());
  await settle();
  assert.equal(silent.name, `weur:${keys.hubId}`);
  assert.equal(closeCode(wrong.ws), CODE.AUTH_FAILED);
  assert.deepEqual(w.asked.slice(before).filter((a) => /region|evict/.test(a)), [], "no object is told anything");
  assert.deepEqual(w.record(keys.hubId), { region: "me", rev: 1, updatedAt: Date.now() });
  assert.equal(real.ws.closed, null);
  assert.equal((await w.tunnel(keys.hubId)).region, "me");
});

test("a device's way there: one lookup on a cold isolate, none on a warm one, none with ?r=", async (t) => {
  const w = world(t);
  const { hubId, ...rest } = await newHubKeys();
  const hub = await w.connect({ hubId, ...rest }, "me");
  const cold = await w.since(() => w.tunnel(hubId))();
  assert.deepEqual(cold.asked, [`${hubId} GET /v1/hub/${hubId}/region`, `me:${hubId} GET /v1/tunnel/${hubId}`]);
  assert.equal(cold.value.response.status, 101);
  assert.equal(cold.value.region, "me");
  assert.equal(cold.value.ws.closed, null);
  const direct = [`me:${hubId} GET /v1/tunnel/${hubId}`];
  assert.deepEqual((await w.since(() => w.tunnel(hubId))()).asked, direct, "warm");
  knownRegions.clear();
  assert.deepEqual((await w.since(() => w.tunnel(hubId, "?r=me"))()).asked, direct, "the caller knows");
  knownRegions.clear();
  assert.equal((await w.since(() => w.tunnel(hubId, "?r=nowhere"))()).asked.length, 2, "not a region: looked up");
  assert.equal(opens(hub.ws), 4);
  // What the isolate remembers is good for a minute.
  w.tick(REGION_CACHE_TTL_MS);
  assert.equal((await w.since(() => w.tunnel(hubId))()).asked.length, 2);
});

test("a stale ?r=, and a stale isolate, still reach the hub", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me");
  await w.tunnel(id);
  const stale = await w.since(() => w.tunnel(id, "?r=weur"))();
  assert.deepEqual(stale.asked, [`weur:${id} GET /v1/tunnel/${id}`, `me:${id} GET /v1/tunnel/${id}`], "the isolate knew better");
  assert.equal(stale.value.region, "me");
  assert.equal(stale.value.ws.closed, null);
  assert.equal(stale.value.response.headers.get(OFFLINE_HEADER), null);

  // The hub moves; this isolate still remembers `me`.
  const moved = await w.connect(keys, "weur");
  const after = await w.since(() => w.tunnel(id, "?r=me"))();
  assert.deepEqual(after.asked, [`me:${id} GET /v1/tunnel/${id}`, `${id} GET /v1/hub/${id}/region`, `weur:${id} GET /v1/tunnel/${id}`]);
  assert.equal(after.value.region, "weur");
  assert.equal(opens(moved.ws), 1);
  assert.equal((await w.since(() => w.tunnel(id))()).asked.length, 1, "and remembers where it went");
});

for (const [what, queries] of [
  ["without ?r=", [""]],
  ["with and without ?r=", ["?r=me", ""]],
] as const) {
  test(`steady traffic ${what} does not keep an isolate on what it remembers past a minute: the directory is asked again`, async (t) => {
    const w = world(t);
    const keys = await newHubKeys();
    const id = keys.hubId;
    const old = await w.connect(keys, "me");
    const lookup = `${id} GET /v1/hub/${id}/region`;
    await w.tunnel(id);
    // The hub moves, and the region it left cannot be told: both have a live connection.
    w.hook.before = (_name, request) => {
      if (request.url.endsWith("/evict")) throw new Error("unavailable");
    };
    const moved = await w.connect(keys, "weur");
    const step = REGION_CACHE_TTL_MS / 6;
    for (let age = step; age < REGION_CACHE_TTL_MS; age += step) {
      w.tick(step);
      for (const query of queries) {
        const hit = await w.since(() => w.tunnel(id, query))();
        assert.deepEqual(hit.asked, [`me:${id} GET /v1/tunnel/${id}`], `${age} ms old, "${query}": no lookup`);
      }
    }
    assert.equal(old.ws.closed, null);
    w.tick(step);
    // A caller that names the region goes straight there still, and teaches the isolate nothing.
    for (const query of queries.filter((q) => q)) await w.tunnel(id, query);
    const healed = await w.since(() => w.tunnel(id))();
    assert.deepEqual(healed.asked, [lookup, `weur:${id} GET /v1/tunnel/${id}`]);
    assert.equal(healed.value.region, "weur");
    assert.equal(opens(moved.ws), 1);
    // And again a minute after that lookup, now that everything is as it should be.
    w.tick(REGION_CACHE_TTL_MS - 1);
    assert.equal((await w.since(() => w.tunnel(id))()).asked.includes(lookup), false);
    w.tick(1);
    assert.equal((await w.since(() => w.tunnel(id))()).asked.includes(lookup), true);
  });
}

test("the directory cannot answer once a minute is up: what it last said serves that request, and it is asked again by the next", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const old = await w.connect(keys, "me");
  await w.tunnel(id);
  const lookup = `${id} GET /v1/hub/${id}/region`;
  const [me, weur] = ["me", "weur"].map((region) => `${region}:${id} GET /v1/tunnel/${id}`);
  // The hub moves, and the region it left cannot be told: both have a live connection.
  let down = false;
  w.hook.before = (_name, request) => {
    const { pathname } = new URL(request.url);
    if (pathname.endsWith("/evict") || (down && request.method === "GET" && pathname.endsWith("/region"))) throw new Error("unavailable");
  };
  const moved = await w.connect(keys, "weur");
  w.tick(REGION_CACHE_TTL_MS);
  down = true;
  for (let i = 0; i < 3; i++) {
    const served = await w.since(() => w.tunnel(id))();
    assert.deepEqual(served.asked, [lookup, me], "asked first, every time: using the old answer does not renew it");
    assert.equal(served.value.response.status, 101);
    assert.equal(served.value.region, "me");
  }
  assert.equal(opens(old.ws), 4);
  down = false;
  const healed = await w.since(() => w.tunnel(id))();
  assert.deepEqual(healed.asked, [lookup, weur], "the directory's word again, as soon as it has one");
  assert.equal(healed.value.region, "weur");
  assert.equal(opens(moved.ws), 1);
  // Its new word replaces the old one for good.
  w.tick(REGION_CACHE_TTL_MS);
  down = true;
  assert.deepEqual((await w.since(() => w.tunnel(id))()).asked, [lookup, weur]);
});

test("the directory cannot answer, and the hub is not where it last was: a failure, never said to be offline", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const old = await w.connect(keys, "me");
  await w.tunnel(id);
  await w.object(old.name).relay.webSocketClose(old.ws, 1000, "", true);
  w.hook.before = (_name, request) => {
    if (new URL(request.url).pathname.endsWith("/region")) throw new Error("unavailable");
  };
  w.tick(REGION_CACHE_TTL_MS);
  const lookup = `${id} GET /v1/hub/${id}/region`;
  const status = () => w.since(async () => (await w.ask(`/v1/hub/${id}/status`)).status)();
  const first = await status();
  assert.deepEqual(first.asked, [lookup, `me:${id} GET /v1/hub/${id}/status`]);
  assert.ok(first.value >= 500, `${first.value}`);
  // It was not there: that is forgotten.
  assert.deepEqual((await status()).asked, [lookup]);
});

test("what the directory last said is not gone back to once it has said otherwise", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me");
  await w.tunnel(id);
  let down = false;
  w.hook.before = (_name, request) => {
    const { pathname } = new URL(request.url);
    if (pathname.endsWith("/evict") || (down && request.method === "GET" && pathname.endsWith("/region"))) throw new Error("unavailable");
  };
  const moved = await w.connect(keys, "weur");
  await w.object(moved.name).relay.webSocketClose(moved.ws, 1000, "", true);
  w.tick(REGION_CACHE_TTL_MS);
  // The directory names `weur`, where the hub no longer is; `me` still has the connection it left.
  await w.tunnel(id);
  down = true;
  const lookup = `${id} GET /v1/hub/${id}/region`;
  assert.deepEqual((await w.since(() => w.ask(`/v1/hub/${id}/status`))()).asked, [lookup]);
});

test("what the directory said counts from when it was asked, not from the hub's slow answer", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me");
  w.hook.before = (name) => {
    if (name === `me:${id}`) w.tick(40_000);
  };
  await w.tunnel(id);
  w.hook.before = null;
  w.tick(19_999);
  assert.equal((await w.since(() => w.tunnel(id))()).asked.length, 1);
  w.tick(1);
  assert.equal((await w.since(() => w.tunnel(id))()).asked.length, 2);
});

test("a hub that moves: the region it left drops its old connection (4013) and tunnels (4012); one object serves it", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const old = await w.connect(keys, "me");
  const device = await w.tunnel(keys.hubId);
  w.tick(1_000);
  const next = await w.connect(keys, "weur");
  assert.deepEqual(old.ws.closed, { code: CODE.REPLACED, reason: "replaced by a newer connection of this hub" });
  assert.equal(old.ws.texts().at(-1)!.t, "bye");
  assert.equal(closeCode(device.ws), CODE.HUB_GONE);
  assert.equal(next.ws.closed, null);
  assert.deepEqual(w.serving(), [`weur:${keys.hubId}`]);
  assert.deepEqual(w.record(keys.hubId), { region: "weur", rev: 2, updatedAt: Date.now() });
  // And back again: the region it returns to takes it, whatever it was told before.
  w.tick(1_000);
  const back = await w.connect(keys, "me");
  assert.equal(back.ws.closed, null);
  assert.deepEqual(w.serving(), [`me:${keys.hubId}`]);
  assert.equal((w.record(keys.hubId) as { rev: number }).rev, 3);
});

test("the newer connection stands when the older one's news arrives last", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  let go = () => {};
  const held = new Promise<void>((resolve) => (go = resolve));
  // The first connection's word to the directory is slow.
  w.hook.before = (name, request) => (name === keys.hubId && request.method === "PUT" ? held : undefined);
  const older = await w.connect(keys, "me");
  w.hook.before = null;
  w.tick(50);
  const newer = await w.connect(keys, "weur");
  go();
  await settle();
  assert.equal(closeCode(older.ws), CODE.REPLACED, "told it is the older one, it goes");
  assert.equal(newer.ws.closed, null);
  assert.deepEqual(w.serving(), [`weur:${keys.hubId}`]);
  assert.equal((w.record(keys.hubId) as { region: string }).region, "weur");
  // An eviction that arrives late drops nothing newer than itself.
  const evict = (rev: unknown, at: unknown) =>
    w.object(`weur:${keys.hubId}`).relay.fetch(new Request("https://do/evict", { method: "POST", body: JSON.stringify({ rev, at }) }));
  const { rev } = w.record(keys.hubId) as { rev: number };
  // Its time says otherwise, by a clock that ran ahead: the revision decides.
  for (const at of [Date.now() - 1, Date.now() + 5_000]) {
    const late = await evict(rev, at);
    assert.equal(late.status, 200, "done with");
    assert.deepEqual(await late.json(), { evicted: false });
  }
  for (const [r, at] of [[rev, "now"], [undefined, 1], ["2", 1]]) assert.equal((await evict(r, at)).status, 400);
  assert.equal(newer.ws.closed, null);
});

test("news that does not arrive is tried again on the alarm, the directory's and the old region's alike", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const old = await w.connect(keys, "me");
  w.tick(60_000);
  const failing = new Set(["PUT", "POST"]);
  w.hook.before = (_name, request) => {
    if (/region$|evict$/.test(new URL(request.url).pathname) && failing.has(request.method)) throw new Error("unavailable");
  };
  const next = await w.connect(keys, "weur");
  const object = w.object(next.name);
  const fire = async () => {
    w.tick(PUBLISH_RETRY_MS);
    await object.relay.alarm();
    await settle();
  };
  assert.equal(next.ws.texts()[1]!.t, "welcome", "the hub is not kept waiting for it");
  assert.equal((w.record(keys.hubId) as { region: string }).region, "me");
  assert.ok(object.alarm.at !== null && object.alarm.at <= Date.now() + PUBLISH_RETRY_MS);
  await fire();
  assert.equal((w.record(keys.hubId) as { region: string }).region, "me", "still failing");
  assert.ok(object.alarm.at !== null && object.alarm.at > Date.now(), "and tried again later, not at once");
  failing.delete("PUT");
  await fire();
  assert.equal((w.record(keys.hubId) as { region: string }).region, "weur");
  assert.equal(old.ws.closed, null, "the region it left has not heard yet");
  failing.delete("POST");
  await fire();
  assert.equal(closeCode(old.ws), CODE.REPLACED, "remembered from the first answer");
  assert.deepEqual(w.serving(), [next.name]);
  assert.equal(object.stored.has(EVICT_KEY), false);
  // Everyone told: no alarm is left once the takeover bucket's is over.
  await fire();
  assert.equal(object.alarm.at, null);
  assert.equal(next.ws.closed, null);
});

test("a slow directory: a second try never overlaps the first, and the region left is told all the same", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const old = await w.connect(keys, "me");
  w.tick(60_000);
  let go = () => {};
  const held = new Promise<void>((resolve) => (go = resolve));
  let evictions = 0;
  w.hook.before = (_name, request) => {
    if (request.method === "PUT") return held;
    // The first word to the region it left is lost.
    if (request.url.endsWith("/evict") && evictions++ === 0) throw new Error("unavailable");
  };
  const next = await w.connect(keys, "weur");
  const object = w.object(next.name);
  const puts = () => w.asked.filter((a) => a === `${id} PUT /v1/hub/${id}/region`).length;
  assert.equal(puts(), 2, "one each");
  w.tick(PUBLISH_RETRY_MS);
  await object.relay.alarm();
  await settle();
  assert.equal(puts(), 2, "still waiting for the first answer");
  assert.ok(object.alarm.at! > Date.now(), "looked at again later, not at once");
  go();
  await settle();
  assert.equal(old.ws.closed, null);
  w.tick(PUBLISH_RETRY_MS);
  await object.relay.alarm();
  await settle();
  assert.equal(closeCode(old.ws), CODE.REPLACED);
  assert.deepEqual(w.serving(), [next.name]);
});

test("a hub that moves and is taken over in its new region at once still leaves nothing in the old one", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const old = await w.connect(keys, "me");
  w.tick(1_000);
  let go = () => {};
  const held = new Promise<void>((resolve) => (go = resolve));
  w.hook.before = (_name, request) => (request.method === "PUT" ? held : undefined);
  const moved = await w.connect(keys, "weur");
  w.tick(10);
  const again = await w.connect(keys, "weur");
  assert.equal(closeCode(moved.ws), CODE.REPLACED);
  go();
  await settle();
  assert.equal(closeCode(old.ws), CODE.REPLACED);
  assert.equal(again.ws.closed, null);
  assert.deepEqual(w.serving(), [`weur:${keys.hubId}`]);
});

test("an older connection's news after the directory was forgotten from memory: the newer one still stands", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me");
  w.tick(1_000);
  // It moves, and the directory cannot be told; it is back a second later, where it was before.
  w.hook.before = (name, request) => {
    if (name === id && request.method === "PUT") throw new Error("unavailable");
  };
  const stray = await w.connect(keys, "weur");
  w.hook.before = null;
  w.tick(1_000);
  const newest = await w.connect(keys, "me");
  w.object(id).restart();
  w.tick(PUBLISH_RETRY_MS);
  await w.object(stray.name).relay.alarm();
  await settle();
  assert.equal(closeCode(stray.ws), CODE.REPLACED);
  assert.equal(newest.ws.closed, null);
  assert.deepEqual(w.serving(), [`me:${id}`]);
  assert.equal((w.record(id) as { region: string }).region, "me");
});

test("clocks that disagree: the region the hub left drops it though it says it authenticated later", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const start = Date.now();
  // The first region's clock is a minute ahead of the directory's and of the next region's.
  w.setTime(start + 60_000);
  w.hook.before = (name, request) => {
    if (name === keys.hubId && request.method === "PUT") w.setTime(start);
  };
  const old = await w.connect(keys, "me");
  assert.equal((w.record(keys.hubId) as { updatedAt: number }).updatedAt, start);
  w.tick(1_000);
  w.hook.before = null;
  const next = await w.connect(keys, "weur");
  assert.equal(closeCode(old.ws), CODE.REPLACED);
  assert.equal(next.ws.closed, null);
  assert.deepEqual(w.serving(), [next.name]);
});

test("an eviction that finds a connection the directory has yet to answer is asked again, not taken as done", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const start = Date.now();
  let go = () => {};
  const held = new Promise<void>((resolve) => (go = resolve));
  // The first region's clock is ahead, and the directory's answer to it is slow.
  w.setTime(start + 60_000);
  const { relay } = w.object(id);
  w.object(id).relay = Object.assign(Object.create(relay) as Relay, {
    fetch: async (request: Request) => {
      w.setTime(start);
      const answer = await relay.fetch(request);
      await held;
      return answer;
    },
  });
  const old = await w.connect(keys, "me");
  w.object(id).relay = relay;
  w.tick(1_000);
  const next = await w.connect(keys, "weur");
  assert.equal(old.ws.closed, null, "nobody can say yet which is newer");
  assert.ok(w.object(next.name).stored.has(EVICT_KEY));
  go();
  await settle();
  w.tick(PUBLISH_RETRY_MS);
  await w.object(next.name).relay.alarm();
  await settle();
  assert.equal(closeCode(old.ws), CODE.REPLACED);
  assert.deepEqual(w.serving(), [next.name]);
  assert.equal(w.object(next.name).stored.has(EVICT_KEY), false);
});

for (const [what, leave] of [
  ["is taken over", (w: ReturnType<typeof world>, keys: HubKeys) => w.connect(keys, "weur").then(() => {})],
  ["closes", (w: ReturnType<typeof world>, keys: HubKeys, ws: FakeSocket) => w.object(`weur:${keys.hubId}`).relay.webSocketClose(ws, 1000, "", true)],
] as const) {
  test(`the region a hub left is told even when the connection that moved ${what} first, and the object restarts`, async (t) => {
    const w = world(t);
    const keys = await newHubKeys();
    const old = await w.connect(keys, "me");
    w.tick(1_000);
    let down = true;
    w.hook.before = (_name, request) => {
      if (down && request.url.endsWith("/evict")) throw new Error("unavailable");
    };
    const moved = await w.connect(keys, "weur");
    const object = w.object(moved.name);
    // Only region codes, a hash (these doubles' ids are the names) and numbers are kept.
    const kept = object.stored.get(EVICT_KEY) as { left: Record<string, unknown>[] };
    assert.deepEqual(kept.left, [{ region: "me", object: `me:${keys.hubId}`, rev: 2, at: Date.now() }]);
    w.tick(1_000);
    await leave(w, keys, moved.ws);
    await settle();
    object.restart();
    for (let i = 0; i < 2; i++) {
      assert.ok(object.alarm.at !== null, "the alarm stands with no hub to hold it");
      w.tick(owed(object)!.due - Date.now());
      await object.relay.alarm();
      await settle();
      assert.equal(old.ws.closed, null);
    }
    down = false;
    w.tick(owed(object)!.due - Date.now());
    await object.relay.alarm();
    await settle();
    assert.equal(closeCode(old.ws), CODE.REPLACED);
    assert.equal(object.stored.has(EVICT_KEY), false);
    assert.deepEqual(w.serving(), what === "closes" ? [] : [moved.name]);
  });
}

/** Lets the object's alarm fire, each time at its time, until none is set. */
async function untilNoAlarm(w: ReturnType<typeof world>, object: Obj) {
  for (let i = 0; i < 5 && object.alarm.at !== null; i++) {
    w.tick(object.alarm.at - Date.now());
    await object.relay.alarm();
    await settle();
  }
  assert.equal(object.alarm.at, null);
}

test("a hub that closes before the directory answers, its last alarm gone by: the region it left is owed with an alarm", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const old = await w.connect(keys, "me");
  w.tick(60_000);
  let go = () => {};
  const held = new Promise<void>((resolve) => (go = resolve));
  w.hook.before = (_name, request) => {
    if (request.method === "PUT") return held;
    if (request.url.endsWith("/evict")) throw new Error("unavailable");
  };
  const moved = await w.connect(keys, "weur");
  const object = w.object(moved.name);
  await object.relay.webSocketClose(moved.ws, 1000, "", true);
  await untilNoAlarm(w, object);
  go();
  await settle();
  assert.deepEqual(owed(object)!.left.map((e) => e.region), ["me"]);
  assert.equal(object.alarm.at, Date.now() + PUBLISH_RETRY_MS);
  // That alarm alone tells the region, the object forgotten from memory.
  w.hook.before = null;
  object.restart();
  w.tick(PUBLISH_RETRY_MS);
  await object.relay.alarm();
  await settle();
  assert.equal(closeCode(old.ws), CODE.REPLACED);
  assert.equal(owed(object), undefined);
});

/** An unlock of a card of `hub`'s, handed to it. Answers what makes it fail: the guard's alarm is a day away. */
async function unlocking(w: ReturnType<typeof world>, id: string, hub: { ws: FakeSocket; name: string }) {
  const { relay } = w.object(hub.name);
  const unlock = w.ask(`/c/${id}/Q2FyZHNBcmVQdWJsaWNMaW5r/unlock?r=${hub.name.split(":")[0]}`, { method: "POST", body: "password=x" });
  const opened = () => hub.ws.frames().find((f) => f.kind === "card-open");
  // The guard's digest runs off the thread.
  for (let i = 0; i < 1_000 && !opened(); i++) await settle();
  const { stream } = opened()!;
  const send = (frame: Frame) => relay.webSocketMessage(hub.ws, encode(frame).slice().buffer as ArrayBuffer);
  return async () => {
    await send({ kind: "card-head", stream, status: 401, head: new TextEncoder().encode('{"headers":[["x-pill-card-auth","fail"]]}') });
    await send({ kind: "close", stream, code: 1000, reason: "" });
    assert.equal((await unlock).status, 401);
    await settle();
  };
}

test("a failed unlock's alarm, a day away, never replaces the one set meanwhile for a region that is owed", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me");
  w.tick(60_000);
  // The directory records the move at once; its answer to the first connection is on its way past the second's.
  let go = () => {};
  const held = new Promise<void>((resolve) => (go = resolve));
  const { relay } = w.object(id);
  let puts = 0;
  w.object(id).relay = Object.assign(Object.create(relay) as Relay, {
    fetch: async (request: Request) => {
      const answer = await relay.fetch(request);
      if (request.method === "PUT" && puts++ === 0) await held;
      return answer;
    },
  });
  await w.connect(keys, "weur", "?cards=1");
  const hub = await w.connect(keys, "weur", "?cards=1");
  const object = w.object(hub.name);
  await untilNoAlarm(w, object);
  assert.equal(owed(object), undefined);
  assert.equal(hub.ws.closed, null);

  const fail = await unlocking(w, id, hub);
  // The failure's record reads that no alarm is set; the first answer comes before it has set its own.
  let release = () => {};
  const reading = new Promise<void>((resolve) => (release = resolve));
  const { getAlarm } = object.storage;
  let reads = 0;
  object.storage.getAlarm = async () => {
    const at = await getAlarm();
    if (reads++ === 0) await reading;
    return at;
  };
  w.hook.before = (_name, request) => {
    if (request.url.endsWith("/evict")) throw new Error("unavailable");
  };
  await fail();
  assert.equal(reads, 1);
  assert.equal(object.alarm.at, null);
  assert.ok((object.stored.get(GUARD_SWEEP_KEY) as number) >= Date.now() + 24 * 3_600_000);
  go();
  await settle();
  release();
  await settle();
  assert.deepEqual(owed(object)!.left.map((e) => e.region), ["me"]);
  assert.equal(object.alarm.at, Date.now() + PUBLISH_RETRY_MS);
});

test("a failed unlock while a region is owed leaves its alarm where it is: the guard's own is a day away", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const old = await w.connect(keys, "me");
  w.tick(60_000);
  w.hook.before = (_name, request) => {
    if (request.url.endsWith("/evict")) throw new Error("unavailable");
  };
  // Three connections: the takeover bucket's alarm, 5 s for each, comes after the region's.
  for (let i = 0; i < 2; i++) await w.connect(keys, "weur", "?cards=1");
  const hub = await w.connect(keys, "weur", "?cards=1");
  const object = w.object(hub.name);
  const due = Date.now() + PUBLISH_RETRY_MS;
  assert.equal(owed(object)!.due, due);
  assert.equal(object.alarm.at, due);

  await (await unlocking(w, keys.hubId, hub))();
  assert.ok((object.stored.get(GUARD_SWEEP_KEY) as number) >= Date.now() + 24 * 3_600_000, "the failure is kept, to be swept");
  assert.equal(object.alarm.at, due, "the sooner alarm stands");
  // And it tells the region.
  w.hook.before = null;
  w.tick(PUBLISH_RETRY_MS);
  await object.relay.alarm();
  await settle();
  assert.equal(closeCode(old.ws), CODE.REPLACED);
  assert.equal(owed(object), undefined);
});

test("one object with two regions still to tell reaches both, and news of an older move does not touch the newest", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  let down = true;
  w.hook.before = (_name, request) => {
    if (down && request.url.endsWith("/evict")) throw new Error("unavailable");
  };
  const hubs = [];
  for (const from of ["me", "weur", "apac", "weur"]) {
    hubs.push(await w.connect(keys, from));
    w.tick(1_000);
  }
  const [a, , c, last] = hubs as [(typeof hubs)[0], (typeof hubs)[0], (typeof hubs)[0], (typeof hubs)[0]];
  const kept = w.object(last.name).stored.get(EVICT_KEY) as { left: { region: string; rev: number }[] };
  assert.deepEqual(kept.left.map((e) => [e.region, e.rev]), [["me", 2], ["apac", 4]]);
  down = false;
  w.tick(PUBLISH_RETRY_MS);
  // The third's own news is of the second connection's region, where the last one is by now.
  for (const name of [c.name, last.name]) await w.object(name).relay.alarm();
  await settle();
  assert.equal(closeCode(a.ws), CODE.REPLACED);
  assert.equal(closeCode(c.ws), CODE.REPLACED);
  assert.equal(last.ws.closed, null);
  assert.deepEqual(w.serving(), [last.name]);
  for (const name of [c.name, last.name]) assert.equal(w.object(name).stored.has(EVICT_KEY), false);
});

test("a directory's answer two moves late does not undo what a region is owed for the later move", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me");
  w.tick(1_000);
  // The directory records the move at once (revision 2); its answer is on its way for two more moves.
  let go = () => {};
  const held = new Promise<void>((resolve) => (go = resolve));
  const { relay } = w.object(id);
  w.object(id).relay = Object.assign(Object.create(relay) as Relay, {
    fetch: async (request: Request) => {
      const answer = await relay.fetch(request);
      await held;
      return answer;
    },
  });
  const first = await w.connect(keys, "weur");
  w.object(id).relay = relay;
  w.tick(1_000);
  const back = await w.connect(keys, "me");
  assert.equal(closeCode(first.ws), CODE.REPLACED);
  w.tick(1_000);
  // The region it leaves again cannot be told.
  let down = true;
  w.hook.before = (_name, request) => {
    if (down && request.url.endsWith("/evict")) throw new Error("unavailable");
  };
  const last = await w.connect(keys, "weur");
  const object = w.object(last.name);
  assert.deepEqual(owed(object)!.left.map((e) => [e.region, e.rev]), [["me", 4]]);
  go();
  await settle();
  assert.deepEqual(owed(object)!.left.map((e) => [e.region, e.rev]), [["me", 4]], "the late answer is of revision 2");
  assert.equal(back.ws.closed, null);
  down = false;
  w.tick(owed(object)!.due - Date.now());
  await object.relay.alarm();
  await settle();
  assert.equal(closeCode(back.ws), CODE.REPLACED);
  assert.equal(last.ws.closed, null);
  assert.deepEqual(w.serving(), [last.name], "one region serves it");
  assert.equal(owed(object), undefined);
});

/** The directory records the next claim, then is reset before its answer is out. */
function loseNextAnswer(w: ReturnType<typeof world>, id: string) {
  const directory = w.object(id);
  const { relay } = directory;
  directory.relay = Object.assign(Object.create(relay) as Relay, {
    fetch: async (request: Request) => {
      const answer = await relay.fetch(request);
      if (request.method !== "PUT") return answer;
      directory.restart();
      throw new Error("the object was reset");
    },
  });
}

/** Fires every alarm in its turn until none is left: nothing is owed by then, and nobody is woken again. */
async function drain(w: ReturnType<typeof world>) {
  for (let i = 0; ; i++) {
    const next = [...w.objects.values()].filter((o) => o.alarm.at !== null).sort((a, b) => a.alarm.at! - b.alarm.at!)[0];
    if (!next) break;
    assert.ok(i < 50, "an alarm that never ends");
    w.tick(Math.max(0, next.alarm.at! - Date.now()));
    next.alarm.at = null;
    await next.relay.alarm();
    await settle();
  }
  for (const [name, o] of w.objects) assert.equal(o.stored.has(EVICT_KEY), false, name);
}

for (const [what, then, serving] of [
  ["its object asks again", async () => {}, ["weur"]],
  ["the hub has gone by then", async (w, keys, ws) => w.object(`weur:${keys.hubId}`).relay.webSocketClose(ws, 1000, "", true), []],
  ["the hub connects there again", async (w, keys) => void (await w.connect(keys, "weur")), ["weur"]],
  ["the hub moves on", async (w, keys) => void (await w.connect(keys, "apac")), ["apac"]],
  ["the hub comes back", async (w, keys) => void (await w.connect(keys, "me")), ["me"]],
] as [string, (w: ReturnType<typeof world>, keys: HubKeys, ws: FakeSocket) => Promise<void>, string[]][]) {
  test(`the directory is reset as it answers a move: the region left still drops its connection (${what})`, async (t) => {
    const w = world(t);
    const keys = await newHubKeys();
    const id = keys.hubId;
    const old = await w.connect(keys, "me");
    await drain(w);
    w.tick(1_000);
    loseNextAnswer(w, id);
    const moved = await w.connect(keys, "weur");
    assert.deepEqual(w.record(id), { region: "weur", rev: 2, updatedAt: Date.now() }, "the move is recorded");
    assert.equal(old.ws.closed, null, "and nobody has told the region it left");
    // The directory keeps it: a region code, a hash (these doubles' ids are the names) and numbers, with its alarm.
    assert.deepEqual(w.object(id).stored.get(EVICT_KEY), {
      due: Date.now() + PUBLISH_RETRY_MS, tries: 0, left: [{ region: "me", object: `me:${id}`, rev: 2, at: Date.now() }],
    });
    assert.equal(w.object(id).alarm.at, Date.now() + PUBLISH_RETRY_MS);
    w.tick(1_000);
    await then(w, keys, moved.ws);
    await settle();
    // The hub's next claim is told of it, wherever it is made: no alarm is waited for.
    if (what.startsWith("the hub connects") || what.startsWith("the hub moves")) assert.equal(closeCode(old.ws), CODE.REPLACED);
    await drain(w);
    assert.equal(closeCode(old.ws), CODE.REPLACED);
    assert.deepEqual(w.serving(), serving.map((region) => `${region}:${id}`));
  });
}

test("the directory keeps the region a hub left until the object it moved to has it, and no longer", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const old = await w.connect(keys, "me");
  await drain(w);
  let down = true;
  w.hook.before = (_name, request) => {
    if (down && request.url.endsWith("/evict")) throw new Error("unavailable");
  };
  const moved = await w.connect(keys, "weur");
  assert.deepEqual(owed(w.object(moved.name))!.left.map((e) => [e.region, e.rev]), [["me", 2]]);
  assert.equal(w.object(id).stored.has(EVICT_KEY), false, "handed on");
  assert.equal(w.object(id).alarm.at, null, "the directory costs nothing again");
  down = false;
  await drain(w);
  assert.equal(closeCode(old.ws), CODE.REPLACED);

  // That word is lost, and the region answers nobody: the directory tries on its own, less and less often.
  await w.connect(keys, "me");
  await drain(w);
  down = true;
  w.hook.before = (_name, request) => {
    if (request.method === "DELETE" || (down && request.url.endsWith("/evict"))) throw new Error("unavailable");
  };
  const last = await w.connect(keys, "weur");
  const directory = w.object(id);
  for (const wait of [10_000, 20_000, 40_000]) {
    assert.equal(directory.alarm.at, Date.now() + wait);
    w.tick(wait);
    await directory.relay.alarm();
    await settle();
  }
  down = false;
  await drain(w);
  assert.deepEqual(w.serving(), [last.name]);
});

for (const [what, meanwhile] of [
  ["word that the last region is handed on", (directory, id) =>
    directory.relay.fetch(new Request(`https://do/v1/hub/${id}/region`, {
      method: "DELETE", body: JSON.stringify({ left: [{ region: "me", object: `me:${id}`, rev: 2, at: 1 }] }),
    }))],
  ["its own alarm, which reaches the last region", (directory) => {
    directory.alarm.at = null;
    return directory.relay.alarm();
  }],
] as [string, (directory: Obj, id: string) => Promise<unknown>][]) {
  test(`the directory never keeps a region without an alarm, however a move interleaves with ${what}`, async (t) => {
    // The move's claim comes `lead` storage steps after the other call (before it, below zero).
    for (let lead = -12; lead <= 30; lead++) {
      const w = world(t);
      const keys = await newHubKeys();
      const id = keys.hubId;
      await w.connect(keys, "me");
      await drain(w);
      // The directory still has the region the hub left first, and cannot tell the one it leaves next.
      w.hook.before = (name, request) => {
        if (request.method === "DELETE" || (name.startsWith("weur:") && request.url.endsWith("/evict"))) throw new Error("unavailable");
      };
      await w.connect(keys, "weur");
      const directory = w.object(id);
      assert.deepEqual(owed(directory)!.left.map((e) => [e.region, e.rev]), [["me", 2]]);
      w.tick(PUBLISH_RETRY_MS);
      const after = async (steps: number, run: () => Promise<unknown>) => {
        for (let i = 0; i < steps; i++) await Promise.resolve();
        await run();
      };
      const claim = () =>
        directory.relay.fetch(new Request(`https://do/v1/hub/${id}/region`, { method: "PUT", body: JSON.stringify({ region: "apac", at: Date.now() }) }));
      await Promise.all([after(-lead, () => meanwhile(directory, id)), after(lead, claim)]);
      await settle();
      assert.ok(owed(directory)?.left.some((e) => e.region === "weur" && e.rev === 3), `${lead}: the region it left is kept`);
      assert.ok(directory.alarm.at !== null && directory.alarm.at <= owed(directory)!.due, `${lead}: with an alarm to tell it`);
      t.mock.timers.reset();
    }
  });
}

test("word that a region is handed on forgets that move alone, and must name one", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  w.hook.before = (_name, request) => {
    if (request.method === "DELETE" || request.url.endsWith("/evict")) throw new Error("unavailable");
  };
  for (const from of ["me", "weur", "apac"]) await w.connect(keys, from);
  const directory = w.object(id);
  const left = () => owed(directory)?.left.map((e) => [e.region, e.rev]);
  assert.deepEqual(left(), [["me", 2], ["weur", 3]]);
  const word = async (body: unknown) =>
    (await directory.relay.fetch(new Request(`https://do/v1/hub/${id}/region`, { method: "DELETE", body: JSON.stringify(body) }))).status;
  const one = (region: string, rev: unknown) => ({ left: [{ region, object: `${region}:${id}`, rev, at: 1 }] });
  for (const bad of [null, {}, { left: "me" }, { left: [null] }, one("mars", 2), one("me", "2")]) assert.equal(await word(bad), 400);
  assert.equal(await word(one("me", 1)), 200);
  assert.deepEqual(left(), [["me", 2], ["weur", 3]], "of an earlier move");
  for (let i = 0; i < 2; i++) assert.equal(await word(one("me", 2)), 200);
  assert.deepEqual(left(), [["weur", 3]]);
  assert.equal(await word(one("weur", 3)), 200);
  assert.equal(left(), undefined);
  assert.equal(directory.alarm.at, null);
  // A region the hub is back in is owed nothing: its object replaced the old connection itself.
  for (const from of ["me", "apac"]) await w.connect(keys, from);
  assert.deepEqual(left(), [["me", 5]]);
});

/**
 * A hub that moved from `me`, whose object there does not answer (until `up`), to `weur`. `unconfirmed`: the directory
 * never hears that the object there keeps `me`.
 */
async function unreachable(t: TestContext, { unconfirmed = false } = {}) {
  const w = world(t);
  const keys = await newHubKeys();
  const old = await w.connect(keys, "me");
  w.tick(60_000);
  let down = true;
  const tried: number[] = [];
  w.hook.before = (name, request) => {
    if (unconfirmed && request.method === "DELETE") throw new Error("unavailable");
    if (!name.startsWith("me:") || !request.url.endsWith("/evict")) return;
    tried.push(Date.now());
    if (down) throw new Error("unavailable");
  };
  const moved = await w.connect(keys, "weur");
  const object = w.object(moved.name);
  /** The object's next alarm, whatever it is for. */
  const wake = async () => {
    w.tick(object.alarm.at! - Date.now());
    await object.relay.alarm();
    await settle();
  };
  /** Wakes until the region has been tried `n` more times; how long each wait was. */
  const waits = async (n: number) => {
    const from = tried.length;
    while (tried.length < from + n) await wake();
    return tried.slice(from).map((at, i) => at - tried[from + i - 1]!);
  };
  return { w, keys, old, moved, object, tried, wake, waits, up: () => void (down = false) };
}

test("a region that never answers is tried less and less often, 5 minutes apart at most, and forgotten once it answers", async (t) => {
  assert.deepEqual([0, 1, 2, 3, 4, 5, 6, 5_000].map(evictRetryMs), [10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000, 300_000]);
  const { w, old, moved, object, tried, wake, waits, up } = await unreachable(t);
  const start = Date.now();
  assert.deepEqual(tried, [start], "told at once");
  // The hub goes; what is owed does not, nor how often it was tried, though the object is forgotten from memory.
  await object.relay.webSocketClose(moved.ws, 1000, "", true);
  assert.deepEqual(await waits(2), [10_000, 20_000]);
  object.restart();
  assert.deepEqual(await waits(5), [40_000, 80_000, 160_000, EVICT_RETRY_MAX_MS, EVICT_RETRY_MAX_MS]);
  let wakes = 0;
  for (const end = Date.now() + 3_600_000; object.alarm.at! <= end; wakes++) await wake();
  assert.equal(wakes, 12, "an hour of it");
  assert.equal(old.ws.closed, null);
  up();
  await wake();
  assert.equal(closeCode(old.ws), CODE.REPLACED);
  assert.equal(owed(object), undefined);
  assert.equal(object.alarm.at, null, "nothing wakes it again");
  assert.deepEqual(w.serving(), []);
});

test("the waits start over when the hub reconnects though the directory only names a region its object already keeps", async (t) => {
  const { w, keys, old, object, tried, waits, up } = await unreachable(t, { unconfirmed: true });
  const directory = w.object(keys.hubId);
  assert.deepEqual(owed(directory)!.left, owed(object)!.left, "the directory was never told its object has it");
  assert.deepEqual(await waits(5), [10_000, 20_000, 40_000, 80_000, 160_000]);
  w.tick(1_000);
  await w.connect(keys, "weur");
  assert.equal(tried.at(-1), Date.now(), "tried at once");
  assert.equal(owed(object)!.due, Date.now() + PUBLISH_RETRY_MS);
  assert.deepEqual(await waits(3), [10_000, 20_000, 40_000]);
  up();
  await waits(1);
  assert.equal(closeCode(old.ws), CODE.REPLACED);
  assert.equal(owed(object), undefined);
});

for (const [what, again] of [
  ["authenticates again", ["weur"]],
  ["moves again", ["apac", "weur"]],
] as const) {
  test(`a hub that ${what} has the region it left tried at once, and the waits start over`, async (t) => {
    const { w, keys, old, object, tried, waits, up } = await unreachable(t);
    assert.deepEqual(await waits(6), [10_000, 20_000, 40_000, 80_000, 160_000, EVICT_RETRY_MAX_MS]);
    w.tick(60_000);
    for (const from of again) await w.connect(keys, from);
    assert.equal(tried.at(-1), Date.now());
    assert.deepEqual(await waits(3), [10_000, 20_000, 40_000]);
    up();
    await waits(1);
    assert.equal(closeCode(old.ws), CODE.REPLACED);
    assert.equal(owed(object), undefined);
    assert.deepEqual(w.serving(), [`weur:${keys.hubId}`]);
  });
}

test("once the directory knows, the alarm set to tell it again is gone", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const hub = await w.connect(keys, "me");
  // What is left is the takeover bucket's alone: 5 s for each connection, past the 10 s of another try after three.
  for (let i = 0; i < 2; i++) await w.connect(keys, "me");
  assert.ok(PUBLISH_RETRY_MS < 15_000);
  assert.equal(w.object(hub.name).alarm.at, Date.now() + 15_000);
});

/** A hub on the object named by its id alone, as before regions. */
async function legacyHub(w: ReturnType<typeof world>, keys: HubKeys) {
  const { relay } = w.object(keys.hubId);
  await relay.fetch(new Request(`${ORIGIN}/v1/hub/connect/${keys.hubId}?cards=1`, { headers: { Upgrade: "websocket" } }));
  const ws = lastServer!;
  const challenge = base64urlDecode(ws.texts()[0]!.challenge as string)!;
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const ts = Date.now();
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, keys.privateKey, new Uint8Array(authMessage(ORIGIN, challenge, nonce, ts, keys.publicKey))),
  );
  await relay.webSocketMessage(ws, JSON.stringify({
    t: "auth", v: 1, origin: ORIGIN, hub_key: keys.hubKey, challenge: base64urlEncode(challenge), nonce: base64urlEncode(nonce), ts, sig: base64urlEncode(sig),
  }));
  await settle();
  return ws;
}

test("a hub connected before regions is still reached, and replaced when it comes back through its region", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const old = await legacyHub(w, keys);
  assert.equal("region" in old.texts()[1]!, false, "its welcome names none");
  const device = await w.tunnel(id, "?r=me");
  assert.equal(device.response.status, 101);
  assert.equal(device.region, null);
  assert.equal(device.ws.closed, null);
  assert.equal(opens(old), 1);
  assert.deepEqual(await (await w.ask(`/v1/hub/${id}/status`)).json(), { online: true });
  assert.equal(knownRegions.size, 0, "nothing to remember: the next connect gives it a region");
  w.tick(1_000);
  await w.connect(keys, "weur");
  assert.equal(closeCode(old), CODE.REPLACED);
  assert.equal(closeCode(device.ws), CODE.HUB_GONE);
  assert.deepEqual(w.serving(), [`weur:${id}`]);
  // Rolled back: an older Worker sends it to the object named by its id again. The record goes, and so does the region's.
  w.tick(1_000);
  const back = await legacyHub(w, keys);
  assert.equal(back.closed, null);
  assert.equal((w.record(id) as { rev: number }).rev, 2, "the revision goes on, never over");
  assert.equal(w.object(id).stored.has(EVICT_KEY), false, "told, and forgotten");
  assert.deepEqual(w.serving(), [id]);
  assert.equal((await w.tunnel(id)).ws.closed, null);
  assert.equal(opens(back), 1);
});

test("a hub back in the region the directory still owes: that is forgotten, and the alarm set to what is next", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me");
  w.tick(60_000);
  w.hook.before = (_name, request) => {
    if (request.url.endsWith("/evict")) throw new Error("unavailable");
  };
  // On the directory's own object the record still names the region the hub left, which is the directory's to tell.
  for (let i = 0; i < 3; i++) await legacyHub(w, keys);
  const directory = w.object(id);
  const start = Date.now();
  assert.equal((w.record(id) as { region: string }).region, "me");
  assert.deepEqual(owed(directory)!.left.map((e) => e.region), ["me"]);
  assert.equal(directory.alarm.at, start + PUBLISH_RETRY_MS);

  w.tick(1_000);
  const back = await w.connect(keys, "me");
  const { rv } = back.ws.deserializeAttachment() as { rv?: number };
  assert.equal(rv, (w.record(id) as { rev: number }).rev, "the directory answered: its changes do not wait for themselves");
  assert.equal(owed(directory), undefined);
  // What is next is the takeover bucket, full again 5 s for each of the three connections after the last.
  assert.equal(directory.alarm.at, start + 15_000);
  assert.deepEqual(w.serving(), [back.name]);
  // The directory takes the next move too, and nothing is left behind.
  w.hook.before = null;
  const next = await w.connect(keys, "weur");
  assert.equal((w.record(id) as { region: string }).region, "weur");
  await drain(w);
  assert.equal(closeCode(back.ws), CODE.REPLACED);
  assert.deepEqual(w.serving(), [next.name]);
});

test("an object still on code from before regions (404 for its record) is asked for the hub itself", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const old = await legacyHub(w, keys);
  const real = w.object(keys.hubId).relay;
  w.object(keys.hubId).relay = Object.assign(Object.create(real) as Relay, {
    fetch: (request: Request) => (request.url.endsWith("/region") ? Promise.resolve(new Response("not found\n", { status: 404 })) : real.fetch(request)),
  });
  assert.equal((await w.tunnel(keys.hubId)).ws.closed, null);
  assert.equal(opens(old), 1);
});

test("a hub that is nowhere: 4004, offline and 503 as ever, with no region and no sign of where it was looked for", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const card = `/c/${id}/Q2FyZHNBcmVQdWJsaWNMaW5r`;
  const check = async (what: string) => {
    for (const query of ["", "?r=me", "?r=weur"]) {
      const { response, ws } = await w.tunnel(id, query);
      assert.equal(response.status, 101, what);
      assert.deepEqual(ws.closed, { code: CODE.HUB_OFFLINE, reason: "hub offline" });
      const status = await w.ask(`/v1/hub/${id}/status${query}`);
      assert.deepEqual(await status.json(), { online: false });
      const page = await w.ask(`${card}${query}`);
      assert.equal(page.status, 503);
      assert.match(await page.text(), /offline/);
      for (const answer of [response, status, page]) {
        assert.equal(answer.headers.get(OFFLINE_HEADER), null, what);
        assert.equal(answer.headers.get(REGION_HEADER), null, what);
      }
    }
  };
  await check("never seen");
  const hub = await w.connect(keys, "me");
  await w.object(hub.name).relay.webSocketClose(hub.ws, 1000, "", true);
  await check("gone");
});

test("status and cards go the same way; only the status names the region, where a browser may read it", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const hub = await w.connect(keys, "me", "?cards=1");
  const status = await w.ask(`/v1/hub/${id}/status?r=weur`);
  assert.deepEqual(await status.json(), { online: true });
  assert.equal(status.headers.get(REGION_HEADER), "me");
  assert.equal(status.headers.get("access-control-expose-headers"), `X-Pill-Relay-Hello, ${REGION_HEADER}`);
  // A stale region is asked first: the hub still gets the card once, whole.
  const pending = w.ask(`/c/${id}/Q2FyZHNBcmVQdWJsaWNMaW5r/action?r=weur`, { method: "POST", body: "{}" });
  await settle();
  const cards = hub.ws.frames().filter((f) => f.kind === "card-open");
  assert.equal(cards.length, 1);
  assert.equal(new TextDecoder().decode(cards[0]!.body), "{}");
  const send = (frame: Frame) => w.object(hub.name).relay.webSocketMessage(hub.ws, encode(frame).slice().buffer as ArrayBuffer);
  await send({ kind: "card-head", stream: cards[0]!.stream, status: 200, head: new TextEncoder().encode('{"headers":[]}') });
  await send({ kind: "data", stream: cards[0]!.stream, payload: new TextEncoder().encode("done") });
  await send({ kind: "close", stream: cards[0]!.stream, code: 1000, reason: "" });
  const answer = await pending;
  assert.equal(await answer.text(), "done");
  assert.equal(answer.headers.get(REGION_HEADER), null, "whoever holds a link is not told where the hub is");
  // A hub that is here and takes no downloads is not looked for elsewhere.
  const none = await w.since(() => w.ask(`/d/${id}/Q2FyZHNBcmVQdWJsaWNMaW5r`))();
  assert.equal(none.value.status, 503);
  assert.deepEqual(none.asked, [`me:${id} POST /d/${id}`]);
});

test("an MCP body too long to send twice is sent once, to where the hub is", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const hub = await w.connect(keys, "me", "?mcp=1");
  const body = new Uint8Array(200 * 1024).fill(7);
  const from = w.asked.length;
  const pending = w.ask(`/mcp/${id}?r=weur`, { method: "POST", body, headers: { "Content-Type": "application/json", "Content-Length": String(body.length) } });
  const arrived = () => hub.ws.frames().reduce((n, f) => n + (f.kind === "card-open" ? f.body.length : f.kind === "data" ? f.payload.length : 0), 0);
  for (let i = 0; i < 100 && arrived() < body.length; i++) await settle();
  assert.equal(arrived(), body.length);
  assert.deepEqual(w.asked.slice(from).filter((a) => a.includes("/mcp/")), [`me:${id} POST /mcp/${id}`]);
  const { stream } = hub.ws.frames().find((f) => f.kind === "card-open")!;
  const send = (frame: Frame) => w.object(hub.name).relay.webSocketMessage(hub.ws, encode(frame).slice().buffer as ArrayBuffer);
  await send({ kind: "card-head", stream, status: 204, head: new TextEncoder().encode('{"headers":[]}') });
  const answered = await pending;
  assert.equal(answered.status, 204);
  assert.equal(answered.headers.get(REGION_HEADER), null);
  await w.object(hub.name).relay.webSocketClose(hub.ws, 1000, "", true);
  const offline = await w.ask(`/mcp/${id}`, { method: "POST", body, headers: { "Content-Type": "application/json", "Content-Length": String(body.length) } });
  assert.equal(offline.status, 503);
});

test("a hub that moves as a long MCP body is on its way: 503, and its new connection is never handed the half of it", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me", "?mcp=1");
  w.tick(1_000);
  let moved: Awaited<ReturnType<typeof w.connect>> | undefined;
  w.hook.before = async (_name, request) => {
    if (!request.url.includes("/mcp/") || moved) return;
    w.hook.before = null;
    moved = await w.connect(keys, "weur", "?mcp=1");
  };
  const from = w.asked.length;
  const body = new Uint8Array(200 * 1024).fill(7);
  const init = { method: "POST", body, headers: { "Content-Type": "application/json", "Content-Length": String(body.length) } };
  const answer = await w.ask(`/mcp/${id}`, init);
  assert.equal(answer.status, 503);
  assert.equal(answer.headers.get(OFFLINE_HEADER), null);
  assert.deepEqual(w.asked.slice(from).filter((a) => a.includes("/mcp/")), [`me:${id} POST /mcp/${id}`], "sent once");
  assert.equal(moved!.ws.frames().filter((f) => f.kind === "card-open").length, 0);
  assert.equal(knownRegions.get(id), null, "what was wrong is forgotten");
  // The caller's next try finds it.
  const again = w.ask(`/mcp/${id}`, init);
  for (let i = 0; i < 100 && !moved!.ws.frames().some((f) => f.kind === "card-open"); i++) await settle();
  const { stream } = moved!.ws.frames().find((f) => f.kind === "card-open")!;
  await w.object(moved!.name).relay.webSocketMessage(
    moved!.ws, encode({ kind: "card-head", stream, status: 204, head: new TextEncoder().encode('{"headers":[]}') }).slice().buffer as ArrayBuffer,
  );
  assert.equal((await again).status, 204);
});

test("an object that fails is passed over for a tunnel or a status, never for a card: that may have been acted on", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  await w.connect(keys, "me", "?cards=1");
  let down = `weur:${id}`;
  w.hook.before = (name) => {
    if (name === down) throw new Error("overloaded");
  };
  assert.equal((await w.tunnel(id, "?r=weur")).region, "me");
  assert.deepEqual(await (await w.ask(`/v1/hub/${id}/status?r=weur`)).json(), { online: true });
  await assert.rejects(w.ask(`/c/${id}/Q2FyZHNBcmVQdWJsaWNMaW5r/action?r=weur`, { method: "POST", body: "{}" }), /overloaded/);
  // The hub's own object failing is never "offline": nobody can say.
  down = `me:${id}`;
  knownRegions.clear();
  assert.equal((await w.ask(`/v1/hub/${id}/status?r=weur`)).status, 503);
  down = id;
  assert.equal((await w.ask(`/v1/hub/${id}/status?r=weur`)).status, 503);
});

test("the record and the eviction are the relay's own: no caller reaches them, and the directory takes only a region", async (t) => {
  const w = world(t);
  const keys = await newHubKeys();
  const id = keys.hubId;
  const hub = await w.connect(keys, "me");
  const from = w.asked.length;
  for (const path of [`/v1/hub/${id}/region`, `/v1/hub/${id}/evict`, `/v1/hub/${id}/connected`]) {
    assert.equal((await w.ask(path)).status, 404, path);
    for (const method of ["PUT", "POST", "DELETE"]) assert.equal((await w.ask(path, { method, body: '{"region":"oc","at":9e15}' })).status, 405, path);
  }
  assert.equal(w.asked.length, from, "no object is woken");
  const put = (body: string) => w.object(id).relay.fetch(new Request(`https://do/v1/hub/${id}/region`, { method: "PUT", body }));
  for (const bad of ["", "null", "{}", '{"region":"mars","at":1}', '{"region":"oc"}', '{"region":"oc","at":"1"}']) {
    assert.equal((await put(bad)).status, 400, bad);
  }
  // A clock that runs ahead does not outrank every connection to come.
  assert.equal((await put(`{"region":"oc","at":${Date.now() + 3_600_000}}`)).status, 200);
  assert.equal((w.record(id) as { updatedAt: number }).updatedAt, Date.now());
  assert.equal(hub.ws.closed, null);
  // A damaged record is no record.
  w.object(id).stored.set(REGION_KEY, { region: "mars", rev: 1, updatedAt: 1 });
  const read = await w.object(id).relay.fetch(new Request(`https://do/v1/hub/${id}/region`));
  assert.deepEqual(await read.json(), { region: null });
});
