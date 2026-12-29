// Zero-knowledge relay metrics (src/metrics.ts): a strict no-op without the
// dataset binding or the pepper, a peppered cohort hash in place of the hub
// id, coarse buckets, and the lifecycle points the Worker and HubRelay write
// (pairing redirect, hub online/heartbeat/offline, tunnel open/close),
// across a hibernation and with a dataset that throws. Runs the real Worker
// and HubRelay on fake sockets and a fake dataset.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { authMessage, base64urlDecode, base64urlEncode, hubIdFromKeyBytes } from "../src/auth.ts";
import { encode } from "../src/frame.ts";
import {
  COUNTRY_HEADER,
  HEARTBEAT_INTERVAL_MS,
  HubMetrics,
  MIN_PEPPER_LENGTH,
  bucketBytes,
  bucketFrames,
  channelOfClass,
  classifyHubUserAgent,
  cleanChannel,
  cleanCountry,
  emitHubMetric,
  emitRelayMetric,
  hashHubId,
  intensityBucket,
  isPairVisit,
  metricsEnabled,
  normalizePepper,
  withEdgeCountry,
} from "../src/metrics.ts";

// The Workers runtime is not here: `cloudflare:workers` becomes a stub, and
// the runtime globals the relay uses are stubbed too.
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
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  private att: unknown = null;
  readonly bufferedAmount = 0;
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
  json(): Record<string, unknown>[] {
    return this.sent.filter((m): m is string => typeof m === "string").map((m) => JSON.parse(m));
  }
}

// Node's Response refuses status 101; the Workers one carries the client socket.
const NodeResponse = globalThis.Response;
class UpgradeResponse extends NodeResponse {
  readonly webSocket: unknown;
  readonly #status: number;
  constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
    super(body, init?.status === 101 ? { ...init, status: 200 } : init);
    this.#status = init?.status ?? 200;
    this.webSocket = init?.webSocket ?? null;
  }
  override get status(): number {
    // Read by Node's own constructor too, before this one has set it.
    return #status in this ? this.#status : super.status;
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
type Relay = {
  fetch(request: Request): Promise<Response>;
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
  webSocketClose(ws: FakeSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
};
const { HubRelay } = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, unknown>) => Relay;
};
const worker = (
  (await import(new URL("../src/index.ts", import.meta.url).href)) as {
    default: { fetch(request: Request, env: unknown, ctx: unknown): Promise<Response> };
  }
).default;

type Point = { indexes: string[]; blobs: string[]; doubles: number[] };

/** A fake WAE dataset; `throws` fails every write, or those it picks. */
function dataset(options: { throws?: boolean | ((point: Point) => boolean) } = {}) {
  const points: Point[] = [];
  return {
    points,
    writeDataPoint(point: Point) {
      const fail = typeof options.throws === "function" ? options.throws(point) : options.throws;
      if (fail) throw new Error("analytics engine unavailable");
      points.push(structuredClone(point));
    },
  };
}

const PEPPER = "test-pepper-0123456789abcdef-0123456789";
const HUB_ID = "abcdefghijklmnopqrstuvwxyz234567";
const KIB = 1024;
const MIB = 1024 * KIB;

// ------------------------------------------------------------ pure helpers

test("metrics are on only with both the binding and the pepper", () => {
  const ds = dataset();
  assert.equal(metricsEnabled({}), false);
  assert.equal(metricsEnabled({ RELAY_ANALYTICS: ds }), false);
  assert.equal(metricsEnabled({ RELAY_METRICS_PEPPER: PEPPER }), false);
  assert.equal(metricsEnabled({ RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: "" }), false);
  assert.equal(metricsEnabled({ RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER }), true);
});

/** Peppers metrics must refuse: empty, whitespace, guessable or one short of the minimum. */
const WEAK_PEPPERS = ["", " ", "\n", "\t ", "a", "a".repeat(MIN_PEPPER_LENGTH - 1), ` ${"a".repeat(MIN_PEPPER_LENGTH - 1)}\n`];

test("a weak pepper turns nothing on: empty, whitespace, short", async () => {
  assert.equal(MIN_PEPPER_LENGTH, 32);
  const ds = dataset();
  for (const pepper of WEAK_PEPPERS) {
    const env = { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: pepper };
    assert.equal(normalizePepper(pepper), null, JSON.stringify(pepper));
    assert.equal(metricsEnabled(env), false, JSON.stringify(pepper));
    assert.equal(emitRelayMetric(env, { event: "hub_online", hubCohortHash: "0123456789abcdef" }), false);
    assert.equal(await emitHubMetric(env, HUB_ID, { event: "pair_redirect" }), false);
    await assert.rejects(hashHubId(pepper, HUB_ID), /MIN_PEPPER_LENGTH/);
    const waits: Promise<unknown>[] = [];
    const metrics = new HubMetrics(env, (p) => waits.push(p));
    assert.equal(metrics.emit(HUB_ID, { event: "hub_online" }), false);
    assert.equal(await metrics.cohort(HUB_ID), null);
    await Promise.all(waits);
  }
  for (const pepper of [42, null, undefined, {}]) assert.equal(normalizePepper(pepper), null);
  assert.deepEqual(ds.points, []);
});

test("a pepper of 32 characters works, and surrounding whitespace never changes the hash", async () => {
  const pepper = "a".repeat(MIN_PEPPER_LENGTH);
  const padded = `  ${pepper}\n`;
  assert.equal(normalizePepper(pepper), pepper);
  assert.equal(normalizePepper(padded), pepper);
  assert.equal(metricsEnabled({ RELAY_ANALYTICS: dataset(), RELAY_METRICS_PEPPER: pepper }), true);
  assert.equal(metricsEnabled({ RELAY_ANALYTICS: dataset(), RELAY_METRICS_PEPPER: padded }), true);
  const hash = await hashHubId(pepper, HUB_ID);
  assert.equal(await hashHubId(padded, HUB_ID), hash);
  assert.equal(await hashHubId(`${pepper}\r\n`, HUB_ID), hash);
  // Written the same way through every path.
  for (const p of [pepper, padded]) {
    const ds = dataset();
    const env = { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: p };
    assert.equal(await emitHubMetric(env, HUB_ID, { event: "pair_redirect" }), true);
    const waits: Promise<unknown>[] = [];
    assert.equal(new HubMetrics(env, (w) => waits.push(w)).emit(HUB_ID, { event: "hub_online" }), true);
    await Promise.all(waits);
    assert.deepEqual(ds.points.map((point) => point.blobs[1]), [hash, hash]);
  }
});

test("fail closed: no binding or no pepper writes nothing, never the raw hub id", async () => {
  const ds = dataset();
  const point = { event: "hub_online" as const, hubCohortHash: "0123456789abcdef" };
  assert.equal(emitRelayMetric({ RELAY_ANALYTICS: ds }, point), false);
  assert.equal(emitRelayMetric({ RELAY_METRICS_PEPPER: PEPPER }, point), false);
  assert.equal(await emitHubMetric({ RELAY_ANALYTICS: ds }, HUB_ID, { event: "hub_online" }), false);
  assert.equal(await emitHubMetric({ RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: "" }, HUB_ID, { event: "hub_online" }), false);
  const waits: Promise<unknown>[] = [];
  new HubMetrics({ RELAY_ANALYTICS: ds }, (p) => waits.push(p)).emit(HUB_ID, { event: "tunnel_open" });
  await Promise.all(waits);
  assert.deepEqual(ds.points, []);
  assert.deepEqual(waits, [], "no hashing either");
});

test("a point whose hash is not a 16-hex cohort hash is refused (a raw hub id never gets through)", () => {
  const ds = dataset();
  const env = { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER };
  assert.equal(emitRelayMetric(env, { event: "hub_online", hubCohortHash: HUB_ID }), false);
  assert.equal(emitRelayMetric(env, { event: "hub_online", hubCohortHash: "0123456789ABCDEF" }), false);
  assert.deepEqual(ds.points, []);
});

test("cohort hash: 16 lowercase hex, deterministic, keyed by pepper and hub id, HMAC-SHA256", async () => {
  const a = await hashHubId(PEPPER, HUB_ID);
  assert.match(a, /^[0-9a-f]{16}$/);
  assert.equal(await hashHubId(PEPPER, HUB_ID), a);
  assert.notEqual(await hashHubId("another-pepper-0123456789abcdef-0123456789", HUB_ID), a);
  assert.notEqual(await hashHubId(PEPPER, "bbcdefghijklmnopqrstuvwxyz234567"), a);
  assert.ok(!a.includes(HUB_ID) && !HUB_ID.includes(a));
  // The first 8 bytes of HMAC-SHA256(pepper, hub_id), as any HMAC computes it.
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(PEPPER), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(HUB_ID)));
  assert.equal(a, Buffer.from(mac.subarray(0, 8)).toString("hex"));
  // Back to the first pepper after another: the cache follows the pepper.
  assert.equal(await hashHubId(PEPPER, HUB_ID), a);
});

test("frame buckets floor to powers of ten", () => {
  const cases: [number, number][] = [
    [0, 0], [-5, 0], [Number.NaN, 0], [Number.POSITIVE_INFINITY, 0], [1, 1], [9, 1], [10, 10], [99, 10],
    [100, 100], [999, 100], [1000, 1000], [9999, 1000], [10000, 10000], [5_000_000, 10000],
  ];
  for (const [n, bucket] of cases) assert.equal(bucketFrames(n), bucket, `${n}`);
});

test("byte buckets floor to 0, 1 KiB, 16 KiB, 64 KiB, 512 KiB, 4 MiB, 32 MiB", () => {
  const cases: [number, number][] = [
    [0, 0], [-1, 0], [1, 0], [1023, 0], [1024, 1024], [16383, 1024], [16384, 16384], [65535, 16384],
    [65536, 65536], [524287, 65536], [524288, 524288], [4194303, 524288], [4194304, 4194304],
    [33554431, 4194304], [33554432, 33554432], [10 * 1024 * MIB, 33554432],
  ];
  for (const [n, bucket] of cases) assert.equal(bucketBytes(n), bucket, `${n}`);
});

test("intensity buckets at their boundaries", () => {
  assert.equal(intensityBucket(0, 0), "idle");
  assert.equal(intensityBucket(1, 1), "light");
  assert.equal(intensityBucket(1, 0), "light");
  assert.equal(intensityBucket(49, 64 * KIB - 1), "light");
  assert.equal(intensityBucket(50, 100), "moderate");
  assert.equal(intensityBucket(1, 64 * KIB), "moderate");
  assert.equal(intensityBucket(1000, 4 * MIB - 1), "moderate");
  assert.equal(intensityBucket(1, 4 * MIB), "heavy");
  assert.equal(intensityBucket(Number.NaN, -1), "idle");
});

test("countries: two-letter Cloudflare codes only", () => {
  assert.equal(cleanCountry("AE"), "AE");
  assert.equal(cleanCountry("T1"), "T1");
  assert.equal(cleanCountry("XX"), "XX");
  for (const bad of ["ae", "USA", "", "1A", "A", "198.51.100.7", undefined, null, 42]) assert.equal(cleanCountry(bad), "");
});

test("a point's columns, in the locked order", () => {
  const ds = dataset();
  const env = { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER };
  assert.ok(
    emitRelayMetric(env, {
      event: "tunnel_close",
      hubCohortHash: "0123456789abcdef",
      intensity: "moderate",
      country: "198.51.100.7",
      durationMs: 1234.7,
      activeClients: 3,
      frames: 123,
      bytes: 70_000,
    }),
  );
  assert.deepEqual(ds.points, [
    {
      indexes: ["tunnel_close"],
      blobs: ["tunnel_close", "0123456789abcdef", "moderate", "", ""],
      doubles: [1234, 3, 100, 65536],
    },
  ]);
});

test("classifyHubUserAgent: channels from pill-hub/<semver>, Pill's own dev/QA/CI clients excluded", () => {
  const cases: [string | null, string][] = [
    ["pill-hub/0.1.0", "excluded"],
    ["pill-hub/0.1.0+deadbeef", "excluded"],
    ["pill-hub/0.1.0 (linux; x86_64)", "excluded"],
    ["pill-hub/0.1.1-redpill.28", "redpill"],
    ["pill-hub/0.1.1-redpill.28+3d75551", "redpill"],
    ["pill-hub/0.2.0", "stable"],
    ["pill-hub/1.0.0-rc.1", "stable"],
    ["pill-hub/0.2.0+3d75551", "stable"],
    ["  pill-hub/0.2.0  ", "stable"],
    ["pill-ci/1", "excluded"],
    ["pill-sandbox/1", "excluded"],
    ["pill-test", "excluded"],
    ["pill-bench", "excluded"],
    ["pill-node/0.2.0", "excluded"],
    ["PILL-CI/2", "excluded"],
    ["pill-ci", "excluded"],
    ["pill-hub", "unknown"],
    ["pill-hub/", "unknown"],
    ["pill-hub/latest", "unknown"],
    ["pill-hub/1.2", "unknown"],
    [`pill-hub/1.0.0-${"a".repeat(48)}`, "unknown"],
    ["pill-hubx/1.0.0", "unknown"],
    ["pill-cix/1", "unknown"],
    ["Pill-Hub/1.0.0", "unknown"],
    ["tokio-tungstenite/0.30", "unknown"],
    ["Mozilla/5.0", "unknown"],
    [null, "unknown"],
    ["", "unknown"],
    ["   ", "unknown"],
  ];
  for (const [ua, cls] of cases) assert.equal(classifyHubUserAgent(ua), cls, String(ua));
  assert.equal(channelOfClass("stable"), "stable");
  assert.equal(channelOfClass("redpill"), "redpill");
  assert.equal(channelOfClass("unknown"), "");
  assert.equal(channelOfClass("excluded"), "");
  assert.equal(cleanChannel("stable"), "stable");
  assert.equal(cleanChannel("redpill"), "redpill");
  for (const bad of ["", "x", "excluded", "unknown", "Stable", "pill-hub/0.2.0", undefined, null, 1]) assert.equal(cleanChannel(bad), "");
});

test("blob5 is the channel, cleaned: stable, redpill or empty", () => {
  const ds = dataset();
  const env = { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER };
  const hubCohortHash = "0123456789abcdef";
  emitRelayMetric(env, { event: "hub_online", hubCohortHash, channel: "redpill" });
  emitRelayMetric(env, { event: "hub_online", hubCohortHash, channel: "stable" });
  emitRelayMetric(env, { event: "hub_online", hubCohortHash });
  emitRelayMetric(env, { event: "hub_online", hubCohortHash, channel: "pill-hub/0.2.0" as never });
  assert.deepEqual(ds.points.map((p) => p.blobs), [
    ["hub_online", hubCohortHash, "", "", "redpill"],
    ["hub_online", hubCohortHash, "", "", "stable"],
    ["hub_online", hubCohortHash, "", "", ""],
    ["hub_online", hubCohortHash, "", "", ""],
  ]);
});

test("a dataset that throws never throws into the caller", async () => {
  const env = { RELAY_ANALYTICS: dataset({ throws: true }), RELAY_METRICS_PEPPER: PEPPER };
  assert.equal(emitRelayMetric(env, { event: "hub_online", hubCohortHash: "0123456789abcdef" }), false);
  assert.equal(await emitHubMetric(env, HUB_ID, { event: "pair_redirect" }), false);
  const waits: Promise<unknown>[] = [];
  const metrics = new HubMetrics(env, (p) => waits.push(p));
  assert.doesNotThrow(() => metrics.emit(HUB_ID, { event: "hub_online" }));
  await Promise.all(waits);
  assert.doesNotThrow(() => metrics.emit(HUB_ID, { event: "hub_online" }));
});

test("HubMetrics hashes once, then writes synchronously from the cache", async () => {
  const ds = dataset();
  const waits: Promise<unknown>[] = [];
  const metrics = new HubMetrics({ RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER }, (p) => waits.push(p));
  metrics.emit(HUB_ID, { event: "hub_online" });
  assert.equal(ds.points.length, 0, "the first write waits for the hash");
  assert.equal(waits.length, 1);
  await Promise.all(waits);
  assert.equal(ds.points.length, 1);
  metrics.emit(HUB_ID, { event: "tunnel_open", activeClients: 1 });
  assert.equal(ds.points.length, 2, "steady state: written at once, no crypto");
  assert.equal(waits.length, 1);
  const hash = await hashHubId(PEPPER, HUB_ID);
  assert.deepEqual(ds.points.map((p) => p.blobs[1]), [hash, hash]);
});

// ------------------------------------------------------------ the Worker

function workerEnv(metrics: boolean) {
  const ds = dataset();
  const forwarded: Request[] = [];
  const env: Record<string, unknown> = {
    PILL_LINK_PUBLIC_URL: "https://pill.link",
    PILL_LINK_APP_URL: "https://app.pill.link",
    HUB_RELAY: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: async (request: Request) => {
          if (request.url.endsWith("/region")) return new Response("not found", { status: 404 });
          forwarded.push(request);
          return new Response("forwarded");
        },
      }),
    },
  };
  if (metrics) Object.assign(env, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  const waits: Promise<unknown>[] = [];
  const ctx = { waitUntil: (p: Promise<unknown>) => waits.push(p), passThroughOnException: () => {} };
  return { env, ctx, ds, forwarded, waits, settle: () => Promise.all(waits) };
}

/** A request as the edge hands it over, with `request.cf.country`. */
function edgeRequest(path: string, init: RequestInit = {}, country?: string): Request {
  const request = new Request(`https://pill.link${path}`, init);
  if (country !== undefined) Object.defineProperty(request, "cf", { value: { country } });
  return request;
}

test("pair_redirect on a valid GET /pair/{hub_id}: cohort hash and country, nothing else", async () => {
  const w = workerEnv(true);
  const answer = await worker.fetch(edgeRequest(`/pair/${HUB_ID}`, {}, "AE"), w.env, w.ctx);
  assert.equal(answer.status, 303);
  await w.settle();
  assert.deepEqual(w.ds.points, [
    {
      indexes: ["pair_redirect"],
      blobs: ["pair_redirect", await hashHubId(PEPPER, HUB_ID), "", "AE", ""],
      doubles: [0, 0, 0, 0],
    },
  ]);
  assert.ok(!JSON.stringify(w.ds.points).includes(HUB_ID));
});

test("no pair_redirect on a bad hub id, on HEAD, or with metrics off", async () => {
  const on = workerEnv(true);
  assert.equal((await worker.fetch(edgeRequest("/pair/NOT-A-HUB", {}, "AE"), on.env, on.ctx)).status, 400);
  assert.equal((await worker.fetch(edgeRequest(`/pair/${HUB_ID}`, { method: "HEAD" }, "AE"), on.env, on.ctx)).status, 303);
  await on.settle();
  assert.deepEqual(on.ds.points, []);
  assert.deepEqual(on.waits, []);

  const off = workerEnv(false);
  assert.equal((await worker.fetch(edgeRequest(`/pair/${HUB_ID}`, {}, "AE"), off.env, off.ctx)).status, 303);
  assert.deepEqual(off.waits, []);
});

test("isPairVisit: people opening the link, not previews, prefetches or other fetches", () => {
  const visit = (headers: Record<string, string> = {}, method = "GET") =>
    isPairVisit(new Request(`https://pill.link/pair/${HUB_ID}`, { method, headers }));
  // Counted: a browser navigation, and clients that say nothing of how they fetched.
  assert.equal(visit(), true);
  assert.equal(visit({ "Sec-Fetch-Mode": "navigate", "User-Agent": "Mozilla/5.0 (iPhone) Safari/605.1.15" }), true);
  assert.equal(visit({ "Sec-Fetch-Mode": "Navigate" }), true);
  assert.equal(visit({ "User-Agent": "Pill/1.0 CFNetwork/1500" }), true);
  // Not counted.
  assert.equal(visit({}, "HEAD"), false);
  for (const agent of [
    "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
    "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
    "WhatsApp/2.23.20.0",
    "TelegramBot (like TwitterBot)",
    "facebookexternalhit/1.1 Facebot Twitterbot/1.0",
    "Twitterbot/1.0",
    "LinkedInBot/1.0 (compatible; Mozilla/5.0)",
    "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Applebot/0.1",
  ]) {
    assert.equal(visit({ "User-Agent": agent, "Sec-Fetch-Mode": "navigate" }), false, agent);
  }
  assert.equal(visit({ Purpose: "prefetch" }), false);
  assert.equal(visit({ "Sec-Purpose": "prefetch;prerender", "Sec-Fetch-Mode": "navigate" }), false);
  assert.equal(visit({ "Sec-Purpose": "prefetch" }), false);
  assert.equal(visit({ "X-Moz": "prefetch" }), false);
  for (const mode of ["cors", "no-cors", "same-origin", "websocket"]) assert.equal(visit({ "Sec-Fetch-Mode": mode }), false, mode);
});

test("pair_redirect skips link previews and non-navigation fetches, still redirecting them", async () => {
  const w = workerEnv(true);
  const get = (headers: Record<string, string>) => worker.fetch(edgeRequest(`/pair/${HUB_ID}`, { headers }, "AE"), w.env, w.ctx);
  assert.equal((await get({ "User-Agent": "Slackbot-LinkExpanding 1.0" })).status, 303);
  assert.equal((await get({ "User-Agent": "facebookexternalhit/1.1 Facebot Twitterbot/1.0" })).status, 303);
  assert.equal((await get({ "Sec-Purpose": "prefetch" })).status, 303);
  assert.equal((await get({ "Sec-Fetch-Mode": "cors" })).status, 303);
  await w.settle();
  assert.equal(w.ds.points.length, 0);
  assert.equal((await get({ "Sec-Fetch-Mode": "navigate", "User-Agent": "Mozilla/5.0 Safari" })).status, 303);
  await w.settle();
  assert.deepEqual(w.ds.points.map((p) => p.blobs[0]), ["pair_redirect"]);
});

const UPGRADE = { headers: { Upgrade: "websocket", [COUNTRY_HEADER]: "KP" } };

for (const path of [`/v1/tunnel/${HUB_ID}`, `/v1/hub/connect/${HUB_ID}`]) {
  test(`${path}: a client's ${COUNTRY_HEADER} is dropped, the edge's country set`, async () => {
    const on = workerEnv(true);
    await worker.fetch(edgeRequest(path, UPGRADE, "AE"), on.env, on.ctx);
    await worker.fetch(edgeRequest(path, UPGRADE), on.env, on.ctx);
    assert.deepEqual(on.forwarded.map((r) => r.headers.get(COUNTRY_HEADER)), ["AE", null]);
    assert.ok(on.forwarded.every((r) => r.headers.get("upgrade") === "websocket"), "still an upgrade");

    // Metrics off: no country is passed, and a spoofed one is still dropped.
    const off = workerEnv(false);
    await worker.fetch(edgeRequest(path, UPGRADE, "AE"), off.env, off.ctx);
    assert.deepEqual(off.forwarded.map((r) => r.headers.get(COUNTRY_HEADER)), [null]);
  });
}

test("withEdgeCountry passes a request with nothing to drop or set through untouched", () => {
  const plain = new Request("https://pill.link/v1/tunnel/x");
  assert.equal(withEdgeCountry(plain, false), plain);
  assert.equal(withEdgeCountry(plain, true), plain, "no edge country: nothing to set");
});

// ------------------------------------------------------------ HubRelay

/** A HubRelay with fake sockets, storage and dataset, and a real hub key to authenticate with. */
async function relaySetup(t: TestContext, env: Record<string, unknown>) {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const hubId = await hubIdFromKeyBytes(publicKey);
  const sockets: FakeSocket[] = [];
  const store = new Map<string, unknown>();
  const waits: Promise<unknown>[] = [];
  const ctx = {
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
      ws.tags = tags;
      sockets.push(ws);
    },
    waitUntil: (p: Promise<unknown>) => waits.push(p),
    storage: {
      getAlarm: async () => null,
      setAlarm: async () => {},
      deleteAlarm: async () => {},
      get: async (key: string) => structuredClone(store.get(key)),
      put: async (key: string, value: unknown) => void store.set(key, structuredClone(value)),
      delete: async (key: string) => void store.delete(key),
    },
  };
  const fullEnv = { PILL_LINK_PUBLIC_URL: "http://relay.test", ...env };
  let relay = new HubRelay(ctx, fullEnv);
  const request = (path: string, country?: string, ip = "192.0.2.1", userAgent?: string) =>
    new Request(`http://relay.test${path}`, {
      headers: {
        "CF-Connecting-IP": ip,
        ...(country ? { [COUNTRY_HEADER]: country } : {}),
        ...(userAgent !== undefined ? { "User-Agent": userAgent } : {}),
      },
    });
  const settle = async () => {
    for (let n = -1; n !== waits.length; ) {
      n = waits.length;
      await Promise.all(waits);
    }
  };
  return {
    hubId,
    sockets,
    get relay() {
      return relay;
    },
    /**
     * A fresh object over the same sockets and storage: what waking from hibernation looks like. An object only
     * hibernates once its timers are done, the one that writes what the hot path changed (`flush`) among them.
     */
    hibernate: () => {
      (relay as unknown as { flush(): void }).flush();
      relay = new HubRelay(ctx, fullEnv);
    },
    /** Writes what the hot path changed to the attachments now, as the object's timer does within 2 s. */
    flush: () => (relay as unknown as { flush(): void }).flush(),
    settle,
    tick: (ms: number) => t.mock.timers.tick(ms),
    /** Connects and authenticates the hub (with `userAgent` as its User-Agent, if given); its server-side socket. */
    connectHub: async (country?: string, userAgent?: string) => {
      await relay.fetch(request(`/v1/hub/connect/${hubId}`, country, undefined, userAgent));
      const hub = sockets.filter((ws) => ws.tags.includes("hub")).at(-1)!;
      const challenge = hub.json()[0]!;
      const nonce = crypto.getRandomValues(new Uint8Array(16));
      const ts = Date.now();
      const challengeBytes = base64urlDecode(challenge.challenge as string)!;
      const message = authMessage("http://relay.test", challengeBytes, nonce, ts, publicKey);
      const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, message));
      const auth = {
        t: "auth", v: 1, origin: "http://relay.test", hub_key: base64urlEncode(publicKey),
        challenge: challenge.challenge, nonce: base64urlEncode(nonce), ts, sig: base64urlEncode(sig),
      };
      await relay.webSocketMessage(hub, JSON.stringify(auth));
      assert.equal(hub.json().at(-1)?.t, "welcome");
      await settle();
      return hub;
    },
    /** Opens a device tunnel (from `ip`, so many can open without the per-address limit); its server-side socket. */
    openTunnel: async (country?: string, ip?: string) => {
      const answer = await relay.fetch(request(`/v1/tunnel/${hubId}`, country, ip));
      assert.equal(answer.status, 101);
      await settle();
      return sockets.filter((ws) => ws.tags.includes("dev")).at(-1)!;
    },
    status: async () => {
      await relay.fetch(request(`/v1/hub/${hubId}/status`));
      await settle();
    },
  };
}

const bytes = (n: number) => new Uint8Array(n).fill(7).buffer as ArrayBuffer;
const hubData = (stream: number, n: number) =>
  encode({ kind: "data", stream, payload: new Uint8Array(n).fill(9) }).slice().buffer as ArrayBuffer;
const att = (ws: FakeSocket) => ws.deserializeAttachment() as Record<string, unknown>;

test("a hub's whole life: online, tunnels, throttled heartbeats across hibernation, offline", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  const hash = await hashHubId(PEPPER, s.hubId);
  const events = () => ds.points.map((p) => p.blobs[0]);
  const start = Date.now();

  const hub = await s.connectHub("DE");
  assert.deepEqual(ds.points, [{ indexes: ["hub_online"], blobs: ["hub_online", hash, "", "DE", ""], doubles: [0, 0, 0, 0] }]);

  const device = await s.openTunnel("FR");
  assert.deepEqual(ds.points.at(-1), { indexes: ["tunnel_open"], blobs: ["tunnel_open", hash, "", "FR", ""], doubles: [0, 1, 0, 0] });

  // Traffic writes nothing per frame: 3 device frames of 100 bytes, 1 hub frame of 2000.
  for (let i = 0; i < 3; i++) await s.relay.webSocketMessage(device, bytes(100));
  await s.relay.webSocketMessage(hub, hubData(1, 2000));
  assert.deepEqual(events(), ["hub_online", "tunnel_open"]);
  s.flush();
  assert.deepEqual([att(device).mf, att(device).mb], [4, 2300], "counted by length, in the attachment");

  // Within 15 minutes: no heartbeat, however many messages.
  s.tick(HEARTBEAT_INTERVAL_MS - 1);
  await s.relay.webSocketMessage(device, bytes(100));
  await s.status();
  assert.deepEqual(events(), ["hub_online", "tunnel_open"]);

  // At 15 minutes, the next wake writes one.
  s.tick(1);
  await s.relay.webSocketMessage(device, bytes(100));
  await s.relay.webSocketMessage(device, bytes(100));
  await s.settle();
  assert.deepEqual(events(), ["hub_online", "tunnel_open", "hub_heartbeat"]);
  assert.deepEqual(ds.points.at(-1), {
    indexes: ["hub_heartbeat"],
    blobs: ["hub_heartbeat", hash, "light", "", ""],
    doubles: [HEARTBEAT_INTERVAL_MS, 1, 1, 1024],
  });

  // Hibernation: a new object over the same sockets. The throttle and the
  // counters come back from the attachments, not memory.
  s.hibernate();
  s.tick(60_000);
  await s.relay.webSocketMessage(device, bytes(100));
  await s.settle();
  assert.equal(events().length, 3, "still throttled after waking");

  // The device closes: its whole life's traffic (7 device frames of 100 bytes and 1 hub frame of 2000).
  s.tick(1000);
  await s.relay.webSocketClose(device, 1000, "", true);
  await s.settle();
  assert.deepEqual(ds.points.at(-1), {
    indexes: ["tunnel_close"],
    blobs: ["tunnel_close", hash, "light", "", ""],
    doubles: [Date.now() - start, 0, 1, 1024],
  });
  // What it carried since the heartbeat (the 2 frames after it) waits for the hub's next one.
  assert.deepEqual([att(hub).mf, att(hub).mb], [2, 200]);

  // Another wake after the interval reports it, with no tunnels open.
  s.hibernate();
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.status();
  assert.deepEqual(ds.points.at(-1), {
    indexes: ["hub_heartbeat"],
    blobs: ["hub_heartbeat", hash, "light", "", ""],
    doubles: [HEARTBEAT_INTERVAL_MS + 61_000, 0, 1, 0],
  });

  // The hub goes: its session, nothing left unreported.
  s.hibernate();
  s.tick(5000);
  await s.relay.webSocketClose(hub, 1000, "", true);
  await s.settle();
  assert.deepEqual(ds.points.at(-1), {
    indexes: ["hub_offline"],
    blobs: ["hub_offline", hash, "idle", "", ""],
    doubles: [Date.now() - start, 0, 0, 0],
  });
  assert.deepEqual(events(), ["hub_online", "tunnel_open", "hub_heartbeat", "tunnel_close", "hub_heartbeat", "hub_offline"]);

  // Nothing written is a hub id, an address or a key.
  const written = JSON.stringify(ds.points);
  assert.ok(!written.includes(s.hubId));
  assert.ok(!written.includes("192.0.2.1"));
});

test("a hub going offline with tunnels open: one offline point, then each tunnel's close", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  const hub = await s.connectHub();
  const devices = [await s.openTunnel(), await s.openTunnel(), await s.openTunnel()];
  assert.deepEqual(ds.points.map((p) => p.doubles[1]), [0, 1, 2, 3]);
  // 50 small frames make a tunnel moderate however few bytes they carry.
  for (let i = 0; i < 50; i++) await s.relay.webSocketMessage(devices[0]!, bytes(10));
  await s.relay.webSocketMessage(devices[1]!, bytes(10));
  ds.points.length = 0;

  await s.relay.webSocketClose(hub, 1006, "", false);
  await s.settle();
  assert.deepEqual(
    ds.points.map((p) => [p.blobs[0], p.blobs[2], ...p.doubles.slice(1)]),
    [
      ["hub_offline", "moderate", 3, 10, 0],
      ["tunnel_close", "moderate", 2, 10, 0],
      ["tunnel_close", "light", 1, 1, 0],
      ["tunnel_close", "idle", 0, 0, 0],
    ],
  );
  for (const device of devices) assert.equal(device.closed?.code, 4012);
});

test("a takeover: the old hub's offline point, the new one's online point", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  const first = await s.connectHub("US");
  s.tick(1000);
  await s.connectHub("CA");
  assert.equal(first.closed?.code, 4013);
  assert.deepEqual(
    ds.points.map((p) => [p.blobs[0], p.blobs[3], p.doubles[0]]),
    [
      ["hub_online", "US", 0],
      ["hub_offline", "", 1000],
      ["hub_online", "CA", 0],
    ],
  );
});

test("a dataset that throws changes nothing: the hub is welcomed, tunnels and traffic flow", async (t) => {
  const s = await relaySetup(t, { RELAY_ANALYTICS: dataset({ throws: true }), RELAY_METRICS_PEPPER: PEPPER });
  const hub = await s.connectHub("DE");
  const device = await s.openTunnel();
  await s.relay.webSocketMessage(device, bytes(100));
  assert.ok(hub.sent.some((m) => typeof m !== "string" && m.length > 100), "the data reached the hub");
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.status();
  await s.relay.webSocketClose(device, 1000, "", true);
  await s.relay.webSocketClose(hub, 1000, "", true);
  await s.settle();
});

for (const [name, env] of [
  ["no binding", { RELAY_METRICS_PEPPER: PEPPER }],
  ["no pepper", { RELAY_ANALYTICS: "dataset" }],
  ["an empty pepper", { RELAY_ANALYTICS: "dataset", RELAY_METRICS_PEPPER: "" }],
  ["a whitespace pepper", { RELAY_ANALYTICS: "dataset", RELAY_METRICS_PEPPER: " \n\t " }],
  ["a 31-character pepper", { RELAY_ANALYTICS: "dataset", RELAY_METRICS_PEPPER: "a".repeat(31) }],
] as const) {
  test(`with ${name}, the relay writes nothing and keeps no metric state`, async (t) => {
    const ds = dataset();
    const resolved: Record<string, unknown> = { ...env };
    if (resolved.RELAY_ANALYTICS === "dataset") resolved.RELAY_ANALYTICS = ds;
    const s = await relaySetup(t, resolved);
    const hub = await s.connectHub("DE");
    const device = await s.openTunnel("FR");
    await s.relay.webSocketMessage(device, bytes(100));
    s.tick(HEARTBEAT_INTERVAL_MS);
    await s.status();
    for (const key of ["cc", "ma", "mh", "mf", "mb"]) assert.ok(!(key in att(hub)), `hub ${key}`);
    for (const key of ["mo", "mf", "mb", "hf", "hb"]) assert.ok(!(key in att(device)), `device ${key}`);
    await s.relay.webSocketClose(device, 1000, "", true);
    await s.relay.webSocketClose(hub, 1000, "", true);
    await s.settle();
    assert.deepEqual(ds.points, []);
  });
}

// ------------------------------------------------------------ the tunnel budget

/** A distinct address per tunnel, so the per-address open limit never refuses one. */
const address = (n: number) => `198.51.${(n >> 8) & 255}.${n & 255}`;
const kinds = (points: Point[]) => points.map((p) => p.blobs[0]);
const countOf = (points: Point[], event: string) => points.filter((p) => p.blobs[0] === event).length;

test("a burst of 240 tunnel points, then the hub drops at once: hub_offline is still written", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  const hub = await s.connectHub();
  for (let i = 0; i < 120; i++) {
    const device = await s.openTunnel(undefined, address(i));
    await s.relay.webSocketClose(device, 1000, "", true);
  }
  await s.settle();
  assert.equal(countOf(ds.points, "tunnel_open") + countOf(ds.points, "tunnel_close"), 200, "tunnel points capped");
  s.tick(20);
  await s.relay.webSocketClose(hub, 1006, "", false);
  await s.settle();
  assert.equal(kinds(ds.points).at(-1), "hub_offline", "the hub's own point is never starved");
  assert.equal(countOf(ds.points, "hub_offline"), 1);
});

test("tunnel churn across minute 14.5 to 15.5 never starves the heartbeat, nor loses its window", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  await s.connectHub();
  const steady = await s.openTunnel(undefined, address(9999));
  for (let i = 0; i < 20; i++) await s.relay.webSocketMessage(steady, bytes(1000));
  s.tick(HEARTBEAT_INTERVAL_MS - 30_000);
  let n = 0;
  for (let second = 0; second < 60; second++) {
    for (let i = 0; i < 10; i++) {
      const device = await s.openTunnel(undefined, address(n++));
      await s.relay.webSocketClose(device, 1000, "", true);
    }
    s.tick(1000);
  }
  await s.settle();
  const beats = ds.points.filter((p) => p.blobs[0] === "hub_heartbeat");
  assert.equal(beats.length, 1);
  // Written at the first wake at 15:00 (a tunnel opening: it and the steady one are open), with
  // exactly the window's traffic: the steady tunnel's 20 frames of 1000 bytes.
  assert.deepEqual(beats[0], {
    indexes: ["hub_heartbeat"],
    blobs: ["hub_heartbeat", await hashHubId(PEPPER, s.hubId), "light", "", ""],
    doubles: [HEARTBEAT_INTERVAL_MS, 2, 10, 16384],
  });
  assert.ok(countOf(ds.points, "tunnel_open") < 600, "tunnel points were capped meanwhile");
  assert.equal(att(steady).hf, 20);
});

test("a heartbeat that cannot be written marks nothing reported, and is retried with its whole window", async (t) => {
  let failBeat = true;
  const ds = dataset({ throws: (p) => p.blobs[0] === "hub_heartbeat" && failBeat });
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  const hub = await s.connectHub();
  const device = await s.openTunnel();
  for (let i = 0; i < 3; i++) await s.relay.webSocketMessage(device, bytes(1000));
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.status();
  assert.equal(countOf(ds.points, "hub_heartbeat"), 0);
  assert.equal(att(hub).mh, Date.now() - HEARTBEAT_INTERVAL_MS, "the window was not advanced");
  assert.equal(att(device).hf, 0, "the traffic was not marked reported");
  // Not retried on every message (no per-message work while the dataset is down)...
  failBeat = false;
  s.tick(59_000);
  await s.relay.webSocketMessage(device, bytes(1000));
  assert.equal(countOf(ds.points, "hub_heartbeat"), 0);
  // ...but a minute later, with everything since the last written one.
  s.tick(1000);
  await s.status();
  assert.deepEqual(ds.points.filter((p) => p.blobs[0] === "hub_heartbeat").map((p) => p.doubles), [
    [HEARTBEAT_INTERVAL_MS + 60_000, 1, 1, 1024],
  ]);
  assert.equal(att(device).hf, 4);
});

test("a hub dropping 256 tunnels: hub_offline first, then 200 capped tunnel_close points (201 in all)", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  const hub = await s.connectHub();
  const devices: FakeSocket[] = [];
  for (let i = 0; i < 256; i++) devices.push(await s.openTunnel(undefined, address(i)));
  assert.equal(countOf(ds.points, "tunnel_open"), 200, "the opens were capped too");
  s.tick(30_000); // the tunnel budget is full again
  ds.points.length = 0;
  await s.relay.webSocketClose(hub, 1006, "", false);
  await s.settle();
  assert.equal(ds.points.length, 201);
  assert.ok(ds.points.length <= 250, "under WAE's per-invocation limit");
  assert.equal(ds.points[0]!.blobs[0], "hub_offline");
  assert.equal(ds.points[0]!.doubles[1], 256);
  assert.equal(countOf(ds.points, "tunnel_close"), 200);
  for (const device of devices) assert.equal(device.closed?.code, 4012, "every tunnel still closed");
});

test("a takeover with tunnels open: the old hub's offline and tunnel closes, then the new online, no double counting", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  const first = await s.connectHub("US");
  const a = await s.openTunnel(undefined, address(1));
  const b = await s.openTunnel(undefined, address(2));
  for (let i = 0; i < 3; i++) await s.relay.webSocketMessage(a, bytes(1000));
  await s.relay.webSocketMessage(b, bytes(500));
  ds.points.length = 0;
  s.tick(1000);
  const second = await s.connectHub("CA");
  assert.equal(first.closed?.code, 4013);
  assert.equal(a.closed?.code, 4012);
  assert.equal(b.closed?.code, 4012);
  assert.deepEqual(
    ds.points.map((p) => [p.blobs[0], p.blobs[2], p.blobs[3], ...p.doubles]),
    [
      ["hub_offline", "light", "", 1000, 2, 1, 1024],
      ["tunnel_close", "light", "", 1000, 1, 1, 1024],
      ["tunnel_close", "light", "", 1000, 0, 1, 0],
      ["hub_online", "", "CA", 0, 0, 0, 0],
    ],
  );
  // The new hub starts clean: none of the old traffic is counted again.
  assert.deepEqual([att(second).mf, att(second).mb], [0, 0]);
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.status();
  assert.deepEqual(ds.points.at(-1)!.blobs.slice(0, 3), ["hub_heartbeat", await hashHubId(PEPPER, s.hubId), "idle"]);
  assert.deepEqual(ds.points.at(-1)!.doubles, [HEARTBEAT_INTERVAL_MS, 0, 0, 0]);
});

// ------------------------------------------------------------ channels and exclusion

const REDPILL = "pill-hub/0.1.1-redpill.28";
const STABLE = "pill-hub/0.2.0+3d75551";

/** Every relay event of a hub's life: online, tunnels, heartbeats across hibernation, a tunnel left open as it goes. */
async function wholeLife(s: Awaited<ReturnType<typeof relaySetup>>, userAgent?: string) {
  const hub = await s.connectHub("DE", userAgent);
  const a = await s.openTunnel("FR", address(1));
  const b = await s.openTunnel("FR", address(2));
  for (let i = 0; i < 3; i++) await s.relay.webSocketMessage(a, bytes(100));
  await s.relay.webSocketMessage(hub, hubData(1, 2000));
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.status();
  s.hibernate();
  await s.relay.webSocketClose(a, 1000, "", true);
  await s.settle();
  s.hibernate();
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.relay.webSocketMessage(b, bytes(100));
  await s.settle();
  s.hibernate();
  await s.relay.webSocketClose(hub, 1006, "", false);
  await s.settle();
  return { hub, a, b };
}

for (const internal of ["pill-hub/0.1.0", "pill-hub/0.1.0+deadbeef", "pill-sandbox/1", "pill-ci/1"]) {
  test(`a ${internal} hub writes no point at all, and is relayed as any other`, async (t) => {
    const ds = dataset();
    const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
    const { hub, a, b } = await wholeLife(s, internal);
    assert.deepEqual(ds.points, [], "no hub_online, hub_heartbeat, hub_offline, tunnel_open or tunnel_close");
    // Still relayed: the tunnels opened, the hub's data reached its device, and they closed as usual.
    assert.equal(hub.json()[1]?.t, "welcome");
    assert.ok(a.sent.length > 0);
    assert.equal(b.closed?.code, 4012);
    // Kept as its class only, never the User-Agent.
    assert.equal(att(hub).cl, "x");
    assert.ok(!JSON.stringify(att(hub)).includes(internal));
  });
}

for (const [userAgent, channel] of [
  [REDPILL, "redpill"],
  [STABLE, "stable"],
  ["pill-hub", ""],
  [undefined, ""],
] as const) {
  test(`every point of a ${userAgent ?? "User-Agent-less"} hub carries blob5 "${channel}", across hibernation`, async (t) => {
    const ds = dataset();
    const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
    const { hub } = await wholeLife(s, userAgent);
    assert.deepEqual(
      ds.points.map((p) => [p.blobs[0], p.blobs[4]]),
      [
        ["hub_online", channel],
        ["tunnel_open", channel],
        ["tunnel_open", channel],
        ["hub_heartbeat", channel],
        ["tunnel_close", channel],
        ["hub_heartbeat", channel],
        ["hub_offline", channel],
        ["tunnel_close", channel],
      ],
    );
    for (const point of ds.points) assert.equal(point.blobs.length, 5);
    if (channel) assert.equal(att(hub).cl, channel);
    else assert.equal(att(hub).cl, undefined);
    const written = JSON.stringify(ds.points);
    assert.ok(!written.includes("pill-hub/"), "never the User-Agent or its version");
    assert.ok(!written.includes("3d75551"), "never a commit hash");
    assert.ok(!written.includes(s.hubId));
  });
}

test("a takeover across channels: the old hub's offline and tunnel closes keep its own channel, the new hub has its own", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  await s.connectHub("US", STABLE);
  await s.openTunnel(undefined, address(1));
  s.hibernate();
  s.tick(1000);
  await s.connectHub("CA", REDPILL);
  await s.openTunnel(undefined, address(2));
  s.hibernate();
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.status();
  assert.deepEqual(
    ds.points.map((p) => [p.blobs[0], p.blobs[4]]),
    [
      ["hub_online", "stable"],
      ["tunnel_open", "stable"],
      ["hub_offline", "stable"],
      ["tunnel_close", "stable"],
      ["hub_online", "redpill"],
      ["tunnel_open", "redpill"],
      ["hub_heartbeat", "redpill"],
    ],
  );
});

test("a takeover between a release and a dev hub: only the release hub's points are written", async (t) => {
  const ds = dataset();
  const s = await relaySetup(t, { RELAY_ANALYTICS: ds, RELAY_METRICS_PEPPER: PEPPER });
  // Release, then dev: the release hub's offline and tunnel close are still written, as its own.
  await s.connectHub("US", REDPILL);
  await s.openTunnel(undefined, address(1));
  s.tick(1000);
  const dev = await s.connectHub("CA", "pill-hub/0.1.0");
  const tunnel = await s.openTunnel(undefined, address(2));
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.status();
  await s.relay.webSocketClose(tunnel, 1000, "", true);
  await s.settle();
  assert.deepEqual(
    ds.points.map((p) => [p.blobs[0], p.blobs[4]]),
    [
      ["hub_online", "redpill"],
      ["tunnel_open", "redpill"],
      ["hub_offline", "redpill"],
      ["tunnel_close", "redpill"],
    ],
  );
  // Dev, then release: the dev hub's going writes nothing, the release hub's arrival does.
  await s.openTunnel(undefined, address(3));
  ds.points.length = 0;
  s.hibernate();
  s.tick(1000);
  await s.connectHub("CA", STABLE);
  assert.equal(dev.closed?.code, 4013);
  assert.deepEqual(ds.points.map((p) => [p.blobs[0], p.blobs[4]]), [["hub_online", "stable"]]);
});

test("a metrics hook that throws never keeps a hub or tunnel open, nor fails a request", async (t) => {
  const s = await relaySetup(t, { RELAY_ANALYTICS: dataset(), RELAY_METRICS_PEPPER: PEPPER });
  const hub = await s.connectHub();
  const first = await s.openTunnel(undefined, address(1));
  // A future bug in any metrics method: every one of them throws from here on.
  const relay = s.relay as unknown as Record<string, unknown>;
  for (const hook of ["emit", "hubOffline", "tunnelClosed", "heartbeat"]) {
    relay[hook] = () => {
      throw new Error(`metrics bug in ${hook}`);
    };
  }
  const second = await s.openTunnel(undefined, address(2));
  const openedAsUsual = second.closed === null;
  assert.ok(openedAsUsual, "the tunnel opened as usual");
  s.tick(HEARTBEAT_INTERVAL_MS);
  await s.relay.webSocketMessage(first, bytes(100));
  assert.ok(hub.sent.some((m) => typeof m !== "string" && m.length > 100), "data still flows");
  await s.status();
  await s.relay.webSocketClose(first, 1000, "", true);
  assert.equal((att(first) as { s: string }).s, "done", "a tunnel's own close still finishes");
  await s.relay.webSocketClose(hub, 1006, "", false);
  assert.equal(second.closed?.code, 4012, "the hub's tunnels still close with it");
  assert.equal((att(hub) as { s: string }).s, "done");
});

// ------------------------------------------------------------ deploy hygiene

/** The settings of a wrangler TOML file, by section, comment lines left out (enough for these files). */
function tomlSections(file: string): Map<string, Map<string, string>> {
  const sections = new Map<string, Map<string, string>>([["", new Map()]]);
  let current = sections.get("")!;
  for (const raw of readFileSync(new URL(`../${file}`, import.meta.url), "utf8").split("\n")) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    if (line === "" || line.startsWith("#")) continue;
    const header = /^\[\[?([^\]]+)\]\]?$/.exec(line);
    if (header) {
      const name = header[1]!.trim();
      current = sections.get(name) ?? new Map();
      sections.set(name, current);
      continue;
    }
    const pair = /^([A-Za-z0-9_."-]+)\s*=\s*(.*)$/.exec(line);
    if (pair) current.set(pair[1]!.replace(/"/g, ""), pair[2]!.trim());
  }
  return sections;
}

test("wrangler.toml keeps Workers Logs and invocation logs off", () => {
  const toml = tomlSections("wrangler.toml");
  assert.equal(toml.get("observability")?.get("enabled"), "false");
  assert.equal(toml.get("observability.logs")?.get("enabled"), "false");
  assert.equal(toml.get("observability.logs")?.get("invocation_logs"), "false");
});

test("wrangler.test.toml keeps observability off too", () => {
  const toml = tomlSections("wrangler.test.toml");
  assert.equal(toml.get("observability")?.get("enabled"), "false");
  // It sets no [observability.logs]: with observability off, nothing is logged. Off if it ever does.
  const logs = toml.get("observability.logs");
  if (logs) {
    assert.equal(logs.get("enabled"), "false");
    assert.equal(logs.get("invocation_logs"), "false");
  }
});

for (const file of ["wrangler.toml", "wrangler.test.toml"]) {
  test(`${file} never carries the pepper: not in [vars], not anywhere outside a comment`, () => {
    const toml = tomlSections(file);
    assert.ok(!toml.get("vars")?.has("RELAY_METRICS_PEPPER"));
    for (const [, settings] of toml) {
      for (const [key, value] of settings) assert.ok(!`${key}=${value}`.includes("RELAY_METRICS_PEPPER"), `${file}: ${key}`);
    }
    const uncommented = readFileSync(new URL(`../${file}`, import.meta.url), "utf8")
      .split("\n")
      .filter((line) => !/^\s*#/.test(line))
      .join("\n");
    assert.ok(!uncommented.includes("RELAY_METRICS_PEPPER"));
  });
}
