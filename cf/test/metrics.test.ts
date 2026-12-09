// Zero-knowledge relay metrics (src/metrics.ts): a strict no-op without the
// dataset binding or the pepper, a peppered cohort hash in place of the hub
// id, coarse buckets, and the lifecycle points the Worker and HubRelay write
// (pairing redirect, hub online/heartbeat/offline, tunnel open/close),
// across a hibernation and with a dataset that throws. Runs the real Worker
// and HubRelay on fake sockets and a fake dataset.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { authMessage, base64urlDecode, base64urlEncode, hubIdFromKeyBytes } from "../src/auth.ts";
import { encode } from "../src/frame.ts";
import {
  COUNTRY_HEADER,
  HEARTBEAT_INTERVAL_MS,
  HubMetrics,
  bucketBytes,
  bucketFrames,
  cleanCountry,
  emitHubMetric,
  emitRelayMetric,
  hashHubId,
  intensityBucket,
  metricsEnabled,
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

/** A fake WAE dataset. */
function dataset(options: { throws?: boolean } = {}) {
  const points: Point[] = [];
  return {
    points,
    writeDataPoint(point: Point) {
      if (options.throws) throw new Error("analytics engine unavailable");
      points.push(structuredClone(point));
    },
  };
}

const PEPPER = "test-pepper-0123456789abcdef";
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
  assert.notEqual(await hashHubId("another-pepper", HUB_ID), a);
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
      blobs: ["tunnel_close", "0123456789abcdef", "moderate", ""],
      doubles: [1234, 3, 100, 65536],
    },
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
      blobs: ["pair_redirect", await hashHubId(PEPPER, HUB_ID), "", "AE"],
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
  const request = (path: string, country?: string) =>
    new Request(`http://relay.test${path}`, {
      headers: { "CF-Connecting-IP": "192.0.2.1", ...(country ? { [COUNTRY_HEADER]: country } : {}) },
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
    /** A fresh object over the same sockets and storage: what waking from hibernation looks like. */
    hibernate: () => {
      relay = new HubRelay(ctx, fullEnv);
    },
    settle,
    tick: (ms: number) => t.mock.timers.tick(ms),
    /** Connects and authenticates the hub; its server-side socket. */
    connectHub: async (country?: string) => {
      await relay.fetch(request(`/v1/hub/connect/${hubId}`, country));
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
    /** Opens a device tunnel; its server-side socket. */
    openTunnel: async (country?: string) => {
      const answer = await relay.fetch(request(`/v1/tunnel/${hubId}`, country));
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
  assert.deepEqual(ds.points, [{ indexes: ["hub_online"], blobs: ["hub_online", hash, "", "DE"], doubles: [0, 0, 0, 0] }]);

  const device = await s.openTunnel("FR");
  assert.deepEqual(ds.points.at(-1), { indexes: ["tunnel_open"], blobs: ["tunnel_open", hash, "", "FR"], doubles: [0, 1, 0, 0] });

  // Traffic writes nothing per frame: 3 device frames of 100 bytes, 1 hub frame of 2000.
  for (let i = 0; i < 3; i++) await s.relay.webSocketMessage(device, bytes(100));
  await s.relay.webSocketMessage(hub, hubData(1, 2000));
  assert.deepEqual(events(), ["hub_online", "tunnel_open"]);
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
    blobs: ["hub_heartbeat", hash, "light", ""],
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
    blobs: ["tunnel_close", hash, "light", ""],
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
    blobs: ["hub_heartbeat", hash, "light", ""],
    doubles: [HEARTBEAT_INTERVAL_MS + 61_000, 0, 1, 0],
  });

  // The hub goes: its session, nothing left unreported.
  s.hibernate();
  s.tick(5000);
  await s.relay.webSocketClose(hub, 1000, "", true);
  await s.settle();
  assert.deepEqual(ds.points.at(-1), {
    indexes: ["hub_offline"],
    blobs: ["hub_offline", hash, "idle", ""],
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
