// Zero-knowledge relay metrics on Workers Analytics Engine (WAE).
//
// Optional: with no `RELAY_ANALYTICS` binding or no `RELAY_METRICS_PEPPER`
// secret (self-hosted, `wrangler dev`, the unit tests), nothing is written
// and nothing changes. There is no fallback to a raw or unpeppered hub id:
// without the pepper, metrics fail closed to a no-op.
//
// What a datapoint may hold, and nothing else:
//   - which lifecycle event it is (never one per frame);
//   - the hub's cohort hash: the first 64 bits of HMAC-SHA256(pepper, hub_id),
//     stable across days for retention cohorts, not reversible without the
//     Cloudflare secret;
//   - coarse buckets of frame and byte counts of forwarded ciphertext (counts
//     and lengths only: frame contents are never read);
//   - the ISO country Cloudflare assigns a request, on events that have one.
// Never: client addresses, raw hub ids, keys, challenges, nonces, payloads,
// pairing fragments (`#k=…&t=…` never reaches a server anyway).
//
// Dataset `pill_relay_analytics`, column layout locked with ops/growth (S4):
//   indexes: [event]
//   blobs:   [event, hub_cohort_hash, intensity_bucket, country]
//   doubles: [duration_ms, active_clients, frames_bucket, bytes_bucket]
//
// Pure: no Workers-only imports, so cf/test runs it in Node.

/** Every event the relay may write. `push_wake` is reserved for a future push relay and not written yet. */
export type RelayEvent =
  | "hub_online"
  | "hub_heartbeat"
  | "hub_offline"
  | "tunnel_open"
  | "tunnel_close"
  | "pair_redirect"
  | "push_wake";

export const RELAY_EVENTS: readonly RelayEvent[] = [
  "hub_online",
  "hub_heartbeat",
  "hub_offline",
  "tunnel_open",
  "tunnel_close",
  "pair_redirect",
  "push_wake",
];

/**
 * How busy a window was. `""` on events that carry no traffic
 * (`pair_redirect`, `hub_online`, `tunnel_open`).
 */
export type IntensityBucket = "" | "idle" | "light" | "moderate" | "heavy";

/** A hub's heartbeat is written at most this often, and only when something already woke its object. */
export const HEARTBEAT_INTERVAL_MS = 15 * 60 * 1000;

/** The internal header the Worker hands a Durable Object the request's country in. Never trusted from outside. */
export const COUNTRY_HEADER = "X-Pill-Country";

const KIB = 1024;
const MIB = 1024 * KIB;
/** Below this many bytes and LIGHT_FRAMES frames, a window is light. */
const LIGHT_BYTES = 64 * KIB;
const LIGHT_FRAMES = 50;
/** From this many bytes, a window is heavy. */
const HEAVY_BYTES = 4 * MIB;

/** Frame-count buckets (floor). */
export const FRAME_BUCKETS: readonly number[] = [0, 1, 10, 100, 1_000, 10_000];
/** Byte-count buckets (floor). */
export const BYTE_BUCKETS: readonly number[] = [0, 1024, 16384, 65536, 524288, 4194304, 33554432];

/** What a WAE dataset binding offers (a subset of `AnalyticsEngineDataset`). */
export interface AnalyticsDataset {
  writeDataPoint(point?: { indexes?: string[]; blobs?: string[]; doubles?: number[] }): void;
}

/** What metrics read from the Worker's environment. */
export interface MetricsEnv {
  RELAY_ANALYTICS?: AnalyticsDataset;
  RELAY_METRICS_PEPPER?: string;
}

/** One datapoint, before it is laid out in columns. Raw counts are bucketed on write. */
export interface RelayPoint {
  event: RelayEvent;
  /** From {@link hashHubId}: never a raw hub id. */
  hubCohortHash: string;
  intensity?: IntensityBucket;
  country?: string;
  durationMs?: number;
  activeClients?: number;
  /** Data frames forwarded (counted, never read). */
  frames?: number;
  /** Ciphertext bytes forwarded. */
  bytes?: number;
}

/** Whether metrics are on: both the binding and the pepper are set. */
export function metricsEnabled(env: MetricsEnv): boolean {
  return (
    typeof env.RELAY_ANALYTICS?.writeDataPoint === "function" &&
    typeof env.RELAY_METRICS_PEPPER === "string" &&
    env.RELAY_METRICS_PEPPER !== ""
  );
}

function count(n: number | undefined): number {
  return typeof n === "number" && Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function floorBucket(n: number | undefined, buckets: readonly number[]): number {
  const v = count(n);
  let out = 0;
  for (const b of buckets) if (v >= b) out = b;
  return out;
}

/** Frames, floored to a power of ten (0, 1, 10, 100, 1000, 10000 and over). */
export function bucketFrames(n: number): number {
  return floorBucket(n, FRAME_BUCKETS);
}

/** Bytes, floored to 0, 1 KiB, 16 KiB, 64 KiB, 512 KiB, 4 MiB or 32 MiB and over. */
export function bucketBytes(n: number): number {
  return floorBucket(n, BYTE_BUCKETS);
}

/**
 * idle: no frames and no bytes. light: under 64 KiB and under 50 frames.
 * moderate: 64 KiB to under 4 MiB, or 50 frames or more. heavy: 4 MiB or more.
 */
export function intensityBucket(frames: number, bytes: number): IntensityBucket {
  const f = count(frames);
  const b = count(bytes);
  if (f === 0 && b === 0) return "idle";
  if (b >= HEAVY_BYTES) return "heavy";
  if (b >= LIGHT_BYTES || f >= LIGHT_FRAMES) return "moderate";
  return "light";
}

/** An ISO 3166-1 alpha-2 code as Cloudflare gives it (also `XX`, `T1`), else "". */
export function cleanCountry(value: unknown): string {
  return typeof value === "string" && /^[A-Z][A-Z0-9]$/.test(value) ? value : "";
}

/** The country Cloudflare's edge assigned a request (`request.cf.country`), else "". Never the address. */
export function edgeCountry(request: Request): string {
  const cf = (request as unknown as { cf?: { country?: unknown } }).cf;
  return cleanCountry(cf?.country);
}

/**
 * The request a Durable Object gets: any `X-Pill-Country` a client sent is
 * dropped, and the edge's own country is set in its place when metrics are
 * on. The original request is passed through untouched when there is
 * nothing to drop or set.
 */
export function withEdgeCountry(request: Request, enabled: boolean): Request {
  const country = enabled ? edgeCountry(request) : "";
  if (!country && !request.headers.has(COUNTRY_HEADER)) return request;
  const headers = new Headers(request.headers);
  headers.delete(COUNTRY_HEADER);
  if (country) headers.set(COUNTRY_HEADER, country);
  return new Request(request, { headers });
}

// ------------------------------------------------------------ cohort hash

const encoder = new TextEncoder();
/** One HMAC key, re-imported only when the pepper changes. */
let keyCache: { pepper: string; key: Promise<CryptoKey> } | null = null;

function hmacKey(pepper: string): Promise<CryptoKey> {
  if (keyCache && keyCache.pepper === pepper) return keyCache.key;
  const key = crypto.subtle.importKey("raw", encoder.encode(pepper), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const entry = { pepper, key };
  keyCache = entry;
  // A failed import is not cached.
  key.catch(() => {
    if (keyCache === entry) keyCache = null;
  });
  return key;
}

/** A hub's cohort hash: 16 lowercase hex characters (64 bits) of HMAC-SHA256(pepper, hub_id). */
export async function hashHubId(pepper: string, hubId: string): Promise<string> {
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(pepper), encoder.encode(hubId)));
  let hex = "";
  for (const byte of mac.subarray(0, 8)) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

// ------------------------------------------------------------ writing

/**
 * Writes one datapoint. A strict no-op unless metrics are on, and never
 * throws: a failing dataset cannot disturb the relay. Whether it wrote.
 */
export function emitRelayMetric(env: MetricsEnv, point: RelayPoint): boolean {
  if (!metricsEnabled(env)) return false;
  if (!/^[0-9a-f]{16}$/.test(point.hubCohortHash)) return false;
  try {
    env.RELAY_ANALYTICS!.writeDataPoint({
      indexes: [point.event],
      blobs: [point.event, point.hubCohortHash, point.intensity ?? "", cleanCountry(point.country)],
      doubles: [count(point.durationMs), count(point.activeClients), bucketFrames(point.frames ?? 0), bucketBytes(point.bytes ?? 0)],
    });
    return true;
  } catch {
    return false;
  }
}

/** Hashes `hubId` and writes the point; resolves once written (or not), never rejects. */
export async function emitHubMetric(env: MetricsEnv, hubId: string, point: Omit<RelayPoint, "hubCohortHash">): Promise<boolean> {
  if (!metricsEnabled(env)) return false;
  try {
    return emitRelayMetric(env, { ...point, hubCohortHash: await hashHubId(env.RELAY_METRICS_PEPPER!, hubId) });
  } catch {
    return false;
  }
}

/**
 * One Durable Object's writer: the hub's cohort hash is worked out once and
 * kept, so steady-state writes do no crypto. A write before the hash is
 * known waits for it (handed to `waitUntil`), so callers stay synchronous.
 */
export class HubMetrics {
  readonly #env: MetricsEnv;
  readonly #waitUntil: (promise: Promise<unknown>) => void;
  #cohort: { pepper: string; hubId: string; hash: string | null; pending: Promise<string | null> } | null = null;

  constructor(env: MetricsEnv, waitUntil: (promise: Promise<unknown>) => void = () => {}) {
    this.#env = env;
    this.#waitUntil = waitUntil;
  }

  /** The cohort hash of `hubId`, from the cache when it is known. */
  cohort(hubId: string): Promise<string | null> {
    const pepper = this.#env.RELAY_METRICS_PEPPER ?? "";
    const cached = this.#cohort;
    if (cached && cached.pepper === pepper && cached.hubId === hubId) return cached.pending;
    const entry: { pepper: string; hubId: string; hash: string | null; pending: Promise<string | null> } = {
      pepper,
      hubId,
      hash: null,
      pending: Promise.resolve(null),
    };
    entry.pending = hashHubId(pepper, hubId).then(
      (hash) => {
        entry.hash = hash;
        return hash;
      },
      () => {
        if (this.#cohort === entry) this.#cohort = null;
        return null;
      },
    );
    this.#cohort = entry;
    return entry.pending;
  }

  /** Writes a point for `hubId`. Synchronous; never throws. */
  emit(hubId: string, point: Omit<RelayPoint, "hubCohortHash">): void {
    if (!metricsEnabled(this.#env) || !hubId) return;
    const cached = this.#cohort;
    if (cached?.hash && cached.pepper === this.#env.RELAY_METRICS_PEPPER && cached.hubId === hubId) {
      emitRelayMetric(this.#env, { ...point, hubCohortHash: cached.hash });
      return;
    }
    const write = this.cohort(hubId).then((hash) => {
      if (hash) emitRelayMetric(this.#env, { ...point, hubCohortHash: hash });
    });
    try {
      this.#waitUntil(write);
    } catch {
      // No waitUntil here: the write still completes on its own.
    }
  }
}
