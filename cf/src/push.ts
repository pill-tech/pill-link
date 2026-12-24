// POST /v1/push/send: the stateless, zero-knowledge push relay.
//
// A hub that wants to wake one of its paired phones signs a request with its
// Ed25519 key and posts it here (outbound HTTPS from the hub; no webhook, no
// inbound port). The relay checks the signature, the origin and the clock,
// and hands an opaque end-to-end encrypted envelope to Apple (APNs) or
// Google (FCM). It never sees plaintext, and it keeps nothing: no device
// token, ciphertext or hub id is written to storage or to a log. The one
// trace is the optional zero-knowledge `push_wake` metrics point
// (src/metrics.ts): an event name, a peppered cohort hash, a country and the
// hub's release channel (from its User-Agent; Pill's own dev/QA/CI hubs write
// none).
//
// Wire contract and canonical signature input: docs/push-protocol.md, byte
// for byte as crates/protocol/src/push.rs.
//
// Pure WebCrypto, no npm runtime dependency: APNs provider tokens are ES256
// JWTs, FCM HTTP v1 access tokens come from an RS256 JWT bearer grant. Both
// are cached in the isolate. Every network call goes through an injectable
// `fetch` so cf/test covers the provider paths without credentials.

import { base64urlDecode, base64urlEncode, concat, decodeHubKey, hubIdFromKeyBytes, MAX_ORIGIN, sha256, verifyStrict } from "./auth.ts";
import { addressKey, json, type OriginEnv, relayOrigin } from "./http.ts";
import { channelOfClass, classifyHubUserAgent, edgeCountry, emitHubMetric, type MetricsEnv } from "./metrics.ts";

const encoder = new TextEncoder();

/** The route. */
export const PUSH_PATH = "/v1/push/send";
/** Domain separation for the hub's push signature. */
export const PUSH_CONTEXT = encoder.encode("pill.link push v1\0");
export const PUSH_VERSION = 1;
/** The largest request body. */
export const MAX_PUSH_BODY = 8192;
/** How far a hub's clock may be from the relay's for a push (tighter than the hub connection's). */
export const PUSH_MAX_SKEW_MS = 30_000;
export const PUSH_NONCE_LEN = 16;
/** Bounds of the opaque envelope, decoded. */
export const MIN_CIPHERTEXT = 45;
export const MAX_CIPHERTEXT = 3072;
/** Bounds of a provider device token, in characters. */
export const MIN_DEVICE_TOKEN = 32;
export const MAX_DEVICE_TOKEN = 512;
export const MAX_COLLAPSE_ID = 64;
export const MAX_TOPIC = 255;
/** FCM's ceiling for a message's time to live (28 days); APNs takes it too. */
export const MAX_TTL_SECS = 2_419_200;
/** APNs and FCM both refuse a payload over 4 KiB. */
export const MAX_PROVIDER_PAYLOAD = 4096;
/** The bundle id pushes go to when the relay sets no APNS_ALLOWED_TOPICS. */
export const DEFAULT_APNS_TOPIC = "dev.pill.app";
/** A provider token is reused for at most this long (Apple: refresh between 20 and 60 minutes). */
export const APNS_JWT_TTL_MS = 50 * 60 * 1000;
/** An FCM access token is dropped this long before it expires. */
export const FCM_TOKEN_MARGIN_MS = 120_000;
/** How long one provider call may take. */
export const UPSTREAM_TIMEOUT_MS = 10_000;

export const APNS_HOSTS = {
  production: "https://api.push.apple.com",
  sandbox: "https://api.sandbox.push.apple.com",
} as const;
export const FCM_TOKEN_URL = "https://oauth2.googleapis.com/token";
export const FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";

export type PushProvider = "apns" | "fcm";
export type PushEnvironment = "production" | "sandbox";
export type PushPriority = "high" | "normal" | "silent";

const PROVIDER_BYTE: Record<PushProvider, number> = { apns: 0x01, fcm: 0x02 };
const ENVIRONMENT_BYTE: Record<PushEnvironment, number> = { production: 0x01, sandbox: 0x02 };
const PRIORITY_BYTE: Record<PushPriority, number> = { high: 0x01, normal: 0x02, silent: 0x03 };

/** A rate limiting binding (the subset of Workers' `RateLimit` used here). */
export interface PushLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

/** What the push relay reads from the Worker's environment. All optional: without credentials a provider answers 503. */
export interface PushEnv extends MetricsEnv, OriginEnv {
  /** Per address, and per hub. Needed: with it unset, or failing, every push is a 503. */
  PUSH_LIMITER?: PushLimiter;
  /** Per address, over every hub that is not connected to this relay as it pushes. Needed too, for those. */
  PUSH_UNCONNECTED_LIMITER?: PushLimiter;
  /** The APNs auth key (.p8, PKCS#8 PEM), its key id and the team id. */
  APNS_KEY_P8?: string;
  APNS_KEY_ID?: string;
  APNS_TEAM_ID?: string;
  /** Comma-separated bundle ids a push may name as its topic; the first is the default. */
  APNS_ALLOWED_TOPICS?: string;
  /** A Google service account allowed to send FCM messages, and its project. */
  FCM_CLIENT_EMAIL?: string;
  FCM_PRIVATE_KEY?: string;
  FCM_PROJECT_ID?: string;
}

/** What the push relay needs from the execution context. */
export interface PushContext {
  waitUntil(promise: Promise<unknown>): void;
}

/** What a push needs beyond its request: the network, the clock and who is connected (tests bring their own). */
export interface PushDeps {
  fetch: (input: string, init: RequestInit) => Promise<Response>;
  now: () => number;
  /** Whether a hub holds an authenticated connection to this relay now; may throw. */
  hubConnected: (hubId: string) => Promise<boolean>;
}

/** The Worker's: the real network and clock, and `hubConnected` as src/index.ts asks the hub's object. */
export function pushDeps(hubConnected: PushDeps["hubConnected"]): PushDeps {
  return { fetch: (input, init) => fetch(input, init), now: () => Date.now(), hubConnected };
}

/** The request body, as crates/protocol/src/push.rs PushSendRequest. */
export interface PushSendRequest {
  v: number;
  origin: string;
  hub_key: string;
  ts: number;
  nonce: string;
  provider: PushProvider;
  environment: PushEnvironment;
  device_token: string;
  ciphertext: string;
  collapse_id?: string | null;
  priority: PushPriority;
  ttl_secs: number;
  topic?: string | null;
  sig: string;
}

const FIELDS = new Set([
  "v",
  "origin",
  "hub_key",
  "ts",
  "nonce",
  "provider",
  "environment",
  "device_token",
  "ciphertext",
  "collapse_id",
  "priority",
  "ttl_secs",
  "topic",
  "sig",
]);

const isString = (v: unknown): v is string => typeof v === "string";
const isOptionalString = (v: unknown) => v === undefined || v === null || typeof v === "string";

/** Whether a parsed JSON value has the shape of a push request (as serde would read it, unknown fields refused). */
export function isPushSendRequest(value: unknown): value is PushSendRequest {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  for (const key of Object.keys(v)) if (!FIELDS.has(key)) return false;
  return (
    Number.isInteger(v.v) &&
    (v.v as number) >= 0 &&
    (v.v as number) <= 255 &&
    isString(v.origin) &&
    isString(v.hub_key) &&
    Number.isSafeInteger(v.ts) &&
    (v.ts as number) >= 0 &&
    isString(v.nonce) &&
    (v.provider === "apns" || v.provider === "fcm") &&
    (v.environment === "production" || v.environment === "sandbox") &&
    isString(v.device_token) &&
    isString(v.ciphertext) &&
    isOptionalString(v.collapse_id) &&
    (v.priority === "high" || v.priority === "normal" || v.priority === "silent") &&
    Number.isInteger(v.ttl_secs) &&
    (v.ttl_secs as number) >= 0 &&
    (v.ttl_secs as number) <= 0xffff_ffff &&
    isOptionalString(v.topic) &&
    isString(v.sig)
  );
}

// ---------------------------------------------------------------- signature

/** Everything the hub's push signature covers. */
export interface PushSignFields {
  origin: string;
  ts: number;
  nonce: Uint8Array;
  hubKey: Uint8Array;
  provider: PushProvider;
  environment: PushEnvironment;
  priority: PushPriority;
  ttlSecs: number;
  deviceToken: string;
  ciphertext: Uint8Array;
  collapseId: string | null;
  topic: string | null;
}

/**
 * The bytes a hub signs for a push:
 * `"pill.link push v1\0" || u16be(len(origin)) || origin || u64be(ts) || nonce (16) || hub_key (32)
 *  || provider || environment || priority || u32be(ttl_secs) || sha256(device_token)
 *  || sha256(ciphertext) || sha256(collapse_id or "") || sha256(topic or "")`.
 * As the hub's auth message, only the origin's first MAX_ORIGIN bytes count.
 */
export async function pushMessage(f: PushSignFields): Promise<Uint8Array<ArrayBuffer>> {
  const origin = encoder.encode(f.origin).subarray(0, MAX_ORIGIN);
  const fixed = new Uint8Array(2 + origin.length + 8);
  const view = new DataView(fixed.buffer);
  view.setUint16(0, origin.length);
  fixed.set(origin, 2);
  view.setBigUint64(2 + origin.length, BigInt(f.ts));
  const tags = new Uint8Array(7);
  tags[0] = PROVIDER_BYTE[f.provider];
  tags[1] = ENVIRONMENT_BYTE[f.environment];
  tags[2] = PRIORITY_BYTE[f.priority];
  new DataView(tags.buffer).setUint32(3, f.ttlSecs);
  return concat(
    PUSH_CONTEXT,
    fixed,
    f.nonce,
    f.hubKey,
    tags,
    await sha256(encoder.encode(f.deviceToken)),
    await sha256(f.ciphertext),
    await sha256(encoder.encode(f.collapseId ?? "")),
    await sha256(encoder.encode(f.topic ?? "")),
  );
}

// ---------------------------------------------------------------- checks

/** Why a push was refused: an error code and its HTTP status (the same codes as the Rust relay's PushError). */
export type PushCheck =
  | { ok: true; hubId: string; ciphertext: Uint8Array; collapseId: string | null; topic: string | null }
  | { ok: false; status: number; error: string };

/** APNs tokens are hex; checked before one is put in a URL path. */
export const APNS_TOKEN = /^[0-9a-fA-F]{64,256}$/;
/** FCM registration tokens: URL-safe base64-ish text with colons. */
export const FCM_TOKEN = /^[A-Za-z0-9_:.-]+$/;
export const COLLAPSE_ID = /^[A-Za-z0-9_.:-]{1,64}$/;
/** An APNs topic: a bundle id, perhaps with a suffix such as `.voip`. */
export const TOPIC = /^[A-Za-z0-9.-]{1,255}$/;

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** The bundle ids this relay sends to; the first is the default topic. */
export function allowedTopics(env: Pick<PushEnv, "APNS_ALLOWED_TOPICS">): string[] {
  const list = (env.APNS_ALLOWED_TOPICS ?? "")
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t !== "");
  return list.length > 0 ? list : [DEFAULT_APNS_TOPIC];
}

/**
 * Checks a push request against the relay at `origin` at `nowMs`, in the
 * order the Rust relay's `PushSendRequest::verify` does: cheap structural
 * checks first, the signature last.
 */
export async function checkPush(request: PushSendRequest, origin: string, nowMs: number): Promise<PushCheck> {
  const fail = (status: number, error: string): PushCheck => ({ ok: false, status, error });
  if (request.v !== PUSH_VERSION) return fail(400, "unsupported_version");
  if (!constantTimeEqual(encoder.encode(request.origin), encoder.encode(origin))) return fail(401, "wrong_origin");
  if (Math.abs(nowMs - request.ts) > PUSH_MAX_SKEW_MS) return fail(401, "stale_timestamp");
  const hubKey = decodeHubKey(request.hub_key);
  if (!hubKey) return fail(401, "bad_key");
  const nonce = base64urlDecode(request.nonce);
  if (!nonce || nonce.length !== PUSH_NONCE_LEN) return fail(400, "malformed");
  const sig = request.sig.length === 86 ? base64urlDecode(request.sig) : null;
  if (!sig || sig.length !== 64) return fail(400, "malformed");
  if (request.ttl_secs > MAX_TTL_SECS) return fail(400, "bad_ttl");
  const token = request.device_token;
  if (
    token.length < MIN_DEVICE_TOKEN ||
    token.length > MAX_DEVICE_TOKEN ||
    !(request.provider === "apns" ? APNS_TOKEN : FCM_TOKEN).test(token)
  ) {
    return fail(400, "bad_token");
  }
  // Cheap length bound before decoding: 3072 bytes are 4096 characters.
  const ciphertext = request.ciphertext.length <= 4096 ? base64urlDecode(request.ciphertext) : null;
  if (!ciphertext || ciphertext.length < MIN_CIPHERTEXT || ciphertext.length > MAX_CIPHERTEXT) {
    return fail(400, "bad_ciphertext");
  }
  const collapseId = request.collapse_id ?? null;
  if (collapseId !== null && !COLLAPSE_ID.test(collapseId)) return fail(400, "bad_collapse_id");
  const topic = request.topic ?? null;
  if (topic !== null && (topic.length === 0 || topic.length > MAX_TOPIC || !TOPIC.test(topic))) {
    return fail(400, "bad_topic");
  }
  const message = await pushMessage({
    origin,
    ts: request.ts,
    nonce,
    hubKey,
    provider: request.provider,
    environment: request.environment,
    priority: request.priority,
    ttlSecs: request.ttl_secs,
    deviceToken: token,
    ciphertext,
    collapseId,
    topic,
  });
  if (!(await verifyStrict(hubKey, message, sig))) return fail(401, "bad_signature");
  return { ok: true, hubId: await hubIdFromKeyBytes(hubKey), ciphertext, collapseId, topic };
}

// ---------------------------------------------------------------- keys and JWTs

/** The DER bytes of a PEM key (also one pasted with literal `\n`s, as service account JSON holds it). */
export function pemToDer(pem: string): Uint8Array<ArrayBuffer> | null {
  const body = pem
    .replace(/\\n/g, "\n")
    .replace(/-----(BEGIN|END) [A-Z ]+-----/g, "")
    .replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) return null;
  try {
    return Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

function jsonPart(value: unknown): string {
  return base64urlEncode(encoder.encode(JSON.stringify(value)));
}

type SignAlgorithm = Parameters<typeof crypto.subtle.sign>[0];

async function signJwt(header: object, claims: object, key: CryptoKey, algorithm: SignAlgorithm): Promise<string> {
  const input = `${jsonPart(header)}.${jsonPart(claims)}`;
  // WebCrypto's ECDSA signature is r || s (IEEE P1363), as JWS ES256 wants.
  const sig = new Uint8Array(await crypto.subtle.sign(algorithm, key, encoder.encode(input)));
  return `${input}.${base64urlEncode(sig)}`;
}

/** An APNs provider token: ES256 over `{"alg":"ES256","kid":…}.{"iss":team,"iat":…}`. */
export async function apnsJwt(p8: string, keyId: string, teamId: string, nowMs: number): Promise<string> {
  const der = pemToDer(p8);
  if (!der) throw new Error("APNS_KEY_P8 is not a PEM key");
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  return signJwt(
    { alg: "ES256", kid: keyId },
    { iss: teamId, iat: Math.floor(nowMs / 1000) },
    key,
    { name: "ECDSA", hash: "SHA-256" },
  );
}

/** The JWT bearer assertion a service account trades for an FCM access token (RS256). */
export async function fcmAssertion(clientEmail: string, privateKey: string, nowMs: number): Promise<string> {
  const der = pemToDer(privateKey);
  if (!der) throw new Error("FCM_PRIVATE_KEY is not a PEM key");
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const iat = Math.floor(nowMs / 1000);
  return signJwt(
    { alg: "RS256", typ: "JWT" },
    { iss: clientEmail, scope: FCM_SCOPE, aud: FCM_TOKEN_URL, iat, exp: iat + 3600 },
    key,
    { name: "RSASSA-PKCS1-v1_5" },
  );
}

// In-isolate caches: one entry each, keyed by the credentials they were made
// from. Only settled tokens are kept, never a pending promise: a Worker
// request's fetch is cancelled when its client goes away, and a promise
// shared across requests would then never settle (or settle in a context
// that is gone), wedging every later push in the isolate. Two cold pushes
// at once may each make a token; the first one kept wins.
let apnsCache: { fingerprint: string; madeAt: number; token: string } | null = null;
let fcmCache: { fingerprint: string; expiresAt: number; token: string } | null = null;

/** Forgets cached provider tokens (tests). */
export function resetPushCaches(): void {
  apnsCache = null;
  fcmCache = null;
}

function apnsFingerprint(env: PushEnv): string {
  return `${env.APNS_KEY_ID}\0${env.APNS_TEAM_ID}\0${env.APNS_KEY_P8}`;
}

function freshApns(fingerprint: string, nowMs: number): string | null {
  const c = apnsCache;
  return c && c.fingerprint === fingerprint && nowMs >= c.madeAt && nowMs - c.madeAt < APNS_JWT_TTL_MS ? c.token : null;
}

async function cachedApnsJwt(env: PushEnv, nowMs: number): Promise<string> {
  const fingerprint = apnsFingerprint(env);
  const cached = freshApns(fingerprint, nowMs);
  if (cached) return cached;
  const token = await apnsJwt(env.APNS_KEY_P8!, env.APNS_KEY_ID!, env.APNS_TEAM_ID!, nowMs);
  // Another push may have kept one meanwhile: use it, so the isolate keeps
  // presenting one provider token (Apple refuses frequent token changes).
  const kept = freshApns(fingerprint, nowMs);
  if (kept) return kept;
  apnsCache = { fingerprint, madeAt: nowMs, token };
  return token;
}

/** Forgets the APNs token Apple refused, unless another push has already replaced it. */
function dropApnsToken(token: string): void {
  if (apnsCache?.token === token) apnsCache = null;
}

async function fetchFcmToken(env: PushEnv, deps: PushDeps, nowMs: number): Promise<{ token: string; expiresAt: number }> {
  const assertion = await fcmAssertion(env.FCM_CLIENT_EMAIL!, env.FCM_PRIVATE_KEY!, nowMs);
  const answer = await deps.fetch(FCM_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=${encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer")}&assertion=${assertion}`,
    redirect: "manual",
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
  });
  if (!answer.ok) {
    await answer.body?.cancel().catch(() => {});
    throw new Error(`token endpoint ${answer.status}`);
  }
  const body = (await answer.json()) as { access_token?: unknown; expires_in?: unknown };
  if (typeof body.access_token !== "string" || body.access_token === "" || /[\r\n]/.test(body.access_token)) {
    throw new Error("no access token");
  }
  const lifetime = typeof body.expires_in === "number" && Number.isFinite(body.expires_in) ? body.expires_in * 1000 : 3600_000;
  return { token: body.access_token, expiresAt: nowMs + lifetime - FCM_TOKEN_MARGIN_MS };
}

async function cachedFcmToken(env: PushEnv, deps: PushDeps, nowMs: number): Promise<string> {
  const fingerprint = `${env.FCM_CLIENT_EMAIL}\0${env.FCM_PRIVATE_KEY}`;
  const c = fcmCache;
  if (c && c.fingerprint === fingerprint && nowMs < c.expiresAt) return c.token;
  // This request's own grant: a failure or cancellation here touches no
  // other request, and nothing is cached until it has settled.
  const made = await fetchFcmToken(env, deps, nowMs);
  // A token already inside its margin is used once, never kept.
  if (made.expiresAt > nowMs) fcmCache = { fingerprint, expiresAt: made.expiresAt, token: made.token };
  return made.token;
}

/** Forgets the FCM access token Google refused, unless another push has already replaced it. */
function dropFcmToken(token: string): void {
  if (fcmCache?.token === token) fcmCache = null;
}

// ---------------------------------------------------------------- providers

/** What a provider call came to, as the relay answers it. */
export type PushResult =
  | { ok: true }
  | { ok: false; status: number; error: string; dropToken?: boolean; reason?: string; retryAfter?: string };

const INVALID_TOKEN: PushResult = { ok: false, status: 410, error: "invalid_token", dropToken: true };
const APNS_BAD_TOKEN = new Set(["BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic"]);

/** A provider's reason word, if it is one (never free text, which could echo a token). */
function reasonWord(value: unknown): string | undefined {
  return typeof value === "string" && /^[A-Za-z_]{1,64}$/.test(value) ? value : undefined;
}

function retryAfter(answer: Response): string | undefined {
  const value = answer.headers.get("Retry-After");
  return value !== null && /^[0-9]{1,6}$/.test(value) ? value : undefined;
}

async function readJson(answer: Response): Promise<unknown> {
  try {
    const text = await answer.text();
    return text.length <= 16384 ? JSON.parse(text) : null;
  } catch {
    return null;
  }
}

/** The APNs JSON body: a generic alert the Notification Service Extension replaces after decrypting, or a silent wake. */
export function apnsPayload(priority: PushPriority, ciphertext: string, hubId: string): string {
  const pill = { v: 1, ct: ciphertext, h: hubId };
  const aps =
    priority === "silent"
      ? { "content-available": 1 }
      : { "mutable-content": 1, alert: { title: "Pill", body: "New notification" }, sound: "default" };
  return JSON.stringify({ aps, pill });
}

/** The FCM HTTP v1 body: data-only, so the app's service always runs and decrypts on the device. */
export function fcmPayload(
  token: string,
  priority: PushPriority,
  ttlSecs: number,
  ciphertext: string,
  hubId: string,
  collapseId: string | null,
): string {
  const android: Record<string, string> = { priority: priority === "high" ? "HIGH" : "NORMAL", ttl: `${ttlSecs}s` };
  if (collapseId) android.collapse_key = collapseId;
  return JSON.stringify({
    message: { token, data: { v: "1", ct: ciphertext, h: hubId, c: collapseId ?? "", p: priority }, android },
  });
}

/** The size of the data FCM counts against its 4 KiB: every data key and value. */
function fcmDataSize(ciphertext: string, hubId: string, collapseId: string | null, priority: PushPriority): number {
  const data = { v: "1", ct: ciphertext, h: hubId, c: collapseId ?? "", p: priority };
  return Object.entries(data).reduce((n, [k, v]) => n + encoder.encode(k).length + encoder.encode(v).length, 0);
}

export interface Delivery {
  hubId: string;
  request: PushSendRequest;
  collapseId: string | null;
  topic: string;
  /** Whether the hub named the topic (false: the relay's default). */
  topicChosen: boolean;
}

export async function sendApns(env: PushEnv, deps: PushDeps, d: Delivery): Promise<PushResult> {
  if (!env.APNS_KEY_P8 || !env.APNS_KEY_ID || !env.APNS_TEAM_ID) {
    return { ok: false, status: 503, error: "push_not_configured" };
  }
  const { request } = d;
  const body = apnsPayload(request.priority, request.ciphertext, d.hubId);
  if (encoder.encode(body).length > MAX_PROVIDER_PAYLOAD) return { ok: false, status: 413, error: "payload_too_large" };
  const now = deps.now();
  let jwt: string;
  try {
    jwt = await cachedApnsJwt(env, now);
  } catch {
    return { ok: false, status: 503, error: "push_not_configured" };
  }
  const headers: Record<string, string> = {
    authorization: `bearer ${jwt}`,
    "apns-topic": d.topic,
    "apns-push-type": request.priority === "silent" ? "background" : "alert",
    "apns-priority": request.priority === "high" ? "10" : "5",
    // 0: deliver now or never (Apple keeps nothing).
    "apns-expiration": request.ttl_secs === 0 ? "0" : String(Math.floor(now / 1000) + request.ttl_secs),
    "content-type": "application/json",
  };
  if (d.collapseId) headers["apns-collapse-id"] = d.collapseId;
  // The token was checked as hex (APNS_TOKEN) before it reaches this path.
  const url = `${APNS_HOSTS[request.environment]}/3/device/${request.device_token}`;
  let answer: Response;
  try {
    answer = await deps.fetch(url, {
      method: "POST",
      headers,
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    return { ok: false, status: 502, error: "provider_unavailable" };
  }
  if (answer.status === 200) {
    await answer.body?.cancel().catch(() => {});
    return { ok: true };
  }
  const reason = reasonWord(((await readJson(answer)) as { reason?: unknown } | null)?.reason);
  if (answer.status === 410 || (answer.status === 400 && reason !== undefined && APNS_BAD_TOKEN.has(reason))) {
    // A topic the relay chose itself (its default) says nothing about the
    // token: a misordered APNS_ALLOWED_TOPICS must not make hubs forget
    // every iOS token.
    if (reason === "DeviceTokenNotForTopic" && !d.topicChosen) {
      return { ok: false, status: 502, error: "provider_rejected", reason };
    }
    return INVALID_TOKEN;
  }
  if (answer.status === 429) return { ok: false, status: 429, error: "provider_throttled", reason, retryAfter: retryAfter(answer) };
  if (answer.status === 403 && (reason === "ExpiredProviderToken" || reason === "InvalidProviderToken")) {
    dropApnsToken(jwt);
    return { ok: false, status: 502, error: "provider_auth", reason };
  }
  if (answer.status >= 500) return { ok: false, status: 502, error: "provider_unavailable", reason, retryAfter: retryAfter(answer) };
  return { ok: false, status: 502, error: "provider_rejected", reason };
}

interface FcmError {
  error?: { status?: unknown; message?: unknown; details?: { errorCode?: unknown }[] };
}

export async function sendFcm(env: PushEnv, deps: PushDeps, d: Delivery): Promise<PushResult> {
  if (!env.FCM_CLIENT_EMAIL || !env.FCM_PRIVATE_KEY || !env.FCM_PROJECT_ID || !/^[a-z0-9-]{1,64}$/.test(env.FCM_PROJECT_ID)) {
    return { ok: false, status: 503, error: "push_not_configured" };
  }
  const { request } = d;
  if (fcmDataSize(request.ciphertext, d.hubId, d.collapseId, request.priority) > MAX_PROVIDER_PAYLOAD) {
    return { ok: false, status: 413, error: "payload_too_large" };
  }
  let token: string;
  try {
    token = await cachedFcmToken(env, deps, deps.now());
  } catch {
    return { ok: false, status: 502, error: "provider_auth" };
  }
  let answer: Response;
  try {
    answer = await deps.fetch(`https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: fcmPayload(request.device_token, request.priority, request.ttl_secs, request.ciphertext, d.hubId, d.collapseId),
      redirect: "manual",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    return { ok: false, status: 502, error: "provider_unavailable" };
  }
  if (answer.status === 200) {
    await answer.body?.cancel().catch(() => {});
    return { ok: true };
  }
  const error = ((await readJson(answer)) as FcmError | null)?.error;
  const details = error?.details;
  const codes = (Array.isArray(details) ? details : [])
    .map((detail) => reasonWord(detail?.errorCode))
    .filter((code) => code !== undefined);
  const status = reasonWord(error?.status);
  const reason = codes[0] ?? status;
  const message = typeof error?.message === "string" ? error.message : "";
  // Only what Firebase says to delete a token for: UNREGISTERED, or an
  // INVALID_ARGUMENT about the registration token. A bare 404 is
  // project-level and SENDER_ID_MISMATCH is a credentials mix-up: dropping
  // on those would make hubs forget every Android token after one bad
  // secret rotation.
  if (
    codes.includes("UNREGISTERED") ||
    (answer.status === 400 && (codes.includes("INVALID_ARGUMENT") || status === "INVALID_ARGUMENT") && /registration token/i.test(message))
  ) {
    return INVALID_TOKEN;
  }
  if (answer.status === 429) return { ok: false, status: 429, error: "provider_throttled", reason, retryAfter: retryAfter(answer) };
  if (answer.status === 401) {
    dropFcmToken(token);
    return { ok: false, status: 502, error: "provider_auth", reason };
  }
  if (answer.status >= 500) return { ok: false, status: 502, error: "provider_unavailable", reason, retryAfter: retryAfter(answer) };
  return { ok: false, status: 502, error: "provider_rejected", reason };
}

// ---------------------------------------------------------------- the route

const NO_STORE = { "Cache-Control": "no-store" };

function respond(result: PushResult): Response {
  if (result.ok) return json({ ok: true }, 200, NO_STORE);
  const body: Record<string, unknown> = { ok: false, error: result.error };
  if (result.dropToken) body.drop_token = true;
  if (result.reason) body.reason = result.reason;
  const headers: Record<string, string> = { ...NO_STORE };
  if (result.retryAfter) headers["Retry-After"] = result.retryAfter;
  return json(body, result.status, headers);
}

const refuse = (status: number, error: string, headers: Record<string, string> = {}) =>
  json({ ok: false, error }, status, { ...NO_STORE, ...headers });

/** What a push refused because a limiter could not be asked says to wait, in seconds. */
export const LIMITER_RETRY_AFTER_S = 30;

/**
 * Null when `limiter` lets `key` through, else the refusal. Fails closed, unlike the Worker's other limits
 * (src/index.ts): a push spends this relay's Apple and Google credentials, and nothing behind it bounds how many.
 */
async function limited(limiter: PushLimiter | undefined, key: string): Promise<Response | null> {
  try {
    if (limiter) return (await limiter.limit({ key })).success ? null : refuse(429, "rate_limited");
  } catch {
    // As an unbound one.
  }
  return refuse(503, "limiter_unavailable", { "Retry-After": String(LIMITER_RETRY_AFTER_S) });
}

/** Whether the hub is connected; one whose object cannot say counts as not. */
async function connected(deps: PushDeps, hubId: string): Promise<boolean> {
  try {
    return await deps.hubConnected(hubId);
  } catch {
    return false;
  }
}

/** The body, or null past `max` bytes (by its Content-Length, or as read). */
async function readLimited(request: Request, max: number): Promise<Uint8Array | null> {
  const declared = request.headers.get("Content-Length");
  if (declared !== null && (!/^[0-9]{1,10}$/.test(declared) || Number(declared) > max)) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  return concat(...chunks);
}

/**
 * POST /v1/push/send. Per-address limit first (before reading a byte), then
 * the body, its checks and the signature, then a per-hub limit, then, for a
 * hub not connected to this relay, a small one its whole address shares, then
 * the provider. Nothing is stored and nothing is logged.
 */
export async function handlePush(request: Request, env: PushEnv, ctx: PushContext, deps: PushDeps): Promise<Response> {
  if (request.method !== "POST") return refuse(405, "method_not_allowed", { Allow: "POST" });
  const byAddress = await limited(env.PUSH_LIMITER, addressKey(request));
  if (byAddress) return byAddress;
  const type = (request.headers.get("Content-Type") ?? "").split(";")[0]!.trim().toLowerCase();
  if (type !== "application/json") return refuse(415, "unsupported_media_type");
  const bytes = await readLimited(request, MAX_PUSH_BODY);
  if (!bytes) return refuse(413, "too_large");
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes));
  } catch {
    return refuse(400, "malformed");
  }
  if (!isPushSendRequest(parsed)) return refuse(400, "malformed");
  const check = await checkPush(parsed, relayOrigin(env, request), deps.now());
  if (!check.ok) return refuse(check.status, check.error);
  const topics = allowedTopics(env);
  if (check.topic !== null && !topics.includes(check.topic)) return refuse(403, "topic_not_allowed");
  // Keyed by hub as well as by address: one hub cannot spray from many addresses.
  const byHub = await limited(env.PUSH_LIMITER, `hub:${check.hubId}`);
  if (byHub) return byHub;
  // A hub's key costs nothing to make, so a limit per hub alone is evaded by signing each push with a new one. Only a
  // hub that is connected here (it proved its key, within the connection limits) has an allowance of its own; all
  // others at one address share a small one. Not refused outright: a hub between connections (its network changed, this
  // relay was just deployed) still has notifications to send.
  if (!(await connected(deps, check.hubId))) {
    const unconnected = await limited(env.PUSH_UNCONNECTED_LIMITER, addressKey(request));
    if (unconnected) return unconnected;
  }
  const delivery: Delivery = {
    hubId: check.hubId,
    request: parsed,
    collapseId: check.collapseId,
    topic: check.topic ?? topics[0]!,
    topicChosen: check.topic !== null,
  };
  const result = parsed.provider === "apns" ? await sendApns(env, deps, delivery) : await sendFcm(env, deps, delivery);
  if (result.ok) {
    // Dev, QA, CI and sandbox hubs are never counted.
    const cls = classifyHubUserAgent(request.headers.get("User-Agent"));
    if (cls !== "excluded") {
      ctx.waitUntil(emitHubMetric(env, check.hubId, { event: "push_wake", country: edgeCountry(request), channel: channelOfClass(cls) }));
    }
  }
  return respond(result);
}
