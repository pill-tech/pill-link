// POST /v1/push/send (src/push.ts): the signature byte for byte against
// crates/protocol/src/push_vectors.json (checked by the Rust side too), every
// refusal, and the APNs (ES256 JWT) and FCM (RS256 OAuth2) paths against a
// fake network, with no credentials and nothing stored or logged.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { afterEach, beforeEach, test } from "node:test";

import { base64urlDecode, base64urlEncode, concat, hubIdFromKeyBytes } from "../src/auth.ts";
import {
  APNS_JWT_TTL_MS,
  FCM_TOKEN_MARGIN_MS,
  FCM_TOKEN_URL,
  MAX_PUSH_BODY,
  PUSH_MAX_SKEW_MS,
  type PushDeps,
  type PushEnv,
  type PushEnvironment,
  type PushPriority,
  type PushProvider,
  type PushSendRequest,
  allowedTopics,
  checkPush,
  handlePush,
  isPushSendRequest,
  pemToDer,
  pushMessage,
  resetPushCaches,
} from "../src/push.ts";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

type Worker = { fetch(request: Request, env: Record<string, unknown>, ctx: unknown): Promise<Response> };
const worker = ((await import(new URL("../src/index.ts", import.meta.url).href)) as { default: Worker }).default;

const ORIGIN = "https://pill.link";
const NOW = 1_797_282_000_000;
const ED25519_PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const APNS_TOKEN = "a1".repeat(32);
const FCM_TOKEN = "fMEP0vJqS0:APA91bH-token_value.with:colons";
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const b = (text: string) => {
  const bytes = base64urlDecode(text);
  assert.ok(bytes, text);
  return bytes;
};

// ---------------------------------------------------------------- helpers

async function hub(seedByte: number) {
  const seed = new Uint8Array(32).fill(seedByte);
  const key = await crypto.subtle.importKey("pkcs8", concat(ED25519_PKCS8_PREFIX, seed), { name: "Ed25519" }, true, ["sign"]);
  const publicKey = b((await crypto.subtle.exportKey("jwk", key)).x!);
  return {
    publicKey,
    hubId: await hubIdFromKeyBytes(publicKey),
    sign: async (message: Uint8Array) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, new Uint8Array(message))),
  };
}

interface Fields {
  origin: string;
  ts: number;
  nonce: Uint8Array;
  provider: PushProvider;
  environment: PushEnvironment;
  priority: PushPriority;
  ttl_secs: number;
  device_token: string;
  ciphertext: Uint8Array;
  collapse_id: string | null;
  topic: string | null;
}

const defaults = (over: Partial<Fields> = {}): Fields => ({
  origin: ORIGIN,
  ts: NOW,
  nonce: new Uint8Array(16).fill(3),
  provider: "apns",
  environment: "production",
  priority: "high",
  ttl_secs: 3600,
  device_token: APNS_TOKEN,
  ciphertext: new Uint8Array(80).map((_, i) => i),
  collapse_id: null,
  topic: null,
  ...over,
});

/** A signed request, as crates/client's HubIdentity::sign_push makes one. */
async function signed(over: Partial<Fields> = {}, seed = 1): Promise<PushSendRequest> {
  const f = defaults(over);
  const h = await hub(seed);
  const message = await pushMessage({
    origin: f.origin,
    ts: f.ts,
    nonce: f.nonce,
    hubKey: h.publicKey,
    provider: f.provider,
    environment: f.environment,
    priority: f.priority,
    ttlSecs: f.ttl_secs,
    deviceToken: f.device_token,
    ciphertext: f.ciphertext,
    collapseId: f.collapse_id,
    topic: f.topic,
  });
  const request: PushSendRequest = {
    v: 1,
    origin: f.origin,
    hub_key: base64urlEncode(h.publicKey),
    ts: f.ts,
    nonce: base64urlEncode(f.nonce),
    provider: f.provider,
    environment: f.environment,
    device_token: f.device_token,
    ciphertext: base64urlEncode(f.ciphertext),
    priority: f.priority,
    ttl_secs: f.ttl_secs,
    sig: base64urlEncode(await h.sign(message)),
  };
  if (f.collapse_id !== null) request.collapse_id = f.collapse_id;
  if (f.topic !== null) request.topic = f.topic;
  return request;
}

function post(body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}/v1/push/send`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.9", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

function pem(der: ArrayBuffer, label: string): string {
  const text = Buffer.from(der).toString("base64").replace(/(.{64})/g, "$1\n");
  return `-----BEGIN ${label}-----\n${text}\n-----END ${label}-----\n`;
}

const apnsKeys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const APNS_P8 = pem(await crypto.subtle.exportKey("pkcs8", apnsKeys.privateKey), "PRIVATE KEY");
const fcmKeys = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
);
// As a service account's JSON holds it: newlines escaped.
const FCM_KEY = pem(await crypto.subtle.exportKey("pkcs8", fcmKeys.privateKey), "PRIVATE KEY").replace(/\n/g, "\\n");

const configured = (over: Partial<PushEnv> = {}): PushEnv => ({
  PILL_LINK_PUBLIC_URL: ORIGIN,
  PUSH_LIMITER: { limit: async () => ({ success: true }) },
  APNS_KEY_P8: APNS_P8,
  APNS_KEY_ID: "KEY1234567",
  APNS_TEAM_ID: "TEAM123456",
  FCM_CLIENT_EMAIL: "push@pill-test.iam.gserviceaccount.com",
  FCM_PRIVATE_KEY: FCM_KEY,
  FCM_PROJECT_ID: "pill-test",
  ...over,
});

interface Call {
  url: string;
  init: RequestInit;
  headers: Record<string, string>;
  body: string;
}

/** A fake network: answers each call with `reply`, recording it. */
function network(reply: (call: Call) => Response | Promise<Response>, clock = { now: NOW }) {
  const calls: Call[] = [];
  const deps: PushDeps = {
    now: () => clock.now,
    hubConnected: async () => true,
    fetch: async (url, init) => {
      const headers = Object.fromEntries(new Headers(init.headers).entries());
      const call = { url, init, headers, body: String(init.body ?? "") };
      calls.push(call);
      return reply(call);
    },
  };
  return { calls, deps, clock };
}

const ok = () => new Response(null, { status: 200 });
const jsonAnswer = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });

/** FCM: a token grant for the token endpoint, `send` for the message. */
function fcmNetwork(send: (call: Call) => Response, clock = { now: NOW }, expiresIn = 3599) {
  let grants = 0;
  const net = network((call) => {
    if (call.url === FCM_TOKEN_URL) {
      grants++;
      return jsonAnswer(200, { access_token: `ya29.token-${grants}`, expires_in: expiresIn, token_type: "Bearer" });
    }
    return send(call);
  }, clock);
  return { ...net, grants: () => grants };
}

const ctx = () => {
  const pending: Promise<unknown>[] = [];
  return { pending, waitUntil: (p: Promise<unknown>) => void pending.push(p) };
};

async function verifyJwt(jwt: string, key: CryptoKey, algorithm: Parameters<typeof crypto.subtle.verify>[0]) {
  const [header, claims, sig] = jwt.split(".");
  assert.ok(header && claims && sig, jwt);
  const valid = await crypto.subtle.verify(algorithm, key, new Uint8Array(b(sig)), new TextEncoder().encode(`${header}.${claims}`));
  assert.ok(valid, "JWT signature verifies");
  return {
    header: JSON.parse(new TextDecoder().decode(b(header))) as Record<string, unknown>,
    claims: JSON.parse(new TextDecoder().decode(b(claims))) as Record<string, unknown>,
  };
}

/** Waits (polling) until `check` holds: never a fixed sleep. */
async function until(check: () => boolean, what = "condition"): Promise<void> {
  const deadline = Date.now() + 5000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

// Nothing in this module may log: a log line would hold a token or a hub id.
const consoleMethods = ["log", "info", "warn", "error", "debug", "trace"] as const;
const saved = new Map<string, unknown>();
let logged: unknown[][] = [];
beforeEach(() => {
  resetPushCaches();
  logged = [];
  for (const m of consoleMethods) {
    saved.set(m, console[m]);
    console[m] = (...args: unknown[]) => void logged.push(args);
  }
});
afterEach(() => {
  for (const m of consoleMethods) console[m] = saved.get(m) as never;
  assert.deepEqual(logged, [], "the push relay never logs");
});

// ---------------------------------------------------------------- vectors

const vectors = JSON.parse(readFileSync(new URL("../../crates/protocol/src/push_vectors.json", import.meta.url), "utf8")) as {
  vectors: { name: string; seed_hex: string; hub_id: string; message_hex: string; request: PushSendRequest }[];
};

test("the shared vectors: message bytes, hub id and signature as the Rust side makes them", async () => {
  assert.ok(vectors.vectors.length >= 3);
  for (const v of vectors.vectors) {
    const r = v.request;
    const hubKey = b(r.hub_key);
    const message = await pushMessage({
      origin: r.origin,
      ts: r.ts,
      nonce: b(r.nonce),
      hubKey,
      provider: r.provider,
      environment: r.environment,
      priority: r.priority,
      ttlSecs: r.ttl_secs,
      deviceToken: r.device_token,
      ciphertext: b(r.ciphertext),
      collapseId: r.collapse_id ?? null,
      topic: r.topic ?? null,
    });
    assert.equal(hex(message), v.message_hex, v.name);
    assert.equal(await hubIdFromKeyBytes(hubKey), v.hub_id, v.name);
    // Ed25519 is deterministic: the seed signs to exactly the vector's sig.
    const seed = Uint8Array.from(Buffer.from(v.seed_hex, "hex"));
    const key = await crypto.subtle.importKey("pkcs8", concat(ED25519_PKCS8_PREFIX, seed), { name: "Ed25519" }, false, ["sign"]);
    assert.equal(base64urlEncode(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, message))), r.sig, v.name);
    assert.ok(isPushSendRequest(r), v.name);
    const check = await checkPush(r, r.origin, r.ts);
    assert.equal(check.ok, true, `${v.name}: ${JSON.stringify(check)}`);
    if (check.ok) assert.equal(check.hubId, v.hub_id);
  }
});

test("the message layout: context, length-prefixed origin, big-endian fields, one-byte tags, four digests", async () => {
  const h = await hub(1);
  const message = await pushMessage({
    origin: "ab",
    ts: 0x0102030405,
    nonce: new Uint8Array(16).fill(9),
    hubKey: h.publicKey,
    provider: "fcm",
    environment: "sandbox",
    priority: "silent",
    ttlSecs: 0x01020304,
    deviceToken: "t",
    ciphertext: new Uint8Array([1]),
    collapseId: null,
    topic: null,
  });
  const context = new TextEncoder().encode("pill.link push v1\0");
  assert.deepEqual(message.subarray(0, context.length), context);
  let at = context.length;
  assert.deepEqual([...message.subarray(at, at + 4)], [0, 2, 0x61, 0x62]);
  at += 4;
  assert.deepEqual([...message.subarray(at, at + 8)], [0, 0, 0, 1, 2, 3, 4, 5]);
  at += 8 + 16 + 32;
  assert.deepEqual([...message.subarray(at, at + 7)], [0x02, 0x02, 0x03, 1, 2, 3, 4]);
  at += 7;
  assert.equal(message.length, at + 4 * 32);
  // An absent collapse id and topic hash as the empty string.
  const empty = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(0)));
  assert.deepEqual(message.subarray(at + 64, at + 96), empty);
  assert.deepEqual(message.subarray(at + 96), empty);
});

// ---------------------------------------------------------------- refusals

test("checkPush refuses each field it checks, with the Rust relay's error codes", async () => {
  const good = await signed();
  assert.equal((await checkPush(good, ORIGIN, NOW)).ok, true);
  const cases: [string, Partial<PushSendRequest>, number, string][] = [
    ["version", { v: 2 }, 400, "unsupported_version"],
    ["origin", { origin: "https://evil.example" }, 401, "wrong_origin"],
    ["key", { hub_key: "A".repeat(43) }, 401, "bad_key"],
    ["key length", { hub_key: "abc" }, 401, "bad_key"],
    ["nonce", { nonce: "AAAA" }, 400, "malformed"],
    ["sig length", { sig: "AAAA" }, 400, "malformed"],
    ["ttl", { ttl_secs: 2_419_201 }, 400, "bad_ttl"],
    ["short token", { device_token: "ab".repeat(15) }, 400, "bad_token"],
    ["long token", { device_token: "ab".repeat(257) }, 400, "bad_token"],
    ["path in apns token", { device_token: `${"a".repeat(64)}/../x` }, 400, "bad_token"],
    ["query in apns token", { device_token: `${"a".repeat(64)}?x=1` }, 400, "bad_token"],
    ["non-hex apns token", { device_token: "g".repeat(64) }, 400, "bad_token"],
    ["short ciphertext", { ciphertext: base64urlEncode(new Uint8Array(44)) }, 400, "bad_ciphertext"],
    ["long ciphertext", { ciphertext: base64urlEncode(new Uint8Array(3073)) }, 400, "bad_ciphertext"],
    ["padded ciphertext", { ciphertext: `${base64urlEncode(new Uint8Array(46))}==` }, 400, "bad_ciphertext"],
    ["standard base64 ciphertext", { ciphertext: `${"+".repeat(64)}` }, 400, "bad_ciphertext"],
    ["collapse id", { collapse_id: "has space" }, 400, "bad_collapse_id"],
    ["empty collapse id", { collapse_id: "" }, 400, "bad_collapse_id"],
    ["long collapse id", { collapse_id: "c".repeat(65) }, 400, "bad_collapse_id"],
    ["topic", { topic: "dev/pill" }, 400, "bad_topic"],
    ["empty topic", { topic: "" }, 400, "bad_topic"],
  ];
  for (const [name, change, status, error] of cases) {
    const got = await checkPush({ ...good, ...change }, ORIGIN, NOW);
    assert.deepEqual(got, { ok: false, status, error }, name);
  }
  const fcm = await signed({ provider: "fcm", device_token: FCM_TOKEN });
  assert.equal((await checkPush(fcm, ORIGIN, NOW)).ok, true);
  for (const token of [`${FCM_TOKEN}/x`, `${FCM_TOKEN} x`, `${FCM_TOKEN}"x`]) {
    assert.deepEqual(await checkPush({ ...fcm, device_token: token }, ORIGIN, NOW), { ok: false, status: 400, error: "bad_token" }, token);
  }
});

test("the clock: 30 s either way, and no further", async () => {
  const req = await signed();
  assert.equal((await checkPush(req, ORIGIN, NOW + PUSH_MAX_SKEW_MS)).ok, true);
  assert.equal((await checkPush(req, ORIGIN, NOW - PUSH_MAX_SKEW_MS)).ok, true);
  for (const now of [NOW + PUSH_MAX_SKEW_MS + 1, NOW - PUSH_MAX_SKEW_MS - 1]) {
    assert.deepEqual(await checkPush(req, ORIGIN, now), { ok: false, status: 401, error: "stale_timestamp" });
  }
});

test("every signed field is covered: changing any one breaks the signature", async () => {
  const good = await signed({ collapse_id: "c1", topic: "dev.pill.app" });
  const changes: Partial<PushSendRequest>[] = [
    { ts: NOW + 1 },
    { nonce: base64urlEncode(new Uint8Array(16).fill(4)) },
    { provider: "fcm" },
    { environment: "sandbox" },
    { priority: "normal" },
    { priority: "silent" },
    { ttl_secs: 3601 },
    { device_token: "b1".repeat(32) },
    { ciphertext: base64urlEncode(new Uint8Array(80).map((_, i) => i + 1)) },
    { collapse_id: "c2" },
    { collapse_id: null },
    { topic: "dev.pill.app.voip" },
    { topic: null },
    { hub_key: base64urlEncode((await hub(2)).publicKey) },
  ];
  for (const change of changes) {
    const got = await checkPush({ ...good, ...change }, ORIGIN, NOW);
    assert.deepEqual(got, { ok: false, status: 401, error: "bad_signature" }, JSON.stringify(change));
  }
  // A non-canonical S (S + L) is refused like dalek's verify_strict.
  const sig = b(good.sig);
  const s = sig.slice(32);
  let carry = 0;
  const L = [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
  for (let i = 0; i < 32; i++) {
    const sum = s[i]! + L[i]! + carry;
    s[i] = sum & 0xff;
    carry = sum >> 8;
  }
  const malleated = base64urlEncode(concat(sig.subarray(0, 32), s));
  assert.deepEqual(await checkPush({ ...good, sig: malleated }, ORIGIN, NOW), { ok: false, status: 401, error: "bad_signature" });
});

test("the request's shape: unknown fields, wrong types and missing fields are malformed", async () => {
  const good = await signed();
  assert.ok(isPushSendRequest(good));
  assert.ok(isPushSendRequest({ ...good, collapse_id: null, topic: null }));
  const bad: unknown[] = [
    null,
    [],
    "x",
    { ...good, extra: 1 },
    { ...good, ts: "1" },
    { ...good, ts: -1 },
    { ...good, ts: 1.5 },
    { ...good, provider: "webpush" },
    { ...good, environment: "development" },
    { ...good, priority: "urgent" },
    { ...good, ttl_secs: -1 },
    { ...good, ttl_secs: 2 ** 32 },
    { ...good, collapse_id: 5 },
    { ...good, topic: [] },
    { ...good, v: 256 },
  ];
  for (const field of ["v", "origin", "hub_key", "ts", "nonce", "provider", "environment", "device_token", "ciphertext", "priority", "ttl_secs", "sig"]) {
    const copy: Record<string, unknown> = { ...good };
    delete copy[field];
    bad.push(copy);
  }
  for (const value of bad) assert.equal(isPushSendRequest(value), false, JSON.stringify(value)?.slice(0, 80));
});

test("the route: POST only, JSON only, 8 KiB at most, malformed bodies refused, before any provider is called", async () => {
  const net = network(() => {
    throw new Error("no provider call expected");
  });
  const env = configured();
  const run = (request: Request) => handlePush(request, env, ctx(), net.deps);
  const get = await run(new Request(`${ORIGIN}/v1/push/send`));
  assert.equal(get.status, 405);
  assert.equal(get.headers.get("allow"), "POST");
  const good = await signed();
  assert.equal((await run(post(good, { "Content-Type": "text/plain" }))).status, 415);
  assert.equal((await run(post(good, { "Content-Type": "application/x-www-form-urlencoded" }))).status, 415);
  const big = JSON.stringify({ ...good, pad: "x".repeat(MAX_PUSH_BODY) });
  const tooBig = await run(post(big));
  assert.equal(tooBig.status, 413);
  assert.deepEqual(await tooBig.json(), { ok: false, error: "too_large" });
  // No Content-Length: counted as it is read.
  const streamed = new Request(`${ORIGIN}/v1/push/send`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: new ReadableStream({
      start(controller) {
        for (let i = 0; i < 10; i++) controller.enqueue(new TextEncoder().encode("x".repeat(1024)));
        controller.close();
      },
    }),
    duplex: "half",
  } as RequestInit);
  assert.equal((await run(streamed)).status, 413);
  for (const body of ["{", "[]", '"x"', JSON.stringify({ ...good, extra: true })]) {
    const answer = await run(post(body));
    assert.equal(answer.status, 400, body.slice(0, 40));
    assert.deepEqual(await answer.json(), { ok: false, error: "malformed" });
  }
  const invalidUtf8 = new Request(`${ORIGIN}/v1/push/send`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: new Uint8Array([0x7b, 0xff, 0x7d]),
  });
  assert.equal((await run(invalidUtf8)).status, 400);
  const wrongOrigin = await run(post(await signed({ origin: "https://other.example" })));
  assert.equal(wrongOrigin.status, 401);
  assert.equal(wrongOrigin.headers.get("cache-control"), "no-store");
  const stale = await run(post(await signed({ ts: NOW - 31_000 })));
  assert.deepEqual(await stale.json(), { ok: false, error: "stale_timestamp" });
  assert.equal(net.calls.length, 0);
});

test("topics: only the relay's allowlist, the first being the default", async () => {
  assert.deepEqual(allowedTopics({}), ["dev.pill.app"]);
  assert.deepEqual(allowedTopics({ APNS_ALLOWED_TOPICS: " a.b , c.d,," }), ["a.b", "c.d"]);
  const net = network(() => ok());
  const env = configured({ APNS_ALLOWED_TOPICS: "dev.pill.app,dev.pill.app.voip" });
  const refused = await handlePush(post(await signed({ topic: "com.other.app" })), env, ctx(), net.deps);
  assert.equal(refused.status, 403);
  assert.deepEqual(await refused.json(), { ok: false, error: "topic_not_allowed" });
  assert.equal(net.calls.length, 0);
  assert.equal((await handlePush(post(await signed({ topic: "dev.pill.app.voip" })), env, ctx(), net.deps)).status, 200);
  assert.equal(net.calls[0]!.headers["apns-topic"], "dev.pill.app.voip");
  assert.equal((await handlePush(post(await signed()), env, ctx(), net.deps)).status, 200);
  assert.equal(net.calls[1]!.headers["apns-topic"], "dev.pill.app");
});

test("unconfigured providers answer 503 push_not_configured, after the signature is checked", async () => {
  const net = network(() => ok());
  const env: PushEnv = { PILL_LINK_PUBLIC_URL: ORIGIN, PUSH_LIMITER: configured().PUSH_LIMITER };
  for (const req of [await signed(), await signed({ provider: "fcm", device_token: FCM_TOKEN })]) {
    const answer = await handlePush(post(req), env, ctx(), net.deps);
    assert.equal(answer.status, 503);
    assert.deepEqual(await answer.json(), { ok: false, error: "push_not_configured" });
  }
  const forged = { ...(await signed()), ts: NOW + 1 };
  assert.equal((await handlePush(post(forged), env, ctx(), net.deps)).status, 401);
  assert.equal(net.calls.length, 0);
  // A key that is not PEM is not configured either.
  const broken = await handlePush(post(await signed()), configured({ APNS_KEY_P8: "nope!" }), ctx(), net.deps);
  assert.equal(broken.status, 503);
  const badProject = await handlePush(
    post(await signed({ provider: "fcm", device_token: FCM_TOKEN })),
    configured({ FCM_PROJECT_ID: "../x" }),
    ctx(),
    net.deps,
  );
  assert.equal(badProject.status, 503);
});

// ---------------------------------------------------------------- rate limits

test("PUSH_LIMITER: per address before the body is read, then per hub; fails closed", async () => {
  const keys: string[] = [];
  const limiter = (deny: (key: string) => boolean) => ({
    async limit({ key }: { key: string }) {
      keys.push(key);
      return { success: !deny(key) };
    },
  });
  const net = network(() => ok());
  const req = await signed();
  const h = await hub(1);

  const byAddress = await handlePush(post("not even json"), configured({ PUSH_LIMITER: limiter(() => true) }), ctx(), net.deps);
  assert.equal(byAddress.status, 429);
  assert.deepEqual(await byAddress.json(), { ok: false, error: "rate_limited" });
  assert.deepEqual(keys, ["203.0.113.9"]);

  keys.length = 0;
  const byHub = await handlePush(post(req), configured({ PUSH_LIMITER: limiter((k) => k.startsWith("hub:")) }), ctx(), net.deps);
  assert.equal(byHub.status, 429);
  assert.deepEqual(keys, ["203.0.113.9", `hub:${h.hubId}`]);
  assert.equal(net.calls.length, 0);

  // A forged push never spends the hub's allowance.
  keys.length = 0;
  await handlePush(post({ ...req, ttl_secs: 1 }), configured({ PUSH_LIMITER: limiter(() => false) }), ctx(), net.deps);
  assert.deepEqual(keys, ["203.0.113.9"]);

  // Failing, or not bound at all: refused, for the address and for the hub alike, and no provider is called.
  const broken = {
    limit: async ({ key }: { key: string }) => {
      if (key.startsWith("hub:")) throw new Error("rate limiting unavailable");
      return { success: true };
    },
  };
  const down = { limit: async () => Promise.reject(new Error("rate limiting unavailable")) };
  for (const PUSH_LIMITER of [broken, down, undefined]) {
    const answer = await handlePush(post(req), configured({ PUSH_LIMITER }), ctx(), net.deps);
    assert.equal(answer.status, 503);
    assert.equal(answer.headers.get("retry-after"), "30");
    assert.deepEqual(await answer.json(), { ok: false, error: "limiter_unavailable" });
  }
  assert.equal(net.calls.length, 0);
  assert.equal((await handlePush(post(req), configured(), ctx(), net.deps)).status, 200);
});

test("PUSH_UNCONNECTED_LIMITER: a new key for every push gets no new allowance; a connected hub is not held to it", async () => {
  const left = new Map<string, number>();
  const keys: string[] = [];
  const PUSH_UNCONNECTED_LIMITER = {
    async limit({ key }: { key: string }) {
      keys.push(key);
      const n = left.get(key) ?? 2;
      left.set(key, n - 1);
      return { success: n > 0 };
    },
  };
  const env = configured({ PUSH_UNCONNECTED_LIMITER });
  const net = network(() => ok());
  const connected = new Set([(await hub(9)).hubId]);
  const deps: PushDeps = { ...net.deps, hubConnected: async (hubId) => connected.has(hubId) };
  const push = async (seed: number, headers = {}) => (await handlePush(post(await signed({}, seed), headers), env, ctx(), deps)).status;
  assert.deepEqual([await push(1), await push(2), await push(3), await push(4)], [200, 200, 429, 429]);
  assert.deepEqual(new Set(keys), new Set(["203.0.113.9"]), "one allowance for the address, whatever the hub");
  assert.deepEqual([await push(9), await push(9), await push(9)], [200, 200, 200]);
  assert.equal(keys.length, 4, "never asked about a connected hub");
  assert.equal(await push(5, { "CF-Connecting-IP": "198.51.100.7" }), 200);
  assert.equal(net.calls.length, 6);

  // An object that cannot say: held to the smaller allowance, never let past it.
  const unsure: PushDeps = { ...net.deps, hubConnected: async () => Promise.reject(new Error("overloaded")) };
  assert.equal((await handlePush(post(await signed({}, 9)), env, ctx(), unsure)).status, 429);
  // Unbound or failing, it lets nobody through but connected hubs.
  for (const limiter of [undefined, { limit: async () => Promise.reject(new Error("unavailable")) }]) {
    const bare = configured({ PUSH_UNCONNECTED_LIMITER: limiter });
    const refused = await handlePush(post(await signed({}, 6)), bare, ctx(), deps);
    assert.equal(refused.status, 503);
    assert.deepEqual(await refused.json(), { ok: false, error: "limiter_unavailable" });
    assert.equal((await handlePush(post(await signed({}, 9)), bare, ctx(), deps)).status, 200);
  }
});

// ---------------------------------------------------------------- APNs

test("APNs: an ES256 provider token, the device path, headers and an alert body that carries only ciphertext", async () => {
  const net = network(() => ok());
  const req = await signed({ collapse_id: "thread-7", priority: "high", ttl_secs: 600 });
  const answer = await handlePush(post(req), configured(), ctx(), net.deps);
  assert.equal(answer.status, 200);
  assert.deepEqual(await answer.json(), { ok: true });
  assert.equal(answer.headers.get("cache-control"), "no-store");
  assert.equal(net.calls.length, 1);
  const call = net.calls[0]!;
  assert.equal(call.url, `https://api.push.apple.com/3/device/${APNS_TOKEN}`);
  assert.equal(call.init.method, "POST");
  assert.equal(call.init.redirect, "manual");
  assert.ok(call.init.signal, "a timeout");
  assert.equal(call.headers["apns-topic"], "dev.pill.app");
  assert.equal(call.headers["apns-push-type"], "alert");
  assert.equal(call.headers["apns-priority"], "10");
  assert.equal(call.headers["apns-expiration"], String(NOW / 1000 + 600));
  assert.equal(call.headers["apns-collapse-id"], "thread-7");
  const auth = call.headers.authorization!;
  assert.match(auth, /^bearer [\w-]+\.[\w-]+\.[\w-]+$/);
  const jwt = await verifyJwt(auth.slice(7), apnsKeys.publicKey, { name: "ECDSA", hash: "SHA-256" });
  assert.deepEqual(jwt.header, { alg: "ES256", kid: "KEY1234567" });
  assert.deepEqual(jwt.claims, { iss: "TEAM123456", iat: NOW / 1000 });
  const h = await hub(1);
  assert.deepEqual(JSON.parse(call.body), {
    aps: { "mutable-content": 1, alert: { title: "Pill", body: "New notification" }, sound: "default" },
    pill: { v: 1, ct: req.ciphertext, h: h.hubId },
  });
});

test("APNs: silent is a background push at priority 5; sandbox goes to the sandbox host; ttl 0 is now-or-never", async () => {
  const net = network(() => ok());
  await handlePush(post(await signed({ priority: "silent", environment: "sandbox", ttl_secs: 0 })), configured(), ctx(), net.deps);
  const call = net.calls[0]!;
  assert.equal(call.url, `https://api.sandbox.push.apple.com/3/device/${APNS_TOKEN}`);
  assert.equal(call.headers["apns-push-type"], "background");
  assert.equal(call.headers["apns-priority"], "5");
  assert.equal(call.headers["apns-expiration"], "0");
  assert.equal(call.headers["apns-collapse-id"], undefined);
  assert.deepEqual(JSON.parse(call.body).aps, { "content-available": 1 });
  await handlePush(post(await signed({ priority: "normal" })), configured(), ctx(), net.deps);
  assert.equal(net.calls[1]!.headers["apns-priority"], "5");
  assert.equal(net.calls[1]!.headers["apns-push-type"], "alert");
});

test("APNs: the provider token is cached for 50 minutes, then remade", async () => {
  const clock = { now: NOW };
  const net = network(() => ok(), clock);
  const env = configured();
  const send = async () => {
    const req = await signed({ ts: clock.now });
    assert.equal((await handlePush(post(req), env, ctx(), net.deps)).status, 200);
    return net.calls.at(-1)!.headers.authorization;
  };
  const first = await send();
  clock.now = NOW + APNS_JWT_TTL_MS - 1;
  assert.equal(await send(), first);
  clock.now = NOW + APNS_JWT_TTL_MS;
  const second = await send();
  assert.notEqual(second, first);
  const jwt = await verifyJwt(second!.slice(7), apnsKeys.publicKey, { name: "ECDSA", hash: "SHA-256" });
  assert.equal(jwt.claims.iat, Math.floor((NOW + APNS_JWT_TTL_MS) / 1000));
});

test("APNs answers: 410 and bad-token 400s drop the token; 429 passes Retry-After; provider-token errors remake it", async () => {
  const env = configured();
  const cases: [Response, number, Record<string, unknown>][] = [
    [jsonAnswer(410, { reason: "Unregistered", timestamp: 1 }), 410, { ok: false, error: "invalid_token", drop_token: true }],
    [jsonAnswer(400, { reason: "BadDeviceToken" }), 410, { ok: false, error: "invalid_token", drop_token: true }],
    // The relay chose the topic (its default): not the token's fault.
    [jsonAnswer(400, { reason: "DeviceTokenNotForTopic" }), 502, { ok: false, error: "provider_rejected", reason: "DeviceTokenNotForTopic" }],
    [jsonAnswer(400, { reason: "PayloadTooLarge" }), 502, { ok: false, error: "provider_rejected", reason: "PayloadTooLarge" }],
    [jsonAnswer(429, { reason: "TooManyRequests" }, { "Retry-After": "30" }), 429, { ok: false, error: "provider_throttled", reason: "TooManyRequests" }],
    [jsonAnswer(503, { reason: "ServiceUnavailable" }), 502, { ok: false, error: "provider_unavailable", reason: "ServiceUnavailable" }],
    [new Response("<html>", { status: 500 }), 502, { ok: false, error: "provider_unavailable" }],
    [jsonAnswer(400, { reason: `token ${APNS_TOKEN} echoed` }), 502, { ok: false, error: "provider_rejected" }],
  ];
  for (const [reply, status, body] of cases) {
    const net = network(() => reply.clone());
    const answer = await handlePush(post(await signed()), env, ctx(), net.deps);
    assert.equal(answer.status, status, JSON.stringify(body));
    assert.deepEqual(await answer.json(), body);
    if (status === 429) assert.equal(answer.headers.get("retry-after"), "30");
  }
  // A topic the hub named itself that the token is not for: drop it.
  const named = await handlePush(
    post(await signed({ topic: "dev.pill.app" })),
    env,
    ctx(),
    network(() => jsonAnswer(400, { reason: "DeviceTokenNotForTopic" })).deps,
  );
  assert.equal(named.status, 410);
  assert.deepEqual(await named.json(), { ok: false, error: "invalid_token", drop_token: true });
  // ExpiredProviderToken: 502 now, and the next push signs a fresh token.
  const clock = { now: NOW };
  let replies = [jsonAnswer(403, { reason: "ExpiredProviderToken" }), ok()];
  const net = network(() => replies.shift()!, clock);
  const first = await handlePush(post(await signed()), env, ctx(), net.deps);
  assert.deepEqual(await first.json(), { ok: false, error: "provider_auth", reason: "ExpiredProviderToken" });
  clock.now += 1000;
  assert.equal((await handlePush(post(await signed({ ts: clock.now })), env, ctx(), net.deps)).status, 200);
  assert.notEqual(net.calls[0]!.headers.authorization, net.calls[1]!.headers.authorization);
  // The network failing is a 502, never a throw.
  replies = [];
  const down = network(() => {
    throw new TypeError("fetch failed");
  });
  assert.equal((await handlePush(post(await signed()), env, ctx(), down.deps)).status, 502);
});

test("APNs: a payload over 4 KiB is refused before Apple sees it (the envelope's practical ceiling)", async () => {
  const net = network(() => ok());
  const big = await signed({ ciphertext: new Uint8Array(3072) });
  const answer = await handlePush(post(big), configured(), ctx(), net.deps);
  assert.equal(answer.status, 413);
  assert.deepEqual(await answer.json(), { ok: false, error: "payload_too_large" });
  assert.equal(net.calls.length, 0);
  // 2,900 bytes fit with room to spare.
  assert.equal((await handlePush(post(await signed({ ciphertext: new Uint8Array(2900) })), configured(), ctx(), net.deps)).status, 200);
});

// ---------------------------------------------------------------- FCM

test("FCM: an RS256 bearer grant, then a data-only HTTP v1 message", async () => {
  const net = fcmNetwork(() => jsonAnswer(200, { name: "projects/pill-test/messages/1" }));
  const req = await signed({ provider: "fcm", device_token: FCM_TOKEN, priority: "high", ttl_secs: 120, collapse_id: "c-1" });
  const answer = await handlePush(post(req), configured(), ctx(), net.deps);
  assert.equal(answer.status, 200);
  assert.equal(net.calls.length, 2);
  const [grant, send] = net.calls as [Call, Call];
  assert.equal(grant.url, FCM_TOKEN_URL);
  assert.equal(grant.headers["content-type"], "application/x-www-form-urlencoded");
  const form = new URLSearchParams(grant.body);
  assert.equal(form.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
  const jwt = await verifyJwt(form.get("assertion")!, fcmKeys.publicKey, { name: "RSASSA-PKCS1-v1_5" });
  assert.deepEqual(jwt.header, { alg: "RS256", typ: "JWT" });
  assert.deepEqual(jwt.claims, {
    iss: "push@pill-test.iam.gserviceaccount.com",
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: FCM_TOKEN_URL,
    iat: NOW / 1000,
    exp: NOW / 1000 + 3600,
  });
  assert.equal(send.url, "https://fcm.googleapis.com/v1/projects/pill-test/messages:send");
  assert.equal(send.headers.authorization, "Bearer ya29.token-1");
  assert.equal(send.init.redirect, "manual");
  const h = await hub(1);
  assert.deepEqual(JSON.parse(send.body), {
    message: {
      token: FCM_TOKEN,
      data: { v: "1", ct: req.ciphertext, h: h.hubId, c: "c-1", p: "high" },
      android: { priority: "HIGH", ttl: "120s", collapse_key: "c-1" },
    },
  });
  // No notification block: the app's service always runs and decrypts.
  assert.equal(JSON.parse(send.body).message.notification, undefined);
});

test("FCM: normal and silent are NORMAL priority; no collapse key without a collapse id", async () => {
  const net = fcmNetwork(() => ok());
  for (const priority of ["normal", "silent"] as const) {
    await handlePush(post(await signed({ provider: "fcm", device_token: FCM_TOKEN, priority })), configured(), ctx(), net.deps);
  }
  const sends = net.calls.filter((c) => c.url !== FCM_TOKEN_URL).map((c) => JSON.parse(c.body).message);
  assert.deepEqual(sends[0].android, { priority: "NORMAL", ttl: "3600s" });
  assert.equal(sends[0].data.c, "");
  assert.equal(sends[1].data.p, "silent");
});

test("FCM: the access token is cached until 120 s before it expires", async () => {
  const clock = { now: NOW };
  const net = fcmNetwork(() => ok(), clock, 3600);
  const env = configured();
  const send = async () => {
    const answer = await handlePush(post(await signed({ provider: "fcm", device_token: FCM_TOKEN, ts: clock.now })), env, ctx(), net.deps);
    assert.equal(answer.status, 200);
  };
  await send();
  await send();
  assert.equal(net.grants(), 1);
  clock.now = NOW + 3600_000 - FCM_TOKEN_MARGIN_MS - 1;
  await send();
  assert.equal(net.grants(), 1);
  clock.now = NOW + 3600_000 - FCM_TOKEN_MARGIN_MS;
  await send();
  assert.equal(net.grants(), 2);
  assert.equal(net.calls.at(-1)!.headers.authorization, "Bearer ya29.token-2");
});

test("FCM answers: UNREGISTERED and bad registration tokens drop the token; 401 remakes the access token", async () => {
  const env = configured();
  const fcm = () => signed({ provider: "fcm", device_token: FCM_TOKEN });
  const err = (status: number, code: string, errorCode?: string, message = "x") =>
    jsonAnswer(status, {
      error: {
        code: status,
        message,
        status: code,
        details: errorCode ? [{ "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError", errorCode }] : [],
      },
    });
  const cases: [Response, number, Record<string, unknown>][] = [
    [err(404, "NOT_FOUND", "UNREGISTERED", "Requested entity was not found."), 410, { ok: false, error: "invalid_token", drop_token: true }],
    [
      err(400, "INVALID_ARGUMENT", "INVALID_ARGUMENT", "The registration token is not a valid FCM registration token"),
      410,
      { ok: false, error: "invalid_token", drop_token: true },
    ],
    // A credentials mix-up and a bare 404 are the project's, never the token's.
    [err(403, "PERMISSION_DENIED", "SENDER_ID_MISMATCH"), 502, { ok: false, error: "provider_rejected", reason: "SENDER_ID_MISMATCH" }],
    [err(404, "NOT_FOUND", undefined, "Requested entity was not found."), 502, { ok: false, error: "provider_rejected", reason: "NOT_FOUND" }],
    [new Response("Not Found", { status: 404 }), 502, { ok: false, error: "provider_rejected" }],
    [err(400, "INVALID_ARGUMENT", "UNREGISTERED", "x"), 410, { ok: false, error: "invalid_token", drop_token: true }],
    [
      err(400, "INVALID_ARGUMENT", "INVALID_ARGUMENT", "Invalid value at 'message.android.ttl'"),
      502,
      { ok: false, error: "provider_rejected", reason: "INVALID_ARGUMENT" },
    ],
    [err(429, "RESOURCE_EXHAUSTED", "QUOTA_EXCEEDED"), 429, { ok: false, error: "provider_throttled", reason: "QUOTA_EXCEEDED" }],
    [err(503, "UNAVAILABLE", "UNAVAILABLE"), 502, { ok: false, error: "provider_unavailable", reason: "UNAVAILABLE" }],
  ];
  for (const [reply, status, body] of cases) {
    resetPushCaches();
    const net = fcmNetwork(() => reply.clone());
    const answer = await handlePush(post(await fcm()), env, ctx(), net.deps);
    assert.equal(answer.status, status, JSON.stringify(body));
    assert.deepEqual(await answer.json(), body);
  }
  resetPushCaches();
  const replies = [err(401, "UNAUTHENTICATED", "THIRD_PARTY_AUTH_ERROR"), ok()];
  const net = fcmNetwork(() => replies.shift()!);
  const first = await handlePush(post(await fcm()), env, ctx(), net.deps);
  assert.equal(first.status, 502);
  assert.deepEqual(await first.json(), { ok: false, error: "provider_auth", reason: "THIRD_PARTY_AUTH_ERROR" });
  assert.equal((await handlePush(post(await fcm()), env, ctx(), net.deps)).status, 200);
  assert.equal(net.grants(), 2);
});

test("FCM: a grant that hangs or is cancelled never wedges the isolate's later pushes", async () => {
  // The first push's grant hangs (its client went away mid-grant); the
  // second push must neither wait on it nor inherit its failure.
  let release: ((r: Response) => void) | null = null;
  let abort: ((e: unknown) => void) | null = null;
  let grants = 0;
  const net = network((call) => {
    if (call.url === FCM_TOKEN_URL) {
      grants++;
      if (grants === 1) {
        return new Promise<Response>((resolve, reject) => {
          release = resolve;
          abort = reject;
        });
      }
      return jsonAnswer(200, { access_token: `ya29.token-${grants}`, expires_in: 3600 });
    }
    return ok();
  });
  const req = await signed({ provider: "fcm", device_token: FCM_TOKEN });
  const hung = handlePush(post(req), configured(), ctx(), net.deps);
  await until(() => grants === 1, "the first grant");
  const second = await Promise.race([
    handlePush(post(req), configured(), ctx(), net.deps),
    new Promise<Response>((_, reject) => setTimeout(() => reject(new Error("waited on another push's grant")), 2000)),
  ]);
  assert.equal(second.status, 200);
  assert.equal(net.calls.at(-1)!.headers.authorization, "Bearer ya29.token-2");
  // The orphaned grant is cancelled: that push fails alone.
  abort!(new DOMException("The operation was aborted", "AbortError"));
  assert.deepEqual(await (await hung).json(), { ok: false, error: "provider_auth" });
  // The settled token is still cached and used.
  assert.equal((await handlePush(post(req), configured(), ctx(), net.deps)).status, 200);
  assert.equal(grants, 2);
  void release;
});

test("FCM: a grant that settles after its push gave up does not replace a newer token", async () => {
  const clock = { now: NOW };
  const pending: ((r: Response) => void)[] = [];
  let grants = 0;
  const net = network((call) => {
    if (call.url === FCM_TOKEN_URL) {
      grants++;
      const n = grants;
      if (n === 1) return new Promise<Response>((resolve) => pending.push(resolve));
      return jsonAnswer(200, { access_token: `ya29.token-${n}`, expires_in: 3600 });
    }
    return ok();
  }, clock);
  const req = await signed({ provider: "fcm", device_token: FCM_TOKEN });
  const late = handlePush(post(req), configured(), ctx(), net.deps);
  await until(() => grants === 1, "the first grant");
  assert.equal((await handlePush(post(req), configured(), ctx(), net.deps)).status, 200);
  pending[0]!(jsonAnswer(200, { access_token: "ya29.token-late", expires_in: 3600 }));
  assert.equal((await late).status, 200);
  // Whichever settled last is a good token; nothing is left pending.
  const before = grants;
  assert.equal((await handlePush(post(req), configured(), ctx(), net.deps)).status, 200);
  assert.equal(grants, before, "a settled token is reused");
});

test("FCM: a refused grant's body is cancelled, not left to stall", async () => {
  let cancelled = false;
  const net = network((call) => {
    if (call.url === FCM_TOKEN_URL) {
      const body = new ReadableStream({
        pull(controller) {
          controller.enqueue(new TextEncoder().encode("{"));
        },
        cancel() {
          cancelled = true;
        },
      });
      return new Response(body, { status: 400 });
    }
    return ok();
  });
  const answer = await handlePush(post(await signed({ provider: "fcm", device_token: FCM_TOKEN })), configured(), ctx(), net.deps);
  assert.equal(answer.status, 502);
  assert.ok(cancelled, "the token endpoint's body was cancelled");
});

test("provider auth errors forget only the token that was refused", async () => {
  // APNs: push A presents token 1 and is answered late with
  // ExpiredProviderToken, after push B (50 minutes on) made and kept
  // token 2. A must not throw token 2 away.
  const clock = { now: NOW };
  let holdFirst: ((r: Response) => void) | null = null;
  let sends = 0;
  const net = network(() => {
    sends++;
    if (sends === 1) return new Promise<Response>((resolve) => (holdFirst = resolve));
    return ok();
  }, clock);
  const env = configured();
  const a = handlePush(post(await signed()), env, ctx(), net.deps);
  await until(() => sends === 1, "the first APNs send");
  clock.now = NOW + APNS_JWT_TTL_MS;
  assert.equal((await handlePush(post(await signed({ ts: clock.now })), env, ctx(), net.deps)).status, 200);
  const tokenB = net.calls[1]!.headers.authorization;
  assert.notEqual(net.calls[0]!.headers.authorization, tokenB);
  holdFirst!(jsonAnswer(403, { reason: "ExpiredProviderToken" }));
  assert.equal((await a).status, 502);
  await handlePush(post(await signed({ ts: clock.now })), env, ctx(), net.deps);
  assert.equal(net.calls[2]!.headers.authorization, tokenB, "B's token survives A's refusal");

  // FCM: the same, for an access token Google refused.
  resetPushCaches();
  let holdSend: ((r: Response) => void) | null = null;
  let fcmSends = 0;
  let grants = 0;
  const fcmNet = network((call) => {
    if (call.url === FCM_TOKEN_URL) {
      grants++;
      return jsonAnswer(200, { access_token: `ya29.token-${grants}`, expires_in: 3600 });
    }
    fcmSends++;
    if (fcmSends === 1) return new Promise<Response>((resolve) => (holdSend = resolve));
    return ok();
  }, clock);
  const req = () => signed({ provider: "fcm", device_token: FCM_TOKEN, ts: clock.now });
  const c = handlePush(post(await req()), env, ctx(), fcmNet.deps);
  await until(() => fcmSends === 1, "the first FCM send");
  // Token 1 expires: push D makes and keeps token 2.
  clock.now += 3600_000;
  assert.equal((await handlePush(post(await req()), env, ctx(), fcmNet.deps)).status, 200);
  holdSend!(jsonAnswer(401, { error: { status: "UNAUTHENTICATED" } }));
  assert.equal((await c).status, 502);
  await handlePush(post(await req()), env, ctx(), fcmNet.deps);
  assert.equal(grants, 2, "token 2 is still cached");
  assert.equal(fcmNet.calls.at(-1)!.headers.authorization, "Bearer ya29.token-2");
});

test("FCM: a failed token grant is a 502 and is not cached", async () => {
  let fail = true;
  let grants = 0;
  const net = network((call) => {
    if (call.url === FCM_TOKEN_URL) {
      grants++;
      return fail ? jsonAnswer(400, { error: "invalid_grant" }) : jsonAnswer(200, { access_token: "ya29.ok", expires_in: 3600 });
    }
    return ok();
  });
  const req = await signed({ provider: "fcm", device_token: FCM_TOKEN });
  const answer = await handlePush(post(req), configured(), ctx(), net.deps);
  assert.equal(answer.status, 502);
  assert.deepEqual(await answer.json(), { ok: false, error: "provider_auth" });
  fail = false;
  assert.equal((await handlePush(post(req), configured(), ctx(), net.deps)).status, 200);
  assert.equal(grants, 2);
});

// ---------------------------------------------------------------- metrics

test("push_wake: one zero-knowledge point after a provider took the push, none otherwise", async () => {
  const points: { indexes?: string[]; blobs?: string[]; doubles?: number[] }[] = [];
  const env = configured({
    RELAY_ANALYTICS: { writeDataPoint: (p) => void points.push(p ?? {}) },
    RELAY_METRICS_PEPPER: "p".repeat(40),
  });
  const req = await signed();
  const request = post(req);
  Object.defineProperty(request, "cf", { value: { country: "AE" } });
  const c = ctx();
  assert.equal((await handlePush(request, env, c, network(() => ok()).deps)).status, 200);
  await Promise.all(c.pending);
  assert.equal(points.length, 1);
  const point = points[0]!;
  assert.deepEqual(point.indexes, ["push_wake"]);
  assert.equal(point.blobs?.[0], "push_wake");
  assert.match(point.blobs?.[1] ?? "", /^[0-9a-f]{16}$/);
  assert.equal(point.blobs?.[3], "AE");
  const h = await hub(1);
  const everything = JSON.stringify(point);
  for (const secret of [h.hubId, req.hub_key, APNS_TOKEN, req.ciphertext, "apns"]) {
    assert.ok(!everything.includes(secret), `the point never holds ${secret.slice(0, 12)}`);
  }
  const failed = ctx();
  await handlePush(post(await signed()), env, failed, network(() => jsonAnswer(410, { reason: "Unregistered" })).deps);
  await Promise.all(failed.pending);
  assert.equal(points.length, 1);
});

test("push_wake: tagged with the hub's channel from its User-Agent; dev, QA and CI hubs write nothing", async () => {
  const points: { indexes?: string[]; blobs?: string[]; doubles?: number[] }[] = [];
  const env = configured({
    RELAY_ANALYTICS: { writeDataPoint: (p) => void points.push(p ?? {}) },
    RELAY_METRICS_PEPPER: "p".repeat(40),
  });
  const send = async (userAgent?: string) => {
    points.length = 0;
    const c = ctx();
    const request = post(await signed(), userAgent === undefined ? {} : { "User-Agent": userAgent });
    assert.equal((await handlePush(request, env, c, network(() => ok()).deps)).status, 200, `${userAgent} is still delivered`);
    await Promise.all(c.pending);
    return points.map((p) => p.blobs);
  };
  const tagged = async (userAgent: string | undefined, channel: string) => {
    const blobs = await send(userAgent);
    assert.equal(blobs.length, 1, `${userAgent}: one point`);
    assert.equal(blobs[0]!.length, 5);
    assert.equal(blobs[0]![4], channel, `${userAgent}: blob5`);
    assert.ok(!JSON.stringify(blobs).includes(userAgent || "pill-hub/"), "never the User-Agent itself");
  };
  await tagged("pill-hub/0.1.1-redpill.28", "redpill");
  await tagged("pill-hub/0.2.0+3d75551", "stable");
  await tagged("pill-hub/1.0.0-rc.1", "stable");
  await tagged("pill-hub", "");
  await tagged(undefined, "");
  await tagged("curl/8.5.0", "");
  // Pill's own dev (`cargo build`) and QA sandbox hubs, CI, sandbox, test and bench clients: delivered, never counted.
  for (const internal of ["pill-hub/0.1.0", "pill-hub/0.1.0+deadbeef", "pill-ci/1", "pill-sandbox/1", "pill-test", "pill-bench", "pill-node/0.2.0"]) {
    assert.deepEqual(await send(internal), [], `${internal}: no point`);
  }
});

// ---------------------------------------------------------------- the Worker

test("the Worker routes POST /v1/push/send to the push relay and keeps every other route GET/HEAD only", async () => {
  const wctx = { waitUntil: () => {}, passThroughOnException: () => {} };
  const asked: string[] = [];
  let connected = true;
  const hubs = {
    idFromName: (name: string) => name,
    get: (name: string) => ({
      fetch: async (request: Request) => {
        asked.push(`${name} ${request.url}`);
        return request.url.endsWith("/region") ? new Response("not found", { status: 404 }) : Response.json({ connected });
      },
    }),
  };
  const limiter = (success: boolean) => ({ limit: async () => ({ success }) });
  const env = { PILL_LINK_PUBLIC_URL: ORIGIN, HUB_RELAY: hubs, PUSH_LIMITER: limiter(true), PUSH_UNCONNECTED_LIMITER: limiter(false) };
  // The Worker runs on the real clock.
  const answer = await worker.fetch(post(await signed({ ts: Date.now() })), env, wctx);
  assert.equal(answer.status, 503, "no credentials bound");
  assert.deepEqual(await answer.json(), { ok: false, error: "push_not_configured" });
  assert.equal(answer.headers.get("x-content-type-options"), "nosniff");
  assert.equal(answer.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const get = await worker.fetch(new Request(`${ORIGIN}/v1/push/send`), env, wctx);
  assert.equal(get.status, 405);
  assert.equal(get.headers.get("allow"), "POST");
  for (const path of ["/", "/healthz", "/v1/push/send/", "/v1/push", `/v1/hub/${"a".repeat(32)}/status`]) {
    const other = await worker.fetch(new Request(`${ORIGIN}${path}`, { method: "POST", body: "{}" }), env, wctx);
    assert.equal(other.status, 405, path);
  }
  const limited = await worker.fetch(post(await signed({ ts: Date.now() })), { ...env, PUSH_LIMITER: limiter(false) }, wctx);
  assert.equal(limited.status, 429);
  // The hub's own object (no region on record: the one named by its id) was asked, once, whether it is connected; it is held to the smaller allowance when not.
  const { hubId } = await hub(1);
  assert.deepEqual(asked, [`${hubId} https://do/v1/hub/${hubId}/region`, `${hubId} https://do/v1/hub/${hubId}/connected`]);
  connected = false;
  assert.equal((await worker.fetch(post(await signed({ ts: Date.now() })), env, wctx)).status, 429);
  // Nobody else can ask that.
  assert.equal((await worker.fetch(new Request(`${ORIGIN}/v1/hub/${hubId}/connected`), env, wctx)).status, 404);
});

test("pemToDer reads PEM with real or escaped newlines, and refuses anything else", () => {
  const der = pemToDer(APNS_P8);
  assert.ok(der && der.length > 100);
  assert.deepEqual(pemToDer(APNS_P8.replace(/\n/g, "\\n")), der);
  assert.equal(pemToDer("-----BEGIN PRIVATE KEY-----\n!!\n-----END PRIVATE KEY-----"), null);
});
