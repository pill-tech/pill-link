// The Worker's own routes: GET /pair/{hub_id} behind PAIR_LIMITER (per
// address, before the id check, the metrics point and the redirect), the
// limiters failing open, and HSTS with includeSubDomains over HTTPS.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { test } from "node:test";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

type Limiter = { limit(options: { key: string }): Promise<{ success: boolean }> };
type Worker = { fetch(request: Request, env: Record<string, unknown>, ctx: unknown): Promise<Response> };
// Imported by URL so the test's type check does not pull in the Workers types.
const worker = ((await import(new URL("../src/index.ts", import.meta.url).href)) as { default: Worker }).default;

const HUB_ID = "a".repeat(32);
const APP = "https://app.pill.link";
const ctx = { waitUntil: () => {}, passThroughOnException: () => {} };

/** A limiter answering `success`, recording the keys it was asked about. */
function limiter(success: boolean): Limiter & { keys: string[] } {
  const keys: string[] = [];
  return {
    keys,
    async limit({ key }) {
      keys.push(key);
      return { success };
    },
  };
}

const pairRequest = (id = HUB_ID, ip = "203.0.113.9") =>
  new Request(`https://pill.link/pair/${id}`, { headers: { "CF-Connecting-IP": ip } });

test("/pair redirects while the limiter allows, keyed by the caller's address", async () => {
  const pair = limiter(true);
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP, PAIR_LIMITER: pair };
  const answer = await worker.fetch(pairRequest(HUB_ID, "2001:db8:1:2::9"), env, ctx);
  assert.equal(answer.status, 303);
  assert.equal(answer.headers.get("location"), `${APP}?relay=https%3A%2F%2Fpill.link&hub=${HUB_ID}`);
  assert.deepEqual(pair.keys, ["2001:db8:1:2::/64"]);
});

test("/pair past the limiter is 429 \"too many pairing requests\", no-store, before the id is even read", async () => {
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP, PAIR_LIMITER: limiter(false) };
  for (const id of [HUB_ID, "NOPE"]) {
    const answer = await worker.fetch(pairRequest(id), env, ctx);
    assert.equal(answer.status, 429, id);
    assert.equal(await answer.text(), "too many pairing requests");
    assert.equal(answer.headers.get("cache-control"), "no-store");
    assert.equal(answer.headers.get("location"), null);
    assert.equal(answer.headers.get("x-content-type-options"), "nosniff");
    assert.equal(answer.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  }
});

test("the limiters fail open: unbound, or a binding that throws, lets /pair through", async () => {
  const base = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP };
  assert.equal((await worker.fetch(pairRequest(), base, ctx)).status, 303);
  const broken: Limiter = {
    limit: async () => {
      throw new Error("rate limiting unavailable");
    },
  };
  assert.equal((await worker.fetch(pairRequest(), { ...base, PAIR_LIMITER: broken }, ctx)).status, 303);
});

test("/pair takes only an app URL a redirect can use, as /secret does; any other counts as unset", async () => {
  const pairAt = (app: string) => worker.fetch(pairRequest(), { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: app }, ctx);
  const query = `relay=https%3A%2F%2Fpill.link&hub=${HUB_ID}`;
  for (const [app, to] of [
    [`${APP}/`, `${APP}?${query}`],
    [` ${APP}/connect/ `, `${APP}/connect?${query}`],
    [`${APP}/connect?a=1`, `${APP}/connect?a=1&${query}`],
  ] as const) {
    const answer = await pairAt(app);
    assert.equal(answer.status, 303, app);
    assert.equal(answer.headers.get("location"), to, app);
  }
  // A fragment would replace the link's own `#k=…&t=…`.
  for (const app of ["", "app.pill.link", "javascript:alert(1)", "//evil.example", "https:///x", "https://", `${APP}/#k=evil`, "https://evil.example\\.pill.link", `${APP}/\\x`, `${APP}/a b`]) {
    const answer = await pairAt(app);
    assert.equal(answer.status, 200, app);
    assert.equal(answer.headers.get("location"), null, app);
    assert.match(await answer.text(), /Open this link in Pill/, app);
  }
});

test("PAIR_LIMITER limits /pair only", async () => {
  const pair = limiter(false);
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP, PAIR_LIMITER: pair };
  assert.equal((await worker.fetch(new Request("https://pill.link/healthz"), env, ctx)).status, 200);
  assert.equal((await worker.fetch(new Request("https://pill.link/"), env, ctx)).status, 200);
  assert.deepEqual(pair.keys, []);
});

test("HSTS carries includeSubDomains over HTTPS, and is absent over plain HTTP", async () => {
  const https = await worker.fetch(new Request("https://pill.link/healthz"), { PILL_LINK_PUBLIC_URL: "https://pill.link" }, ctx);
  assert.equal(https.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const local = await worker.fetch(new Request("http://127.0.0.1:8787/healthz"), {}, ctx);
  assert.equal(local.headers.get("strict-transport-security"), null);
});

test("wrangler.toml binds PAIR_LIMITER at 60 a minute, in a namespace of its own", () => {
  const toml = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8")
    .split("\n")
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");
  const blocks = toml.split("[[ratelimits]]").slice(1).map((block) => block.split(/\n\s*\n|\n\[/)[0] ?? "");
  const field = (block: string, key: string) => block.match(new RegExp(`^\\s*${key}\\s*=\\s*(.+)$`, "m"))?.[1]?.trim();
  const limiters = blocks.map((block) => ({
    name: field(block, "name"),
    namespace: field(block, "namespace_id"),
    simple: field(block, "simple"),
  }));
  const pair = limiters.find((l) => l.name === '"PAIR_LIMITER"');
  assert.ok(pair, JSON.stringify(limiters));
  assert.equal(pair.simple?.replace(/\s+/g, ""), "{limit=60,period=60}");
  const namespaces = limiters.map((l) => l.namespace);
  assert.equal(new Set(namespaces).size, namespaces.length, `namespace ids are unique: ${namespaces.join(", ")}`);
  assert.ok(limiters.length >= 4);
});

test("a tunnel whose carried hello is not one is refused before anything is spent or asked", async () => {
  const tunnels = limiter(true);
  // No HUB_RELAY: asking a hub's object would throw.
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", TUNNEL_LIMITER: tunnels };
  for (const offer of ["pill-link", "pill-link, plk2.!", "pill-link, chat"]) {
    const headers = { Upgrade: "websocket", "Sec-WebSocket-Protocol": offer };
    const answer = await worker.fetch(new Request(`https://pill.link/v1/tunnel/${HUB_ID}`, { headers }), env, ctx);
    assert.equal(answer.status, 400, offer);
  }
  assert.deepEqual(tunnels.keys, []);
});
