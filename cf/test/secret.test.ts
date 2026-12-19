// GET /secret/{hub_id}: the relay's half of a zero-knowledge secret-intake
// link (`https://<relay>/secret/<hub_id>#k=<hub_key>&t=<token>`). The
// fragment never reaches the relay; a 303 (no Location fragment) lets the
// browser carry it to the form. PILL_LINK_SECRETS_URL first, then
// PILL_LINK_APP_URL/secret, then a script-free page. Behind SECRET_LIMITER
// (before the id is read; apart from /pair's PAIR_LIMITER), no-store, no-referrer, a strict CSP, and never
// claimed by the mobile apps' association files.

import assert from "node:assert/strict";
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
// The pure helper lives in src/http.ts.
const mod = (await import(new URL("../src/http.ts", import.meta.url).href)) as {
  secretRedirect(env: Record<string, string | undefined>, origin: string, hubId: string): string | null;
};

const HUB_ID = "a".repeat(32);
const APP = "https://app.pill.link";
const SECRETS = "https://secrets.pill.link";
const CSP = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const RELAY = "https%3A%2F%2Fpill.link";
const ctx = { waitUntil: () => {}, passThroughOnException: () => {} };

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

const secretRequest = (id = HUB_ID, method = "GET", ip = "203.0.113.9") =>
  new Request(`https://pill.link/secret/${id}`, { method, headers: { "CF-Connecting-IP": ip } });

function assertSecretHeaders(answer: Response) {
  assert.equal(answer.headers.get("cache-control"), "no-store");
  assert.equal(answer.headers.get("referrer-policy"), "no-referrer");
  assert.equal(answer.headers.get("content-security-policy"), CSP);
  assert.equal(answer.headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(answer.headers.get("x-content-type-options"), "nosniff");
  assert.equal(answer.headers.get("x-frame-options"), "DENY");
  assert.equal(answer.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
}

test("/secret 303s to PILL_LINK_APP_URL/secret?relay=…&hub=…, with no fragment of its own", async () => {
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP };
  const answer = await worker.fetch(secretRequest(), env, ctx);
  assert.equal(answer.status, 303);
  const location = answer.headers.get("location") ?? "";
  assert.equal(location, `${APP}/secret?relay=${RELAY}&hub=${HUB_ID}`);
  assert.ok(!location.includes("#"), "a Location fragment would replace the link's #k=…&t=…");
  assert.equal(await answer.text(), "");
  assertSecretHeaders(answer);
});

test("/secret prefers PILL_LINK_SECRETS_URL: 303 to <secrets>/{hub_id}?relay=…", async () => {
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP, PILL_LINK_SECRETS_URL: `${SECRETS}/` };
  const answer = await worker.fetch(secretRequest(), env, ctx);
  assert.equal(answer.status, 303);
  assert.equal(answer.headers.get("location"), `${SECRETS}/${HUB_ID}?relay=${RELAY}`);
  assertSecretHeaders(answer);
});

test("/secret HEAD answers as GET does", async () => {
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP };
  const answer = await worker.fetch(secretRequest(HUB_ID, "HEAD"), env, ctx);
  assert.equal(answer.status, 303);
  assert.equal(answer.headers.get("location"), `${APP}/secret?relay=${RELAY}&hub=${HUB_ID}`);
});

test("/secret with a bad hub id is 400, no redirect", async () => {
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP };
  for (const id of ["NOPE", "", "A".repeat(32), `${HUB_ID}x`, "a".repeat(31), "%3Cscript%3E"]) {
    const answer = await worker.fetch(secretRequest(id), env, ctx);
    assert.equal(answer.status, 400, id);
    assert.equal(await answer.text(), "bad hub id");
    assert.equal(answer.headers.get("location"), null);
    assertSecretHeaders(answer);
  }
  // A deeper path is no secret link.
  const deeper = await worker.fetch(new Request(`https://pill.link/secret/${HUB_ID}/x`), env, ctx);
  assert.equal(deeper.status, 404);
});

test("/secret is limited per address under SECRET_LIMITER, before the id is read", async () => {
  const pair = limiter(false);
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP, SECRET_LIMITER: pair };
  for (const id of [HUB_ID, "NOPE"]) {
    const answer = await worker.fetch(secretRequest(id, "GET", "2001:db8:1:2::9"), env, ctx);
    assert.equal(answer.status, 429, id);
    assert.equal(await answer.text(), "too many requests");
    assert.equal(answer.headers.get("location"), null);
    assertSecretHeaders(answer);
  }
  assert.deepEqual(pair.keys, ["2001:db8:1:2::/64", "2001:db8:1:2::/64"]);

  const allowed = limiter(true);
  const ok = await worker.fetch(secretRequest(), { ...env, SECRET_LIMITER: allowed }, ctx);
  assert.equal(ok.status, 303);
  assert.deepEqual(allowed.keys, ["203.0.113.9"]);
});

test("/secret's limiter fails open: unbound, or a binding that throws", async () => {
  const base = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP };
  assert.equal((await worker.fetch(secretRequest(), base, ctx)).status, 303);
  const broken: Limiter = {
    limit: async () => {
      throw new Error("rate limiting unavailable");
    },
  };
  assert.equal((await worker.fetch(secretRequest(), { ...base, SECRET_LIMITER: broken }, ctx)).status, 303);
});

test("/pair spends PAIR_LIMITER only and /secret SECRET_LIMITER only", async () => {
  const pair = limiter(true);
  const secret = limiter(true);
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP, PAIR_LIMITER: pair, SECRET_LIMITER: secret };
  assert.equal((await worker.fetch(secretRequest(), env, ctx)).status, 303);
  assert.deepEqual([pair.keys, secret.keys], [[], ["203.0.113.9"]]);
  const pairRequest = new Request(`https://pill.link/pair/${HUB_ID}`, { headers: { "CF-Connecting-IP": "203.0.113.9" } });
  assert.equal((await worker.fetch(pairRequest, env, ctx)).status, 303);
  assert.deepEqual([pair.keys, secret.keys], [["203.0.113.9"], ["203.0.113.9"]]);

  // A spent pairing allowance leaves secret links open, and the reverse.
  const pairSpent = { ...env, PAIR_LIMITER: limiter(false), SECRET_LIMITER: limiter(true) };
  assert.equal((await worker.fetch(secretRequest(), pairSpent, ctx)).status, 303);
  assert.equal((await worker.fetch(pairRequest, pairSpent, ctx)).status, 429);
  const secretSpent = { ...env, PAIR_LIMITER: limiter(true), SECRET_LIMITER: limiter(false) };
  assert.equal((await worker.fetch(secretRequest(), secretSpent, ctx)).status, 429);
  assert.equal((await worker.fetch(pairRequest, secretSpent, ctx)).status, 303);
});

test("/secret writes no metrics point", async () => {
  const points: unknown[] = [];
  const env = {
    PILL_LINK_PUBLIC_URL: "https://pill.link",
    PILL_LINK_APP_URL: APP,
    RELAY_ANALYTICS: { writeDataPoint: (p: unknown) => points.push(p) },
    RELAY_METRICS_PEPPER: "p".repeat(32),
  };
  const waits: Promise<unknown>[] = [];
  const counting = { waitUntil: (p: Promise<unknown>) => waits.push(p), passThroughOnException: () => {} };
  const request = new Request(`https://pill.link/secret/${HUB_ID}`, {
    headers: { "CF-Connecting-IP": "203.0.113.9", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document" },
  });
  assert.equal((await worker.fetch(request, env, counting)).status, 303);
  await Promise.all(waits);
  assert.deepEqual(points, []);
  assert.equal(waits.length, 0);
});

test("/secret without PILL_LINK_APP_URL: a script-free page, strict CSP, no-store", async () => {
  const answer = await worker.fetch(secretRequest(), { PILL_LINK_PUBLIC_URL: "https://pill.link" }, ctx);
  assert.equal(answer.status, 200);
  assert.equal(answer.headers.get("content-type"), "text/html; charset=utf-8");
  assert.equal(answer.headers.get("location"), null);
  assertSecretHeaders(answer);
  const page = await answer.text();
  assert.ok(page.includes(HUB_ID));
  assert.ok(page.includes("<code>https://pill.link</code>"));
  for (const banned of ["<script", "<style", "<form", "<input", "<iframe", "<link", "<img", "javascript:", "style="]) {
    assert.ok(!page.toLowerCase().includes(banned), `page holds ${banned}`);
  }
  assert.ok(!/\son[a-z]+\s*=/i.test(page), "no inline event handler");
});

test("/secret escapes the relay's origin on its page", async () => {
  const answer = await worker.fetch(new Request(`http://127.0.0.1:8787/secret/${HUB_ID}`), {}, ctx);
  assert.equal(answer.status, 200);
  const page = await answer.text();
  assert.ok(page.includes("<code>http://127.0.0.1:8787</code>"), page);
});

test("a malformed secrets or app URL is never a Location: it falls through", async () => {
  const bad = ["javascript:alert(1)", "https://x.example/#frag", "https://x .example", "ftp://x.example", "https://", "  ", ""];
  for (const value of bad) {
    // A bad secrets URL falls through to the app.
    assert.equal(
      mod.secretRedirect({ PILL_LINK_SECRETS_URL: value, PILL_LINK_APP_URL: APP }, "https://pill.link", HUB_ID),
      `${APP}/secret?relay=${RELAY}&hub=${HUB_ID}`,
      value,
    );
    // A bad app URL with no secrets URL: the page.
    assert.equal(mod.secretRedirect({ PILL_LINK_APP_URL: value }, "https://pill.link", HUB_ID), null, value);
    const answer = await worker.fetch(secretRequest(), { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: value }, ctx);
    assert.equal(answer.status, 200, value);
    assert.equal(answer.headers.get("location"), null, value);
  }
});

test("secretRedirect keeps a base URL's own path and query", () => {
  const origin = "https://relay.example.com";
  const enc = "https%3A%2F%2Frelay.example.com";
  assert.equal(
    mod.secretRedirect({ PILL_LINK_APP_URL: "https://app.example.com/pill/" }, origin, HUB_ID),
    `https://app.example.com/pill/secret?relay=${enc}&hub=${HUB_ID}`,
  );
  assert.equal(
    mod.secretRedirect({ PILL_LINK_APP_URL: "https://app.example.com/x?a=1&b=2" }, origin, HUB_ID),
    `https://app.example.com/x/secret?a=1&b=2&relay=${enc}&hub=${HUB_ID}`,
  );
  assert.equal(
    mod.secretRedirect({ PILL_LINK_SECRETS_URL: "https://secrets.example.com/s?v=2" }, origin, HUB_ID),
    `https://secrets.example.com/s/${HUB_ID}?v=2&relay=${enc}`,
  );
});

test("/pair is untouched: still 303 to the app root", async () => {
  const env = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: APP, PILL_LINK_SECRETS_URL: SECRETS };
  const answer = await worker.fetch(new Request(`https://pill.link/pair/${HUB_ID}`), env, ctx);
  assert.equal(answer.status, 303);
  assert.equal(answer.headers.get("location"), `${APP}?relay=${RELAY}&hub=${HUB_ID}`);
});

test("/secret is never claimed by the mobile apps (AASA, assetlinks)", async () => {
  const env = {
    PILL_LINK_PUBLIC_URL: "https://pill.link",
    PILL_LINK_APP_URL: APP,
    ANDROID_APP_LINK_SHA256_FINGERPRINTS: "AB".repeat(32),
  };
  const aasa = await (await worker.fetch(new Request("https://pill.link/.well-known/apple-app-site-association"), env, ctx)).text();
  const assetlinks = await (await worker.fetch(new Request("https://pill.link/.well-known/assetlinks.json"), env, ctx)).text();
  assert.ok(aasa.includes("/pair/*"));
  assert.ok(!aasa.includes("secret"), aasa);
  assert.ok(!assetlinks.includes("secret"), assetlinks);
  const wk = (await import(new URL("../src/well_known.ts", import.meta.url).href)) as { APP_LINK_PATHS: readonly string[] };
  assert.deepEqual([...wk.APP_LINK_PATHS], ["/pair/*"]);
});
