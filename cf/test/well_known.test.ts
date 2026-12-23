// The mobile apps' association files: /.well-known/apple-app-site-association
// (iOS Universal Links) and /.well-known/assetlinks.json (Android App Links)
// claim /pair/* for the Pill app. JSON, 200, an hour's public cache, GET and
// HEAD only, never a redirect, and never a crash on a bad setting.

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

type Worker = { fetch(request: Request, env: Record<string, unknown>, ctx: unknown): Promise<Response> };
type WellKnownEnv = { APPLE_APP_IDS?: string; ANDROID_APP_LINK_SHA256_FINGERPRINTS?: string };
// Imported by URL so the test's type check does not pull in the Workers types.
const worker = ((await import(new URL("../src/index.ts", import.meta.url).href)) as { default: Worker }).default;
const wk = (await import(new URL("../src/well_known.ts", import.meta.url).href)) as {
  appleAppIds(env: WellKnownEnv): string[];
  androidFingerprints(env: WellKnownEnv): string[];
};

const ctx = { waitUntil: () => {}, passThroughOnException: () => {} };
const BASE = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: "https://app.pill.link" };
const AASA = "https://pill.link/.well-known/apple-app-site-association";
const ASSETLINKS = "https://pill.link/.well-known/assetlinks.json";
const FP1 = Array.from({ length: 32 }, (_, i) => i.toString(16).toUpperCase().padStart(2, "0")).join(":");
const FP2 = Array.from({ length: 32 }, (_, i) => (255 - i).toString(16).toUpperCase().padStart(2, "0")).join(":");

const get = (url: string, env: Record<string, unknown> = BASE, method = "GET") =>
  worker.fetch(new Request(url, { method, headers: { "CF-Connecting-IP": "203.0.113.9" } }), env, ctx);

function assertServed(answer: Response) {
  assert.equal(answer.status, 200);
  assert.equal(answer.headers.get("content-type"), "application/json");
  assert.equal(answer.headers.get("cache-control"), "public, max-age=3600");
  assert.equal(answer.headers.get("location"), null, "never a redirect: Apple's and Google's verifiers follow none");
  assert.equal(answer.headers.get("content-security-policy"), null, "no pairing-page CSP on JSON");
  assert.equal(answer.headers.get("x-content-type-options"), "nosniff");
  assert.equal(answer.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
}

test("AASA: 200 JSON, an hour's public cache, the Pill app claiming /pair/* (components and legacy paths)", async () => {
  const answer = await get(AASA);
  assertServed(answer);
  assert.deepEqual(await answer.json(), {
    applinks: {
      apps: [],
      details: [
        {
          appIDs: ["3GZZD2DPDP.dev.pill.app"],
          components: [{ "/": "/pair/*" }],
          appID: "3GZZD2DPDP.dev.pill.app",
          paths: ["/pair/*"],
        },
      ],
    },
  });
});

test("AASA: HEAD answers as GET does", async () => {
  assertServed(await get(AASA, BASE, "HEAD"));
});

test("AASA: APPLE_APP_IDS overrides the default, one detail per id, malformed and repeated ids left out", async () => {
  const env = { ...BASE, APPLE_APP_IDS: " ABCDE12345.dev.pill.app , nope, ABCDE12345.dev.pill.app,ZYXWV98765.dev.pill.app.beta,abcde12345.lower.case" };
  const body = (await (await get(AASA, env)).json()) as { applinks: { details: { appID: string; appIDs: string[] }[] } };
  assert.deepEqual(
    body.applinks.details.map((d) => [d.appID, d.appIDs]),
    [
      ["ABCDE12345.dev.pill.app", ["ABCDE12345.dev.pill.app"]],
      ["ZYXWV98765.dev.pill.app.beta", ["ZYXWV98765.dev.pill.app.beta"]],
    ],
  );
});

test("AASA: a blank APPLE_APP_IDS keeps the default; all-malformed serves no details rather than a guess", () => {
  assert.deepEqual(wk.appleAppIds({}), ["3GZZD2DPDP.dev.pill.app"]);
  assert.deepEqual(wk.appleAppIds({ APPLE_APP_IDS: "" }), ["3GZZD2DPDP.dev.pill.app"]);
  assert.deepEqual(wk.appleAppIds({ APPLE_APP_IDS: " , ," }), ["3GZZD2DPDP.dev.pill.app"]);
  assert.deepEqual(wk.appleAppIds({ APPLE_APP_IDS: "dev.pill.app,3GZZD2DPDP" }), []);
});

test("assetlinks: [] when no fingerprint is configured (unset, blank, or only malformed)", async () => {
  for (const value of [undefined, "", " , ", "not-a-fingerprint", "AB:CD", FP1.slice(0, -3)]) {
    const env = value === undefined ? BASE : { ...BASE, ANDROID_APP_LINK_SHA256_FINGERPRINTS: value };
    const answer = await get(ASSETLINKS, env);
    assertServed(answer);
    assert.deepEqual(await answer.json(), [], String(value));
  }
});

test("assetlinks: dev.pill.app with handle_all_urls and every configured fingerprint, normalised", async () => {
  const bare = FP2.replace(/:/g, "").toLowerCase();
  const env = { ...BASE, ANDROID_APP_LINK_SHA256_FINGERPRINTS: ` ${FP1.toLowerCase()} ,${bare},bogus,${FP1}` };
  const answer = await get(ASSETLINKS, env);
  assertServed(answer);
  assert.deepEqual(await answer.json(), [
    {
      relation: ["delegate_permission/common.handle_all_urls"],
      target: { namespace: "android_app", package_name: "dev.pill.app", sha256_cert_fingerprints: [FP1, FP2] },
    },
  ]);
});

test("assetlinks: HEAD answers as GET does", async () => {
  assertServed(await get(ASSETLINKS, { ...BASE, ANDROID_APP_LINK_SHA256_FINGERPRINTS: FP1 }, "HEAD"));
});

test("fingerprints: colons must group bytes; 64 bare hex digits are accepted", () => {
  assert.deepEqual(wk.androidFingerprints({ ANDROID_APP_LINK_SHA256_FINGERPRINTS: FP1.replace(/:/g, "") }), [FP1]);
  const misgrouped = `${FP1.replace(/:/g, "").slice(0, 3)}:${FP1.replace(/:/g, "").slice(3)}`;
  assert.deepEqual(wk.androidFingerprints({ ANDROID_APP_LINK_SHA256_FINGERPRINTS: misgrouped }), []);
});

test("the well-known routes answer GET and HEAD only", async () => {
  for (const url of [AASA, ASSETLINKS]) {
    for (const method of ["POST", "PUT", "DELETE"]) {
      assert.equal((await get(url, BASE, method)).status, 405, `${method} ${url}`);
    }
  }
});

test("other /.well-known paths and near misses are 404", async () => {
  for (const path of [
    "/.well-known/",
    "/.well-known/security.txt",
    "/.well-known/apple-app-site-association.json",
    "/.well-known/apple-app-site-association/",
    "/.well-known/assetlinks",
    "/apple-app-site-association",
    "/.well-known/apple-app-site-association/x",
  ]) {
    assert.equal((await get(`https://pill.link${path}`)).status, 404, path);
  }
});

test("the existing routes are untouched: /pair still redirects with its CSP, /healthz still no-store", async () => {
  const pair = await get(`https://pill.link/pair/${"a".repeat(32)}`);
  assert.equal(pair.status, 303);
  assert.ok(pair.headers.get("content-security-policy")?.includes("default-src 'none'"));
  const health = await get("https://pill.link/healthz");
  assert.equal(health.status, 200);
  assert.equal(health.headers.get("cache-control"), "no-store");
});
