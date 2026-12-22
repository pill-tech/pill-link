// The Worker's side of downloads (src/index.ts): CARD_LIMITER before the hub
// id is read, 405 / 404 / 414 without waking the hub, always on the relay's
// own origin (no cards gate, never a 308 to the cards origin, whose host
// answers 404), and what is handed to the hub's object: the `/d` head it
// builds (range and if-range only, no query, no body) and the address.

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

const { decodeCardEnvelope, decodeRequestHead } = (await import(new URL("../src/card.ts", import.meta.url).href)) as typeof import("../src/card.ts");
const { DOWNLOAD_CSP, downloadSecurityHeaders } = (await import(new URL("../src/download.ts", import.meta.url).href)) as typeof import("../src/download.ts");

type Worker = { fetch(request: Request, env: Record<string, unknown>, ctx: unknown): Promise<Response> };
const worker = ((await import(new URL("../src/index.ts", import.meta.url).href)) as { default: Worker }).default;

const HUB = "a".repeat(32);
const TOKEN = "Q2FyZHNBcmVQdWJsaWNMaW5r";
const LINK = `/d/${HUB}/${TOKEN}`;
const ctx = { waitUntil: () => {}, passThroughOnException: () => {} };

function relay() {
  const seen: { name: string; request: Request }[] = [];
  return {
    seen,
    idFromName: (name: string) => name,
    get: (name: string) => ({
      fetch: async (request: Request) => {
        seen.push({ name, request });
        return new Response("file", { headers: { "Content-Type": "application/zip", ...downloadSecurityHeaders() } });
      },
    }),
  };
}

function limiter(success: boolean) {
  const keys: string[] = [];
  return { keys, limit: async ({ key }: { key: string }) => (keys.push(key), { success }) };
}

/** A hosted relay with no cards settings at all: downloads are on regardless. */
const base = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  PILL_LINK_PUBLIC_URL: "https://pill.link",
  PILL_LINK_APP_URL: "https://app.pill.link",
  HUB_RELAY: relay(),
  ...extra,
});

const seen = (env: Record<string, unknown>) => (env.HUB_RELAY as ReturnType<typeof relay>).seen;

function assertDownloadHeaders(answer: Response, what: string): void {
  assert.equal(answer.headers.get("content-security-policy"), DOWNLOAD_CSP, what);
  assert.equal(answer.headers.get("x-content-type-options"), "nosniff", what);
  assert.equal(answer.headers.get("referrer-policy"), "no-referrer", what);
  assert.equal(answer.headers.get("x-robots-tag"), "noindex, nofollow", what);
  assert.equal(answer.headers.get("cache-control"), "private, no-store", what);
  assert.equal(answer.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains", what);
  assert.equal(answer.headers.get("x-frame-options"), "DENY", `${what}: never framed`);
}

async function handed(env: Record<string, unknown>, at = 0) {
  const request = seen(env)[at]!.request;
  const envelope = decodeCardEnvelope(new Uint8Array(await request.arrayBuffer()))!;
  return { request, envelope, head: decodeRequestHead(new TextDecoder().decode(envelope.head))! };
}

test("served on the relay's own origin with no cards settings: the object gets the /d head, nothing else of the caller's", async () => {
  const env = base();
  const answer = await worker.fetch(
    new Request(`https://pill.link${LINK}/Pill%20Build.ipa?cb=123&token=leak`, {
      headers: {
        Range: "bytes=0-1023",
        "If-Range": '"v3"',
        "CF-Connecting-IP": "203.0.113.9",
        Cookie: "pill_card=s",
        Authorization: "Bearer nope",
        Referer: "https://evil.example/",
        Origin: "https://evil.example",
        "X-Pill-Card-Origin": "https://evil.example",
        Accept: "*/*",
      },
    }),
    env,
    ctx,
  );
  assert.equal(answer.status, 200);
  assert.equal(await answer.text(), "file");
  assertDownloadHeaders(answer, "the object's answer");
  assert.equal(seen(env).length, 1);
  assert.equal(seen(env)[0]!.name, HUB);
  const { request, envelope, head } = await handed(env);
  assert.equal(new URL(request.url).pathname, `/d/${HUB}`);
  assert.equal(request.headers.get("cf-connecting-ip"), "203.0.113.9");
  for (const name of ["cookie", "authorization", "referer", "origin", "x-pill-card-origin", "range"]) {
    assert.equal(request.headers.get(name), null, name);
  }
  assert.equal(envelope.body.length, 0);
  assert.deepEqual(head, {
    method: "GET",
    token: TOKEN,
    path: "/d/Pill%20Build.ipa",
    query: "",
    origin: "https://pill.link",
    headers: [
      ["range", "bytes=0-1023"],
      ["if-range", '"v3"'],
    ],
  });
});

test("a bare link and HEAD pass on as /d", async () => {
  const env = base();
  assert.equal((await worker.fetch(new Request(`https://pill.link${LINK}`, { method: "HEAD" }), env, ctx)).status, 200);
  const { head } = await handed(env);
  assert.equal(head.path, "/d");
  assert.equal(head.method, "HEAD");
  assert.deepEqual(head.headers, []);
});

test("refused without waking the hub: bad paths 404, other methods 405 with Allow, long queries 414", async () => {
  const env = base();
  const ask = (path: string, init?: RequestInit) => worker.fetch(new Request(`https://pill.link${path}`, init), env, ctx);
  for (const path of [
    "/d",
    "/d/",
    `/d/${HUB}`,
    `/d/${HUB}/`,
    `${LINK}/`,
    `${LINK}/a/b`,
    `/d/NOPE/${TOKEN}`,
    `/d/${HUB}/short`,
    `${LINK}/a%2Fb`,
    `${LINK}/a%5Cb`,
    `${LINK}/a%00`,
    `${LINK}/%2e%2e`,
    `${LINK}/a%20b%2`,
  ]) {
    const answer = await ask(path);
    assert.equal(answer.status, 404, path);
    assert.equal(answer.headers.get("content-type"), "text/plain; charset=utf-8", path);
    assertDownloadHeaders(answer, path);
  }
  for (const method of ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"]) {
    for (const path of [LINK, "/d/x", "/d"]) {
      const answer = await ask(path, method === "POST" || method === "PUT" || method === "PATCH" ? { method, body: "x" } : { method });
      assert.equal(answer.status, 405, `${method} ${path}`);
      assert.equal(answer.headers.get("allow"), "GET, HEAD", `${method} ${path}`);
      assertDownloadHeaders(answer, `${method} ${path}`);
    }
  }
  assert.equal((await ask(`${LINK}?${"q".repeat(2049)}`)).status, 414);
  assert.equal((await ask(`${LINK}?${"q".repeat(2048)}`)).status, 200);
  assert.equal(seen(env).length, 1, "only the well-formed one woke the hub");
});

test("CARD_LIMITER: 429 per address before the hub id is even read, with the download headers", async () => {
  for (const path of [LINK, "/d/NOPE/x", "/d"]) {
    const env = base({ CARD_LIMITER: limiter(false) });
    const answer = await worker.fetch(new Request(`https://pill.link${path}`, { headers: { "CF-Connecting-IP": "2001:db8::9" } }), env, ctx);
    assert.equal(answer.status, 429, path);
    assert.equal(answer.headers.get("retry-after"), "60");
    assertDownloadHeaders(answer, path);
    assert.deepEqual((env.CARD_LIMITER as { keys: string[] }).keys, ["2001:db8:0:0::/64"]);
    assert.equal(seen(env).length, 0);
  }
});

test("with a cards origin set: still served on the relay's own origin, never a 308; the cards host answers 404", async () => {
  const env = base({ PILL_LINK_CARDS_ORIGIN: "https://cards.pill.link" });
  const served = await worker.fetch(new Request(`https://pill.link${LINK}/app.zip`), env, ctx);
  assert.equal(served.status, 200);
  assert.equal(served.headers.get("location"), null);
  const { head } = await handed(env);
  assert.equal(head.origin, "https://pill.link", "the relay's own origin, never the cards origin");
  for (const path of [LINK, `${LINK}/app.zip`, "/d", "/d/", `${LINK}/`]) {
    const answer = await worker.fetch(new Request(`https://cards.pill.link${path}`), env, ctx);
    assert.equal(answer.status, 404, path);
    assert.equal(answer.headers.get("location"), null, path);
    assert.equal(answer.headers.get("content-type"), "text/plain; charset=utf-8", path);
    assertDownloadHeaders(answer, `cards host ${path}`);
  }
  assert.equal(seen(env).length, 1, "the cards host never wakes a hub for a download");
});

test("on with cards off, with the relay-origin opt-in, and with no public URL alike", async () => {
  for (const extra of [
    {},
    { PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: "1" },
    { PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: "0" },
    { PILL_LINK_PUBLIC_URL: undefined },
  ]) {
    const env = base(extra);
    const answer = await worker.fetch(new Request(`http://127.0.0.1:8787${LINK}`), env, ctx);
    assert.equal(answer.status, 200, JSON.stringify(extra));
    const { head } = await handed(env);
    assert.equal(head.origin, extra.PILL_LINK_PUBLIC_URL === undefined && "PILL_LINK_PUBLIC_URL" in extra ? "http://127.0.0.1:8787" : "https://pill.link");
  }
});
