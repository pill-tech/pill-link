// The Worker's side of downloads (src/index.ts): CARD_LIMITER before the hub
// id is read, 405 / 404 / 414 without waking the hub, where they are served
// (the relay's own origin; with a downloads origin set, that host alone, the
// relay's own answering a 307 there or a 404), and what is handed to the hub's object: the `/d` head it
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
        // No region on record: the object named by the hub id serves the hub itself.
        if (request.url.endsWith("/region")) return new Response("not found", { status: 404 });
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

/** A relay with no cards or downloads settings at all: downloads are served on its own origin. */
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
  assert.equal(answer.headers.get("cache-control"), "private, no-store, no-transform", what);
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

const DL = "https://dl.example.net";
const CARDS = "https://cards.example.org";
const CARD = `/c/${HUB}/${TOKEN}`;
const FILE = `${LINK}/Pill%20Setup@2x%2B1.dmg`;
/** What only the relay's own host answers. */
const RELAY_PATHS = [
  "/",
  `/pair/${HUB}`,
  `/secret/${HUB}`,
  `/v1/hub/${HUB}/status`,
  `/v1/hub/connect/${HUB}`,
  "/v1/hub/connect",
  `/v1/tunnel/${HUB}`,
  "/v1/push/send",
  "/.well-known/assetlinks.json",
  "/.well-known/apple-app-site-association",
  "/dx",
  "/nope",
];
const LIMITERS = ["CARD_LIMITER", "PAIR_LIMITER", "SECRET_LIMITER", "STATUS_LIMITER", "TUNNEL_LIMITER", "HUB_CONNECT_LIMITER", "PUSH_LIMITER"];

/** A relay with a downloads origin, no redirect, and limiters that count. */
const isolated = (extra: Record<string, unknown> = {}) =>
  base({ PILL_LINK_DOWNLOADS_ORIGIN: DL, ...Object.fromEntries(LIMITERS.map((name) => [name, limiter(true)])), ...extra });
/** The same, sending `/d/…` on its own host to the downloads origin. */
const redirecting = (extra: Record<string, unknown> = {}) => isolated({ PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN: "1", ...extra });

const spent = (env: Record<string, unknown>, name = "CARD_LIMITER") => (env[name] as { keys: string[] }).keys.length;
const ask = (env: Record<string, unknown>, url: string, init?: RequestInit) => worker.fetch(new Request(url, init), env, ctx);

/** A well-formed download at `origin` is a bare 404: no hub woken, no redirect. */
async function assertNoDownloads(env: Record<string, unknown>, origin: string): Promise<void> {
  const before = seen(env).length;
  for (const method of ["GET", "HEAD"]) {
    for (const path of [LINK, FILE, `${FILE}?cb=1`]) {
      const answer = await ask(env, `${origin}${path}`, { method });
      const what = `${method} ${origin}${path}`;
      assert.equal(answer.status, 404, what);
      assert.equal(answer.headers.get("location"), null, what);
      assert.equal(answer.headers.get("content-type"), "text/plain; charset=utf-8", what);
      assertDownloadHeaders(answer, what);
    }
  }
  assert.equal(seen(env).length, before, `${origin}: no hub's object is woken`);
}

/** A download at `at` is served, with its range, and names `origin` to the hub. */
async function assertServed(env: Record<string, unknown>, at: string, origin: string): Promise<void> {
  const before = seen(env).length;
  const answer = await ask(env, `${at}${FILE}?cb=1`, { headers: { Range: "bytes=5-", "If-Range": '"v3"', Cookie: "a=1" } });
  assert.equal(answer.status, 200, at);
  assertDownloadHeaders(answer, at);
  assert.equal(seen(env).length, before + 1, at);
  assert.equal(seen(env)[before]!.name, HUB, "the same object the hub dialed, whatever the host");
  const { head } = await handed(env, before);
  assert.equal(head.origin, origin, `${at}: the head names where it is served`);
  assert.equal(head.path, "/d/Pill%20Setup@2x%2B1.dmg");
  assert.deepEqual(head.headers, [["range", "bytes=5-"], ["if-range", '"v3"']]);
}

test("with no downloads origin the relay's own origin serves them, whatever the redirect setting", async () => {
  for (const unset of [undefined, "", "  "]) {
    for (const redirect of [undefined, "1"]) {
      const env = isolated({ PILL_LINK_DOWNLOADS_ORIGIN: unset, PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN: redirect });
      await assertServed(env, "https://pill.link", "https://pill.link");
    }
  }
});

test("with a downloads origin: served there; the relay's own host is a 404 that wakes no hub", async () => {
  for (const off of [undefined, "", "0", "false", "yes"]) {
    const env = isolated({ PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN: off });
    await assertNoDownloads(env, "https://pill.link");
    await assertNoDownloads(env, "https://pill-link.example.workers.dev");
    await assertServed(env, DL, DL);
  }
  await assertNoDownloads(isolated({ PILL_LINK_PUBLIC_URL: undefined }), "https://relay.example.com");
  await assertServed(isolated({ PILL_LINK_PUBLIC_URL: undefined }), DL, DL);
  // The relay's own routes are untouched.
  assert.equal((await ask(isolated(), "https://pill.link/")).status, 200);
  assert.equal((await ask(isolated(), `https://pill.link/pair/${HUB}`)).status, 303);
});

test("redirect on: the relay's own host answers 307 to the same raw path on the downloads origin, without the hub", async () => {
  for (const on of ["1", "true", " TRUE "]) {
    const env = redirecting({ PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN: on });
    let asked = 0;
    for (const method of ["GET", "HEAD"]) {
      for (const [path, to] of [
        [LINK, LINK],
        [FILE, FILE],
        [`${FILE}?token=leak&next=https://evil.example`, FILE],
        [`${LINK}?${"q".repeat(2048)}`, LINK],
        [`${LINK}/a%0D%0AX-Evil%3A1`, `${LINK}/a%0D%0AX-Evil%3A1`],
      ]) {
        const answer = await ask(env, `https://pill.link${path}`, {
          method,
          headers: { "X-Forwarded-Host": "evil.example", Forwarded: "host=evil.example", Origin: "https://evil.example", Range: "bytes=0-" },
        });
        const what = `${method} ${path!.slice(0, 80)}`;
        assert.equal(answer.status, 307, what);
        assert.equal(answer.headers.get("location"), `${DL}${to}`, what);
        assertDownloadHeaders(answer, what);
        assert.equal(await answer.text(), "", `${what}: not one byte`);
        asked += 1;
      }
    }
    assert.equal(seen(env).length, 0, "no hub's object is woken: a one-shot link is not spent on the way");
    assert.equal(spent(env), asked, "limited as any download");
    // The hop it leads to serves it.
    await assertServed(env, DL, DL);
  }
  // The relay's own host on another port is still the relay's own.
  const port = await ask(redirecting(), `https://pill.link:8443${LINK}`);
  assert.equal(port.status, 307);
  assert.equal(port.headers.get("location"), `${DL}${LINK}`);
  await assertNoDownloads(isolated(), "https://pill.link:8443");
  // Another host of the relay's (its workers.dev one) never names the target.
  const other = await ask(redirecting(), `https://evil.example${LINK}`);
  assert.equal(other.headers.get("location"), `${DL}${LINK}`);
});

test("redirect on: the rate, the method, the path and the query are checked before it", async () => {
  const env = redirecting();
  for (const method of ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"]) {
    const answer = await ask(env, `https://pill.link${LINK}`, method === "DELETE" || method === "OPTIONS" ? { method } : { method, body: "x" });
    assert.equal(answer.status, 405, method);
    assert.equal(answer.headers.get("allow"), "GET, HEAD", method);
    assert.equal(answer.headers.get("location"), null, method);
    assertDownloadHeaders(answer, method);
  }
  for (const path of [
    "/d",
    "/d/",
    "/d//evil.example",
    "/d//evil.example/x",
    `/d/${HUB}`,
    `${LINK}/`,
    `${LINK}/a/b`,
    `/d/NOPE/${TOKEN}`,
    `/d/${HUB}/short`,
    `${LINK}/a%2Fb`,
    `${LINK}/a%5Cb`,
    `${LINK}/%2e%2e`,
    `${LINK}/@evil.example/x`,
  ]) {
    const answer = await ask(env, `https://pill.link${path}`);
    assert.equal(answer.status, 404, path);
    assert.equal(answer.headers.get("location"), null, path);
    assertDownloadHeaders(answer, path);
  }
  const long = await ask(env, `https://pill.link${LINK}?${"q".repeat(2049)}`);
  assert.equal(long.status, 414);
  assert.equal(long.headers.get("location"), null);
  const limited = await ask(redirecting({ CARD_LIMITER: limiter(false) }), `https://pill.link${LINK}`);
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("location"), null);
  assert.equal(seen(env).length, 0);
});

test("the downloads host answers downloads and health only, waking and spending nothing for the rest", async () => {
  for (const extra of [
    {},
    { PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN: "1" },
    // Cards on by opt-in, or on another host: never on this one, and never a 308 from it.
    { PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: "1" },
    { PILL_LINK_CARDS_ORIGIN: CARDS },
    { PILL_LINK_PUBLIC_URL: undefined },
  ]) {
    // `host.` is the same host, fully qualified, and Cloudflare delivers its other HTTPS ports to a Worker too.
    for (const origin of [DL, `${DL}.`, "https://DL.example.net:443", `${DL}:8443`, `${DL}.:2053`]) {
      const env = isolated(extra);
      for (const path of [...RELAY_PATHS, "/c", "/c/", CARD, `${CARD}/og.png`]) {
        for (const init of [{}, { method: "POST", body: "{}" }, { headers: { Upgrade: "websocket" } }]) {
          const answer = await ask(env, `${origin}${path}`, init);
          assert.equal(answer.status, 404, `${origin}${path} ${JSON.stringify(extra)}`);
          assert.equal(answer.headers.get("location"), null, path);
        }
      }
      assert.equal(seen(env).length, 0, `${origin}: no hub's object is woken`);
      for (const name of LIMITERS) assert.equal(spent(env, name), 0, `${origin}: ${name} is not spent`);
      assert.equal((await ask(env, `${origin}/healthz`)).status, 200);
      await assertServed(env, origin, DL);
      // Its own refusals are the download route's, never a redirect to itself.
      const refused = await ask(env, `${origin}${LINK}`, { method: "POST", body: "x" });
      assert.equal(refused.status, 405);
      assert.equal((await ask(env, `${origin}/d/x`)).status, 404);
    }
  }
});

test("a cards origin beside it: each host answers its own kind only", async () => {
  for (const make of [isolated, redirecting]) {
    const env = make({ PILL_LINK_CARDS_ORIGIN: CARDS });
    await assertNoDownloads(env, CARDS);
    await assertNoDownloads(env, `${CARDS}:8443`);
    assert.equal(spent(env), 0, "the cards host's 404 spends nothing");
    await assertServed(env, DL, DL);
    assert.equal((await ask(env, `${CARDS}${CARD}`)).status, 200);
    assert.equal((await ask(env, `${DL}${CARD}`)).status, 404);
    assert.equal((await ask(env, `https://pill.link${CARD}`)).headers.get("location"), `${CARDS}${CARD}`, "cards still move there");
  }
});

test("an unusable or conflicting downloads origin fails closed: no host serves or redirects a download", async () => {
  for (const bad of [
    "https://pill.link",
    "http://pill.link",
    "https://pill.link.",
    "https://pill.link:8443",
    "https://app.pill.link",
    "https://secrets.pill.link",
    CARDS,
    "http://cards.example.org",
    "not a url",
    `${DL}/files`,
    `${DL}.`,
  ]) {
    for (const make of [isolated, redirecting]) {
      const env = make({
        PILL_LINK_DOWNLOADS_ORIGIN: bad,
        PILL_LINK_CARDS_ORIGIN: CARDS,
        PILL_LINK_SECRETS_URL: "https://secrets.pill.link",
      });
      for (const origin of ["https://pill.link", "https://pill.link:8443", "https://app.pill.link", "https://secrets.pill.link", CARDS, DL]) {
        await assertNoDownloads(env, origin);
      }
      // The relay itself keeps answering, and so do its cards.
      assert.equal((await ask(env, "https://pill.link/")).status, 200, bad);
      assert.equal((await ask(env, `https://pill.link/pair/${HUB}`)).status, 303, bad);
      assert.equal((await ask(env, `${CARDS}${CARD}`)).status, 200, bad);
    }
  }
});
