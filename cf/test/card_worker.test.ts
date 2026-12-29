// The Worker's side of cards (src/index.ts): CARD_LIMITER before the hub id
// is read, the cards origin (308 there, nothing but cards and health on it),
// the protocol's refusals without waking the hub, and what is handed to the
// hub's object: the head it builds (Range passed through, nothing else of the
// caller's), the body, and the caller's address.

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

const { cardSecurityHeaders, decodeCardEnvelope, decodeRequestHead } = (await import(new URL("../src/card.ts", import.meta.url).href)) as typeof import("../src/card.ts");

type Worker = { fetch(request: Request, env: Record<string, unknown>, ctx: unknown): Promise<Response> };
const worker = ((await import(new URL("../src/index.ts", import.meta.url).href)) as { default: Worker }).default;

const HUB = "a".repeat(32);
const TOKEN = "Q2FyZHNBcmVQdWJsaWNMaW5r";
const CARD = `/c/${HUB}/${TOKEN}`;
const APP = "https://app.pill.link";
/** The relay's own card pages (and this stub object's answers): no scripts or forms, `'none'` for both. */
const CSP = `sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src 'none'; form-action 'none'; frame-ancestors 'self' ${APP}; base-uri 'none'`;
const ctx = { waitUntil: () => {}, passThroughOnException: () => {} };

/** A HUB_RELAY namespace whose object records what it is handed and answers `answer`. */
function relay(answer: () => Response = () => new Response("card", { headers: cardSecurityHeaders({ PILL_LINK_APP_URL: APP }) })) {
  const seen: { name: string; request: Request }[] = [];
  return {
    seen,
    idFromName: (name: string) => name,
    get: (name: string) => ({
      fetch: async (request: Request) => {
        // No region on record: the object named by the hub id serves the hub itself.
        if (request.url.endsWith("/region")) return new Response("not found", { status: 404 });
        seen.push({ name, request });
        return answer();
      },
    }),
  };
}

function limiter(success: boolean) {
  const keys: string[] = [];
  return { keys, limit: async ({ key }: { key: string }) => (keys.push(key), { success }) };
}

/** A relay that serves cards on its own origin (opted in), unless `extra` says otherwise. */
const base = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  PILL_LINK_PUBLIC_URL: "https://pill.link",
  PILL_LINK_APP_URL: APP,
  PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: "1",
  HUB_RELAY: relay(),
  ...extra,
});

function assertCardHeaders(answer: Response, what: string): void {
  assert.equal(answer.headers.get("content-security-policy"), CSP, what);
  assert.equal(answer.headers.get("referrer-policy"), "no-referrer", what);
  assert.equal(answer.headers.get("x-robots-tag"), "noindex, nofollow", what);
  assert.equal(answer.headers.get("x-content-type-options"), "nosniff", what);
  assert.equal(answer.headers.get("x-frame-options"), null, `${what}: frame-ancestors decides`);
}

test("CARD_LIMITER: 429 per address before the hub id is even read, with the card headers", async () => {
  for (const path of [CARD, "/c/NOPE/x", "/c"]) {
    const env = base({ CARD_LIMITER: limiter(false) });
    const answer = await worker.fetch(new Request(`https://pill.link${path}`, { headers: { "CF-Connecting-IP": "2001:db8::9" } }), env, ctx);
    assert.equal(answer.status, 429, path);
    assert.equal(answer.headers.get("cache-control"), "no-store");
    assertCardHeaders(answer, path);
    assert.deepEqual((env.CARD_LIMITER as { keys: string[] }).keys, ["2001:db8:0:0::/64"]);
    assert.equal((env.HUB_RELAY as ReturnType<typeof relay>).seen.length, 0, "the hub's object is never asked");
  }
});

test("CARD_LIMITER limits cards only", async () => {
  const card = limiter(false);
  const env = base({ CARD_LIMITER: card });
  assert.equal((await worker.fetch(new Request("https://pill.link/healthz"), env, ctx)).status, 200);
  assert.deepEqual(card.keys, []);
});

test("refused without waking the hub: bad paths 404, wrong methods 405 with Allow, long queries 414, big bodies 413", async () => {
  const env = base();
  const ask = (path: string, init?: RequestInit) => worker.fetch(new Request(`https://pill.link${path}`, init), env, ctx);
  for (const path of ["/c", `/c/${HUB}`, `/c/NOPE/${TOKEN}`, `${CARD}/other`, `${CARD}/assets/%2e%2e/x`]) {
    const answer = await ask(path);
    assert.equal(answer.status, 404, path);
    assertCardHeaders(answer, path);
  }
  const post = await ask(CARD, { method: "POST", body: "x" });
  assert.equal(post.status, 405);
  assert.equal(post.headers.get("allow"), "GET, HEAD");
  const put = await ask(`${CARD}/unlock`, { method: "PUT", body: "x" });
  assert.equal(put.status, 405);
  assert.equal(put.headers.get("allow"), "GET, HEAD, POST");
  assert.equal((await ask(`${CARD}?${"q".repeat(2049)}`)).status, 414);
  assert.equal((await ask(`${CARD}/unlock`, { method: "POST", body: new Uint8Array(65_537) })).status, 413);
  assert.equal((env.HUB_RELAY as ReturnType<typeof relay>).seen.length, 0);
});

test("the hub's object gets the head the Worker built (Range passed through), the body and the address: nothing else", async () => {
  const env = base();
  const answer = await worker.fetch(
    new Request(`https://pill.link${CARD}/assets/clip.mp4?v=3`, {
      headers: {
        Range: "bytes=0-1023",
        "CF-Connecting-IP": "203.0.113.9",
        "X-Pill-Card-Auth": "ok",
        // The caller's own claim of where the card is served: never passed on.
        "X-Pill-Card-Origin": "https://evil.example",
        Authorization: "Bearer nope",
        Cookie: "pill_card=s",
      },
    }),
    env,
    ctx,
  );
  assert.equal(answer.status, 200);
  assert.equal(await answer.text(), "card");
  assertCardHeaders(answer, "the object's answer");
  assert.equal(answer.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains");
  const { seen } = env.HUB_RELAY as ReturnType<typeof relay>;
  assert.equal(seen.length, 1);
  assert.equal(seen[0]!.name, HUB);
  const forwarded = seen[0]!.request;
  assert.equal(new URL(forwarded.url).pathname, `/c/${HUB}`);
  assert.equal(forwarded.headers.get("cf-connecting-ip"), "203.0.113.9");
  // Where the card is served (for its CSP): this request's own origin, the caller's header ignored.
  assert.equal(forwarded.headers.get("x-pill-card-origin"), "https://pill.link");
  for (const name of forwarded.headers.keys()) {
    assert.ok(["cf-connecting-ip", "content-length", "content-type", "x-pill-card-origin"].includes(name), `${name} is not the caller's to pass`);
  }
  const envelope = decodeCardEnvelope(new Uint8Array(await forwarded.arrayBuffer()));
  assert.ok(envelope);
  assert.equal(envelope.body.length, 0, "a GET's body is never passed on");
  assert.deepEqual(decodeRequestHead(new TextDecoder().decode(envelope.head)), {
    method: "GET",
    token: TOKEN,
    path: "/assets/clip.mp4",
    query: "v=3",
    origin: "https://pill.link",
    headers: [
      ["cookie", "pill_card=s"],
      ["range", "bytes=0-1023"],
    ],
  });
});

test("POST /unlock passes its body on", async () => {
  const env = base();
  await worker.fetch(
    new Request(`https://pill.link${CARD}/unlock`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "password=hunter2",
    }),
    env,
    ctx,
  );
  const forwarded = (env.HUB_RELAY as ReturnType<typeof relay>).seen[0]!.request;
  const envelope = decodeCardEnvelope(new Uint8Array(await forwarded.arrayBuffer()));
  assert.equal(new TextDecoder().decode(envelope!.body), "password=hunter2");
  assert.equal(decodeRequestHead(new TextDecoder().decode(envelope!.head))?.method, "POST");
});

test("PILL_LINK_CARDS_ORIGIN: cards elsewhere are a 308 there; the cards host answers cards and health only", async () => {
  const env = base({ PILL_LINK_CARDS_ORIGIN: "https://cards.pill.link" });
  const moved = await worker.fetch(new Request(`https://pill.link${CARD}/og.png?v=2`), env, ctx);
  assert.equal(moved.status, 308);
  assert.equal(moved.headers.get("location"), `https://cards.pill.link${CARD}/og.png?v=2`);
  assert.equal(moved.headers.get("cache-control"), "no-store");
  assert.equal((env.HUB_RELAY as ReturnType<typeof relay>).seen.length, 0, "the hub is not woken for a redirect");

  const served = await worker.fetch(new Request(`https://cards.pill.link${CARD}`), env, ctx);
  assert.equal(served.status, 200);
  const head = decodeRequestHead(
    new TextDecoder().decode(
      decodeCardEnvelope(new Uint8Array(await (env.HUB_RELAY as ReturnType<typeof relay>).seen[0]!.request.arrayBuffer()))!.head,
    ),
  );
  assert.equal(head?.origin, "https://cards.pill.link", "the hub writes absolute URLs on the cards origin");
  assert.equal(
    (env.HUB_RELAY as ReturnType<typeof relay>).seen[0]!.request.headers.get("x-pill-card-origin"),
    "https://cards.pill.link",
    "the card's CSP names the cards origin",
  );

  for (const path of ["/", `/pair/${HUB}`, `/secret/${HUB}`, `/v1/hub/${HUB}/status`, `/v1/tunnel/${HUB}`, "/.well-known/assetlinks.json"]) {
    assert.equal((await worker.fetch(new Request(`https://cards.pill.link${path}`), env, ctx)).status, 404, path);
  }
  assert.equal((await worker.fetch(new Request("https://cards.pill.link/healthz"), env, ctx)).status, 200);
  // The relay's own host is untouched.
  assert.equal((await worker.fetch(new Request("https://pill.link/"), env, ctx)).status, 200);
});

test("the CSP's served origin is the head's origin, as on the Rust relay: cards origin, else public URL, else the request's", async () => {
  const cases: [Record<string, unknown>, string, string][] = [
    // Cards on the relay's own origin, with a public URL: that, whatever host the request came in on.
    [{}, `https://pill.link${CARD}`, "https://pill.link"],
    [{}, `https://relay.example:8443${CARD}/action`, "https://pill.link"],
    // No public URL: the request's own origin.
    [{ PILL_LINK_PUBLIC_URL: undefined }, `http://127.0.0.1:8787${CARD}/action`, "http://127.0.0.1:8787"],
    // A cards origin: always that.
    [{ PILL_LINK_CARDS_ORIGIN: "https://cards.pill.link" }, `https://cards.pill.link${CARD}`, "https://cards.pill.link"],
  ];
  for (const [extra, url, want] of cases) {
    const env = base(extra);
    const post = url.endsWith("/action");
    await worker.fetch(new Request(url, post ? { method: "POST", body: "{}" } : {}), env, ctx);
    const forwarded = (env.HUB_RELAY as ReturnType<typeof relay>).seen[0]!.request;
    assert.equal(forwarded.headers.get("x-pill-card-origin"), want, url);
    const head = decodeRequestHead(new TextDecoder().decode(decodeCardEnvelope(new Uint8Array(await forwarded.arrayBuffer()))!.head));
    assert.equal(head?.origin, want, `${url}: the head and the CSP name one origin`);
  }
});

test("answers that are not cards still carry X-Frame-Options DENY", async () => {
  const answer = await worker.fetch(new Request("https://pill.link/healthz"), base(), ctx);
  assert.equal(answer.headers.get("x-frame-options"), "DENY");
});

test("CARD_LIMITER's 429 says when to come back (60 s), as the Rust relay's", async () => {
  const answer = await worker.fetch(new Request(`https://pill.link${CARD}`), base({ CARD_LIMITER: limiter(false) }), ctx);
  assert.equal(answer.status, 429);
  assert.equal(answer.headers.get("retry-after"), "60");
});

test("only a card path the protocol allows is sent on to the cards origin: anything else is a 404 where it was asked", async () => {
  const env = base({ PILL_LINK_CARDS_ORIGIN: "https://cards.pill.link" });
  for (const path of [`/c/${HUB}/short`, `${CARD}/elsewhere`, `${CARD}/assets/a%2Fb`, "/c/NOPE/x"]) {
    const answer = await worker.fetch(new Request(`https://pill.link${path}`), env, ctx);
    assert.equal(answer.status, 404, path);
    assert.equal(answer.headers.get("location"), null, path);
  }
});

test("a cards origin that is the relay's own counts as unset: the relay's routes keep answering", async () => {
  const env = base({ PILL_LINK_CARDS_ORIGIN: "https://pill.link" });
  assert.equal((await worker.fetch(new Request("https://pill.link/"), env, ctx)).status, 200);
  assert.equal((await worker.fetch(new Request(`https://pill.link/pair/${HUB}`), env, ctx)).status, 303);
  const served = await worker.fetch(new Request(`https://pill.link${CARD}`), env, ctx);
  assert.equal(served.status, 200, "served on the relay's own origin, never a 308 to itself");
});

test("cards are off by default: /c/… is a 404 that spends no limiter and wakes no hub", async () => {
  const limit = limiter(true);
  const env = base({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: undefined, CARD_LIMITER: limit });
  for (const [method, path] of [
    ["GET", CARD],
    ["GET", `${CARD}/og.png`],
    ["POST", `${CARD}/unlock`],
    ["GET", "/c/NOPE/x"],
  ] as const) {
    const answer = await worker.fetch(
      new Request(`https://pill.link${path}`, method === "POST" ? { method, body: "password=x" } : { method }),
      env,
      ctx,
    );
    assert.equal(answer.status, 404, path);
    assert.equal(answer.headers.get("cache-control"), "no-store", path);
    assertCardHeaders(answer, path);
  }
  assert.deepEqual(limit.keys, [], "no limiter call for a feature that is off");
  assert.equal((env.HUB_RELAY as ReturnType<typeof relay>).seen.length, 0, "no hub's object is woken");
  // The relay's own routes are untouched.
  assert.equal((await worker.fetch(new Request("https://pill.link/healthz"), env, ctx)).status, 200);
  assert.equal((await worker.fetch(new Request(`https://pill.link/pair/${HUB}`), env, ctx)).status, 303);
  // "0" or anything but 1/true keeps them off.
  for (const off of ["0", "false", "yes", ""]) {
    const answer = await worker.fetch(new Request(`https://pill.link${CARD}`), base({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: off }), ctx);
    assert.equal(answer.status, 404, off);
  }
});

test("cards are on with a cards origin, or with the opt-in for the relay's own origin", async () => {
  const withOrigin = base({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: undefined, PILL_LINK_CARDS_ORIGIN: "https://cards.pill.link" });
  assert.equal((await worker.fetch(new Request(`https://cards.pill.link${CARD}`), withOrigin, ctx)).status, 200);
  assert.equal((await worker.fetch(new Request(`https://pill.link${CARD}`), withOrigin, ctx)).status, 308);
  for (const on of ["1", "true", "TRUE"]) {
    const env = base({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: on });
    assert.equal((await worker.fetch(new Request(`https://pill.link${CARD}`), env, ctx)).status, 200, on);
    assert.equal((env.HUB_RELAY as ReturnType<typeof relay>).seen.length, 1, on);
  }
});

test("with no public URL the cards host still answers nothing but cards and health", async () => {
  // Compared only against configured origins: the request's own origin on the cards host would always match.
  const env = base({
    PILL_LINK_PUBLIC_URL: undefined,
    PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: undefined,
    PILL_LINK_CARDS_ORIGIN: "https://cards.example.com",
  });
  for (const path of [`/pair/${HUB}`, `/secret/${HUB}`, `/v1/hub/${HUB}/status`, `/v1/tunnel/${HUB}`, "/"]) {
    assert.equal((await worker.fetch(new Request(`https://cards.example.com${path}`), env, ctx)).status, 404, path);
  }
  assert.equal((await worker.fetch(new Request("https://cards.example.com/healthz"), env, ctx)).status, 200);
  assert.equal((await worker.fetch(new Request(`https://cards.example.com${CARD}`), env, ctx)).status, 200);
  const moved = await worker.fetch(new Request(`https://relay.example.com${CARD}`), env, ctx);
  assert.equal(moved.status, 308);
  assert.equal(moved.headers.get("location"), `https://cards.example.com${CARD}`);
});

test("the cards host is the cards host on every port, and only its own port when it shares the relay's hostname", async () => {
  const env = base({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: undefined, PILL_LINK_CARDS_ORIGIN: "https://cards.example.com" });
  for (const path of ["/", `/pair/${HUB}`, `/secret/${HUB}`, `/v1/hub/${HUB}/status`, `/v1/tunnel/${HUB}`, `/d/${HUB}/x`]) {
    assert.equal((await worker.fetch(new Request(`https://cards.example.com:8443${path}`), env, ctx)).status, 404, path);
  }
  assert.equal((env.HUB_RELAY as ReturnType<typeof relay>).seen.length, 0, "no hub's object is woken");
  // A relay on another port of the cards hostname keeps its routes, and its cards still move off it.
  const shared = base({
    PILL_LINK_PUBLIC_URL: "https://h.example.com:8443",
    PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: undefined,
    PILL_LINK_CARDS_ORIGIN: "https://h.example.com",
  });
  assert.equal((await worker.fetch(new Request("https://h.example.com:8443/"), shared, ctx)).status, 200);
  assert.equal((await worker.fetch(new Request("https://h.example.com/"), shared, ctx)).status, 404);
  const moved = await worker.fetch(new Request(`https://h.example.com:8443${CARD}`), shared, ctx);
  assert.equal(moved.status, 308);
  assert.equal(moved.headers.get("location"), `https://h.example.com${CARD}`);
});
