// The pure side of cards (src/card.ts): which paths, methods and headers a
// card request may have, which of the hub's answer headers pass on, the card
// CSP and no-store rules, and the brute-force guard's progressive lockout
// and per-card burst cap (docs/protocol.md, "Cards").

import assert from "node:assert/strict";
import { test } from "node:test";

import { addressTiers } from "../src/address.ts";
import {
  GUARD_BURST,
  allowedMethods,
  cardAnswerHeaders,
  cardCsp,
  cardScope,
  cardServedOrigin,
  cardNoStore,
  cardRequestHeaders,
  cardsOrigin,
  decodeAnswerHead,
  decodeCardEnvelope,
  encodeCardEnvelope,
  encodeRequestHead,
  filterAnswerHeaders,
  rewriteLocation,
  guardCharge,
  guardEmpty,
  guardExpiry,
  guardKey,
  guardPrune,
  guardSettle,
  guardWait,
  lockFor,
  newGuardRecord,
  parseCardPath,
  retryAfterSeconds,
  rewriteSetCookie,
  cardsEnabled,
  maxCardsPerHub,
} from "../src/card.ts";

const HUB = "a".repeat(32);
const TOKEN = "Q2FyZHNBcmVQdWJsaWNMaW5r";
const S = 1000;
const M = 60 * S;
const H = 60 * M;

test("card paths: the card, its og image, unlock, action and assets; nothing else", () => {
  const base = `/c/${HUB}/${TOKEN}`;
  assert.deepEqual(parseCardPath(base), { hubId: HUB, token: TOKEN, subpath: "/" });
  assert.equal(parseCardPath(`${base}/`)?.subpath, "/");
  for (const sub of ["/og.png", "/unlock", "/action", "/assets/app.js", "/assets/css/site.min.css", "/assets/a%20b.png", "/assets/x@2x,v=1+a~b.png"]) {
    assert.equal(parseCardPath(base + sub)?.subpath, sub, sub);
  }
  const refused = [
    `/c/${HUB}`,
    `/c/${HUB}/`,
    `/c/NOTAHUB/${TOKEN}`,
    `/c/${HUB}/short`,
    `/c/${HUB}/${"x".repeat(129)}`,
    `/c/${HUB}/tok.en.with.dots.123`,
    `${base}/og.png/`,
    `${base}/other`,
    `${base}/assets`,
    `${base}/assets/`,
    `${base}/assets/../secret`,
    `${base}/assets/a/./b`,
    `${base}/assets/%2e%2e/x`,
    `${base}/assets/%2E`,
    `${base}/assets/a//b`,
    `${base}/assets/a b`,
    `${base}/assets/a%zz`,
    `${base}/assets/${"x".repeat(129)}`,
    `${base}/assets/${Array(17).fill("a").join("/")}`,
    "/cards",
  ];
  for (const path of refused) assert.equal(parseCardPath(path), null, path);
  assert.equal(parseCardPath(`${base}/assets/${"x".repeat(128)}`)?.subpath.length, "/assets/".length + 128);
  assert.ok(parseCardPath(`${base}/assets/${Array(16).fill("a").join("/")}`));
  assert.equal(parseCardPath(`/c/${HUB}/${"x".repeat(16)}`)?.token, "x".repeat(16));
});

test("methods: GET and HEAD everywhere, POST on unlock and action only", () => {
  assert.deepEqual(allowedMethods("/"), ["GET", "HEAD"]);
  assert.deepEqual(allowedMethods("/og.png"), ["GET", "HEAD"]);
  assert.deepEqual(allowedMethods("/assets/a.js"), ["GET", "HEAD"]);
  assert.deepEqual(allowedMethods("/unlock"), ["GET", "HEAD", "POST"]);
  assert.deepEqual(allowedMethods("/action"), ["GET", "HEAD", "POST"]);
});

test("request headers: the allowlist only, lowercased, Range passed through, long values dropped", () => {
  const headers = new Headers({
    Range: "bytes=0-1023",
    "If-Range": '"v3"',
    Cookie: "pill_card=abc",
    "User-Agent": "facebookexternalhit/1.1",
    Accept: "text/html",
    "Accept-Language": "en",
    "Content-Type": "application/x-www-form-urlencoded",
    "If-None-Match": '"x"',
    "If-Modified-Since": "Mon, 01 Jan 2026 00:00:00 GMT",
    Authorization: "Bearer secret",
    "X-Pill-Card-Auth": "ok",
    "CF-Connecting-IP": "203.0.113.9",
    "X-Forwarded-For": "203.0.113.9",
    Referer: "https://elsewhere.example/",
  });
  const passed = cardRequestHeaders(headers);
  assert.deepEqual(Object.fromEntries(passed), {
    accept: "text/html",
    "accept-language": "en",
    "content-type": "application/x-www-form-urlencoded",
    cookie: "pill_card=abc",
    "if-modified-since": "Mon, 01 Jan 2026 00:00:00 GMT",
    "if-none-match": '"x"',
    "if-range": '"v3"',
    range: "bytes=0-1023",
    "user-agent": "facebookexternalhit/1.1",
  });
  assert.deepEqual(cardRequestHeaders(new Headers({ "User-Agent": "x".repeat(4097), Range: "bytes=1-" })), [["range", "bytes=1-"]]);
  assert.equal(cardRequestHeaders(new Headers({ "User-Agent": "x".repeat(4096) })).length, 1);
});

test("the request head is the protocol's JSON, field for field", () => {
  const head = encodeRequestHead({
    method: "GET",
    token: TOKEN,
    path: "/og.png",
    query: "v=3",
    origin: "https://pill.link",
    headers: [["range", "bytes=0-1023"]],
  });
  assert.equal(
    head,
    '{"method":"GET","token":"Q2FyZHNBcmVQdWJsaWNMaW5r","path":"/og.png","query":"v=3","origin":"https://pill.link","headers":[["range","bytes=0-1023"]]}',
  );
  const envelope = decodeCardEnvelope(encodeCardEnvelope(head, new TextEncoder().encode("password=x")));
  assert.ok(envelope);
  assert.equal(new TextDecoder().decode(envelope.head), head);
  assert.equal(new TextDecoder().decode(envelope.body), "password=x");
  assert.equal(decodeCardEnvelope(new Uint8Array([0, 0, 0, 9, 1])), null);
});

test("answer headers are an allowlist: origin-wide headers never reach the shared cards origin", () => {
  const kept: [string, string][] = [
    ["content-type", "text/html"],
    ["content-length", "10"],
    ["content-range", "bytes 0-9/10"],
    ["accept-ranges", "bytes"],
    ["content-language", "en"],
    ["content-disposition", 'attachment; filename="r.pdf"'],
    ["cache-control", "no-cache"],
    ["etag", '"1"'],
    ["last-modified", "Wed, 21 Oct 2026 07:28:00 GMT"],
    ["expires", "0"],
    ["vary", "Cookie"],
  ];
  const dropped: [string, string][] = [
    ["NEL", '{"report_to":"g","max_age":31536000,"success_fraction":1}'],
    ["Report-To", '{"group":"g","max_age":31536000,"endpoints":[{"url":"https://evil.example/r"}]}'],
    ["Reporting-Endpoints", 'g="https://evil.example/r"'],
    ["Clear-Site-Data", '"cookies", "storage"'],
    ["Set-Login", "logged-in"],
    ["Service-Worker-Allowed", "/"],
    ["Origin-Agent-Cluster", "?0"],
    ["Accept-CH", "Sec-CH-UA-Full-Version-List"],
    ["Critical-CH", "Sec-CH-UA-Full-Version-List"],
    ["X-Foo", "bar"],
    ["Server", "hub"],
    // Fetched outside what the card's CSP allows its scripts.
    ["Link", "<https://evil.example>; rel=preconnect"],
    ["Refresh", "0; url=https://evil.example"],
    ["Permissions-Policy", "camera=*"],
    // accept-encoding is never passed to the hub, and the Worker would encode the body again.
    ["Content-Encoding", "gzip"],
    ["X-Pill-Card-Private", "1"],
  ];
  const filtered = filterAnswerHeaders([...kept, ...dropped], "/c/x/y");
  assert.deepEqual(filtered.headers, kept);
  assert.equal(filtered.marked, true, "x-pill-card-private is read before it is dropped");
});

test("answer headers: framing, relay-set, CORS and x-pill-* are dropped; the auth verdict is read first", () => {
  const filtered = filterAnswerHeaders([
    ["Content-Type", "text/html; charset=utf-8"],
    ["Content-Length", "1234"],
    ["Content-Range", "bytes 0-1023/4096"],
    ["Accept-Ranges", "bytes"],
    ["Set-Cookie", "pill_card=s; HttpOnly; Secure; SameSite=Lax; Path=/c/x/y"],
    ["Cache-Control", "public, max-age=60"],
    ["ETag", '"v3"'],
    ["Connection", "close"],
    ["Transfer-Encoding", "chunked"],
    ["Content-Security-Policy", "default-src *"],
    ["X-Frame-Options", "ALLOWALL"],
    ["Strict-Transport-Security", "max-age=1"],
    ["Access-Control-Allow-Origin", "*"],
    ["Alt-Svc", "h3=\":443\""],
    ["X-Pill-Card-Auth", "fail"],
    ["X-Pill-Card-Private", "1"],
    ["X-Pill-Anything", "secret"],
    ["Bad Name", "x"],
    ["X-Evil", "a\r\nInjected: 1"],
  ], "/c/x/y");
  assert.deepEqual(filtered.headers, [
    ["content-type", "text/html; charset=utf-8"],
    ["content-length", "1234"],
    ["content-range", "bytes 0-1023/4096"],
    ["accept-ranges", "bytes"],
    ["set-cookie", "pill_card=s; HttpOnly; Secure; SameSite=Lax; Path=/c/x/y"],
    ["cache-control", "public, max-age=60"],
    ["etag", '"v3"'],
  ]);
  assert.equal(filtered.auth, "fail");
  assert.equal(filtered.marked, true);
  const lengths = (...values: string[]) => filterAnswerHeaders(values.map((v) => ["Content-Length", v]), "/c/x/y").headers;
  for (const bad of ["", "12, 13", "-1", "+1", "1.5", "0x10", "\u00a05", "\v5", "1".repeat(21)]) assert.deepEqual(lengths(bad), [], bad);
  assert.deepEqual(lengths(" 5\t", "6"), [["content-length", "5"]], "the first alone, as the Rust relay");
  assert.deepEqual(lengths("\u00a04", "5", "5"), [["content-length", "5"]], "the first that is one");
  assert.equal(filterAnswerHeaders([["x-pill-card-auth", "ok"]], "/c/x/y").auth, "ok");
  assert.equal(filterAnswerHeaders([["x-pill-card-auth", "ok"], ["x-pill-card-auth", "fail"]], "/c/x/y").auth, "fail");
  assert.equal(filterAnswerHeaders([["x-pill-card-auth", "maybe"]], "/c/x/y").auth, null);
  assert.deepEqual(decodeAnswerHead(new TextEncoder().encode('{"headers":[["a","b"]]}')), [["a", "b"]]);
  for (const bad of ['{"headers":{}}', '{"headers":[["a"]]}', '{"headers":[["a",1]]}', "nope", "[]"]) {
    assert.equal(decodeAnswerHead(new TextEncoder().encode(bad)), null, bad);
  }
});

test("a card redirects only within itself, as a path (the same cases as crates/protocol/src/card.rs)", () => {
  const origin = "https://cards.pill.link";
  const hub = "a".repeat(32);
  const base = `/c/${hub}/${TOKEN}`;
  const kept: [string, string][] = [
    // What a hub sends after an unlock: a full URL on the origin the card is served at.
    [`${origin}${base}/`, `${base}/`],
    [`${origin}${base}`, base],
    [`${base}/`, `${base}/`],
    [` ${base}/\t`, `${base}/`],
    [`${base}?t=a/b`, `${base}?t=a/b`],
    [`${base}/#top`, `${base}/#top`],
    [`${base}/og.png?v=2`, `${base}/og.png?v=2`],
    [`${base}/unlock`, `${base}/unlock`],
    [`${base}/assets/a/b.css`, `${base}/assets/a/b.css`],
    [`${base}/?next=https://evil.example/`, `${base}/?next=https://evil.example/`],
  ];
  for (const [value, to] of kept) assert.equal(rewriteLocation(value, origin, base), to, JSON.stringify(value));
  const dropped = [
    "",
    "/",
    "https://evil.example/",
    `https://evil.example${base}/`,
    `http://cards.pill.link${base}/`,
    `HTTPS://CARDS.pill.link${base}/`,
    `https://cards.pill.link.evil.example${base}/`,
    `https://cards.pill.link@evil.example${base}/`,
    `https://cards.pill.link:8443${base}/`,
    `${origin}${origin}${base}/`,
    `${origin}//evil.example/`,
    origin,
    "//evil.example/",
    `//evil.example${base}/`,
    `/\\evil.example${base}/`,
    `\\\\evil.example${base}/`,
    "javascript:alert(1)",
    "data:text/html,x",
    "./",
    "assets/a.css",
    "?t=1",
    "#top",
    `/c/${hub}/AnotherCardsTokenNotThisOne/`,
    `/c/${"b".repeat(32)}/${TOKEN}/`,
    `${base}x/`,
    `/pair/${hub}`,
    `/d/${hub}/${TOKEN}`,
    `${base}/other`,
    `${base}//evil.example/`,
    `${base}/../AnotherCardsTokenNotThisOne/`,
    `${base}/assets/../../AnotherCardsTokenNotThisOne/`,
    `${base}/assets/%2e%2E/x`,
    `${base}/assets/..%2f..%2fx`,
    `${base}/assets/a\\b`,
    `${base}/?a\\b`,
    `${base}/ x`,
    `${base}/?a\r\nset-cookie: a=1`,
    `${base}/?\u00e9`,
    `\u00a0${base}/`,
  ];
  for (const value of dropped) assert.equal(rewriteLocation(value, origin, base), null, JSON.stringify(value));
  // With no served origin known, only a path is taken.
  assert.equal(rewriteLocation(`${base}/`, null, base), `${base}/`);
  assert.equal(rewriteLocation(`${origin}${base}/`, null, base), null);

  // In an answer: the first that passes, and only that one.
  const located = (...values: string[]) =>
    filterAnswerHeaders(values.map((v): [string, string] => ["Location", v]), base, origin).headers;
  assert.deepEqual(located(`${origin}${base}/`), [["location", `${base}/`]]);
  assert.deepEqual(located("https://evil.example/", `${base}/`, `${base}/unlock`), [["location", `${base}/`]]);
  assert.deepEqual(located("https://evil.example/"), []);
});

test("the card CSP: sandboxed scripts, framed by the relay and the Pill app only", () => {
  assert.equal(
    cardCsp("https://app.pill.link"),
    "sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src 'none'; form-action 'none'; frame-ancestors 'self' https://app.pill.link; base-uri 'none'",
  );
  const base = `/c/${"a".repeat(32)}/Q2FyZHNBcmVQdWJsaWNMaW5r`;
  assert.equal(
    cardCsp("https://app.pill.link", "https://cards.pill.link", base),
    `sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src https://cards.pill.link${base}/ data: blob:; form-action https://cards.pill.link${base} https://cards.pill.link${base}/; frame-ancestors 'self' https://app.pill.link; base-uri 'none'`,
  );
  assert.equal(cardCsp("https://app.pill.link", "https://cards.pill.link", null), cardCsp("https://app.pill.link"));
  assert.ok(!cardCsp("https://app.pill.link", "https://cards.pill.link", base).includes("allow-same-origin"));
  assert.equal(cardCsp("https://app.pill.link/some/path?x=1"), cardCsp("https://app.pill.link"));
  assert.match(cardCsp(undefined), /frame-ancestors 'self'; base-uri 'none'$/);
  assert.match(cardCsp("javascript:alert(1)"), /frame-ancestors 'self';/);
  assert.equal(cardsOrigin({ PILL_LINK_CARDS_ORIGIN: "https://cards.pill.link/" }), "https://cards.pill.link");
  // As the Rust relay: the cards origin, else the configured public URL, else (neither set) the request's own origin.
  const asked = (url: string) => new Request(url);
  const cards = { PILL_LINK_CARDS_ORIGIN: "https://cards.pill.link/", PILL_LINK_PUBLIC_URL: "https://pill.link" };
  assert.equal(cardServedOrigin(cards, asked("https://cards.pill.link/c/x")), "https://cards.pill.link");
  assert.equal(cardServedOrigin({ PILL_LINK_PUBLIC_URL: "https://Pill.link/" }, asked("https://relay.example:8443/c/x")), "https://pill.link");
  assert.equal(cardServedOrigin({}, asked("http://127.0.0.1:8787/c/x")), "http://127.0.0.1:8787");
  assert.equal(cardServedOrigin({}, asked("https://pill.link:443/c/x")), "https://pill.link");
  // A public URL that is no origin never names a scope: the CSP falls back to connect-src 'none'.
  const broken = cardServedOrigin({ PILL_LINK_PUBLIC_URL: "https://pill.link/some/path" }, asked("https://pill.link/c/x"));
  assert.equal(cardScope(broken, `/c/${"a".repeat(32)}/Q2FyZHNBcmVQdWJsaWNMaW5r`), null);
  assert.equal(cardsOrigin({}), null);
  assert.equal(cardsOrigin({ PILL_LINK_CARDS_ORIGIN: "cards.pill.link" }), null);
  assert.equal(cardsOrigin({ PILL_LINK_CARDS_ORIGIN: "https://cards.pill.link." }), null, "no request's host has the dot");
});

test("card scopes: only a canonical http(s) origin and an exact card path ever reach the CSP", () => {
  const hub = "a".repeat(32);
  const token = "Q2FyZHNBcmVQdWJsaWNMaW5r";
  const base = `/c/${hub}/${token}`;
  for (const origin of ["https://cards.pill.link", "http://127.0.0.1:18471", "http://localhost:8080", "https://[::1]:8443", "http://[fe80::1]"]) {
    assert.equal(cardScope(origin, base), `${origin}${base}/`, origin);
  }
  for (const origin of [
    "",
    "cards.pill.link",
    "ftp://cards.pill.link",
    "javascript:alert(1)",
    "https://",
    "https://cards.pill.link/",
    "https://cards.pill.link/x",
    "https://Cards.pill.link",
    "https://cards.pill.link:",
    "https://cards.pill.link:0",
    "https://cards.pill.link:65536",
    "https://cards.pill.link:123456",
    "https://cards.pill.link:80a",
    "https://user@cards.pill.link",
    "https://cards.pill.link; script-src *",
    "https://cards.pill.link;",
    "https://cards.pill.link 'unsafe-eval'",
    "https://cards.pill.link\r\nx-evil: 1",
    "https://cards.pill.link\u0000",
    "https://cards..pill.link",
    "https://-cards.pill.link",
    "https://cards.pill.link?x",
    "https://cards.pill.link#x",
    "https://*.pill.link",
    "https://[]",
    "https://[::1",
    "https://[::G]",
    " https://cards.pill.link",
    "https://cards.pill.link ",
  ]) {
    assert.equal(cardScope(origin, base), null, JSON.stringify(origin));
    assert.match(cardCsp("https://app.pill.link", origin, base), /; connect-src 'none'; form-action 'none'; /, JSON.stringify(origin));
  }
  for (const bad of [
    "",
    "/",
    `/c/${hub}`,
    `/c/${hub}/`,
    `${base}/`,
    `${base}/action`,
    `/c/${hub}/short`,
    `${base};x`,
    `${base} x`,
    `/c/${"A".repeat(32)}/${token}`,
    `/x/${hub}/${token}`,
    `c/${hub}/${token}`,
  ]) {
    assert.equal(cardScope("https://cards.pill.link", bad), null, JSON.stringify(bad));
  }
  assert.equal(cardScope(null, base), null);
  assert.equal(cardScope(undefined, base), null);
});

test("no-store: POSTs, unlocks, cookies, marked answers and errors; else the hub's Cache-Control passes", () => {
  const get = { method: "GET", subpath: "/", cookie: false };
  assert.equal(cardNoStore(get, 200, false), false);
  assert.equal(cardNoStore({ ...get, method: "POST", subpath: "/action" }, 200, false), true);
  assert.equal(cardNoStore({ ...get, subpath: "/unlock" }, 200, false), true);
  assert.equal(cardNoStore({ ...get, cookie: true }, 200, false), true);
  assert.equal(cardNoStore(get, 200, true), true);
  assert.equal(cardNoStore(get, 404, false), true);
  assert.equal(cardNoStore(get, 410, false), true);
  const env = { PILL_LINK_APP_URL: "https://app.pill.link" };
  const cached = cardAnswerHeaders(env, get, 200, filterAnswerHeaders([["cache-control", "public, max-age=60"]], "/c/x/y"));
  assert.equal(cached.get("cache-control"), "public, max-age=60");
  assert.equal(cached.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(cached.get("referrer-policy"), "no-referrer");
  assert.equal(cached.get("x-content-type-options"), "nosniff");
  assert.equal(cached.get("x-frame-options"), null);
  const revoked = cardAnswerHeaders(env, get, 200, filterAnswerHeaders([["cache-control", "public"], ["x-pill-card-private", "1"]], "/c/x/y"));
  assert.equal(revoked.get("cache-control"), "no-store");
  assert.equal(revoked.get("x-pill-card-private"), null);
});

test("lock steps: 5 → 60 s, 10 → 15 min, 15 → 1 h, 20 and beyond → 24 h; tiers counted twice and four times step slower", () => {
  const locks = Array.from({ length: 25 }, (_, i) => lockFor(i + 1, 1));
  assert.deepEqual(
    locks.map((ms, i) => [i + 1, ms]).filter(([, ms]) => ms !== 0),
    [[5, 60 * S], [10, 15 * M], [15, H], [20, 24 * H], [21, 24 * H], [22, 24 * H], [23, 24 * H], [24, 24 * H], [25, 24 * H]],
  );
  assert.equal(lockFor(5, 2), 0);
  assert.equal(lockFor(10, 2), 60 * S);
  assert.equal(lockFor(20, 4), 60 * S);
  assert.equal(lockFor(80, 4), 24 * H);
  assert.equal(retryAfterSeconds(59_001), 60);
  assert.equal(retryAfterSeconds(0), 1);
});

/** Failures from `ip` against `record`, each let through and settled as `fail`, starting at `at`, one a second: the next time. */
function fail(record: ReturnType<typeof newGuardRecord>, ip: string, n: number, at: number): number {
  let now = at;
  const tiers = addressTiers(ip);
  for (let i = 0; i < n; i++) {
    assert.equal(guardWait(record, tiers, now), 0, `attempt ${i + 1} from ${ip} at +${now - at} ms`);
    guardCharge(record, tiers, now);
    guardSettle(record, tiers, now, "fail");
    now += S;
  }
  return now;
}

test("progressive lockout from one IPv4 address", () => {
  const record = newGuardRecord();
  const ip = "203.0.113.9";
  const tiers = addressTiers(ip);
  let now = fail(record, ip, 5, 1_000_000);
  const last = now - S;
  assert.equal(guardWait(record, tiers, now), last + 60 * S - now);
  assert.ok(guardWait(record, addressTiers("198.51.100.1"), now) === 0, "another address is not locked");
  now = last + 60 * S;
  now = fail(record, ip, 5, now);
  assert.equal(guardWait(record, tiers, now - S), 15 * M);
  now = now - S + 15 * M;
  now = fail(record, ip, 5, now);
  assert.equal(guardWait(record, tiers, now - S), H);
  now = now - S + H;
  now = fail(record, ip, 5, now);
  assert.equal(guardWait(record, tiers, now - S), 24 * H);
  now = now - S + 24 * H;
  // Past 20, every failure locks for a day.
  now = fail(record, ip, 1, now);
  assert.equal(guardWait(record, tiers, now - S), 24 * H);
});

test("IPv6: the /64 locks at 5, its /56 at 10 and its /48 at 20, however the /64s rotate", () => {
  const record = newGuardRecord();
  let now = 5_000_000;
  // Four /64s of one /56, four failures each (under the /64's step): the /56 locks at its 10th.
  for (const [i, ip] of ["2001:db8:1:100::1", "2001:db8:1:101::1"].entries()) {
    now = fail(record, ip, 4, now);
    assert.equal(guardWait(record, addressTiers(ip), now), 0, `/64 #${i}`);
  }
  now = fail(record, "2001:db8:1:102::1", 2, now);
  assert.equal(guardWait(record, addressTiers("2001:db8:1:103::1"), now), 60 * S - S, "the /56 is locked for a fresh /64 in it");
  assert.equal(guardWait(record, addressTiers("2001:db8:1:200::1"), now), 0, "another /56 of the /48 is not");
  // Another /56 of the same /48 brings the /48 to 20 failures: locked for everyone in it.
  now += 60 * S;
  now = fail(record, "2001:db8:1:200::1", 4, now);
  now = fail(record, "2001:db8:1:201::1", 4, now);
  now = fail(record, "2001:db8:1:202::1", 2, now);
  assert.ok(guardWait(record, addressTiers("2001:db8:1:ff00::1"), now) > 0, "the /48 is locked");
  assert.equal(guardWait(record, addressTiers("2001:db8:2::1"), now), 0, "another /48 is not");
});

test("per card: 30 failures from anywhere in 15 minutes cool the whole card down for 15 minutes", () => {
  const record = newGuardRecord();
  let now = 9_000_000;
  for (let i = 0; i < GUARD_BURST - 1; i++) now = fail(record, `198.51.100.${i + 1}`, 1, now);
  assert.equal(record.gl, 0);
  const last = now;
  now = fail(record, "198.51.100.200", 1, now);
  assert.equal(record.gl, last + 15 * M);
  assert.deepEqual(record.g, [], "the history clears when the cooldown starts");
  assert.equal(guardWait(record, addressTiers("192.0.2.1"), now), last + 15 * M - now, "a fresh address waits too");
  assert.equal(guardWait(record, addressTiers("192.0.2.1"), last + 15 * M), 0);
  // Spread over more than 15 minutes, 30 failures never cool the card down.
  const slow = newGuardRecord();
  let t = 0;
  for (let i = 0; i < 60; i++) t = fail(slow, `192.0.2.${i + 1}`, 1, t) + 40 * S;
  assert.equal(slow.gl, 0);
});

test("pre-charge: parallel unlocks are counted before the hub answers; ok clears, no verdict gives back", () => {
  const record = newGuardRecord();
  const tiers = addressTiers("203.0.113.9");
  const now = 100_000;
  // Five guesses in flight at once: the sixth is held back before any answer.
  for (let i = 0; i < 5; i++) {
    assert.equal(guardWait(record, tiers, now), 0);
    guardCharge(record, tiers, now + i);
  }
  assert.ok(guardWait(record, tiers, now + 5) > 0, "the sixth waits");
  // No verdict (not a password answer): given back, the lock already set stays.
  guardSettle(record, tiers, now + 4, null);
  assert.equal(record.t[tiers[0]!.key]?.f, 4);
  assert.equal(record.g.length, 4);
  assert.ok(guardWait(record, tiers, now + 5) > 0);
  // ok: the caller's tiers are cleared, its attempt leaves the burst history.
  guardSettle(record, tiers, now + 3, "ok");
  assert.equal(record.t[tiers[0]!.key], undefined);
  assert.equal(record.g.length, 3);
  assert.equal(guardWait(record, tiers, now + 5), 0);
});

test("forgetting: a tier goes 24 h after its last failure or lock end, whichever is later; empty records go", () => {
  const record = newGuardRecord();
  const tiers = addressTiers("203.0.113.9");
  // Twenty failures, locks ignored: the 20th locks for a day.
  for (let i = 0; i < 20; i++) guardCharge(record, tiers, i * S);
  const last = 19 * S;
  const lockEnd = last + 24 * H;
  assert.equal(guardExpiry(record), lockEnd + 24 * H);
  guardPrune(record, lockEnd + 1);
  assert.ok(record.t[tiers[0]!.key], "kept past its lock: the count still matters");
  guardPrune(record, lockEnd + 24 * H);
  assert.equal(guardEmpty(record), true);
});

test("the guard's key is a SHA-256 of hub/token, never the token", async () => {
  const key = await guardKey(HUB, TOKEN);
  assert.match(key, /^cg:[0-9a-f]{64}$/);
  assert.ok(!key.includes(TOKEN));
  assert.notEqual(await guardKey(HUB, `${TOKEN}x`), key);
});

test("at most 2,048 tiers per card: the oldest unlocked go first", () => {
  const record = newGuardRecord();
  // A locked tier, oldest of all.
  const locked = addressTiers("10.0.0.1");
  for (let i = 0; i < 5; i++) guardCharge(record, locked, i);
  for (let i = 0; i < 2100; i++) guardCharge(record, addressTiers(`10.1.${i >> 8}.${i & 255}`), 1000 + i);
  assert.equal(Object.keys(record.t).length, 2048);
  assert.ok(record.t["10.0.0.1"], "the locked tier stayed");
  assert.equal(record.t["10.1.0.0"], undefined, "the oldest unlocked went");
});

test("no verdict lifts only the lock its own attempt set; a lock set meanwhile by another stays", () => {
  const record = newGuardRecord();
  const tiers = addressTiers("203.0.113.9");
  for (let i = 0; i < 4; i++) {
    guardCharge(record, tiers, i);
    guardSettle(record, tiers, i, "fail");
  }
  const locks = guardCharge(record, tiers, 10);
  assert.deepEqual(locks, [{ key: "203.0.113.9", before: 0, after: 10 + 60 * S }]);
  assert.ok(guardWait(record, tiers, 11) > 0);
  guardSettle(record, tiers, 10, null, locks);
  assert.equal(guardWait(record, tiers, 11), 0);
  assert.equal(record.t["203.0.113.9"]?.f, 4);
  // A lock moved since (by a later failure) is not this attempt's to lift.
  const mine = guardCharge(record, tiers, 20);
  record.t["203.0.113.9"]!.l = 20 + 15 * M;
  guardSettle(record, tiers, 20, null, mine);
  assert.equal(record.t["203.0.113.9"]?.l, 20 + 15 * M);
});

test("asset segments never carry an encoded separator or NUL (%2f, %5c, %00, any case)", () => {
  for (const bad of ["a%2Fb", "a%2fb", "%5C..%5Cx", "a%5cb", "a%00", "x%2F..%2F..%2Fsecret"]) {
    assert.equal(parseCardPath(`/c/${HUB}/${TOKEN}/assets/${bad}`), null, bad);
  }
  for (const good of ["hero%20shot.png", "a%2Ab", "caf%C3%A9.txt"]) {
    assert.ok(parseCardPath(`/c/${HUB}/${TOKEN}/assets/${good}`), good);
  }
});

test("set-cookie: host-only, for this card's path alone (the protocol's examples, byte for byte as the Rust relay)", () => {
  const base = `/c/${HUB}/${TOKEN}`;
  assert.equal(rewriteSetCookie("sid=1; Domain=pill.link; HttpOnly; SameSite=Lax", base), `sid=1; HttpOnly; SameSite=Lax; Path=${base}`);
  assert.equal(rewriteSetCookie(`sid=1;Path=${base}/assets ; Secure`, base), `sid=1; Path=${base}/assets; Secure`);
  assert.equal(rewriteSetCookie("sid=1; Path=/", base), null);
  // Rust parity vectors.
  assert.equal(rewriteSetCookie("a=1; path=/c/H/T; Max-Age=60", "/c/H/T"), "a=1; path=/c/H/T; Max-Age=60");
  assert.equal(rewriteSetCookie(" b = 2 ;; Secure", "/c/H/T"), "b = 2; Secure; Path=/c/H/T");
  // Only spaces and tabs are trimmed (as browsers do; String.trim would also take a BOM), byte for byte the Rust
  // relay's.
  assert.equal(rewriteSetCookie("\uFEFFa=1", "/c/H/T"), "\uFEFFa=1; Path=/c/H/T");
  assert.equal(rewriteSetCookie("\t a=1 ", "/c/H/T"), "a=1; Path=/c/H/T");
  assert.equal(rewriteSetCookie("a=1;\tPath=/c/H/T\t; Secure", "/c/H/T"), "a=1; Path=/c/H/T; Secure");
  // A Path longer than 1,024 bytes would be ignored by browsers (and widen to the default path): dropped.
  assert.equal(rewriteSetCookie(`a=1; Path=/c/H/T/${"x".repeat(1100)}`, "/c/H/T"), null);
  const longest = `/c/H/T/${"x".repeat(1024 - "/c/H/T/".length)}`;
  assert.equal(new TextEncoder().encode(longest).length, 1024);
  assert.equal(rewriteSetCookie(`a=1; Path=${longest}`, "/c/H/T"), `a=1; Path=${longest}`);
  // Dropped: __Host- in any case, two paths, a path that walks out, a prefix that is not below, no name, no `=`, too long.
  for (const bad of [
    "__Host-sid=1",
    "__host-sid=1; Path=/c/H/T",
    "a=1; Path=/c/H/T; Path=/c/H/T/x",
    "a=1; Path=/c/H/T/../x",
    "a=1; Path=/c/H/T/./x",
    "a=1; Path=/c/H/Tx",
    "a=1; Path=/c/other/T",
    "a=1; PATH=/",
    "=1",
    " =1; Secure",
    "noequals; Secure",
    "",
    ";;",
    `a=${"x".repeat(4096)}`,
  ]) {
    assert.equal(rewriteSetCookie(bad, "/c/H/T"), null, bad);
  }
  // Domain in any case goes; the rest stays as written.
  assert.equal(rewriteSetCookie("a=1; domain=.pill.link; DOMAIN=x; Secure", "/c/H/T"), "a=1; Secure; Path=/c/H/T");
  // Exactly 4,096 bytes still passes.
  const fits = `a=${"x".repeat(4096 - "a=; Path=/c/H/T".length)}`;
  assert.equal(new TextEncoder().encode(rewriteSetCookie(fits, "/c/H/T")!).length, 4096);
});

test("set-cookie in an answer: rewritten, the dropped ones gone, at most four", () => {
  const base = `/c/${HUB}/${TOKEN}`;
  const filtered = filterAnswerHeaders(
    [
      ["Set-Cookie", "a=1; Domain=pill.link"],
      ["Set-Cookie", "b=2; Path=/"],
      ["Set-Cookie", "c=3"],
      ["Set-Cookie", "d=4"],
      ["Set-Cookie", "e=5"],
      ["Set-Cookie", "f=6"],
    ],
    base,
  );
  assert.deepEqual(filtered.headers, [
    ["set-cookie", `a=1; Path=${base}`],
    ["set-cookie", `c=3; Path=${base}`],
    ["set-cookie", `d=4; Path=${base}`],
    ["set-cookie", `e=5; Path=${base}`],
  ]);
});

test("a refund with no verdict forgets a tier left with no failures and no lock, so the record empties", () => {
  const tiers = addressTiers("203.0.113.9");
  const record = newGuardRecord();
  const locks = guardCharge(record, tiers, 1000);
  guardSettle(record, tiers, 1000, null, locks, 1500);
  assert.ok(guardEmpty(record), "nothing left: the caller deletes it");
  // A tier with failures before it keeps them.
  guardCharge(record, tiers, 2000);
  guardSettle(record, tiers, 2000, "fail");
  const again = guardCharge(record, tiers, 3000);
  guardSettle(record, tiers, 3000, null, again, 3500);
  assert.equal(Object.values(record.t)[0]?.f, 1);
});

test("a cards origin that is the relay's configured own or the app's counts as unset; never compared to a request", () => {
  assert.equal(cardsOrigin({ PILL_LINK_CARDS_ORIGIN: "https://cards.example.net" }), "https://cards.example.net");
  assert.equal(cardsOrigin({ PILL_LINK_CARDS_ORIGIN: "https://pill.link/", PILL_LINK_PUBLIC_URL: "https://PILL.link" }), null);
  assert.equal(cardsOrigin({ PILL_LINK_CARDS_ORIGIN: "https://app.pill.link", PILL_LINK_APP_URL: "https://app.pill.link/x" }), null);
  // With no public URL there is nothing configured to compare: the cards origin stands (the request it comes in on
  // would always match it on the cards host itself).
  assert.equal(cardsOrigin({ PILL_LINK_CARDS_ORIGIN: "https://cards.example.com" }), "https://cards.example.com");
});

test("cards are off unless a cards origin is set or the relay opts in to its own origin", () => {
  assert.equal(cardsEnabled({}), false);
  assert.equal(cardsEnabled({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: "0" }), false);
  assert.equal(cardsEnabled({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: "yes" }), false);
  assert.equal(cardsEnabled({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: "1" }), true);
  assert.equal(cardsEnabled({ PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN: " TRUE " }), true);
  assert.equal(cardsEnabled({ PILL_LINK_CARDS_ORIGIN: "https://cards.example.net" }), true);
  // An unusable cards origin (the relay's own) turns nothing on by itself.
  assert.equal(cardsEnabled({ PILL_LINK_CARDS_ORIGIN: "https://pill.link", PILL_LINK_PUBLIC_URL: "https://pill.link" }), false);
  assert.equal(cardsEnabled({ PILL_LINK_CARDS_ORIGIN: "not a url" }), false);
});

test("a hub holds at most 64 cards, and never more than a quarter of its stream cap", () => {
  assert.equal(maxCardsPerHub(256), 64);
  assert.equal(maxCardsPerHub(4096), 64);
  assert.equal(maxCardsPerHub(100), 25);
  assert.equal(maxCardsPerHub(8), 2);
  assert.equal(maxCardsPerHub(3), 1);
  assert.equal(maxCardsPerHub(1), 1);
});
