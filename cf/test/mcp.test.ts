// The MCP bridge's rules (src/mcp.ts), with the same cases as
// crates/protocol/src/mcp.rs: paths, methods, headers both ways, redirects,
// the authorization page's CSP, and reading a request body in pieces.

import assert from "node:assert/strict";
import { test } from "node:test";

import { DOWNLOAD_CSP } from "../src/download.ts";
import {
  MAX_MCP_BODY,
  type McpRoute,
  Pieces,
  MCP_OPENING_TIMEOUT_MS,
  declaredLength,
  isMcpRoute,
  mcpAllow,
  mcpAnswerHeaders,
  mcpAuthorizeOnRelay,
  mcpAuthorizeOrigin,
  mcpContentType,
  mcpCsp,
  mcpForwardBody,
  mcpHeadRoute,
  mcpLocation,
  mcpMethodAllowed,
  mcpRequestHeaders,
  openMcpBody,
  parseMcpPath,
  takesMcp,
} from "../src/mcp.ts";

const HUB = "a".repeat(32);
const RELAY = "https://pill.link";
const KIB64 = 64 * 1024;

test("paths lose their hub id", () => {
  for (const [path, head, route] of [
    [`/mcp/${HUB}`, "/mcp", "endpoint"],
    [`/mcp/${HUB}/`, "/mcp", "endpoint"],
    [`/mcp/${HUB}/sse`, "/mcp/sse", "endpoint"],
    [`/mcp/${HUB}/oauth/token`, "/mcp/oauth/token", "endpoint"],
    [`/mcp/${HUB}/oauth/register`, "/mcp/oauth/register", "endpoint"],
    [`/mcp/${HUB}/oauth/authorize`, "/mcp/oauth/authorize", "authorize"],
    [`/mcp/${HUB}/oauth/%61uthorize`, "/mcp/oauth/%61uthorize", "endpoint"],
    [`/.well-known/oauth-authorization-server/mcp/${HUB}`, "/.well-known/oauth-authorization-server/mcp", "discovery"],
    [`/.well-known/oauth-protected-resource/mcp/${HUB}`, "/.well-known/oauth-protected-resource/mcp", "discovery"],
  ] as const) {
    assert.deepEqual(parseMcpPath(path), { hubId: HUB, path: head, route }, path);
    assert.ok(isMcpRoute(path), path);
    assert.equal(mcpHeadRoute(head), route, "the hub's object reads the same route back");
  }
});

test("other paths are refused", () => {
  for (const bad of [
    "/mcp",
    "/mcp/",
    "/mcp/short",
    `/mcp/${"A".repeat(32)}`,
    `/mcp/${HUB}//`,
    `/mcp/${HUB}/a/`,
    `/mcp/${HUB}/../x`,
    `/mcp/${HUB}/%2e%2e/x`,
    `/mcp/${HUB}/a%2fb`,
    `/mcp/${HUB}/a%00`,
    `/mcp/${HUB}/${"x/".repeat(16)}y`,
    "/.well-known/oauth-protected-resource/",
    "/.well-known/oauth-protected-resource/mcp",
    `/.well-known/oauth-protected-resource/${HUB}`,
    `/.well-known/oauth-protected-resource/mcp/${HUB}/`,
    `/.well-known/oauth-protected-resource/mcp/${HUB}/x`,
  ]) {
    assert.equal(parseMcpPath(bad), null, bad);
    assert.ok(isMcpRoute(bad), bad);
  }
  for (const other of ["/", "/mcpx", "/c/x", "/.well-known/assetlinks.json", "/.well-known/oauth-protected-resource"]) {
    assert.equal(isMcpRoute(other), false, other);
  }
});

test("methods by route", () => {
  const routes: McpRoute[] = ["endpoint", "authorize", "discovery"];
  for (const [method, takes] of [
    ["GET", [true, true, true]],
    ["POST", [true, true, false]],
    ["DELETE", [true, false, false]],
    ["HEAD", [false, false, true]],
    ["PUT", [false, false, false]],
    ["OPTIONS", [false, false, false]],
  ] as const) {
    assert.deepEqual(routes.map((route) => mcpMethodAllowed(route, method)), takes, method);
  }
  assert.deepEqual(routes.map(mcpAllow), ["GET, POST, DELETE, OPTIONS", "GET, POST", "GET, HEAD, OPTIONS"]);
});

test("hubs opt in with exactly mcp=1", () => {
  for (const on of ["?mcp=1", "mcp=1", "?cards=1&downloads=1&mcp=1"]) assert.ok(takesMcp(on), on);
  for (const off of ["", "?mcp=0", "?mcp=10", "?mcp", "?xmcp=1", "?cards=1"]) assert.equal(takesMcp(off), false, off);
});

test("the caller's credential reaches the hub, its cookies do not, and nothing is quietly dropped for its size", () => {
  const headers = new Headers({
    Cookie: "sid=1",
    Referer: "https://evil.example",
    "CF-Connecting-IP": "203.0.113.9",
    "Content-Length": "7",
    Origin: "https://claude.ai",
    "Mcp-Session-Id": "s1",
    Authorization: "Bearer pea_x",
    Accept: "application/json, text/event-stream",
  });
  assert.deepEqual(mcpRequestHeaders(headers, 4096), [
    ["accept", "application/json, text/event-stream"],
    ["authorization", "Bearer pea_x"],
    ["mcp-session-id", "s1"],
    ["origin", "https://claude.ai"],
  ]);
  const status = (name: string, value: string) => {
    const changed = new Headers(headers);
    changed.set(name, value);
    const sent = mcpRequestHeaders(changed, 4096);
    return "error" in sent ? sent.status : sent.length;
  };
  assert.equal(status("Authorization", "x".repeat(4096)), 4);
  assert.equal(status("Authorization", "x".repeat(4097)), 431);
  assert.equal(status("Authorization", "Bearer pea_é"), 400);
  assert.equal(status("User-Agent", "café"), 4, "only a credential is worth a refusal");
  for (const [encoding, expected] of [["gzip", 415], ["identity, br", 415], ["Identity", 4], ["", 4]] as const) {
    assert.equal(status("Content-Encoding", encoding), expected, encoding);
  }
});

test("only the authorization page is HTML, and no page runs scripts", () => {
  assert.equal(mcpCsp("endpoint", RELAY, HUB), DOWNLOAD_CSP);
  assert.equal(mcpCsp("discovery", RELAY, HUB), DOWNLOAD_CSP);
  assert.equal(mcpCsp("authorize", "invalid:X", HUB), DOWNLOAD_CSP);
  assert.equal(mcpCsp("authorize", RELAY, "x; script-src *"), DOWNLOAD_CSP);
  assert.equal(
    mcpCsp("authorize", RELAY, HUB),
    `sandbox allow-forms allow-scripts allow-top-navigation-to-custom-protocols; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action https://pill.link/mcp/${HUB}/oauth/authorize; frame-ancestors 'none'`,
  );
  const html = "Text/HTML; charset=utf-16";
  assert.equal(mcpContentType("authorize", html), "text/html; charset=utf-8");
  for (const [route, value, out] of [
    ["endpoint", html, "application/octet-stream"],
    ["discovery", html, "application/octet-stream"],
    ["authorize", "image/svg+xml", "application/octet-stream"],
    ["endpoint", "text/event-stream", "text/event-stream"],
    ["endpoint", "application/json", "application/json"],
  ] as const) {
    assert.equal(mcpContentType(route, value), out, value);
  }
});

test("redirects leave only for a client", () => {
  const own = `/mcp/${HUB}/oauth/authorize?r=1`;
  for (const [to, out] of [
    ["https://claude.ai/api/mcp/auth_callback?code=a&state=b", undefined],
    ["http://localhost:3118/callback?code=a", undefined],
    ["http://127.0.0.1/cb", undefined],
    ["http://[::1]:9/cb", undefined],
    ["cursor://anysphere.cursor-retrieval/oauth/cb?code=a", undefined],
    ["com.example.agent:/oauth2redirect?code=a", undefined],
    ["https://pill.link.example/cb", undefined],
    ["https://pill.link:8443/cb", undefined],
    [`HTTPS://Pill.Link.:443${own}`, own],
    [`${RELAY}${own}`, own],
    [own, undefined],
  ] as const) {
    assert.equal(mcpLocation(to, RELAY, HUB), out ?? to, to);
  }
  for (const bad of [
    "",
    "authorize?r=1",
    "//evil.example",
    `/pair/${HUB}`,
    `${RELAY}/pair/${HUB}`,
    `HTTPS://pill.link/pair/${HUB}`,
    `https://pill.link:443/pair/${HUB}`,
    `https://PILL.link./pair/${HUB}`,
    `https://pill.link.:443/pair/${HUB}`,
    `https://pill%2elink/pair/${HUB}`,
    "https://pill.link",
    `https://pill.link?x=/mcp/${HUB}/oauth/authorize`,
    `http://pill.link/pair/${HUB}`,
    `/mcp/${HUB}`,
    `/mcp/${HUB}/oauth/token`,
    `https://pill.link/mcp/${HUB}/oauth/token`,
    `https://pill.link:443/mcp/${"b".repeat(32)}/oauth/authorize`,
    `/mcp/${"b".repeat(32)}/oauth/authorize`,
    `/mcp/${HUB}/../../pair/x`,
    `/.well-known/oauth-protected-resource/mcp/${HUB}`,
    "http://evil.example/cb",
    "http://localhost.evil.example/cb",
    "http://localhost@evil.example/cb",
    "https://good.example@evil.example/cb",
    "https:/evil.example",
    "https://",
    "https:evil.example",
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    "data:text/html,x",
    "blob:https://pill.link/x",
    "view-source:https://pill.link",
    "https://a.example\\@b.example",
    "https://a.example/é",
    "1x://a",
    "a b://c",
  ]) {
    assert.equal(mcpLocation(bad, RELAY, HUB), null, JSON.stringify(bad));
  }
  for (const scheme of [
    "about", "blob", "chrome", "chrome-extension", "data", "edge", "file", "filesystem", "ftp", "intent", "jar", "javascript",
    "livescript", "mocha", "moz-extension", "ms-appinstaller", "ms-msdt", "safari-extension", "search-ms", "smb", "vbscript",
    "view-source", "ws", "wss",
  ]) {
    for (const to of [`${scheme}://x`, `${scheme.toUpperCase()}:x`]) assert.equal(mcpLocation(to, RELAY, HUB), null, to);
  }
});

test("answers are filtered", () => {
  const hub: [string, string][] = [
    ["Content-Type", "application/json"],
    ["Mcp-Session-Id", "s1"],
    ["mcp-session-id", "s2"],
    ["WWW-Authenticate", 'Bearer resource_metadata="https://pill.link/x"'],
    ["www-authenticate", "Basic"],
    ["Content-Length", "12"],
    ["Set-Cookie", "a=b"],
    ["Cache-Control", "public, max-age=99"],
    ["Access-Control-Allow-Origin", "https://evil.example"],
    ["Access-Control-Allow-Credentials", "true"],
    ["Content-Security-Policy", "default-src *"],
    ["Location", "https://claude.ai/cb"],
    ["Link", "<x>; rel=preload"],
    ["X-Pill-Anything", "1"],
    ["Retry-After", "5é"],
  ];
  const expected = [
    ["mcp-session-id", "s1"],
    ["www-authenticate", 'Bearer resource_metadata="https://pill.link/x"'],
    ["www-authenticate", "Basic"],
    ["content-length", "12"],
    ["content-type", "application/json"],
  ];
  assert.deepEqual(mcpAnswerHeaders(hub, "endpoint", RELAY, HUB), expected);
  assert.deepEqual(mcpAnswerHeaders(hub, "authorize", RELAY, HUB), [...expected, ["location", "https://claude.ai/cb"]]);
  const length = (v: string) => mcpAnswerHeaders([["content-length", v]], "endpoint", RELAY, HUB);
  assert.deepEqual(length("16777216"), [["content-length", "16777216"]]);
  assert.equal(length("16777217"), "too-large");
  assert.equal(length("9".repeat(20)), "too-large");
  assert.deepEqual(length("1, 2"), []);
});

/** `sizes` chunks of a counting byte, and whether whoever reads them gave up. */
function chunked(...sizes: number[]) {
  const state = { cancelled: false };
  let at = 0;
  let n = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      const size = sizes[at++];
      if (size === undefined) return controller.close();
      controller.enqueue(Uint8Array.from({ length: size }, () => n++ % 251));
    },
    cancel() {
      state.cancelled = true;
    },
  });
  return { stream, state };
}

test("a body is opened within what CardOpen takes, and a longer one must have said its length", async () => {
  const open = (declared: number | null, ...sizes: number[]) => openMcpBody(new Pieces(chunked(...sizes).stream), declared);
  assert.deepEqual(await openMcpBody(new Pieces(null), null), { opening: new Uint8Array(), total: 0 });
  assert.deepEqual(await open(3, 1, 2), { opening: Uint8Array.of(0, 1, 2), total: 3 });
  assert.deepEqual(await open(null, 1, 2), { opening: Uint8Array.of(0, 1, 2), total: 3 });
  const long = await open(100_000, 40_000, 60_000);
  assert.ok("opening" in long);
  assert.deepEqual([long.opening.length, long.total], [KIB64, 100_000]);
  const refused = async (...args: Parameters<typeof open>) => ((await open(...args)) as { status: number }).status;
  assert.equal(await refused(MAX_MCP_BODY + 1), 413);
  assert.equal(await refused(null, KIB64, 1), 411);
  assert.equal(await refused(10, 4), 400);
  assert.equal(declaredLength(new Headers({ "Content-Length": "12" })), 12);
  for (const bad of ["", "-1", "1e3", "1, 2"]) assert.equal(declaredLength(new Headers({ "Content-Length": bad })), null, bad);
});

test("a body's beginning has 30 s in all, however steadily it trickles, and is then let go of", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({ start: (c) => void (controller = c), cancel: () => void (cancelled = true) });
  const opened = openMcpBody(new Pieces(stream), 100);
  for (let i = 0; i < 29; i++) {
    controller.enqueue(new Uint8Array(1));
    t.mock.timers.tick(MCP_OPENING_TIMEOUT_MS / 30);
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.equal(cancelled, false);
  t.mock.timers.tick(MCP_OPENING_TIMEOUT_MS / 30);
  const refused = await opened;
  assert.ok("error" in refused);
  assert.equal(refused.status, 408);
  assert.equal(cancelled, true);
});

test("the authorize origin: an origin on a host of its own, else no host's; the relay's own only by opting in with none set", () => {
  const env = {
    PILL_LINK_PUBLIC_URL: "https://pill.link",
    PILL_LINK_APP_URL: "https://app.pill.link/x",
    PILL_LINK_SECRETS_URL: "https://secrets.pill.link",
    PILL_LINK_CARDS_ORIGIN: "https://cards.example.org",
    PILL_LINK_DOWNLOADS_ORIGIN: "https://dl.example.net",
  };
  const at = (origin: string) => mcpAuthorizeOrigin({ ...env, PILL_LINK_MCP_AUTHORIZE_ORIGIN: origin });
  assert.equal(at("https://Auth.example.net/"), "https://auth.example.net");
  assert.equal(at("http://localhost:8788"), "http://localhost:8788");
  const optIn = { PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN: "1" };
  for (const bad of [
    "auth.example.net",
    "https://auth.example.net/x",
    "https://user@auth.example.net",
    "wss://auth.example.net",
    "https://auth.example.net.",
    ...Object.values(env).flatMap((url) => [`https://${new URL(url).hostname}`, `http://${new URL(url).hostname}:8443`]),
  ]) {
    assert.equal(at(bad), null, bad);
    assert.equal(mcpAuthorizeOnRelay({ ...env, ...optIn, PILL_LINK_MCP_AUTHORIZE_ORIGIN: bad }), false, `${bad} fails closed`);
  }
  assert.equal(mcpAuthorizeOnRelay(env), false);
  for (const on of ["1", " TRUE "]) assert.equal(mcpAuthorizeOnRelay({ PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN: on }), true, on);
  for (const off of ["", "0", "yes"]) assert.equal(mcpAuthorizeOnRelay({ PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN: off }), false, off);
});

test("the rest is forwarded after the envelope, and a caller that sends less is an error, not a short body", async () => {
  const { stream } = chunked(KIB64 + 10, 200_000, 5);
  const pieces = new Pieces(stream);
  const body = await openMcpBody(pieces, KIB64 + 200_015);
  assert.ok("opening" in body);
  const sent = new Uint8Array(await new Response(mcpForwardBody(Uint8Array.of(7, 7), pieces, 200_015)).arrayBuffer());
  assert.equal(sent.length, 2 + 200_015);
  assert.equal(sent[2], KIB64 % 251, "it goes on where the opening ended");
  assert.equal(sent.at(-1), (KIB64 + 200_014) % 251);

  const short = new Pieces(chunked(10).stream);
  await assert.rejects(new Response(mcpForwardBody(new Uint8Array(1), short, 11)).arrayBuffer(), /cut short/);

  const left = chunked(10, 10);
  await mcpForwardBody(new Uint8Array(1), new Pieces(left.stream), 20).cancel();
  assert.equal(left.state.cancelled, true, "a hub that stops reading stops the caller");
});
