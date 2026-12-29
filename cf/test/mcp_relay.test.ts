// MCP requests end to end through the real Worker and the real HubRelay, with
// a hand-driven hub socket: `?mcp=1` recorded apart from cards and downloads,
// the limiter, what is refused without waking the hub, preflights, the head
// the hub gets (the caller's credential in it and nowhere else), a body past
// CardOpen's 64 KiB streamed as Data, the answer's headers, SSE, the 16 MiB
// cap, timeouts, and every way a request ends leaving nothing held.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { type Frame, decode, encode } from "../src/frame.ts";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

class FakeSocket {
  tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  bufferedAmount = 0;
  private att: unknown;
  constructor(tags: string[] = [], att: unknown = null) {
    this.tags = tags;
    this.att = att;
  }
  accept(): void {}
  send(data: string | Uint8Array): void {
    if (this.closed) throw new Error("closed");
    this.sent.push(typeof data === "string" ? data : data.slice());
  }
  close(code: number, reason: string): void {
    this.closed ??= { code, reason };
  }
  serializeAttachment(att: unknown): void {
    this.att = structuredClone(att);
  }
  deserializeAttachment(): unknown {
    return structuredClone(this.att);
  }
  frames(): Frame[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string").map((m) => decode(m));
  }
}

const NodeResponse = globalThis.Response;
const upgraded = new WeakSet<object>();
class UpgradeResponse extends NodeResponse {
  constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
    super(body, init?.status === 101 ? { ...init, status: 200 } : init);
    if (init?.status === 101) upgraded.add(this);
  }
  override get status(): number {
    return upgraded.has(this) ? 101 : super.status;
  }
}
let lastServer: FakeSocket | null = null;
Object.assign(globalThis, {
  Response: UpgradeResponse,
  WebSocketRequestResponsePair: class {
    constructor(_request: string, _response: string) {}
  },
  WebSocketPair: class {
    0 = new FakeSocket();
    1 = (lastServer = new FakeSocket());
  },
});

type Relay = {
  fetch(request: Request): Promise<Response>;
  webSocketMessage(ws: FakeSocket, message: ArrayBuffer): Promise<void>;
  webSocketClose(ws: FakeSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
};
type Worker = { fetch(request: Request, env: Record<string, unknown>, ctx: unknown): Promise<Response> };
const index = (await import(new URL("../src/index.ts", import.meta.url).href)) as {
  default: Worker;
  HubRelay: new (ctx: unknown, env: Record<string, unknown>) => Relay;
};
const worker = index.default;

const HUB = "a".repeat(32);
const MCP = `/mcp/${HUB}`;
const KIB64 = 64 * 1024;
const MIB = 1024 * 1024;
const utf8 = new TextEncoder();
const STRICT = "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

interface Options {
  takes?: { cd?: boolean; dn?: 1; mc?: 1 };
  env?: Record<string, unknown>;
}

function storage() {
  const stored = new Map<string, unknown>();
  return {
    stored,
    api: {
      getAlarm: async () => null,
      setAlarm: async () => {},
      deleteAlarm: async () => {},
      get: async (key: string) => stored.get(key),
      put: async (key: string, value: unknown) => void stored.set(key, value),
      delete: async (key: string) => stored.delete(key),
      list: async () => new Map(),
    },
  };
}

function setup(t: TestContext, options: Options = {}) {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: HUB, o: "https://pill.link", ip: "ip", ch: "", at: now, sp: true, ns: 1, hd: now, pr: 0,
    ...(options.takes ?? { mc: 1 }),
  });
  const { stored, api } = storage();
  const ctx = {
    getWebSockets: (tag: string) => (hub.closed ? [] : [hub]).filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    waitUntil: () => {},
    storage: api,
    abort: () => {},
  };
  const env: Record<string, unknown> = { PILL_LINK_PUBLIC_URL: "https://pill.link", PILL_LINK_APP_URL: "https://app.pill.link", ...options.env };
  const relay = new index.HubRelay(ctx, env);
  const woken: Request[] = [];
  env.HUB_RELAY = {
    idFromName: (name: string) => name,
    get: () => ({
      // The directory's answer is the object's own (no region on record); only what is asked of the hub counts as woken.
      fetch: (request: Request) => (request.url.endsWith("/region") || woken.push(request), relay.fetch(request)),
    }),
  };
  const ask = (path: string, init: RequestInit & { duplex?: "half" } = {}, origin = "https://pill.link") =>
    worker.fetch(new Request(`${origin}${path}`, init), env, {});
  const send = (frame: Frame) => {
    const bytes = encode(frame);
    return relay.webSocketMessage(hub, bytes.slice().buffer as ArrayBuffer);
  };
  const head = (stream: number, status: number, headers: [string, string][] = []) =>
    send({ kind: "card-head", stream, status, head: utf8.encode(JSON.stringify({ headers })) });
  const opens = () => hub.frames().filter((f) => f.kind === "card-open");
  const closes = () => hub.frames().filter((f) => f.kind === "close");
  const held = () => {
    const r = relay as unknown as { heldToCards: number; mcpUploads: Set<unknown>; liveCards: Set<unknown>; cards: Map<number, unknown> };
    return { toCards: r.heldToCards, uploads: r.mcpUploads.size, live: r.liveCards.size, open: r.cards.size };
  };
  return { relay, hub, env, woken, stored, ask, send, head, opens, closes, held };
}
type Setup = ReturnType<typeof setup>;
const NOTHING = { toCards: 0, uploads: 0, live: 0, open: 0 };

async function settle(rounds = 20): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((resolve) => setImmediate(resolve));
}
async function until(what: string, check: () => boolean): Promise<void> {
  for (let i = 0; i < 500 && !check(); i++) await settle(1);
  assert.ok(check(), what);
}

/** The head of the last request the hub was sent, and the body in its CardOpen. */
function opened(s: Setup) {
  const open = s.opens().at(-1)!;
  return { stream: open.stream, body: open.body, head: JSON.parse(new TextDecoder().decode(open.head)) as Record<string, unknown> };
}

function assertOwnHeaders(answer: Response, what: string, cors = true): void {
  assert.equal(answer.headers.get("cache-control"), "no-store", what);
  assert.equal(answer.headers.get("referrer-policy"), "no-referrer", what);
  assert.equal(answer.headers.get("x-content-type-options"), "nosniff", what);
  assert.equal(answer.headers.get("x-robots-tag"), "noindex, nofollow", what);
  assert.equal(answer.headers.get("x-frame-options"), "DENY", what);
  assert.equal(answer.headers.get("access-control-allow-origin"), cors ? "*" : null, what);
  assert.equal(answer.headers.get("access-control-allow-credentials"), null, what);
}

async function assertRefused(answer: Response, status: number, what: string, cors = true): Promise<void> {
  assert.equal(answer.status, status, what);
  assertOwnHeaders(answer, what, cors);
  assert.equal(answer.headers.get("content-security-policy"), STRICT, what);
  assert.equal(answer.headers.get("content-type"), "application/json", what);
  assert.deepEqual(Object.keys((await answer.json()) as object), ["error"], what);
}

const post = (body: BodyInit, headers: Record<string, string> = {}): RequestInit => ({
  method: "POST",
  body,
  headers: { "Content-Type": "application/json", ...headers },
});

test("a hub that dials ?mcp=1 is recorded as taking MCP requests, apart from cards and downloads", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  for (const [query, expected] of [
    ["?mcp=1", { mc: 1 }],
    ["?cards=1&downloads=1&mcp=1", { cd: true, dn: 1, mc: 1 }],
    ["?cards=1&downloads=1", { cd: true, dn: 1 }],
    ["?mcp=0", {}],
  ] as const) {
    const ctx = { getWebSockets: () => [], setWebSocketAutoResponse: () => {}, acceptWebSocket: () => {}, storage: storage().api };
    lastServer = null;
    await new index.HubRelay(ctx, {}).fetch(
      new Request(`https://pill.link/v1/hub/connect/${HUB}${query}`, { headers: { Upgrade: "websocket" } }),
    );
    const { cd, dn, mc } = (lastServer as FakeSocket | null)!.deserializeAttachment() as { cd?: boolean; dn?: 1; mc?: 1 };
    assert.deepEqual(JSON.parse(JSON.stringify({ cd, dn, mc })), expected, query);
  }
});

test("a call reaches the hub whole, credential and all, and its answer comes back filtered", async (t) => {
  const s = setup(t);
  const pending = s.ask(
    `${MCP}?x=1`,
    post('{"id":1}', {
      Authorization: "Bearer pea_secret",
      Accept: "application/json, text/event-stream",
      Cookie: "sid=1",
      Origin: "https://claude.ai",
      "CF-Connecting-IP": "203.0.113.9",
    }),
  );
  await until("asked", () => s.opens().length === 1);
  const { stream, head, body } = opened(s);
  assert.equal(new TextDecoder().decode(body), '{"id":1}');
  assert.deepEqual(head, {
    method: "POST",
    token: "",
    path: "/mcp",
    query: "x=1",
    origin: "https://pill.link",
    headers: [
      ["accept", "application/json, text/event-stream"],
      ["authorization", "Bearer pea_secret"],
      ["content-type", "application/json"],
      ["origin", "https://claude.ai"],
      ["content-length", "8"],
    ],
  });
  assert.deepEqual(
    [...s.woken[0]!.headers],
    [["cf-connecting-ip", "203.0.113.9"], ["content-type", "application/octet-stream"]],
    "the inner request has the address, for the upload cap, and never the credential",
  );

  await s.head(stream, 200, [
    ["content-type", "application/json"],
    ["mcp-session-id", "s1"],
    ["set-cookie", "a=b"],
    ["cache-control", "public"],
    ["access-control-allow-origin", "https://evil.example"],
    ["access-control-allow-credentials", "true"],
    ["location", "https://evil.example"],
  ]);
  const answer = await pending;
  await s.send({ kind: "data", stream, payload: utf8.encode('{"ok":true}') });
  await s.send({ kind: "close", stream, code: 1000, reason: "" });
  assert.equal(answer.status, 200);
  assert.equal(await answer.text(), '{"ok":true}');
  assertOwnHeaders(answer, "the hub's answer");
  assert.equal(answer.headers.get("content-security-policy"), STRICT);
  assert.equal(answer.headers.get("mcp-session-id"), "s1");
  assert.match(answer.headers.get("access-control-expose-headers")!, /WWW-Authenticate/);
  for (const gone of ["set-cookie", "location"]) assert.equal(answer.headers.get(gone), null, gone);
  assert.deepEqual(s.held(), NOTHING);
  assert.equal(JSON.stringify([...s.stored]).includes("pea_secret"), false, "nothing of it is stored");
  assert.equal(s.stored.size, 0);
});

test("discovery and OAuth paths reach the hub as it serves them itself; a 401 keeps its challenge", async (t) => {
  const s = setup(t);
  for (const [path, init, asked] of [
    [`/.well-known/oauth-authorization-server${MCP}`, {}, "/.well-known/oauth-authorization-server/mcp"],
    [`/.well-known/oauth-protected-resource${MCP}`, { method: "HEAD" }, "/.well-known/oauth-protected-resource/mcp"],
    [`${MCP}/oauth/register`, post("{}"), "/mcp/oauth/register"],
    [`${MCP}/oauth/token`, post("a=b"), "/mcp/oauth/token"],
    [MCP, { method: "DELETE", headers: { "Mcp-Session-Id": "s" } }, "/mcp"],
  ] as const) {
    const n = s.opens().length;
    const pending = s.ask(path, init);
    await until(path, () => s.opens().length === n + 1);
    const { stream, head } = opened(s);
    assert.equal(head.path, asked);
    const challenge = 'Bearer resource_metadata="https://pill.link/.well-known/oauth-protected-resource/mcp/x"';
    await s.head(stream, 401, [["WWW-Authenticate", challenge]]);
    await s.send({ kind: "close", stream, code: 1000, reason: "" });
    const answer = await pending;
    assert.equal(answer.status, 401);
    assert.equal(answer.headers.get("www-authenticate"), challenge);
    assert.equal(answer.headers.get("content-type"), null, "none is made up");
    await answer.text();
  }
  assert.deepEqual(s.held(), NOTHING);
});

const AUTH = "https://auth.example.net";

test("the authorization page is a 404 that wakes no hub, unless it has an origin of its own or the relay opts in", async (t) => {
  const page = `${MCP}/oauth/authorize`;
  for (const env of [
    {},
    { PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN: "0" },
    { PILL_LINK_MCP_AUTHORIZE_ORIGIN: AUTH },
    { PILL_LINK_MCP_AUTHORIZE_ORIGIN: AUTH, PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN: "1" },
    // Unusable: no host's, never the relay's after all.
    { PILL_LINK_MCP_AUTHORIZE_ORIGIN: "https://pill.link", PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN: "1" },
  ]) {
    const s = setup(t, { env });
    for (const method of ["GET", "POST", "PUT", "OPTIONS"]) {
      const answer = await s.ask(page, { method });
      assert.equal(answer.headers.get("location"), null, "never sent on either");
      await assertRefused(answer, 404, `${method} ${JSON.stringify(env)}`, false);
    }
    assert.equal(s.woken.length, 0);
    t.mock.timers.reset();
  }
});

test("the authorize origin's host answers the page and /healthz, nothing else, and wakes no hub for the rest", async (t) => {
  const s = setup(t, { env: { PILL_LINK_MCP_AUTHORIZE_ORIGIN: AUTH } });
  assert.equal((await s.ask("/healthz", {}, AUTH)).status, 200);
  for (const path of [
    "/",
    MCP,
    `${MCP}/oauth/token`,
    `${MCP}/oauth/register`,
    `${MCP}/oauth/authorize/`,
    `${MCP}/oauth/%61uthorize`,
    "/mcp/NOPE/oauth/authorize",
    `/.well-known/oauth-authorization-server${MCP}`,
    `/pair/${HUB}`,
    `/v1/hub/${HUB}/status`,
    "/agent/SKILL.md",
  ]) {
    for (const origin of [AUTH, `${AUTH}:8443`]) {
      const answer = await s.ask(path, {}, origin);
      assert.equal(answer.status, 404, `${origin}${path}`);
      assert.equal(answer.headers.get("access-control-allow-origin"), null);
    }
  }
  for (const method of ["OPTIONS", "DELETE", "HEAD"]) {
    const answer = await s.ask(`${MCP}/oauth/authorize`, { method }, AUTH);
    assert.equal(answer.status, 405, method);
    assert.equal(answer.headers.get("allow"), "GET, POST");
  }
  assert.equal(s.woken.length, 0);

  const pending = s.ask(`${MCP}/oauth/authorize?r=1`, {}, AUTH);
  await until("asked", () => s.opens().length === 1);
  assert.equal(opened(s).head.origin, AUTH, "the hub is told where the page is");
  await s.head(opened(s).stream, 303, [["location", `${AUTH}${MCP}/oauth/authorize?r=2`]]);
  await s.send({ kind: "close", stream: opened(s).stream, code: 1000, reason: "" });
  const page = await pending;
  assertOwnHeaders(page, "the page", false);
  assert.equal(page.headers.get("location"), `${MCP}/oauth/authorize?r=2`);
  assert.ok(page.headers.get("content-security-policy")!.includes(`form-action ${AUTH}${MCP}/oauth/authorize;`));

  const token = s.ask(`${MCP}/oauth/token`, post("a=b"));
  await until("the rest stays on the relay", () => s.opens().length === 2);
  assert.equal(opened(s).head.origin, "https://pill.link");
  await s.head(opened(s).stream, 200, [["content-type", "text/html"], ["location", "https://claude.ai/cb"]]);
  await s.send({ kind: "close", stream: opened(s).stream, code: 1000, reason: "" });
  assert.equal((await token).headers.get("content-type"), "application/octet-stream", "never a page");
  assert.equal((await token).headers.get("location"), null);
});

test("the authorization page: HTML, sandboxed, no CORS, and only it may redirect to a client", async (t) => {
  const s = setup(t, { env: { PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN: "1" } });
  const pending = s.ask(`${MCP}/oauth/authorize?client_id=${"c".repeat(6000)}`, { headers: { Accept: "text/html" } });
  await until("asked", () => s.opens().length === 1);
  await s.head(opened(s).stream, 200, [["content-type", "text/html"]]);
  await s.send({ kind: "close", stream: opened(s).stream, code: 1000, reason: "" });
  const page = await pending;
  assert.equal(page.headers.get("content-type"), "text/html; charset=utf-8");
  assertOwnHeaders(page, "the page", false);
  const csp = page.headers.get("content-security-policy")!;
  assert.match(csp, /default-src 'none'/);
  assert.doesNotMatch(csp, /script-src|allow-same-origin/);
  assert.ok(csp.includes(`form-action https://pill.link${MCP}/oauth/authorize;`), csp);

  const back = s.ask(`${MCP}/oauth/authorize?r=1`);
  await until("asked again", () => s.opens().length === 2);
  await s.head(opened(s).stream, 302, [["location", "https://claude.ai/cb?code=1"]]);
  await s.send({ kind: "close", stream: opened(s).stream, code: 1000, reason: "" });
  assert.equal((await back).headers.get("location"), "https://claude.ai/cb?code=1");
});

test("refused without waking the hub", async (t) => {
  const s = setup(t);
  for (const path of ["/mcp", "/mcp/", "/mcp/NOPE", `${MCP}/%2e%2e/x`, "/.well-known/oauth-protected-resource/mcp/x"]) {
    await assertRefused(await s.ask(path), 404, path);
  }
  for (const [path, method, allow] of [
    [MCP, "PUT", "GET, POST, DELETE, OPTIONS"],
    [MCP, "HEAD", "GET, POST, DELETE, OPTIONS"],
    [`/.well-known/oauth-protected-resource${MCP}`, "POST", "GET, HEAD, OPTIONS"],
  ] as const) {
    const answer = await s.ask(path, { method });
    assert.equal(answer.status, 405, `${method} ${path}`);
    assert.equal(answer.headers.get("allow"), allow);
  }
  await assertRefused(await s.ask(`${MCP}?${"q".repeat(8193)}`), 414, "query");
  await assertRefused(await s.ask(MCP, { headers: { Authorization: `Bearer ${"x".repeat(4096)}` } }), 431, "a long credential");
  await assertRefused(await s.ask(MCP, { headers: { Authorization: "Bearer é" } }), 400, "a credential that is not ASCII");
  await assertRefused(await s.ask(MCP, post("x", { "Content-Encoding": "gzip" })), 415, "an encoded body");
  await assertRefused(await s.ask(MCP, post("x", { "Content-Length": String(4 * MIB + 1) })), 413, "declared too long");
  await assertRefused(await s.ask(MCP, post(new Uint8Array(KIB64 + 1))), 411, "over 64 KiB, length not said");
  assert.equal(s.woken.length, 0);

  const preflight = await s.ask(MCP, { method: "OPTIONS", headers: { Origin: "https://claude.ai" } });
  assert.equal(preflight.status, 204);
  assertOwnHeaders(preflight, "preflight");
  assert.equal(preflight.headers.get("access-control-allow-methods"), "GET, POST, DELETE, OPTIONS");
  assert.match(preflight.headers.get("access-control-allow-headers")!, /\bAuthorization\b.*\bMcp-Session-Id\b/);
  assert.equal(s.woken.length, 0, "a preflight is answered at the edge");
});

test("limited per address before the id is read, then per address and hub, with CARD_LIMITER while MCP_LIMITER is unbound", async (t) => {
  const limiter = (success: boolean) => {
    const keys: string[] = [];
    return { keys, limit: async ({ key }: { key: string }) => (keys.push(key), { success }) };
  };
  const s = setup(t);
  const from = { headers: { "CF-Connecting-IP": "2001:db8::9" } };
  const key = "2001:db8:0:0::/64";
  const ask = (path: string, bound: Record<string, unknown>) =>
    worker.fetch(new Request(`https://pill.link${path}`, from), { ...s.env, ...bound }, {});
  const assertLimited = async (answer: Response, what: string) => {
    assert.equal(answer.headers.get("retry-after"), "60");
    await assertRefused(answer, 429, what);
  };

  let [address, hub, card] = [limiter(false), limiter(true), limiter(true)];
  for (const path of [MCP, "/mcp/NOPE", `/.well-known/oauth-protected-resource${MCP}`]) {
    await assertLimited(await ask(path, { MCP_ADDRESS_LIMITER: address, MCP_LIMITER: hub, CARD_LIMITER: card }), path);
  }
  assert.deepEqual([address.keys, hub.keys, card.keys], [[key, key, key], [], []]);

  [address, hub, card] = [limiter(true), limiter(false), limiter(true)];
  await assertLimited(await ask(MCP, { MCP_ADDRESS_LIMITER: address, MCP_LIMITER: hub, CARD_LIMITER: card }), "per hub");
  assert.equal((await ask("/mcp/NOPE", { MCP_ADDRESS_LIMITER: address, MCP_LIMITER: hub })).status, 404);
  assert.deepEqual([address.keys, hub.keys, card.keys], [[key, key], [`${key} ${HUB}`], []]);

  // The key is never a card's (the bare address): a card's allowance is not spent.
  card = limiter(false);
  await assertLimited(await ask(MCP, { CARD_LIMITER: card }), "the fallback");
  assert.deepEqual(card.keys, [`${key} ${HUB}`]);
  assert.equal(s.woken.length, 0);
});

test("the cards and downloads hosts answer 404 to every MCP route", async (t) => {
  const s = setup(t, { env: { PILL_LINK_CARDS_ORIGIN: "https://cards.example.org", PILL_LINK_DOWNLOADS_ORIGIN: "https://dl.example.net" } });
  for (const origin of ["https://cards.example.org", "https://dl.example.net"]) {
    for (const path of [MCP, `${MCP}/oauth/authorize`, `/.well-known/oauth-authorization-server${MCP}`]) {
      for (const method of ["GET", "POST", "OPTIONS"]) {
        const answer = await s.ask(path, { method }, origin);
        assert.equal(answer.status, 404, `${method} ${origin}${path}`);
        assert.equal(answer.headers.get("access-control-allow-origin"), null);
      }
    }
  }
  assert.equal(s.woken.length, 0);
});

test("503 with Retry-After while the hub is offline or did not dial ?mcp=1; the hub hears nothing", async (t) => {
  const s = setup(t, { takes: { cd: true, dn: 1 } });
  for (const init of [{}, post("{}"), post(new Uint8Array(MIB), { "Content-Length": String(MIB) })]) {
    const answer = await s.ask(MCP, init);
    assert.equal(answer.headers.get("retry-after"), "30");
    await assertRefused(answer, 503, "not opted in");
  }
  assert.equal(s.hub.sent.length, 0);
  s.hub.close(1000, "");
  await assertRefused(await s.ask(MCP), 503, "offline");
  assert.deepEqual(s.held(), NOTHING);
});

test("a 4 MiB body: 64 KiB in CardOpen, the rest as Data within the window, byte for byte", async (t) => {
  const s = setup(t);
  const body = Uint8Array.from({ length: 4 * MIB }, (_, i) => i % 251);
  const pending = s.ask(MCP, post(body, { "Content-Length": String(body.length) }));
  const data = () => s.hub.frames().filter((f) => f.kind === "data");
  await until("sent", () => data().length === 63);
  const { stream, head, body: opening } = opened(s);
  assert.deepEqual((head.headers as string[][]).at(-1), ["content-length", String(4 * MIB)]);
  assert.ok(data().every((f) => f.stream === stream && f.payload.length === KIB64));
  assert.ok(Buffer.concat([opening, ...data().map((f) => f.payload)]).equals(body));
  await until("no longer an upload", () => s.held().uploads === 0);

  // The head's clock (60 s) starts once the hub has it all.
  t.mock.timers.tick(59_000);
  await s.head(stream, 202);
  await s.send({ kind: "close", stream, code: 1000, reason: "" });
  assert.equal((await pending).status, 202);
  assert.deepEqual(s.held(), NOTHING);
});

test("an upload waits while the hub's socket is full, and is given up when it stays so", async (t) => {
  const s = setup(t);
  s.hub.bufferedAmount = 8 * MIB;
  const pending = s.ask(MCP, post(new Uint8Array(KIB64 + 1), { "Content-Length": String(KIB64 + 1) }));
  await until("asked", () => s.opens().length === 1);
  for (let i = 0; i < 31; i++) {
    t.mock.timers.tick(1000);
    await settle(2);
  }
  await assertRefused(await pending, 504, "a hub that does not read");
  assert.equal(s.hub.frames().filter((f) => f.kind === "data").length, 0);
  assert.equal(s.closes().at(-1)?.code, 4008);
  assert.deepEqual(s.held(), NOTHING);
});

test("a caller that stops, or leaves, partway through its body frees everything and the hub is told", async (t) => {
  const s = setup(t);
  const partial = () => {
    let controller!: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        controller = c;
        c.enqueue(new Uint8Array(KIB64 + 10));
      },
    });
    const init = { ...post(body, { "Content-Length": String(MIB) }), duplex: "half" as const };
    return { answer: s.ask(MCP, init), controller };
  };
  const stalled = partial();
  await until("asked", () => s.opens().length === 1);
  await settle();
  assert.equal(s.held().uploads, 1);
  t.mock.timers.tick(30_000);
  await assertRefused(await stalled.answer, 408, "stopped");
  await until("freed", () => s.held().uploads === 0);

  const left = partial();
  await until("asked again", () => s.opens().length === 2);
  left.controller.error(new Error("gone"));
  await assertRefused(await left.answer, 400, "cut short");
  await until("freed again", () => s.held().uploads === 0);
  assert.deepEqual(s.closes().map((f) => f.code), [4008, 1001]);
  assert.deepEqual(s.held(), NOTHING);
});

/** A long body that sends its first 64 KiB and then nothing, from `address`. */
function stalled(s: Setup, address: string) {
  const body = new ReadableStream<Uint8Array>({ start: (c) => c.enqueue(new Uint8Array(KIB64)) });
  const headers = { "Content-Length": String(MIB), "CF-Connecting-IP": address };
  return s.ask(MCP, { ...post(body, headers), duplex: "half" } as RequestInit);
}

test("one address has two long bodies on their way to a hub at most, and never keeps others out", async (t) => {
  const s = setup(t);
  const waiting = [stalled(s, "203.0.113.9"), stalled(s, "203.0.113.9")];
  await until("two", () => s.held().uploads === 2);
  const third = await stalled(s, "203.0.113.9");
  assert.equal(third.headers.get("retry-after"), "30");
  await assertRefused(third, 429, "a third");
  // An IPv6 caller counts by its /64, then its /56 (4) and /48 (8).
  for (const [address, takes] of [
    ["2001:db8:1:100::1", true],
    ["2001:db8:1:100::2", true],
    ["2001:db8:1:100::3", false],
    ["2001:db8:1:101::1", true],
    ["2001:db8:1:102::1", true],
    ["2001:db8:1:103::1", false],
  ] as const) {
    const held = s.held().uploads;
    const answer = stalled(s, address);
    if (takes) {
      await until(address, () => s.held().uploads === held + 1);
      waiting.push(answer);
    } else await assertRefused(await answer, 429, address);
  }
  const short = s.ask(MCP, post("{}", { "CF-Connecting-IP": "203.0.113.9" }));
  await until("a short call from it still goes through", () => s.opens().length === waiting.length + 1);
  t.mock.timers.tick(60_000);
  await Promise.all([...waiting, short]);
  await until("all freed", () => s.held().uploads === 0);
  const again = stalled(s, "203.0.113.9");
  await until("its places came back", () => s.held().uploads === 1);
  t.mock.timers.tick(30_000);
  assert.equal((await again).status, 408);
  assert.deepEqual(s.held(), NOTHING);
});

test("nine long bodies at once, from nine addresses: the ninth is busy", async (t) => {
  const s = setup(t);
  const waiting = Array.from({ length: 8 }, (_, i) => stalled(s, `198.51.100.${i}`));
  await until("eight", () => s.held().uploads === 8);
  const ninth = await stalled(s, "198.51.100.8");
  assert.equal(ninth.headers.get("retry-after"), "30");
  await assertRefused(ninth, 503, "busy");
  t.mock.timers.tick(30_000);
  await Promise.all(waiting);
  await until("all freed", () => s.held().uploads === 0);
  assert.deepEqual(s.held(), NOTHING);
});

test("a long body has 60 s in all, however steadily it trickles", async (t) => {
  const s = setup(t);
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const body = new ReadableStream<Uint8Array>({ start: (c) => void (controller = c) });
  const pending = s.ask(MCP, { ...post(body, { "Content-Length": String(4 * MIB) }), duplex: "half" } as RequestInit);
  controller.enqueue(new Uint8Array(KIB64));
  await until("asked", () => s.opens().length === 1);
  await settle();
  for (const at of [20, 40, 59]) {
    controller.enqueue(new Uint8Array(KIB64));
    await settle();
    t.mock.timers.tick(at === 59 ? 19_000 : 20_000);
    await settle();
    assert.equal(s.held().uploads, 1, `${at} s`);
  }
  t.mock.timers.tick(1_000);
  await assertRefused(await pending, 408, "too long");
  await until("freed", () => s.held().uploads === 0);
  assert.equal(s.closes().at(-1)?.code, 4008);
  assert.deepEqual(s.held(), NOTHING);
});

test("a request the Worker never made is refused and let go of", async (t) => {
  const s = setup(t);
  let cancelled = false;
  const head = JSON.stringify({ method: "POST", token: "", path: "/mcp", query: "", origin: "", headers: [["content-length", "-1"]] });
  const envelope = new Uint8Array(4 + head.length);
  new DataView(envelope.buffer).setUint32(0, head.length);
  envelope.set(utf8.encode(head), 4);
  const body = new ReadableStream<Uint8Array>({ start: (c) => c.enqueue(envelope), cancel: () => void (cancelled = true) });
  const answer = await s.relay.fetch(new Request(`https://do${MCP}`, { method: "POST", body, duplex: "half" } as RequestInit));
  assert.equal(answer.status, 400);
  await settle();
  assert.equal(cancelled, true);
  assert.equal(s.hub.sent.length, 0);
});

test("an event stream passes on as it comes, and a caller that leaves ends it at the hub", async (t) => {
  const s = setup(t);
  const pending = s.ask(MCP, { headers: { Accept: "text/event-stream" } });
  await until("asked", () => s.opens().length === 1);
  const { stream } = opened(s);
  await s.head(stream, 200, [["content-type", "text/event-stream"]]);
  const answer = await pending;
  assert.equal(answer.headers.get("content-type"), "text/event-stream");
  const reader = answer.body!.getReader();
  for (const event of ["data: 1\n\n", ": ping\n\n"]) {
    t.mock.timers.tick(20_000);
    await s.send({ kind: "data", stream, payload: utf8.encode(event) });
    assert.equal(new TextDecoder().decode((await reader.read()).value), event);
  }
  await reader.cancel();
  await settle();
  assert.equal(s.closes().at(-1)?.code, 1001);
  assert.deepEqual(s.held(), NOTHING);
});

test("answers over 16 MiB: refused when declared, cut off when streamed", async (t) => {
  const s = setup(t);
  const declared = s.ask(MCP);
  await until("asked", () => s.opens().length === 1);
  await s.head(opened(s).stream, 200, [["content-length", String(16 * MIB + 1)]]);
  await assertRefused(await declared, 502, "declared");
  assert.equal(s.closes().at(-1)?.code, 4029);

  const streamed = s.ask(MCP);
  await until("asked again", () => s.opens().length === 2);
  const { stream } = opened(s);
  await s.head(stream, 200);
  const reader = (await streamed).body!.getReader();
  const payload = new Uint8Array(128 * 1024);
  let got = 0;
  await assert.rejects(async () => {
    for (let i = 0; i < 129; i++) {
      await s.send({ kind: "data", stream, payload });
      got += (await reader.read()).value!.length;
    }
  }, /too large/);
  assert.equal(got, 16 * MIB);
  assert.deepEqual(s.held(), NOTHING);
});

test("a hub that never answers: 504 after 60 s; one that goes away: 502", async (t) => {
  const s = setup(t);
  const silent = s.ask(MCP, post("{}"));
  await until("asked", () => s.opens().length === 1);
  t.mock.timers.tick(59_999);
  await settle();
  assert.equal(s.held().live, 1);
  t.mock.timers.tick(1);
  await assertRefused(await silent, 504, "silent");
  const dropped = s.ask(MCP, post("{}"));
  await until("asked again", () => s.opens().length === 2);
  await s.relay.webSocketClose(s.hub, 1006, "", false);
  await assertRefused(await dropped, 502, "gone");
  assert.deepEqual(s.held(), NOTHING);
});
