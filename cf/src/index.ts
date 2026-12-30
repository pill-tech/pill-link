// The pill.link relay on Cloudflare: a stateless edge Worker that answers
// plain HTTP itself and hands every hub connection, device tunnel and status
// lookup to the one Durable Object (HubRelay) that holds that hub: the one in
// the region the hub dialed from (src/region.ts, src/locate.ts).
//
// Routes (parity with crates/server/src/{lib,http}.rs):
//   GET /                          plain text
//   GET /healthz                   {"ok":true,"protocol":1,"version":"0.1.0"}
//   GET /pair/{hub_id}             303 to PILL_LINK_APP_URL?relay=…&hub=…, or a short page
//                                  (429 past PAIR_LIMITER, per address)
//   GET /secret/{hub_id}           303 to PILL_LINK_SECRETS_URL/{hub_id}?relay=…, else
//                                  PILL_LINK_APP_URL/secret?relay=…&hub=…, else a
//                                  script-free page (429 past SECRET_LIMITER, per address).
//                                  The fragment (#k=…&t=…) never reaches the relay; the
//                                  browser keeps it across the 303. Never claimed by the
//                                  mobile apps (src/well_known.ts): an unpaired phone opens
//                                  the end-to-end encrypted web form in its browser.
//   GET /v1/hub/{hub_id}/status    {"online":bool}, CORS *, no-store
//   WS  /v1/hub/connect/{hub_id}   the hub
//   WS  /v1/tunnel/{hub_id}        a device
//                                  Everything that reaches a hub takes ?r=<region>, where the
//                                  caller last found it (X-Pill-Relay-Region): no lookup when
//                                  right, one more hop when stale, ignored when not a region.
//                                  Its end-to-end hello may come with the upgrade
//                                  (src/upgrade.ts); 400 when what comes there is not one.
//   POST /v1/push/send             a hub's signed, end-to-end encrypted push to
//                                  APNs or FCM (src/push.ts); stateless, nothing
//                                  stored or logged (429 past PUSH_LIMITER, and past
//                                  PUSH_UNCONNECTED_LIMITER for a hub not connected here;
//                                  503 when a limiter is unbound or fails)
//   GET|HEAD|POST /c/{hub_id}/{token}[/og.png|/unlock|/action|/assets/…]
//                                  a card (src/card.ts, docs/protocol.md "Cards"): the
//                                  hub answers over its connection (CardOpen/CardHead),
//                                  streamed back. Only with PILL_LINK_CARDS_ORIGIN set or
//                                  PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1 (else 404, no hub
//                                  woken, no limiter spent); 429 past CARD_LIMITER (per address,
//                                  before the id is read); 308 to PILL_LINK_CARDS_ORIGIN
//                                  when set and not already there; 503 when the hub is
//                                  offline; 429 + Retry-After for unlocks the brute-force
//                                  guard holds back. Every card answer carries the card
//                                  CSP (sandboxed, framed only by the Pill app).
//   GET|HEAD /d/{hub_id}/{token}[/{filename}]
//                                  a one-shot download (src/download.ts, docs/protocol.md
//                                  "Downloads"): streamed from a hub that dialed
//                                  ?downloads=1 over a card stream. On
//                                  PILL_LINK_DOWNLOADS_ORIGIN's host when one is set, else on
//                                  the relay's own. With one set, the relay's own host checks
//                                  the request as below, then answers 307 to the same path
//                                  there (PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN=1, query
//                                  dropped) or 404, never waking the hub. 404 on the cards host.
//                                  429 past CARD_LIMITER (per address, before the id is
//                                  read); 405 (Allow: GET, HEAD) for other methods; 404
//                                  for any other shape, without waking the hub; 414 past
//                                  2,048 bytes of query (otherwise ignored, never passed
//                                  on); 503 + Retry-After 5 when the hub is offline or
//                                  takes no downloads. Every answer is an attachment
//                                  nothing can run (sandbox CSP, nosniff, private,
//                                  no-store), at most PILL_LINK_MAX_DOWNLOAD_BYTES.
//   GET|POST|DELETE /mcp/{hub_id}[/…]
//   GET|HEAD /.well-known/oauth-{authorization-server,protected-resource}/mcp/{hub_id}
//                                  a hub's MCP server (src/mcp.ts, docs/protocol.md "MCP"),
//                                  its OAuth endpoints and discovery documents: answered by a
//                                  hub that dialed ?mcp=1 over a card stream. 429 past
//                                  MCP_ADDRESS_LIMITER, per address, before the id is read,
//                                  and past MCP_LIMITER (CARD_LIMITER when it is unbound), per
//                                  address and hub; a browser's preflight is
//                                  answered here; 400, 404, 405, 408, 411, 413 (4 MiB), 414,
//                                  415 and 431 without waking the hub; 503 when it is offline or takes
//                                  none. The caller's Authorization passes through, never
//                                  stored or logged. Always no-store, never a page.
//   GET|POST /mcp/{hub_id}/oauth/authorize
//                                  the hub's OAuth authorization page, the one part of it a
//                                  person sees: sandboxed, and only on
//                                  PILL_LINK_MCP_AUTHORIZE_ORIGIN's host (404 elsewhere), or,
//                                  with none set, on the relay's own when
//                                  PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN=1. Otherwise a 404
//                                  that wakes no hub.
//   GET /agent/SKILL.md, /agent/pill-agent.mjs
//                                  the external agent skill (src/agent_skill.ts): static
//   GET /.well-known/apple-app-site-association
//   GET /.well-known/assetlinks.json
//                                  the mobile apps' claim on /pair/* (src/well_known.ts):
//                                  JSON, public, max-age=3600, never a redirect
// Every other route answers GET and HEAD only. On PILL_LINK_CARDS_ORIGIN's host
// only /c/… and /healthz answer, on PILL_LINK_DOWNLOADS_ORIGIN's only /d/… and
// /healthz, and on PILL_LINK_MCP_AUTHORIZE_ORIGIN's only authorization pages and
// /healthz (404 otherwise).
// The legacy /v1/hub/connect (no id) is refused with 400: a relay that
// routes by id before reading a byte needs the id up front.

import { agentSkill } from "./agent_skill.ts";
import { canonicalOrigin, isHubId } from "./auth.ts";
import {
  CARD_PREFIX,
  MAX_CARD_HEAD_JSON,
  MAX_CARD_HEADER_VALUE,
  MAX_CARD_QUERY,
  MAX_CARD_REQUEST_BODY,
  allowedMethods,
  cardError,
  cardRequestHeaders,
  CARD_LIMITER_RETRY_AFTER_S,
  cardsEnabled,
  CARD_ORIGIN_HEADER,
  cardServedOrigin,
  cardsOrigin,
  encodeCardEnvelope,
  encodeRequestHead,
  isCardPath,
  parseCardPath,
} from "./card.ts";
import {
  DOWNLOAD_ALLOW,
  DOWNLOAD_PREFIX,
  downloadError,
  downloadMethodAllowed,
  downloadRedirect,
  downloadRequestHeaders,
  downloadSubpath,
  downloadsOrigin,
  downloadsOriginSet,
  downloadsRedirectRelayOrigin,
  isDownloadRoute,
  parseDownloadPath,
} from "./download.ts";
import {
  addressKey,
  escapeHtml,
  json,
  onHostOf,
  percentEncode,
  redirectBase,
  relayOrigin,
  type SecretEnv,
  secretRedirect,
  text,
  withSecurityHeaders,
} from "./http.ts";
import { type Env, HubRelay } from "./hub_relay.ts";
import { askHub, askOnce, hubConnected, locateHub, placedIn, regionalStub } from "./locate.ts";
import {
  declaredLength,
  isMcpRoute,
  MAX_MCP_QUERY,
  MCP_PREFIX,
  mcpAllow,
  mcpAuthorizeOnRelay,
  mcpAuthorizeOrigin,
  mcpError,
  mcpForwardBody,
  mcpMethodAllowed,
  mcpOffline,
  mcpPreflight,
  mcpRequestHeaders,
  openMcpBody,
  parseMcpPath,
  Pieces,
} from "./mcp.ts";
import { edgeCountry, emitHubMetric, isPairVisit, metricsEnabled, withEdgeCountry } from "./metrics.ts";
import { handlePush, PUSH_PATH, pushDeps, type PushEnv } from "./push.ts";
import { REGION_HEADER, regionOf, requestedRegion } from "./region.ts";
import { carriedHello, CARRIES_HEADER } from "./upgrade.ts";
import { type WellKnownEnv, wellKnown } from "./well_known.ts";

export { HubRelay };
export type { Env, SecretEnv };

/**
 * The Worker's bindings: the relay's, the push relay's optional limiter and
 * provider credentials, and the mobile apps' optional link settings.
 */
type WorkerEnv = Env & PushEnv & WellKnownEnv & SecretEnv;

const VERSION = "0.1.0";
const ROOT_TEXT =
  "pill-link relay: end-to-end encrypted tunnels for self-hosted Pill hubs. https://github.com/pill-tech/pill-link\n";
const PAIR_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/**
 * The secret-intake link's pages: nothing may load, run, submit, frame or
 * leak a referrer. The fallback page has no style, script or form at all.
 */
const SECRET_CSP = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

async function secret(env: Env & SecretEnv, request: Request, hubId: string): Promise<Response> {
  const headers = {
    "Content-Security-Policy": SECRET_CSP,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
  };
  // Limited before anything else, a bad id included, under its own
  // per-address allowance (SECRET_LIMITER, apart from pairing links'). No
  // metrics point: nothing about who opens a secret link is recorded.
  if (!(await allowed(env.SECRET_LIMITER, request))) return text("too many requests", 429, headers);
  if (!isHubId(hubId)) return text("bad hub id", 400, headers);
  const origin = relayOrigin(env, request);
  const to = secretRedirect(env, origin, hubId);
  if (to) return new Response(null, { status: 303, headers: { Location: to, ...headers } });
  const page =
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex,nofollow"><title>Pill secret link</title></head>` +
    `<body><h1>This relay has no secret form</h1><p>This link asks for a secret for a Pill hub reached through <code>${escapeHtml(origin)}</code>, ` +
    `but this relay is not set up to open the form. Nothing was sent. Ask for a new link.</p><p><small>Hub <code>${hubId}</code></small></p></body></html>`;
  return new Response(page, { headers: { "Content-Type": "text/html; charset=utf-8", ...headers } });
}

async function pair(env: Env, request: Request, hubId: string, ctx: ExecutionContext): Promise<Response> {
  // Limited before anything else, a bad id included: the metrics point and
  // the redirect are never free to flood.
  if (!(await allowed(env.PAIR_LIMITER, request))) {
    return text("too many pairing requests", 429, { "Cache-Control": "no-store" });
  }
  if (!isHubId(hubId)) return text("bad hub id", 400);
  // The pairing funnel's first step: its cohort hash and country, off the
  // response's path. Only for someone opening the link: never HEAD, a link
  // preview (chat apps GET it too), a prefetch, or a non-navigation fetch.
  if (metricsEnabled(env) && isPairVisit(request)) {
    ctx.waitUntil(emitHubMetric(env, hubId, { event: "pair_redirect", country: edgeCountry(request) }));
  }
  const origin = relayOrigin(env, request);
  const headers = { "Content-Security-Policy": PAIR_CSP, "Cache-Control": "no-store" };
  // As /secret's: a setting no redirect can use (another scheme, a fragment that would replace the link's own
  // `#k=…&t=…`) counts as unset.
  const app = redirectBase(env.PILL_LINK_APP_URL);
  if (app) {
    const separator = app.includes("?") ? "&" : "?";
    return new Response(null, {
      status: 303,
      headers: { Location: `${app}${separator}relay=${percentEncode(origin)}&hub=${hubId}`, ...headers },
    });
  }
  const page =
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<title>Pair with Pill</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1.5rem;color:#1a1a1a}` +
    `@media(prefers-color-scheme:dark){body{background:#111;color:#eee}}code{word-break:break-all}</style></head>` +
    `<body><h1>Open this link in Pill</h1><p>This is a pairing link for a Pill hub reached through <code>${escapeHtml(origin)}</code>. ` +
    `Open it in the Pill app on the screen you want to pair.</p><p><small>Hub <code>${hubId}</code></small></p></body></html>`;
  return new Response(page, { headers: { "Content-Type": "text/html; charset=utf-8", ...headers } });
}

/**
 * Whether a per-address limit (an optional rate limiting binding) lets this
 * request through. Fails open on purpose: an unbound limiter, or one whose
 * call throws (the binding is unavailable), lets the request through. These
 * limits are a first line against floods, not a security boundary: every
 * path behind them is bounded on its own (the Durable Object's caps and
 * buckets, signature checks), and a Rate Limiting outage must not take
 * pairing, status and tunnels down with it (cf/README.md). Pushes are the
 * exception: they spend this relay's Apple and Google credentials, so their
 * limits fail closed (src/push.ts). With `hubId`, the limit is that address's
 * toward that hub alone.
 */
async function allowed(limiter: RateLimit | undefined, request: Request, hubId?: string): Promise<boolean> {
  if (!limiter) return true;
  try {
    const key = addressKey(request);
    return (await limiter.limit({ key: hubId === undefined ? key : `${key} ${hubId}` })).success;
  } catch {
    return true;
  }
}

function isUpgrade(request: Request): boolean {
  return request.headers.get("Upgrade")?.toLowerCase() === "websocket";
}

/** The request's body, or null once it passes `max` bytes (whatever Content-Length claims). */
async function readCapped(request: Request, max: number): Promise<Uint8Array | null> {
  const declared = Number(request.headers.get("Content-Length") ?? "0");
  if (Number.isFinite(declared) && declared > max) return null;
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

/**
 * `/c/{hub_id}/{token}[subpath]`: limited per address before anything is
 * read, moved to the cards origin when one is set, checked against the
 * protocol's paths, methods and sizes (all without waking the hub), then
 * handed to the hub's object as a fresh request: the head the hub gets, the
 * body, and the caller's address (for the unlock guard), nothing else of the
 * caller's.
 */
async function card(request: Request, env: WorkerEnv, url: URL): Promise<Response> {
  // Cards are off unless this relay has a cards origin or opted in to serving them on its own: nothing is read,
  // limited or woken for them then.
  if (!cardsEnabled(env)) return cardError(env, 404, "not found");
  if (!(await allowed(env.CARD_LIMITER, request))) {
    return cardError(env, 429, "too many requests", { "Retry-After": String(CARD_LIMITER_RETRY_AFTER_S) });
  }
  // The path first: only a card path the protocol allows is ever sent on to the cards origin.
  const target = parseCardPath(url.pathname);
  if (!target) return cardError(env, 404, "not found");
  const cards = cardsOrigin(env);
  if (cards && !onHostOf(url, cards, env.PILL_LINK_PUBLIC_URL)) {
    return cardError(env, 308, "moved to the cards origin", { Location: `${cards}${url.pathname}${url.search}` });
  }
  const methods = allowedMethods(target.subpath);
  if (!methods.includes(request.method)) {
    return cardError(env, 405, "method not allowed", { Allow: methods.join(", ") });
  }
  const query = url.search.startsWith("?") ? url.search.slice(1) : url.search;
  if (new TextEncoder().encode(query).length > MAX_CARD_QUERY) return cardError(env, 414, "query too long");
  let body: Uint8Array = new Uint8Array();
  if (request.method === "POST") {
    const read = await readCapped(request, MAX_CARD_REQUEST_BODY);
    if (!read) return cardError(env, 413, "request body too large");
    body = read;
  }
  // Where the card is served: the hub's absolute URLs and the card's CSP (connect-src) both use it.
  const servedAt = cardServedOrigin(env, request);
  const head = encodeRequestHead({
    method: request.method,
    token: target.token,
    path: target.subpath,
    query,
    origin: servedAt,
    headers: cardRequestHeaders(request.headers),
  });
  if (new TextEncoder().encode(head).length > MAX_CARD_HEAD_JSON) {
    return cardError(env, 431, "request headers too large");
  }
  const headers = new Headers({ "Content-Type": "application/octet-stream" });
  const address = request.headers.get("CF-Connecting-IP");
  if (address) headers.set("CF-Connecting-IP", address);
  // For the card's CSP: never a header of the caller's (the request handed on is a fresh one).
  headers.set(CARD_ORIGIN_HEADER, servedAt);
  const envelope = encodeCardEnvelope(head, body);
  return askHub(
    env,
    target.hubId,
    requestedRegion(url),
    () => new Request(`https://do${CARD_PREFIX}${target.hubId}`, { method: "POST", headers, body: envelope }),
  );
}

/**
 * `/d/{hub_id}/{token}[/{filename}]`: limited per address before anything is read (CARD_LIMITER, as cards), checked
 * against the protocol's methods, paths and query size (all without waking the hub), then handed to the hub's object as
 * a fresh request: the head it builds (`range` and `if-range` only, no query, no body) and the caller's address.
 * With a downloads origin set it is served there alone: the relay's own host answers a well-formed request with a 307 to
 * it, or a 404, and never asks the hub, so a one-shot link is not spent on the way.
 */
async function download(request: Request, env: WorkerEnv, url: URL): Promise<Response> {
  if (!(await allowed(env.CARD_LIMITER, request))) {
    return downloadError(429, "too many requests", { "Retry-After": String(CARD_LIMITER_RETRY_AFTER_S) });
  }
  if (!downloadMethodAllowed(request.method)) return downloadError(405, "method not allowed", { Allow: DOWNLOAD_ALLOW });
  const target = parseDownloadPath(url.pathname);
  if (!target) return downloadError(404, "not found");
  // Bounded, then never passed on: a link's secret is its path, and a cache-buster must not change what the hub serves.
  const query = url.search.startsWith("?") ? url.search.slice(1) : url.search;
  if (new TextEncoder().encode(query).length > MAX_CARD_QUERY) return downloadError(414, "query too long");
  const downloads = downloadsOrigin(env);
  if (downloadsOriginSet(env) && !(downloads && onHostOf(url, downloads, env.PILL_LINK_PUBLIC_URL))) {
    // Off the downloads host. An unusable downloads origin has no host: a 404 everywhere, never a file from here.
    return downloads && downloadsRedirectRelayOrigin(env)
      ? downloadRedirect(downloads, url.pathname)
      : downloadError(404, "not found");
  }
  const head = encodeRequestHead({
    method: request.method,
    token: target.token,
    path: downloadSubpath(target.filename),
    query: "",
    origin: downloads ?? relayOrigin(env, request),
    headers: downloadRequestHeaders(request.headers, MAX_CARD_HEADER_VALUE),
  });
  if (new TextEncoder().encode(head).length > MAX_CARD_HEAD_JSON) return downloadError(431, "request headers too large");
  const headers = new Headers({ "Content-Type": "application/octet-stream" });
  const address = request.headers.get("CF-Connecting-IP");
  if (address) headers.set("CF-Connecting-IP", address);
  const envelope = encodeCardEnvelope(head, new Uint8Array());
  return askHub(
    env,
    target.hubId,
    requestedRegion(url),
    () => new Request(`https://do${DOWNLOAD_PREFIX}${target.hubId}`, { method: "POST", headers, body: envelope }),
  );
}

/**
 * Where an authorization page asked for at `url` is served: its own origin, or the relay's when it opted in with none set.
 * Null: not here, a 404.
 */
function authorizeServedAt(env: WorkerEnv, request: Request, url: URL): string | null {
  const own = mcpAuthorizeOrigin(env);
  if (own !== null) return onHostOf(url, own, env.PILL_LINK_PUBLIC_URL) ? own : null;
  return mcpAuthorizeOnRelay(env) ? relayOrigin(env, request) : null;
}

/**
 * `/mcp/{hub_id}[/…]` and its discovery documents: limited per address before anything is read (MCP_ADDRESS_LIMITER) and
 * then per address and hub (MCP_LIMITER, else CARD_LIMITER), since a hosted agent's many users share its addresses;
 * checked against the protocol's paths, methods and sizes (all without waking the hub), then handed to the
 * hub's object as a fresh request: the head it builds, and the body, streamed past its first 64 KiB. The caller's
 * Authorization is in that head and nowhere else.
 */
async function mcp(request: Request, env: WorkerEnv, url: URL): Promise<Response> {
  const target = parseMcpPath(url.pathname);
  const route = target?.route ?? "endpoint";
  const limited = () => mcpError(route, 429, "too many requests", { "Retry-After": String(CARD_LIMITER_RETRY_AFTER_S) });
  if (!(await allowed(env.MCP_ADDRESS_LIMITER, request))) return limited();
  if (!target) return mcpError(route, 404, "not found");
  const servedAt = route === "authorize" ? authorizeServedAt(env, request, url) : relayOrigin(env, request);
  if (servedAt === null) return mcpError(route, 404, "not found");
  if (!(await allowed(env.MCP_LIMITER ?? env.CARD_LIMITER, request, target.hubId))) return limited();
  const preflight = request.method === "OPTIONS" ? mcpPreflight(route) : null;
  if (preflight) return preflight;
  if (!mcpMethodAllowed(route, request.method)) return mcpError(route, 405, "method not allowed", { Allow: mcpAllow(route) });
  const query = url.search.startsWith("?") ? url.search.slice(1) : url.search;
  if (new TextEncoder().encode(query).length > MAX_MCP_QUERY) return mcpError(route, 414, "query too long");
  const headers = mcpRequestHeaders(request.headers, MAX_CARD_HEADER_VALUE);
  if ("error" in headers) return mcpError(route, headers.status, headers.error);
  const post = request.method === "POST";
  const pieces = new Pieces(post ? request.body : null);
  try {
    const body = await openMcpBody(pieces, post ? declaredLength(request.headers) : null);
    if ("error" in body) return mcpError(route, body.status, body.error);
    // Counted here, never copied from the caller's own header.
    if (post) headers.push(["content-length", String(body.total)]);
    const head = encodeRequestHead({
      method: request.method,
      token: "",
      path: target.path,
      query,
      origin: servedAt,
      headers,
    });
    if (new TextEncoder().encode(head).length > MAX_CARD_HEAD_JSON) {
      pieces.cancel();
      return mcpError(route, 431, "request headers too large");
    }
    const inner = new Headers({ "Content-Type": "application/octet-stream" });
    // For the object's own cap on uploads per address; the hub is never told it.
    const address = request.headers.get("CF-Connecting-IP");
    if (address) inner.set("CF-Connecting-IP", address);
    const envelope = encodeCardEnvelope(head, body.opening);
    const rest = body.total - body.opening.length;
    const hint = requestedRegion(url);
    // `duplex` is Node's (cf/test): its fetch asks for it with a streamed body. Workers ignore it.
    const make = (sent: BodyInit) => {
      const init: RequestInit & { duplex: "half" } = { method: "POST", headers: inner, body: sent, duplex: "half" };
      return new Request(`https://do${MCP_PREFIX}${target.hubId}`, init);
    };
    if (rest === 0) return await askHub(env, target.hubId, hint, () => make(envelope));
    // A body streamed on can be sent once only: where the hub is, is settled first, and nobody else is asked.
    const at = await locateHub(env, target.hubId, hint);
    if (!at.connected) {
      pieces.cancel();
      return mcpOffline(route);
    }
    return await askOnce(env, target.hubId, at.region, make(mcpForwardBody(envelope, pieces, rest)));
  } catch {
    // The caller left partway, or the hub's object could not answer: a script still gets CORS with it.
    return mcpError(route, 503, "relay unavailable");
  }
}

async function route(request: Request, env: WorkerEnv, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const parts = path.split("/");
  // The cards origin answers cards and health only, the downloads origin downloads and health only, the authorize origin
  // authorization pages and health only: never pairing, secrets, hubs or tunnels.
  const cards = cardsOrigin(env);
  const downloads = downloadsOrigin(env);
  const onCards = cards !== null && onHostOf(url, cards, env.PILL_LINK_PUBLIC_URL);
  const onDownloads = downloads !== null && onHostOf(url, downloads, env.PILL_LINK_PUBLIC_URL);
  const authorize = mcpAuthorizeOrigin(env);
  const onAuthorize = authorize !== null && onHostOf(url, authorize, env.PILL_LINK_PUBLIC_URL);
  if (onCards || onDownloads || onAuthorize) {
    const answers =
      (onCards && isCardPath(path)) ||
      (onDownloads && isDownloadRoute(path)) ||
      (onAuthorize && parseMcpPath(path)?.route === "authorize") ||
      path === "/healthz";
    // A download's 404 still carries the download headers.
    if (!answers) return isDownloadRoute(path) ? downloadError(404, "not found") : text("not found\n", 404);
  }
  // Cards take POST on some subpaths, and answer 405 themselves.
  if (isCardPath(path)) return await card(request, env, url);
  // Downloads answer 405 themselves (with their own headers).
  if (isDownloadRoute(path)) return await download(request, env, url);
  // MCP requests answer 405 themselves, and a browser's preflight.
  if (isMcpRoute(path)) return await mcp(request, env, url);
  // Pushes answer 405 to anything but POST themselves.
  if (path === PUSH_PATH) {
    return await handlePush(request, env, ctx, pushDeps((hubId) => hubConnected(env, hubId, requestedRegion(url))));
  }
  if (request.method !== "GET" && request.method !== "HEAD") return text("method not allowed\n", 405);

  if (path === "/") return text(ROOT_TEXT);
  if (path === "/healthz") {
    return json({ ok: true, protocol: 1, version: VERSION }, 200, { "Cache-Control": "no-store" });
  }
  if (parts.length === 3 && parts[1] === "pair") return await pair(env, request, parts[2] ?? "", ctx);
  if (parts.length === 3 && parts[1] === "secret") return await secret(env, request, parts[2] ?? "");
  if (parts[1] === "agent") return agentSkill(path) ?? text("not found\n", 404);
  if (parts[1] === ".well-known") return wellKnown(path, env) ?? text("not found\n", 404);

  // /v1/hub/{hub_id}/status
  if (parts.length === 5 && parts[1] === "v1" && parts[2] === "hub" && parts[4] === "status" && parts[3] !== "connect") {
    const cors = { "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" };
    if (!(await allowed(env.STATUS_LIMITER, request))) return json({ error: "rate limited" }, 429, cors);
    const hubId = parts[3] ?? "";
    if (!isHubId(hubId)) return json({ error: "bad hub id" }, 400, cors);
    // A reset or overloaded object must still answer with CORS, or browsers
    // report a CORS error instead of the outage.
    try {
      const make = () => new Request(`https://do/v1/hub/${hubId}/status`);
      const answer = await askHub(env, hubId, requestedRegion(url), make, { repeatable: true, named: true });
      if (!answer.ok) throw new Error(`status ${answer.status}`);
      const body = (await answer.json()) as { online?: unknown };
      const region = answer.headers.get(REGION_HEADER);
      // Exposed: a browser reads no header of a WebSocket upgrade, so this is where a web client learns its hub's region,
      // and that a hello may come with an upgrade here.
      const told: Record<string, string> = { [CARRIES_HEADER]: "1", ...(region ? { [REGION_HEADER]: region } : {}) };
      return json({ online: body.online === true }, 200, { ...cors, ...told, "Access-Control-Expose-Headers": Object.keys(told).join(", ") });
    } catch {
      return json({ error: "relay unavailable" }, 503, cors);
    }
  }

  // WS /v1/hub/connect/{hub_id}, and the legacy path without one.
  if (path === "/v1/hub/connect" || path === "/v1/hub/connect/") {
    return text(
      "this relay needs the hub id in the path: /v1/hub/connect/{hub_id}. Upgrade pill-link-client (or pill-hub) to dial it.\n",
      400,
    );
  }
  if (parts.length === 5 && parts[1] === "v1" && parts[2] === "hub" && parts[3] === "connect") {
    const hubId = parts[4] ?? "";
    if (!isHubId(hubId)) return text("bad hub id", 400);
    if (!isUpgrade(request)) return text("expected a WebSocket upgrade\n", 426);
    if (!(await allowed(env.HUB_CONNECT_LIMITER, request))) return text("too many hub connection attempts", 429);
    // Straight to its region's object. The directory hears of it from that object, once the hub has proved its key:
    // anyone can dial a hub's id, and must not be able to point its devices elsewhere.
    const region = requestedRegion(url) ?? regionOf(request.cf as IncomingRequestCfProperties | undefined);
    const forward = withEdgeCountry(request, metricsEnabled(env));
    const headers = new Headers(forward.headers);
    headers.set(REGION_HEADER, region);
    return placedIn(await regionalStub(env, region, hubId).fetch(new Request(forward, { headers })), region);
  }

  // WS /v1/tunnel/{hub_id}
  if (parts.length === 4 && parts[1] === "v1" && parts[2] === "tunnel") {
    const hubId = parts[3] ?? "";
    if (!isHubId(hubId)) return text("bad hub id", 400);
    if (!isUpgrade(request)) return text("expected a WebSocket upgrade\n", 426);
    if (carriedHello(request) === "malformed") return text("bad hello\n", 400);
    if (!(await allowed(env.TUNNEL_LIMITER, request))) return text("too many tunnels opened from this address", 429);
    const forward = withEdgeCountry(request, metricsEnabled(env));
    return askHub(env, hubId, requestedRegion(url), () => new Request(forward), { repeatable: true, named: true });
  }

  // No /metrics here: Cloudflare's own analytics cover the relay, and the
  // optional zero-knowledge points of src/metrics.ts go to Analytics Engine.
  return text("not found\n", 404);
}

/** HTTPS: the request came in over it, or the public URL says the relay is only reached over it. */
function overHttps(env: WorkerEnv, request: Request): boolean {
  const configured = env.PILL_LINK_PUBLIC_URL ? canonicalOrigin(env.PILL_LINK_PUBLIC_URL, false) : null;
  return new URL(request.url).protocol === "https:" || (configured?.startsWith("https://") ?? false);
}

export default {
  async fetch(request, env, ctx): Promise<Response> {
    return withSecurityHeaders(await route(request, env, ctx), overHttps(env, request));
  },
} satisfies ExportedHandler<WorkerEnv>;
