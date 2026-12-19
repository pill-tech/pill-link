// The pill.link relay on Cloudflare: a stateless edge Worker that answers
// plain HTTP itself and hands every hub connection, device tunnel and status
// lookup to the one Durable Object (HubRelay) that holds that hub_id.
//
// Routes (parity with crates/server/src/{lib,http}.rs):
//   GET /                          plain text
//   GET /healthz                   {"ok":true,"protocol":1,"version":"0.1.0"}
//   GET /pair/{hub_id}             303 to PILL_LINK_APP_URL?relay=…&hub=…, or a short page
//                                  (429 past PAIR_LIMITER, per address)
//   GET /secret/{hub_id}           303 to PILL_LINK_SECRETS_URL/{hub_id}?relay=…, else
//                                  PILL_LINK_APP_URL/secret?relay=…&hub=…, else a
//                                  script-free page (429 past PAIR_LIMITER, per address).
//                                  The fragment (#k=…&t=…) never reaches the relay; the
//                                  browser keeps it across the 303. Never claimed by the
//                                  mobile apps (src/well_known.ts): an unpaired phone opens
//                                  the end-to-end encrypted web form in its browser.
//   GET /v1/hub/{hub_id}/status    {"online":bool}, CORS *, no-store
//   WS  /v1/hub/connect/{hub_id}   the hub
//   WS  /v1/tunnel/{hub_id}        a device
//   POST /v1/push/send             a hub's signed, end-to-end encrypted push to
//                                  APNs or FCM (src/push.ts); stateless, nothing
//                                  stored or logged (429 past PUSH_LIMITER)
//   GET /.well-known/apple-app-site-association
//   GET /.well-known/assetlinks.json
//                                  the mobile apps' claim on /pair/* (src/well_known.ts):
//                                  JSON, public, max-age=3600, never a redirect
// Every other route answers GET and HEAD only.
// The legacy /v1/hub/connect (no id) is refused with 400: a relay that
// routes by id before reading a byte needs the id up front.

import { canonicalOrigin, isHubId } from "./auth.ts";
import {
  addressKey,
  escapeHtml,
  joinRedirect,
  json,
  percentEncode,
  redirectBase,
  relayOrigin,
  text,
  withSecurityHeaders,
} from "./http.ts";
import { type Env, HubRelay } from "./hub_relay.ts";
import { edgeCountry, emitHubMetric, isPairVisit, metricsEnabled, withEdgeCountry } from "./metrics.ts";
import { handlePush, PUSH_PATH, type PushEnv } from "./push.ts";
import { type WellKnownEnv, wellKnown } from "./well_known.ts";

export { HubRelay };
export type { Env };

/**
 * The Worker's bindings: the relay's, the push relay's optional limiter and
 * provider credentials, and the mobile apps' optional link settings.
 */
type WorkerEnv = Env & PushEnv & WellKnownEnv & SecretEnv;

/** What `/secret/{hub_id}` reads beyond the relay's own settings. */
export interface SecretEnv {
  /**
   * The isolated secret-intake form's origin (`https://secrets.pill.link`):
   * `/secret/{hub_id}` sends browsers to `<url>/{hub_id}?relay=…`. Unset:
   * `PILL_LINK_APP_URL/secret`.
   */
  PILL_LINK_SECRETS_URL?: string;
}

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

/**
 * Where `/secret/{hub_id}` sends a browser: the secrets origin, else the
 * Pill web app's `/secret`, else nowhere (null: the fallback page).
 */
export function secretRedirect(env: SecretEnv & { PILL_LINK_APP_URL?: string }, origin: string, hubId: string): string | null {
  const relay = percentEncode(origin);
  const secrets = redirectBase(env.PILL_LINK_SECRETS_URL);
  if (secrets) return joinRedirect(secrets, hubId, `relay=${relay}`);
  const app = redirectBase(env.PILL_LINK_APP_URL);
  if (app) return joinRedirect(app, "secret", `relay=${relay}&hub=${hubId}`);
  return null;
}

async function secret(env: Env & SecretEnv, request: Request, hubId: string): Promise<Response> {
  const headers = {
    "Content-Security-Policy": SECRET_CSP,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
  };
  // Limited before anything else, a bad id included, under the pairing
  // links' per-address allowance. No metrics point: nothing about who
  // opens a secret link is recorded.
  if (!(await allowed(env.PAIR_LIMITER, request))) return text("too many requests", 429, headers);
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
  const app = env.PILL_LINK_APP_URL;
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
 * pairing, status and tunnels down with it (cf/README.md).
 */
async function allowed(limiter: RateLimit | undefined, request: Request): Promise<boolean> {
  if (!limiter) return true;
  try {
    return (await limiter.limit({ key: addressKey(request) })).success;
  } catch {
    return true;
  }
}

function isUpgrade(request: Request): boolean {
  return request.headers.get("Upgrade")?.toLowerCase() === "websocket";
}

function stub(env: Env, hubId: string): DurableObjectStub<HubRelay> {
  return env.HUB_RELAY.get(env.HUB_RELAY.idFromName(hubId));
}

async function route(request: Request, env: WorkerEnv, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const parts = path.split("/");
  // The one route that takes a body: it answers 405 to anything but POST itself.
  if (path === PUSH_PATH) return await handlePush(request, env, ctx);
  if (request.method !== "GET" && request.method !== "HEAD") return text("method not allowed\n", 405);

  if (path === "/") return text(ROOT_TEXT);
  if (path === "/healthz") {
    return json({ ok: true, protocol: 1, version: VERSION }, 200, { "Cache-Control": "no-store" });
  }
  if (parts.length === 3 && parts[1] === "pair") return await pair(env, request, parts[2] ?? "", ctx);
  if (parts.length === 3 && parts[1] === "secret") return await secret(env, request, parts[2] ?? "");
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
      const answer = await stub(env, hubId).fetch(`https://do/v1/hub/${hubId}/status`);
      if (!answer.ok) throw new Error(`status ${answer.status}`);
      const body = (await answer.json()) as { online?: unknown };
      return json({ online: body.online === true }, 200, cors);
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
    return stub(env, hubId).fetch(withEdgeCountry(request, metricsEnabled(env)));
  }

  // WS /v1/tunnel/{hub_id}
  if (parts.length === 4 && parts[1] === "v1" && parts[2] === "tunnel") {
    const hubId = parts[3] ?? "";
    if (!isHubId(hubId)) return text("bad hub id", 400);
    if (!isUpgrade(request)) return text("expected a WebSocket upgrade\n", 426);
    if (!(await allowed(env.TUNNEL_LIMITER, request))) return text("too many tunnels opened from this address", 429);
    return stub(env, hubId).fetch(withEdgeCountry(request, metricsEnabled(env)));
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
