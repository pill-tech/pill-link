// Cards (docs/protocol.md, "Cards"): the plain HTTP side of a card link,
// `/c/{hub_id}/{token}[/subpath]`, which the relay answers by asking the hub
// over its connection (CardOpen / CardHead frames). Pure: no Workers-only
// imports, so cf/test runs it in Node. As crates/server/src/{http,limit}.rs.
//
// What lives here: which paths, methods, queries, bodies and request headers
// a card request may have; the request head the hub is sent; which of the
// hub's answer headers pass on; the headers every card answer carries; the
// relay's own card pages (offline, busy, too many attempts); and the
// brute-force guard on `POST …/unlock`, over one plain JSON record per card
// so the Durable Object can keep it in storage as it is.

import type { AddressTier } from "./address.ts";
import { canonicalOrigin, isHubId } from "./auth.ts";
import { redirectBase, relayOrigin } from "./http.ts";

/** Every card path starts with this. */
export const CARD_PREFIX = "/c/";
/** The longest query passed on (without the `?`), in bytes. */
export const MAX_CARD_QUERY = 2048;
/** The largest request body passed on (`POST` only), in bytes. */
export const MAX_CARD_REQUEST_BODY = 65_536;
/** The largest request or response head (JSON), in bytes. */
export const MAX_CARD_HEAD_JSON = 16_384;
/** The longest request header value passed on; longer ones are dropped. */
export const MAX_CARD_HEADER_VALUE = 4096;
/** How long the hub has to answer a card's head. */
export const CARD_HEAD_TIMEOUT_MS = 30_000;
/** How long a card's body may carry nothing before it is cut off. */
export const CARD_IDLE_TIMEOUT_MS = 30_000;
/** The largest card body passed on; past it, the body is cut off (4029). */
export const MAX_CARD_RESPONSE = 64 * 1024 * 1024;
/** Card streams open to one hub at once (within its stream cap, shared with tunnels). */
export const MAX_CARDS_PER_HUB = 64;
/** What a CARD_LIMITER 429 asks callers to wait, in seconds (a minute's allowance), as the Rust relay. */
export const CARD_LIMITER_RETRY_AFTER_S = 60;
/** What the offline and busy pages ask callers to wait, in seconds. */
export const OFFLINE_RETRY_AFTER_S = 30;

/** The request headers a hub is sent, lowercased; every other is dropped. */
export const CARD_REQUEST_HEADERS: readonly string[] = [
  "accept",
  "accept-language",
  "content-type",
  "cookie",
  "if-modified-since",
  "if-none-match",
  "if-range",
  "range",
  "user-agent",
];

/**
 * The only answer headers passed on as they are (docs/protocol.md, "Answers"); `set-cookie` and `location` pass only as
 * rewritten ({@link rewriteSetCookie}, {@link rewriteLocation}). An allowlist: every hub's cards share one origin, and
 * headers such as `NEL`, `Report-To`, `Clear-Site-Data` or `Set-Login` would reach every other card on it. Never
 * `link`: a preload or preconnect in it is fetched outside what the card's own CSP allows its scripts.
 */
export const ALLOWED_ANSWER_HEADERS: ReadonlySet<string> = new Set([
  "content-type",
  "content-length",
  "content-range",
  "accept-ranges",
  "content-language",
  "content-disposition",
  "cache-control",
  "etag",
  "last-modified",
  "expires",
  "vary",
]);

/** The hub's verdict on a password (`x-pill-card-auth`), stripped before the answer goes out. */
export type CardAuth = "ok" | "fail";

// ------------------------------------------------------------ requests

/** A card path, read. `subpath` is `/` for the card itself. */
export interface CardTarget {
  hubId: string;
  token: string;
  subpath: string;
}

const TOKEN = /^[A-Za-z0-9_-]{16,128}$/;
const SEGMENT = /^(?:[A-Za-z0-9._~@+,=-]|%[0-9A-Fa-f]{2})+$/;
const MAX_SEGMENT = 128;
const MAX_ASSET_SEGMENTS = 16;

/** Whether `token` is a well-formed card (or download) token. */
export function isCardToken(token: string): boolean {
  return TOKEN.test(token);
}

/** Whether `path` is under `/c/` (a card route, valid or not). */
export function isCardPath(path: string): boolean {
  return path === "/c" || path.startsWith(CARD_PREFIX);
}

/**
 * An `/assets/` segment (or a download's filename): allowed characters, at most 128, never `.` or `..` (also percent-encoded), and never an
 * encoded separator or NUL (`%2f`, `%5c`, `%00`, any case): a hub that decodes the subpath must never see one appear.
 */
export function isAssetSegment(segment: string): boolean {
  if (segment.length === 0 || segment.length > MAX_SEGMENT || !SEGMENT.test(segment)) return false;
  if (/%(?:2f|5c|00)/i.test(segment)) return false;
  const dots = segment.replace(/%2e/gi, ".");
  return dots !== "." && dots !== "..";
}

/**
 * Reads `/c/{hub_id}/{token}[subpath]` (the raw, still percent-encoded path),
 * or null for anything that is not a card path the protocol allows: then the
 * answer is 404, and the hub is never woken.
 */
export function parseCardPath(path: string): CardTarget | null {
  if (!path.startsWith(CARD_PREFIX)) return null;
  const [hubId = "", token = "", ...rest] = path.slice(CARD_PREFIX.length).split("/");
  if (!isHubId(hubId) || !TOKEN.test(token)) return null;
  const target = (subpath: string): CardTarget => ({ hubId, token, subpath });
  if (rest.length === 0 || (rest.length === 1 && rest[0] === "")) return target("/");
  if (rest.length === 1 && ["og.png", "unlock", "action"].includes(rest[0]!)) return target(`/${rest[0]}`);
  if (rest[0] === "assets") {
    const file = rest.slice(1);
    if (file.length >= 1 && file.length <= MAX_ASSET_SEGMENTS && file.every(isAssetSegment)) {
      return target(`/${rest.join("/")}`);
    }
  }
  return null;
}

/** The methods a subpath takes: GET and HEAD everywhere, POST on `/unlock` and `/action` too. */
export function allowedMethods(subpath: string): string[] {
  return subpath === "/unlock" || subpath === "/action" ? ["GET", "HEAD", "POST"] : ["GET", "HEAD"];
}

/** The request headers passed on to the hub, lowercased, in order; values over 4,096 bytes dropped. */
export function cardRequestHeaders(headers: Headers): [string, string][] {
  const out: [string, string][] = [];
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (!CARD_REQUEST_HEADERS.includes(lower)) continue;
    if (new TextEncoder().encode(value).length > MAX_CARD_HEADER_VALUE) continue;
    out.push([lower, value]);
  }
  return out;
}

/** The request head a hub is sent in CardOpen, as JSON (field order as the Rust relay's). */
export interface CardRequestHead {
  method: string;
  token: string;
  path: string;
  query: string;
  origin: string;
  headers: [string, string][];
}

export function encodeRequestHead(head: CardRequestHead): string {
  return JSON.stringify({
    method: head.method,
    token: head.token,
    path: head.path,
    query: head.query,
    origin: head.origin,
    headers: head.headers,
  });
}

/** Reads a request head this Worker built (the Durable Object's side). Null when it is not one. */
export function decodeRequestHead(json: string): CardRequestHead | null {
  try {
    const v = JSON.parse(json) as Partial<CardRequestHead>;
    if (
      typeof v.method !== "string" ||
      typeof v.token !== "string" ||
      typeof v.path !== "string" ||
      typeof v.query !== "string" ||
      typeof v.origin !== "string" ||
      !Array.isArray(v.headers)
    ) {
      return null;
    }
    return v as CardRequestHead;
  } catch {
    return null;
  }
}

/**
 * What the Worker hands the hub's object: `head_len (u32) ‖ head ‖ body`,
 * the same layout CardOpen carries after its window, so the object only
 * prefixes the stream and window. Built by the Worker alone: nothing of the
 * caller's request reaches the object but this and the caller's address.
 */
export function encodeCardEnvelope(head: string, body: Uint8Array): Uint8Array<ArrayBuffer> {
  const headBytes = new TextEncoder().encode(head);
  const out = new Uint8Array(4 + headBytes.length + body.length);
  new DataView(out.buffer).setUint32(0, headBytes.length);
  out.set(headBytes, 4);
  out.set(body, 4 + headBytes.length);
  return out;
}

/** Reads what {@link encodeCardEnvelope} made, or null. */
export function decodeCardEnvelope(bytes: Uint8Array): { head: Uint8Array; body: Uint8Array } | null {
  if (bytes.length < 4) return null;
  const len = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0);
  if (len > MAX_CARD_HEAD_JSON || 4 + len > bytes.length || bytes.length - 4 - len > MAX_CARD_REQUEST_BODY) return null;
  return { head: bytes.subarray(4, 4 + len), body: bytes.subarray(4 + len) };
}

/**
 * The origin cards are served at (`PILL_LINK_CARDS_ORIGIN`), or null when
 * unset or unusable. One that is the relay's configured public URL or the
 * Pill app's counts as unset: as the Rust relay refuses it at start, it must
 * never turn the relay's own routes into the cards host's 404s. Only
 * configured origins are compared, never the request's own: on the cards
 * host itself that would always match, and serve every relay route there.
 */
export function cardsOrigin(env: {
  PILL_LINK_CARDS_ORIGIN?: string;
  PILL_LINK_PUBLIC_URL?: string;
  PILL_LINK_APP_URL?: string;
}): string | null {
  const base = redirectBase(env.PILL_LINK_CARDS_ORIGIN);
  if (!base) return null;
  let origin: string;
  try {
    origin = new URL(base).origin;
  } catch {
    return null;
  }
  // `host.` would never match a request's host, which is read without the dot: every card would be a 308 to itself.
  if (new URL(origin).hostname.endsWith(".")) return null;
  if (origin === appOrigin(env.PILL_LINK_APP_URL)) return null;
  if (env.PILL_LINK_PUBLIC_URL && origin === canonicalOrigin(env.PILL_LINK_PUBLIC_URL, false)) return null;
  return origin;
}

/**
 * The Worker → hub object header naming the origin a card is served at (for its CSP): set by the Worker on the fresh
 * request it builds, never copied from a caller's.
 */
export const CARD_ORIGIN_HEADER = "X-Pill-Card-Origin";

/**
 * The origin a card request is served at, as the Rust relay's: the cards origin when one is set, else the relay's own
 * (`PILL_LINK_PUBLIC_URL`, canonical; only with neither set, the request URL's own origin). One value for both the
 * head's `origin` (the hub's absolute URLs) and the card's CSP, so they never disagree.
 */
export function cardServedOrigin(
  env: { PILL_LINK_CARDS_ORIGIN?: string; PILL_LINK_PUBLIC_URL?: string; PILL_LINK_APP_URL?: string },
  request: Request,
): string {
  return cardsOrigin(env) ?? relayOrigin(env, request);
}

/** What decides whether this relay serves cards at all. */
export interface CardsGateEnv {
  PILL_LINK_CARDS_ORIGIN?: string;
  PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN?: string;
  PILL_LINK_PUBLIC_URL?: string;
  PILL_LINK_APP_URL?: string;
}

/**
 * Whether cards are served at all: with a cards origin, or when the relay opts in to serving them on its own origin
 * (`PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN` = `1` or `true`). Otherwise `/c/…` is a 404 that wakes no hub: a hosted relay
 * never serves hub pages on the domain its pairing links use by accident (docs/protocol.md, "Cards origin").
 */
export function cardsEnabled(env: CardsGateEnv): boolean {
  if (cardsOrigin(env) !== null) return true;
  const optIn = env.PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN?.trim().toLowerCase();
  return optIn === "1" || optIn === "true";
}

/** The most cards one hub holds at once: 64, and never more than a quarter of its stream cap (at least 1). */
export function maxCardsPerHub(maxStreams: number): number {
  return Math.min(MAX_CARDS_PER_HUB, Math.max(1, Math.floor(maxStreams / 4)));
}

// ------------------------------------------------------------ answers

/** The origin of the Pill app URL, which alone may frame a card, or null. */
function appOrigin(appUrl: string | undefined): string | null {
  const base = redirectBase(appUrl);
  if (!base) return null;
  try {
    return new URL(base).origin;
  } catch {
    return null;
  }
}

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const CARD_BASE = /^\/c\/([^/]*)\/([^/]*)$/;

/** Whether `origin` is a canonical `http(s)://host[:port]` origin, safe inside a CSP source list. */
export function isCspOrigin(origin: string): boolean {
  const scheme = /^https?:\/\//.exec(origin);
  if (!scheme) return false;
  const authority = origin.slice(scheme[0].length);
  let port: string;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close < 0 || !/^[0-9a-f:.]+$/.test(authority.slice(1, close))) return false;
    port = authority.slice(close + 1);
  } else {
    const colon = authority.indexOf(":");
    const host = colon < 0 ? authority : authority.slice(0, colon);
    port = colon < 0 ? "" : authority.slice(colon);
    if (host.length === 0 || host.length > 253 || !host.split(".").every((label) => LABEL.test(label))) return false;
  }
  if (port === "") return true;
  if (!/^:[0-9]{1,5}$/.test(port)) return false;
  const n = Number(port.slice(1));
  return n >= 1 && n <= 65_535;
}

/**
 * Where one card's own scripts may `fetch`: `{origin}/c/<hub_id>/<token>/`, the origin the card is served at and the
 * card's path, or null when either is not exactly that shape (nothing from outside the grammar ever reaches a header).
 * A sandboxed card (no `allow-same-origin`) runs in an opaque origin, which `'self'` never matches for `fetch` in
 * WebKit, so the card's own URL is named. The trailing `/` keeps a card's direct fetches to this card (`/action`,
 * `/unlock`, `/assets/…`), never another card on a shared cards origin. As `CardScope` in
 * crates/protocol/src/card.rs.
 *
 * It also bounds where the card's forms may go ({@link cardCsp}). CSP ignores a source's path once a request has been
 * redirected, but a card can only redirect within itself ({@link rewriteLocation}). A card's links and scripts may
 * still navigate it anywhere, by `GET`: the path is defence in depth, not a boundary between cards.
 */
export function cardScope(origin: string | null | undefined, base: string | null | undefined): string | null {
  if (typeof origin !== "string" || typeof base !== "string" || !isCspOrigin(origin)) return null;
  const parts = CARD_BASE.exec(base);
  if (!parts || !isHubId(parts[1]!) || !TOKEN.test(parts[2]!)) return null;
  return `${origin}${base}/`;
}

/**
 * The card CSP: scripts run sandboxed in an opaque origin (no `allow-same-origin`), so a card can never read the
 * relay's or the app's storage, wherever it is served; only the relay itself and the Pill app may frame it. A hub's
 * answer names its card's {@link cardScope} (the card's origin and path) in `connect-src`, with `data:` and `blob:` as
 * `default-src` allows them (WebKit matches `'self'` for a sandboxed card's subresources, never for its `fetch`).
 * `form-action` names the card's URL the same way, without and with its trailing `/` (a card is opened at either, and a
 * form with no `action` goes back to it): a card's form reaches this card (`/unlock`), never another card, the relay or
 * another site. `'self'` would allow every other card on a shared cards origin. The relay's own pages (no scripts, no
 * forms), and anything without a well-formed origin and card path, get `connect-src 'none'` and `form-action 'none'`.
 */
export function cardCsp(appUrl: string | undefined, cardOrigin: string | null = null, cardBase: string | null = null): string {
  const app = appOrigin(appUrl);
  const ancestors = app ? `'self' ${app}` : "'self'";
  const scope = cardScope(cardOrigin, cardBase);
  const connect = scope ? `${scope} data: blob:` : "'none'";
  const forms = scope ? `${scope.slice(0, -1)} ${scope}` : "'none'";
  return `sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src ${connect}; form-action ${forms}; frame-ancestors ${ancestors}; base-uri 'none'`;
}

/**
 * Headers on every card answer, the relay's own included. No X-Frame-Options: frame-ancestors decides. `cardOrigin`
 * and `cardBase` (`/c/<hub_id>/<token>`) only on a hub's answer: where the card is served, never read from the
 * request's headers.
 */
export function cardSecurityHeaders(
  env: { PILL_LINK_APP_URL?: string },
  cardOrigin: string | null = null,
  cardBase: string | null = null,
): Record<string, string> {
  return {
    "Content-Security-Policy": cardCsp(env.PILL_LINK_APP_URL, cardOrigin, cardBase),
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
    "X-Content-Type-Options": "nosniff",
  };
}

/** What decides whether a card answer may be cached. */
export interface CardRequestFacts {
  method: string;
  subpath: string;
  /** The request carried a cookie (an unlocked card's session). */
  cookie: boolean;
}

/**
 * Whether a card answer is `no-store` whatever the hub said: a POST, an
 * unlock, a request with a cookie, an answer the hub marked (a password
 * verdict, or `x-pill-card-private` on a protected, expired or revoked
 * card), and any error.
 */
export function cardNoStore(request: CardRequestFacts, status: number, marked: boolean): boolean {
  return request.method === "POST" || request.subpath === "/unlock" || request.cookie || marked || status >= 400;
}

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/** The hub's answer headers, filtered, and what it signalled in the ones stripped. */
export interface FilteredAnswer {
  headers: [string, string][];
  auth: CardAuth | null;
  /** `x-pill-card-private` (or a password verdict) was present: never cached. */
  marked: boolean;
}

/** The most `set-cookie` headers a card answer passes on, and the longest one (bytes). */
export const MAX_CARD_COOKIES = 4;
export const MAX_CARD_COOKIE_BYTES = 4096;
/** The longest cookie `Path` kept (bytes): browsers ignore a longer one, and the cookie would reach the hub's other cards. */
export const MAX_CARD_COOKIE_PATH_BYTES = 1024;

/** `value` without leading and trailing spaces and tabs: only those, as browsers trim them (not `String.trim`). */
function trimWsp(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && (value[start] === " " || value[start] === "\t")) start += 1;
  while (end > start && (value[end - 1] === " " || value[end - 1] === "\t")) end -= 1;
  return value.slice(start, end);
}

/**
 * A hub's `set-cookie`, made safe for an origin every hub's cards share (docs/protocol.md, "Cookies"), or null when it
 * is dropped. `base` is `/c/<hub_id>/<token>`. The parts are split on `;`, trimmed of spaces and tabs (only those),
 * empty ones dropped; the first is
 * `name=value` (no `=` or an empty name: dropped; a `__Host-` name, any case: dropped). Every `Domain` goes (host-only
 * cookies). `Path`: none → `Path=<base>` last; exactly one at `base` or below it (no `.` or `..` segment, at most
 * 1,024 bytes) → kept as written; anything else → dropped. Joined again with `; `, at most 4,096 bytes.
 */
export function rewriteSetCookie(value: string, base: string): string | null {
  const parts = value
    .split(";")
    .map(trimWsp)
    .filter((part) => part.length > 0);
  const [pair, ...attributes] = parts;
  if (pair === undefined) return null;
  const eq = pair.indexOf("=");
  const cookieName = eq < 0 ? "" : trimWsp(pair.slice(0, eq));
  if (cookieName.length === 0) return null;
  if (cookieName.toLowerCase().startsWith("__host-")) return null;
  const kept: string[] = [pair];
  let paths = 0;
  for (const attribute of attributes) {
    const at = attribute.indexOf("=");
    const name = trimWsp(at < 0 ? attribute : attribute.slice(0, at)).toLowerCase();
    if (name === "domain") continue;
    if (name === "path") {
      paths += 1;
      const path = at < 0 ? "" : trimWsp(attribute.slice(at + 1));
      const within = path === base || (path.startsWith(`${base}/`) && !path.split("/").some((seg) => seg === "." || seg === ".."));
      if (!within || new TextEncoder().encode(path).length > MAX_CARD_COOKIE_PATH_BYTES) return null;
    }
    kept.push(attribute);
  }
  if (paths > 1) return null;
  if (paths === 0) kept.push(`Path=${base}`);
  const out = kept.join("; ");
  return new TextEncoder().encode(out).length > MAX_CARD_COOKIE_BYTES ? null : out;
}

/**
 * A hub's `location`, made safe for an origin every hub's cards share (docs/protocol.md, "Redirects"), or null when it
 * is dropped. A card may only redirect within itself: `base` (`/c/<hub_id>/<token>`) or a subpath of it the protocol
 * allows ({@link parseCardPath}), with any query or fragment. It is written as an absolute path, or as a full URL on
 * `origin`, where the card is served (what a hub makes from its request head's `origin`); it always goes out as the
 * path alone. Everything else is dropped: another card, the relay's own routes, another site (`https://…`, `//…`), a
 * path relative to the page, a dot segment, a backslash (browsers read it as `/`), anything but visible ASCII. As
 * `rewrite_location` in crates/protocol/src/card.rs.
 */
export function rewriteLocation(value: string, origin: string | null | undefined, base: string): string | null {
  let to = trimWsp(value);
  if (origin && to.startsWith(`${origin}/`)) to = to.slice(origin.length);
  if (!/^[\x21-\x7e]+$/.test(to) || to.includes("\\")) return null;
  const target = parseCardPath(to.split(/[?#]/, 1)[0]!);
  return target !== null && `${CARD_PREFIX}${target.hubId}/${target.token}` === base ? to : null;
}

/**
 * Filters the hub's answer headers: passes only {@link ALLOWED_ANSWER_HEADERS}
 * (reading `x-pill-card-auth` and `x-pill-card-private` first, then dropping
 * them with every other header), of `content-length` only the first that is a
 * plain number, and never anything that is not a valid header (a name with odd
 * characters, a value with a line break).
 * `set-cookie` passes only as {@link rewriteSetCookie} makes it, at most
 * {@link MAX_CARD_COOKIES} of them, for the card at `cardBase`; `location`
 * only as {@link rewriteLocation} makes it for that card, served at
 * `cardOrigin`, and only the first that passes.
 */
export function filterAnswerHeaders(
  pairs: readonly (readonly [string, string])[],
  cardBase: string,
  cardOrigin: string | null = null,
): FilteredAnswer {
  const headers: [string, string][] = [];
  let auth: CardAuth | null = null;
  let marked = false;
  let cookies = 0;
  let located = false;
  let sized = false;
  for (const [rawName, value] of pairs) {
    if (typeof rawName !== "string" || typeof value !== "string") continue;
    const name = rawName.toLowerCase();
    if (!HEADER_NAME.test(name) || /[\r\n\0]/.test(value)) continue;
    if (name.startsWith("x-pill-")) {
      if (name === "x-pill-card-auth") {
        marked = true;
        const verdict = value.trim().toLowerCase();
        // A fail anywhere wins over an ok: never let a mixed answer reset a lock.
        if (verdict === "fail") auth = "fail";
        else if (verdict === "ok" && auth === null) auth = "ok";
      } else if (name === "x-pill-card-private") {
        marked = true;
      }
      continue;
    }
    if (name === "location") {
      // Only within this card: never another card, the relay's own routes or another site.
      const to = located ? null : rewriteLocation(value, cardOrigin, cardBase);
      if (to !== null) {
        located = true;
        headers.push([name, to]);
      }
      continue;
    }
    if (name !== "set-cookie" && !ALLOWED_ANSWER_HEADERS.has(name)) continue;
    if (name === "content-length") {
      // One length alone, as for downloads and MCP: two would leave the caller to pick.
      const length = trimWsp(value);
      if (sized || !/^\d{1,20}$/.test(length)) continue;
      sized = true;
      headers.push([name, length]);
      continue;
    }
    if (name === "set-cookie") {
      // Only for this card, host-only, and a few: never another hub's card, the relay or the app.
      const cookie = cookies < MAX_CARD_COOKIES ? rewriteSetCookie(value, cardBase) : null;
      if (cookie !== null) {
        cookies += 1;
        headers.push([name, cookie]);
      }
      continue;
    }
    headers.push([name, value]);
  }
  return { headers, auth, marked };
}

/**
 * The headers a card answer goes out with: the hub's (filtered), the card
 * security headers (for the card at `cardBase`, served at `cardOrigin`), and
 * `no-store` when the rules say so.
 */
export function cardAnswerHeaders(
  env: { PILL_LINK_APP_URL?: string },
  request: CardRequestFacts,
  status: number,
  filtered: FilteredAnswer,
  cardOrigin: string | null = null,
  cardBase: string | null = null,
): Headers {
  const out = new Headers();
  for (const [name, value] of filtered.headers) {
    try {
      out.append(name, value);
    } catch {
      // A value the runtime refuses: dropped, as an invalid one.
    }
  }
  for (const [name, value] of Object.entries(cardSecurityHeaders(env, cardOrigin, cardBase))) out.set(name, value);
  if (cardNoStore(request, status, filtered.marked)) out.set("Cache-Control", "no-store");
  return out;
}

/** Reads a response head (`{"headers":[[name, value], …]}`), or null when it is not one. */
export function decodeAnswerHead(bytes: Uint8Array): [string, string][] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null) return null;
  const headers = (parsed as { headers?: unknown }).headers;
  if (!Array.isArray(headers)) return null;
  const out: [string, string][] = [];
  for (const pair of headers) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" || typeof pair[1] !== "string") {
      return null;
    }
    out.push([pair[0], pair[1]]);
  }
  return out;
}

/** Whether a hub's answer status is one the relay passes on. */
export function isCardStatus(status: number): boolean {
  return Number.isInteger(status) && status >= 200 && status <= 599;
}

/** Statuses whose answers never carry a body. */
export function isBodyless(method: string, status: number): boolean {
  return method === "HEAD" || status === 204 || status === 205 || status === 304;
}

// ------------------------------------------------------------ the relay's own pages

const PAGE_STYLE =
  "body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1.5rem;color:#1a1a1a}" +
  "@media(prefers-color-scheme:dark){body{background:#111;color:#eee}}";

function page(title: string, heading: string): string {
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex,nofollow"><title>${title}</title>` +
    `<style>${PAGE_STYLE}</style></head><body><h1>${heading}</h1></body></html>`
  );
}

/** A card answer of the relay's own: the card security headers, always `no-store`. */
export function cardPage(
  env: { PILL_LINK_APP_URL?: string },
  status: number,
  body: string | null,
  extra: Record<string, string> = {},
  contentType = "text/html; charset=utf-8",
): Response {
  return new Response(body, {
    status,
    headers: {
      ...(body === null ? {} : { "Content-Type": contentType }),
      ...cardSecurityHeaders(env),
      "Cache-Control": "no-store",
      ...extra,
    },
  });
}

/** A plain-text card error (404, 405, 413, 414, 431, 502, 504). */
export function cardError(env: { PILL_LINK_APP_URL?: string }, status: number, message: string, extra: Record<string, string> = {}): Response {
  return cardPage(env, status, `${message}\n`, extra, "text/plain; charset=utf-8");
}

/** No hub with that id is connected (or it does not serve cards): 503, try again in 30 s. */
export function offlinePage(env: { PILL_LINK_APP_URL?: string }): Response {
  return cardPage(env, 503, page("Pill Hub offline", "This Pill Hub is offline — try again shortly"), {
    "Retry-After": String(OFFLINE_RETRY_AFTER_S),
  });
}

/** The hub is at its stream cap: 503 busy, try again in 30 s. */
export function busyPage(env: { PILL_LINK_APP_URL?: string }): Response {
  return cardPage(env, 503, page("Pill Hub busy", "This Pill Hub is busy — try again shortly"), {
    "Retry-After": String(OFFLINE_RETRY_AFTER_S),
  });
}

/** An unlock held back by the brute-force guard: 429 with Retry-After, never passed to the hub. */
export function tooManyAttempts(env: { PILL_LINK_APP_URL?: string }, retryAfterMs: number): Response {
  return cardPage(env, 429, page("Too many attempts", "Too many attempts — try again later"), {
    "Retry-After": String(retryAfterSeconds(retryAfterMs)),
  });
}

/** Whole seconds to wait, rounded up, at least 1. */
export function retryAfterSeconds(ms: number): number {
  return Math.max(1, Math.ceil(ms / 1000));
}

// ------------------------------------------------------------ the brute-force guard

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
/** Failures per lock step, for a tier counted once (an IPv4 address, an IPv6 /64). */
export const GUARD_STEP = 5;
/** The locks a tier earns at 1, 2, 3 and 4 or more steps of failures. */
export const GUARD_LOCKS_MS: readonly number[] = [60 * SECOND, 15 * MINUTE, HOUR, 24 * HOUR];
/** A tier is forgotten this long after its last failure or the end of its last lock, whichever is later. */
export const GUARD_FORGET_MS = 24 * HOUR;
/** Failures from anywhere within GUARD_BURST_WINDOW_MS that put the whole card in cooldown. */
export const GUARD_BURST = 30;
export const GUARD_BURST_WINDOW_MS = 15 * MINUTE;
export const GUARD_COOLDOWN_MS = 15 * MINUTE;
/** Tiers tracked per card; past it, the oldest unlocked go first. */
export const GUARD_MAX_TIERS = 2048;

/** One address tier's count on one card: failures, locked until, last failure. */
export interface GuardTier {
  f: number;
  l: number;
  at: number;
}

/** Everything the relay keeps about one card's unlocks: one storage value. */
export interface GuardRecord {
  /** Times of failures from anywhere within the burst window. */
  g: number[];
  /** The card's cooldown ends (0: none). */
  gl: number;
  /** By address tier key. */
  t: Record<string, GuardTier>;
}

export function newGuardRecord(): GuardRecord {
  return { g: [], gl: 0, t: {} };
}

/** The storage key of a card's guard record: a SHA-256 of `<hub_id>/<token>`, never the token. */
export async function guardKey(hubId: string, token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${hubId}/${token}`));
  return `cg:${[...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** How long the n-th failure locks a tier counted `times` over, or 0 when it locks nothing. */
export function lockFor(n: number, times: number): number {
  const step = GUARD_STEP * times;
  if (n <= 0 || (n % step !== 0 && n < 4 * step)) return 0;
  const level = Math.min(Math.floor(n / step), GUARD_LOCKS_MS.length);
  return GUARD_LOCKS_MS[level - 1]!;
}

/** How long an unlock from `tiers` must still wait (ms), or 0 when it may go to the hub. */
export function guardWait(record: GuardRecord, tiers: readonly AddressTier[], now: number): number {
  let wait = Math.max(0, record.gl - now);
  for (const { key } of tiers) {
    const tier = record.t[key];
    if (tier) wait = Math.max(wait, tier.l - now);
  }
  return wait;
}

/** Makes room for a new tier: the oldest unlocked goes first, else the oldest. */
function evictTier(record: GuardRecord, now: number): void {
  let victim: string | undefined;
  let victimLocked = true;
  let victimAt = Number.POSITIVE_INFINITY;
  for (const [key, tier] of Object.entries(record.t)) {
    const locked = tier.l > now;
    if ((victimLocked && !locked) || (locked === victimLocked && tier.at < victimAt)) {
      victim = key;
      victimLocked = locked;
      victimAt = tier.at;
    }
  }
  if (victim !== undefined) delete record.t[victim];
}

/** A tier lock one charged attempt set: lifted again if the attempt turns out not to be a failure. */
export interface GuardLockChange {
  key: string;
  before: number;
  after: number;
}

/**
 * Counts an unlock as a failure as it is passed to the hub (so parallel
 * guesses cannot slip past a lock while their answers are on the way): every
 * tier of the caller's address, and the card's burst history. The n-th
 * failure of a tier may lock it; the 30th within 15 minutes puts the card in
 * cooldown (and clears the history).
 */
export function guardCharge(record: GuardRecord, tiers: readonly AddressTier[], now: number): GuardLockChange[] {
  const locks: GuardLockChange[] = [];
  for (const { key, times } of tiers) {
    let tier = record.t[key];
    if (!tier) {
      if (Object.keys(record.t).length >= GUARD_MAX_TIERS) evictTier(record, now);
      tier = record.t[key] = { f: 0, l: 0, at: now };
    }
    tier.f += 1;
    tier.at = now;
    const lock = lockFor(tier.f, times);
    if (lock > 0 && now + lock > tier.l) {
      locks.push({ key, before: tier.l, after: now + lock });
      tier.l = now + lock;
    }
  }
  record.g = record.g.filter((at) => now - at < GUARD_BURST_WINDOW_MS);
  record.g.push(now);
  if (record.g.length >= GUARD_BURST) {
    record.gl = Math.max(record.gl, now + GUARD_COOLDOWN_MS);
    record.g = [];
  }
  return locks;
}

/**
 * The hub's verdict on an unlock charged at `chargedAt`: `fail` keeps the
 * failure; `ok` clears the caller's tiers (and takes the attempt out of the
 * burst history); no verdict (not a password answer) gives the failure back,
 * and lifts the tier locks this attempt alone set (`locks`, from
 * {@link guardCharge}: those still as it left them). A card-wide cooldown it
 * started stays in `record`; the relay (`settleGuard`) writes a record after
 * an answer with no verdict only to correct one written while it was in
 * flight, so a cooldown started by a charge that turns out to be no failure
 * lapses with the record in memory. Nothing that stood is lost by that: the
 * stored record keeps the burst history of every failure that stood, so the
 * next real failure starts the cooldown again (the Rust relay, all in memory,
 * keeps it until it ends). A refund that leaves a tier with no failures and no live lock
 * (at `now`) forgets the tier at once, so answers without a verdict (a random
 * token's 404) leave nothing behind; the caller deletes a record left empty.
 */
export function guardSettle(
  record: GuardRecord,
  tiers: readonly AddressTier[],
  chargedAt: number,
  verdict: CardAuth | null,
  locks: readonly GuardLockChange[] = [],
  now = chargedAt,
): void {
  if (verdict === "fail") return;
  const at = record.g.indexOf(chargedAt);
  if (at >= 0) record.g.splice(at, 1);
  for (const { key } of tiers) {
    const tier = record.t[key];
    if (!tier) continue;
    if (verdict === "ok") delete record.t[key];
    else tier.f = Math.max(0, tier.f - 1);
  }
  if (verdict === null) {
    for (const { key, before, after } of locks) {
      const tier = record.t[key];
      if (tier && tier.l === after) tier.l = before;
    }
    for (const { key } of tiers) {
      const tier = record.t[key];
      if (tier && tier.f === 0 && tier.l <= now) delete record.t[key];
    }
  }
}

/**
 * Forgets what no longer matters: tiers 24 h past their last failure or the end of their last lock, whichever is later
 * (a 24 h lock never resets its count the moment it ends), old burst history, an ended cooldown.
 */
export function guardPrune(record: GuardRecord, now: number): void {
  for (const [key, tier] of Object.entries(record.t)) {
    if (now >= Math.max(tier.l, tier.at) + GUARD_FORGET_MS) delete record.t[key];
  }
  record.g = record.g.filter((at) => now - at < GUARD_BURST_WINDOW_MS);
  if (record.gl <= now) record.gl = 0;
}

/** Whether a pruned record holds nothing (it can be deleted). */
export function guardEmpty(record: GuardRecord): boolean {
  return record.gl === 0 && record.g.length === 0 && Object.keys(record.t).length === 0;
}

/** When everything in `record` will have been forgotten: the time to sweep it. */
export function guardExpiry(record: GuardRecord): number {
  let at = record.gl;
  for (const tier of Object.values(record.t)) at = Math.max(at, Math.max(tier.l, tier.at) + GUARD_FORGET_MS);
  for (const failed of record.g) at = Math.max(at, failed + GUARD_BURST_WINDOW_MS);
  return at;
}

/** Reads a stored record defensively (anything else is a fresh one). */
export function asGuardRecord(value: unknown): GuardRecord {
  if (typeof value !== "object" || value === null) return newGuardRecord();
  const v = value as Partial<GuardRecord>;
  const g = Array.isArray(v.g) ? v.g.filter((n): n is number => typeof n === "number") : [];
  const gl = typeof v.gl === "number" ? v.gl : 0;
  const t: Record<string, GuardTier> = {};
  if (typeof v.t === "object" && v.t !== null) {
    for (const [key, tier] of Object.entries(v.t)) {
      if (tier && typeof tier.f === "number" && typeof tier.l === "number" && typeof tier.at === "number") {
        t[key] = { f: tier.f, l: tier.l, at: tier.at };
      }
    }
  }
  return { g, gl, t };
}
