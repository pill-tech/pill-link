// The remote MCP bridge (docs/protocol.md, "MCP"): a hub's MCP server for
// agents that can only be given a URL, `/mcp/{hub_id}` with its OAuth endpoints
// below it and its two discovery documents under `/.well-known/`. The relay
// answers by asking the hub over its connection on a card stream (CardOpen /
// CardHead / Data). Pure: no Workers-only imports, so cf/test runs it in Node.
// As crates/protocol/src/mcp.rs, byte for byte.
//
// Not end-to-end encrypted: the caller's Authorization and both bodies pass
// through in the clear, as through any HTTPS proxy. They are held only while
// they are passed on: never checked, stored, counted or logged here.

import { isHubId } from "./auth.ts";
import { isAssetSegment, isCspOrigin } from "./card.ts";
import { DOWNLOAD_CSP, downloadContentType, isPlainValue } from "./download.ts";
import { MAX_CARD_BODY } from "./frame.ts";
import { json } from "./http.ts";

/** Every MCP path starts with this, before the hub id. */
export const MCP_PREFIX = "/mcp/";
/** The query a hub adds to its connect URL to take MCP requests (apart from cards and downloads). */
export const MCP_QUERY = "mcp=1";
/** The largest request body passed on (`POST` only): 4 MiB. */
export const MAX_MCP_BODY = 4 * 1024 * 1024;
/** The most an answer's body may carry before the relay cuts it (4029): 16 MiB. */
export const MAX_MCP_RESPONSE = 16 * 1024 * 1024;
/** The longest query passed on: an authorization request (a signed client id, a redirect URI, PKCE) outgrows a card's. */
export const MAX_MCP_QUERY = 8192;
/** How long the hub has to answer a head once it has the whole request: longer than a card's, for a slow tool call. */
export const MCP_HEAD_TIMEOUT_MS = 60_000;
/** Request bodies past MAX_CARD_BODY on their way to one hub at once; past it, 503 busy. */
export const MAX_MCP_UPLOADS = 8;
const MAX_MCP_SEGMENTS = 16;

/** The head's `path` of the endpoint itself; everything under it is `/mcp/…`. Disjoint from card and download subpaths. */
export const MCP_SUBPATH = "/mcp";
/** The head's `path` of the one page a person sees. */
export const MCP_AUTHORIZE = "/mcp/oauth/authorize";
/** Where the discovery documents live, before `/mcp/{hub_id}`. */
export const MCP_DISCOVERY: readonly string[] = [
  "/.well-known/oauth-authorization-server",
  "/.well-known/oauth-protected-resource",
];

/** The request headers a hub is sent, in this order: the caller's credential among them, never a cookie or referrer. */
export const MCP_REQUEST_HEADERS: readonly string[] = [
  "accept",
  "accept-language",
  "authorization",
  "content-type",
  "last-event-id",
  "mcp-method",
  "mcp-name",
  "mcp-protocol-version",
  "mcp-session-id",
  "origin",
  "user-agent",
];
/** Answer headers passed on as the hub wrote them (the first of each, but every `www-authenticate`). */
export const MCP_ANSWER_HEADERS: readonly string[] = [
  "allow",
  "content-language",
  "content-length",
  "mcp-protocol-version",
  "mcp-session-id",
  "retry-after",
  "www-authenticate",
];

/** What any script may read, never with a browser's own credentials. The authorization page has none of it. */
const CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Expose-Headers": "Mcp-Protocol-Version, Mcp-Session-Id, Retry-After, WWW-Authenticate",
};
const CORS_ALLOW_HEADERS =
  "Accept, Authorization, Content-Type, Last-Event-ID, Mcp-Method, Mcp-Name, Mcp-Protocol-Version, Mcp-Session-Id";

/** What an MCP path is for: the endpoint (and what is below it), the authorization page, or a discovery document. */
export type McpRoute = "endpoint" | "authorize" | "discovery";

/** An MCP path, read: `path` is the request's without the hub id, as the hub serves it directly. */
export interface McpTarget {
  hubId: string;
  path: string;
  route: McpRoute;
}

/** Whether `path` is an MCP route, valid or not. */
export function isMcpRoute(path: string): boolean {
  return path === MCP_SUBPATH || path.startsWith(MCP_PREFIX) || MCP_DISCOVERY.some((base) => path.startsWith(`${base}/`));
}

/**
 * Reads `/mcp/{hub_id}`, `/mcp/{hub_id}/<segments>` (each as an asset segment under cards) or
 * `/.well-known/oauth-…/mcp/{hub_id}` (the raw, still percent-encoded path), or null for anything else: then the
 * answer is 404, and the hub is never woken.
 */
export function parseMcpPath(path: string): McpTarget | null {
  for (const base of MCP_DISCOVERY) {
    if (!path.startsWith(base)) continue;
    const rest = path.slice(base.length);
    const hubId = rest.startsWith(MCP_PREFIX) ? rest.slice(MCP_PREFIX.length) : "";
    return isHubId(hubId) ? { hubId, path: `${base}${MCP_SUBPATH}`, route: "discovery" } : null;
  }
  if (!path.startsWith(MCP_PREFIX)) return null;
  const [hubId = "", ...segments] = path.slice(MCP_PREFIX.length).split("/");
  if (!isHubId(hubId)) return null;
  if (segments.length === 0 || (segments.length === 1 && segments[0] === "")) {
    return { hubId, path: MCP_SUBPATH, route: "endpoint" };
  }
  if (segments.length > MAX_MCP_SEGMENTS || !segments.every(isAssetSegment)) return null;
  const below = `${MCP_PREFIX}${segments.join("/")}`;
  return { hubId, path: below, route: below === MCP_AUTHORIZE ? "authorize" : "endpoint" };
}

const METHODS: Record<McpRoute, readonly string[]> = {
  endpoint: ["GET", "POST", "DELETE"],
  authorize: ["GET", "POST"],
  discovery: ["GET", "HEAD"],
};

/** Whether scripts of other origins may read a route: all but the page a person approves on. */
function cors(route: McpRoute): boolean {
  return route !== "authorize";
}

/** The route of a request head the Worker built, by its `path`. */
export function mcpHeadRoute(path: string): McpRoute {
  if (path === MCP_AUTHORIZE) return "authorize";
  return path.startsWith("/.well-known/") ? "discovery" : "endpoint";
}

/** Whether a route takes `method` (`OPTIONS` aside: {@link mcpPreflight}). */
export function mcpMethodAllowed(route: McpRoute, method: string): boolean {
  return METHODS[route].includes(method);
}

/** A route's `Allow` header. */
export function mcpAllow(route: McpRoute): string {
  return [...METHODS[route], ...(cors(route) ? ["OPTIONS"] : [])].join(", ");
}

/**
 * The request headers passed to the hub, or null when one is over `maxValue` bytes: a credential quietly dropped would
 * only read as a wrong one.
 */
export function mcpRequestHeaders(headers: Headers, maxValue: number): [string, string][] | null {
  const out: [string, string][] = [];
  for (const name of MCP_REQUEST_HEADERS) {
    const value = headers.get(name);
    if (value === null) continue;
    if (new TextEncoder().encode(value).length > maxValue) return null;
    if (isPlainValue(value)) out.push([name, value]);
  }
  return out;
}

/** Whether a hub's connect query (with or without its `?`) opts in to MCP requests: exactly `mcp=1`, as the Rust relay. */
export function takesMcp(search: string): boolean {
  return (search.startsWith("?") ? search.slice(1) : search).split("&").includes(MCP_QUERY);
}

// ------------------------------------------------------------ request bodies

/** A byte stream read in pieces of the sizes its reader asks for. Holds at most one piece and one chunk. */
export class Pieces {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array> | null;
  private chunk: Uint8Array = new Uint8Array();
  constructor(stream: ReadableStream<Uint8Array> | null) {
    this.reader = stream?.getReader() ?? null;
  }

  /** The next bytes, at most `max` of them; null at the end. */
  async next(max: number): Promise<Uint8Array | null> {
    while (this.chunk.length === 0) {
      const read = await this.reader?.read();
      if (!read || read.done) return null;
      this.chunk = read.value;
    }
    const piece = this.chunk.subarray(0, max);
    this.chunk = this.chunk.subarray(piece.length);
    return piece;
  }

  /** The next `size` bytes, or fewer when the stream ends first. */
  async take(size: number): Promise<Uint8Array<ArrayBuffer>> {
    const out = new Uint8Array(size);
    let at = 0;
    while (at < size) {
      const piece = await this.next(size - at);
      if (!piece) return out.slice(0, at);
      out.set(piece, at);
      at += piece.length;
    }
    return out;
  }

  /** Lets go of the stream: the sender is told nobody reads on. */
  cancel(): void {
    this.reader?.cancel().catch(() => {});
  }
}

/** A `POST`'s body once its beginning is read: what CardOpen takes, and its whole length. */
export interface OpenedBody {
  opening: Uint8Array;
  total: number;
}

/** How much of a body of `total` bytes goes in CardOpen; the rest follows as Data frames. */
export function mcpOpening(total: number): number {
  return Math.min(total, MAX_CARD_BODY);
}

/**
 * Reads what CardOpen takes of a body of `declared` bytes (null: not said). One longer than that must have said its
 * length (411): the hub is told it before the rest is here. Or the status and words to refuse it with.
 */
export async function openMcpBody(pieces: Pieces, declared: number | null): Promise<OpenedBody | { status: number; error: string }> {
  if (declared !== null && declared > MAX_MCP_BODY) return { status: 413, error: "request body too large" };
  const want = declared === null ? MAX_CARD_BODY + 1 : mcpOpening(declared);
  const opening = await pieces.take(want);
  if (declared !== null) {
    if (opening.length < want) return { status: 400, error: "the request body was cut short" };
    return { opening, total: declared };
  }
  if (opening.length > MAX_CARD_BODY) return { status: 411, error: "a request body over 64 KiB needs a Content-Length" };
  return { opening, total: opening.length };
}

/** A `Content-Length`: null when there is none, or it is not a plain number. */
export function declaredLength(headers: Headers): number | null {
  const value = headers.get("Content-Length");
  return value !== null && /^\d{1,20}$/.test(value) ? Number(value) : null;
}

/**
 * What the Worker hands the hub's object: the card envelope with the opening, then the body's `rest` bytes as they
 * come. Errors when the caller sends fewer.
 */
export function mcpForwardBody(envelope: Uint8Array, pieces: Pieces, rest: number): ReadableStream<Uint8Array> {
  let left = rest;
  return new ReadableStream<Uint8Array>(
    {
      start(controller) {
        controller.enqueue(envelope);
        if (left === 0) controller.close();
      },
      async pull(controller) {
        const piece = await pieces.next(Math.min(left, MAX_CARD_BODY));
        if (!piece) return controller.error(new Error("the request body was cut short"));
        left -= piece.length;
        controller.enqueue(piece);
        if (left === 0) controller.close();
      },
      cancel: () => pieces.cancel(),
    },
    { highWaterMark: 1 },
  );
}

/** An MCP request head's body length, as the Worker counted it (the hub reads the same header). */
export function mcpBodyLength(headers: readonly (readonly [string, string])[]): number {
  const value = headers.find(([name]) => name === "content-length")?.[1];
  return value === undefined ? 0 : Number(value);
}

// ------------------------------------------------------------ answers

/**
 * The CSP on an MCP answer. Nothing a hub sends here may load, run or be framed: these are answers for programs, on the
 * origin every pairing link uses. The authorization page alone may be styled, show inline images and post a form back
 * under its hub's own `/mcp/{hub_id}/oauth/`. No script runs in it (`default-src 'none'`); `allow-scripts` is there
 * because a sandbox without it also ignores `<meta http-equiv="refresh">`, which the page polls with. The sandbox gives
 * it an opaque origin.
 */
export function mcpCsp(route: McpRoute, origin: string, hubId: string): string {
  if (route !== "authorize" || !isCspOrigin(origin) || !isHubId(hubId)) return DOWNLOAD_CSP;
  return (
    "sandbox allow-forms allow-scripts allow-top-navigation-to-custom-protocols; default-src 'none'; " +
    "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; " +
    `form-action ${origin}${MCP_PREFIX}${hubId}/oauth/; frame-ancestors 'none'`
  );
}

/** An MCP answer's Content-Type: HTML only as the authorization page's, elsewhere anything active is opaque. */
export function mcpContentType(route: McpRoute, value: string): string {
  const essence = value.split(";", 1)[0]!.replace(/^[ \t]+|[ \t]+$/g, "");
  if (route === "authorize" && essence.toLowerCase() === "text/html") return "text/html; charset=utf-8";
  return downloadContentType(value);
}

/** The schemes an authorization page may never send a browser to. */
const REFUSED_SCHEMES = ["about", "blob", "data", "file", "filesystem", "javascript", "vbscript", "view-source"];

/** The host of what follows an `http(s)://`: null with user info, or none. */
function plainHost(rest: string): string | null {
  const authority = rest.split(/[/?#]/, 1)[0]!;
  if (authority.includes("@")) return null;
  const bracket = authority.startsWith("[") ? authority.indexOf("]") : -1;
  return (bracket >= 0 ? authority.slice(0, bracket + 1) : authority.split(":", 1)[0]!) || null;
}

/**
 * A hub's `location` on its authorization page, or null when it is dropped. OAuth sends the browser back to the client,
 * so it may leave the relay: to an `https:` URL, `http:` on this machine, or an app's own scheme. On the relay itself,
 * only below the hub's own `/mcp/{hub_id}` (as an absolute path, or on `origin`, going out as the path alone). Visible
 * ASCII only, no backslash, no user info. No other route may redirect.
 */
export function mcpLocation(raw: string, origin: string, hubId: string): string | null {
  const value = raw.replace(/^[ \t]+|[ \t]+$/g, "");
  if (!/^[\x21-\x7e]+$/.test(value) || value.includes("\\")) return null;
  const to = value.startsWith(`${origin}/`) ? value.slice(origin.length) : value;
  if (to.startsWith("/")) {
    const own = parseMcpPath(to.split(/[?#]/, 1)[0]!);
    return own?.hubId === hubId && own.route !== "discovery" ? to : null;
  }
  const colon = to.indexOf(":");
  const scheme = to.slice(0, Math.max(0, colon)).toLowerCase();
  if (!/^[a-z][a-z0-9+.-]*$/.test(scheme)) return null;
  if (scheme !== "https" && scheme !== "http") return REFUSED_SCHEMES.includes(scheme) ? null : to;
  if (!to.startsWith("//", colon + 1)) return null;
  const host = plainHost(to.slice(colon + 3))?.toLowerCase();
  if (host === undefined) return null;
  return scheme === "https" || ["localhost", "127.0.0.1", "[::1]"].includes(host) ? to : null;
}

/**
 * The headers a hub's MCP answer goes out with, before the relay's own: those of {@link MCP_ANSWER_HEADERS} with a plain
 * value, then its checked `content-type` and, on the authorization page, `location`. Nothing else: no cookie, cache
 * rule, encoding, CORS header or `x-pill-*`. `"too-large"` when the hub declares more than {@link MAX_MCP_RESPONSE}.
 */
export function mcpAnswerHeaders(
  pairs: readonly (readonly [string, string])[],
  route: McpRoute,
  origin: string,
  hubId: string,
): [string, string][] | "too-large" {
  const out: [string, string][] = [];
  let type: string | null = null;
  let location: string | null = null;
  for (const [rawName, rawValue] of pairs) {
    const name = rawName.toLowerCase();
    const value = rawValue.replace(/^[ \t]+|[ \t]+$/g, "");
    if (name === "content-type") {
      type ??= value;
    } else if (name === "location" && route === "authorize") {
      location ??= mcpLocation(value, origin, hubId);
    } else if (MCP_ANSWER_HEADERS.includes(name)) {
      const repeats = name !== "www-authenticate" && out.some(([n]) => n === name);
      if (repeats || value === "" || !isPlainValue(value)) continue;
      if (name === "content-length") {
        if (!/^\d{1,20}$/.test(value)) continue;
        if (Number(value) > MAX_MCP_RESPONSE) return "too-large";
      }
      out.push([name, value]);
    }
  }
  if (type !== null) out.push(["content-type", mcpContentType(route, type)]);
  if (location !== null) out.push(["location", location]);
  return out;
}

/** The relay's own headers on every answer to `route` (HSTS is added as on every route). */
export function mcpSecurityHeaders(route: McpRoute, csp = DOWNLOAD_CSP): Record<string, string> {
  return {
    "Content-Security-Policy": csp,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
    "Cache-Control": "no-store",
    ...(cors(route) ? CORS : {}),
  };
}

/** The headers a hub's answer goes out with: its filtered ones, then the relay's over them. */
export function mcpAnswer(filtered: readonly [string, string][], route: McpRoute, origin: string, hubId: string): Headers {
  const out = new Headers();
  for (const [name, value] of filtered) out.append(name, value);
  for (const [name, value] of Object.entries(mcpSecurityHeaders(route, mcpCsp(route, origin, hubId)))) out.set(name, value);
  return out;
}

/** An MCP answer of the relay's own: `{"error": …}`, which nothing of the request is ever in. */
export function mcpError(route: McpRoute, status: number, error: string, extra: Record<string, string> = {}): Response {
  return json({ error }, status, { ...mcpSecurityHeaders(route), ...extra });
}

/** A browser asking whether a script may call: answered at the edge, so it wakes no hub. Null where none may. */
export function mcpPreflight(route: McpRoute): Response | null {
  if (!cors(route)) return null;
  return new Response(null, {
    status: 204,
    headers: {
      ...mcpSecurityHeaders(route),
      "Access-Control-Allow-Methods": mcpAllow(route),
      "Access-Control-Allow-Headers": CORS_ALLOW_HEADERS,
      "Access-Control-Max-Age": "86400",
    },
  });
}

/** No hub with that id is connected, or it takes no MCP requests: 503, try again in 30 s. */
export function mcpOffline(route: McpRoute): Response {
  return mcpError(route, 503, "this Pill Hub is offline; try again shortly", { "Retry-After": "30" });
}

/** The hub is at one of its caps: 503 busy, try again in 30 s. */
export function mcpBusy(route: McpRoute): Response {
  return mcpError(route, 503, "this Pill Hub is busy; try again shortly", { "Retry-After": "30" });
}
