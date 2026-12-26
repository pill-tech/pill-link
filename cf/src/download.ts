// Downloads (docs/protocol.md, "Downloads"): one-shot file links,
// `/d/{hub_id}/{token}[/{filename}]`, which the relay answers by asking the hub
// over its connection on a card stream (CardOpen / CardHead / Data), streamed
// to the caller through the card window. Pure: no Workers-only imports, so
// cf/test runs it in Node. As crates/protocol/src/download.rs, byte for byte.
//
// Served on the downloads origin (PILL_LINK_DOWNLOADS_ORIGIN) when one is set,
// and then never on the relay's own host, which answers a 307 there
// (PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN) or a 404; with none set, on the
// relay's own origin. Never on the cards origin. Always as an attachment
// nothing can run: a sandboxing CSP, nosniff, `private, no-store, no-transform`, a
// non-active Content-Type and an `attachment` disposition, and only the few
// headers a file transfer needs from the hub.

import { canonicalOrigin, isHubId } from "./auth.ts";
import { isAssetSegment, isCardToken } from "./card.ts";
import { hostnameOf, redirectBase } from "./http.ts";

/** Every download path starts with this. */
export const DOWNLOAD_PREFIX = "/d/";
/** The query a hub adds to its connect URL to take downloads (apart from, or with, `cards=1`). */
export const DOWNLOADS_QUERY = "downloads=1";
/** The most a download's body may carry by default before the relay cuts it (4029): 2 GiB. */
export const MAX_DOWNLOAD_RESPONSE = 2 * 1024 * 1024 * 1024;
/** The bounds of PILL_LINK_MAX_DOWNLOAD_BYTES: 1 MiB to 16 GiB. */
export const MIN_DOWNLOAD_LIMIT = 1024 * 1024;
export const MAX_DOWNLOAD_LIMIT = 16 * 1024 * 1024 * 1024;
/** How long a download may be open in all by default (cards: 5 minutes); PILL_LINK_DOWNLOAD_LIFETIME_SECS sets it. */
export const DOWNLOAD_LIFETIME_MS = 1_800_000;
/** The bounds of PILL_LINK_DOWNLOAD_LIFETIME_SECS: 1 minute to 4 hours. */
export const MIN_DOWNLOAD_LIFETIME_SECS = 60;
export const MAX_DOWNLOAD_LIFETIME_SECS = 14_400;
/**
 * The most credit a hub gets toward the relay on a download stream (CardOpen's window; cards: 256 KiB), what one gets
 * alone; downloads open at once share the card budget (downloadWindow in src/hub_relay.ts). A stream moves at most a
 * window per round trip, so a download's throughput is about `DOWNLOAD_WINDOW / RTT` (2 MiB at 100 ms: ~20 MiB/s).
 * It holds three of the hub's largest frames (MAX_FRAME, 512 KiB + 64), so the hub sends the next while the last is
 * granted back (1 MiB held one and a part: a round trip's wait each).
 */
export const DOWNLOAD_WINDOW = 2 * 1024 * 1024;
/** The CSP on every download answer: nothing loads, runs, submits or frames it. */
export const DOWNLOAD_CSP = "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
/**
 * The Cache-Control on every download answer: never stored on the way, nor compressed there (`no-transform`), which would
 * cost it its Content-Length.
 */
export const DOWNLOAD_CACHE_CONTROL = "private, no-store, no-transform";
/** The methods a download takes, as an Allow header. */
export const DOWNLOAD_ALLOW = "GET, HEAD";
/** The Content-Type of anything the relay will not pass on as typed. */
export const OPAQUE_CONTENT_TYPE = "application/octet-stream";
/** The request headers a hub is sent on a download, in this order: never a cookie, credential, referrer or origin. */
export const DOWNLOAD_REQUEST_HEADERS: readonly string[] = ["range", "if-range"];
/** Answer headers passed on as the hub wrote them (the first of each), besides the checked type and disposition. */
export const DOWNLOAD_ANSWER_HEADERS: readonly string[] = ["content-length", "content-range", "accept-ranges", "etag"];
/** The head's `path` with no filename; with one, `/d/<filename>`. Disjoint from every card subpath. */
export const DOWNLOAD_SUBPATH = "/d";
/** What the offline and busy answers ask callers to wait, in seconds: a hub whose connection dropped is back in 1 or 2. */
export const DOWNLOAD_RETRY_AFTER_S = 5;

/** What decides where this relay serves downloads. */
export interface DownloadsGateEnv {
  PILL_LINK_DOWNLOADS_ORIGIN?: string;
  PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN?: string;
  PILL_LINK_CARDS_ORIGIN?: string;
  PILL_LINK_PUBLIC_URL?: string;
  PILL_LINK_APP_URL?: string;
  PILL_LINK_SECRETS_URL?: string;
}

/**
 * An origin of its own for what a hub serves people (`value`, a setting), or null when it is unset or unusable: anything
 * but an `http(s)://host[:port]` (a path, user info, a query, a fragment, a trailing dot), or one on the hostname of any
 * of `others`, whatever the scheme or port. Only settings are compared, never the request's own origin (see
 * `cardsOrigin`).
 */
export function originApart(value: string | undefined, others: readonly (string | undefined)[]): string | null {
  const base = redirectBase(value);
  const canonical = base && canonicalOrigin(base, false);
  if (!canonical) return null;
  let own: URL;
  try {
    own = new URL(canonical);
  } catch {
    return null;
  }
  if (own.hostname.endsWith(".")) return null;
  return others.some((other) => hostnameOf(other) === own.hostname) ? null : own.origin;
}

/** Whether a downloads origin is set at all, usable or not: then the relay's own origin never serves a download. */
export function downloadsOriginSet(env: DownloadsGateEnv): boolean {
  return (env.PILL_LINK_DOWNLOADS_ORIGIN?.trim() ?? "") !== "";
}

/**
 * The origin downloads are served at (`PILL_LINK_DOWNLOADS_ORIGIN`), or null when unset or unusable: anything but an
 * `http(s)://host[:port]` (a path, user info, a query, a fragment, a trailing dot), or one on the hostname of the
 * relay's configured public URL, the Pill app, the cards origin or the secret form, whatever the scheme or port. The
 * Rust relay refuses those at start; here they fail closed: {@link downloadsOriginSet} still holds, so no host serves or
 * redirects a download. Only configured origins are compared, never the request's own (see `cardsOrigin`).
 */
export function downloadsOrigin(env: DownloadsGateEnv): string | null {
  const others = [env.PILL_LINK_PUBLIC_URL, env.PILL_LINK_APP_URL, env.PILL_LINK_CARDS_ORIGIN, env.PILL_LINK_SECRETS_URL];
  return originApart(env.PILL_LINK_DOWNLOADS_ORIGIN, others);
}

/**
 * Whether `/d/…` on the relay's own host is sent on to the downloads origin (`PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN`
 * = `1` or `true`), for links handed out before there was one. Otherwise it is a 404 there. Without a downloads origin
 * it does nothing.
 */
export function downloadsRedirectRelayOrigin(env: DownloadsGateEnv): boolean {
  const optIn = env.PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN?.trim().toLowerCase();
  return optIn === "1" || optIn === "true";
}

/** A download path, read: the hub, the token, and the raw filename segment (or null). */
export interface DownloadTarget {
  hubId: string;
  token: string;
  filename: string | null;
}

/** Whether `path` is under `/d` (a download route, valid or not). */
export function isDownloadRoute(path: string): boolean {
  return path === "/d" || path.startsWith(DOWNLOAD_PREFIX);
}

/**
 * Reads `/d/{hub_id}/{token}[/{filename}]` (the raw, still percent-encoded path), or null for anything else: a trailing
 * `/`, another segment, a bad id, token or filename. Then the answer is 404, and the hub is never woken.
 */
export function parseDownloadPath(path: string): DownloadTarget | null {
  if (!path.startsWith(DOWNLOAD_PREFIX)) return null;
  const parts = path.slice(DOWNLOAD_PREFIX.length).split("/");
  if (parts.length < 2 || parts.length > 3) return null;
  const [hubId = "", token = "", filename] = parts;
  if (!isHubId(hubId) || !isCardToken(token)) return null;
  if (filename !== undefined && !isAssetSegment(filename)) return null;
  return { hubId, token, filename: filename ?? null };
}

/** Whether a download takes `method`: GET and HEAD only. */
export function downloadMethodAllowed(method: string): boolean {
  return method === "GET" || method === "HEAD";
}

/** The head's `path` for a download of `filename`. */
export function downloadSubpath(filename: string | null): string {
  return filename === null ? DOWNLOAD_SUBPATH : `${DOWNLOAD_SUBPATH}/${filename}`;
}

/** A request head's download filename: null (not a download), "" for `/d`, else the raw name. As the hub reads it. */
export function downloadFilename(path: string): string | null {
  if (path === DOWNLOAD_SUBPATH) return "";
  if (!path.startsWith(`${DOWNLOAD_SUBPATH}/`)) return null;
  const name = path.slice(DOWNLOAD_SUBPATH.length + 1);
  return isAssetSegment(name) ? name : null;
}

/** The request headers passed to the hub: `range` and `if-range`, each at most 4,096 bytes. */
export function downloadRequestHeaders(headers: Headers, maxValue: number): [string, string][] {
  const out: [string, string][] = [];
  for (const name of DOWNLOAD_REQUEST_HEADERS) {
    const value = headers.get(name);
    if (value === null || new TextEncoder().encode(value).length > maxValue) continue;
    out.push([name, value]);
  }
  return out;
}

const TCHAR = "[!#$%&'*+.^_`|~0-9A-Za-z-]";
/** One media type: `type/subtype *( OWS ";" OWS token "=" ( token / quoted-string ) )` (no `\` escapes in quotes). */
const MEDIA_TYPE = new RegExp(`^(${TCHAR}+/${TCHAR}+)(?:[ \\t]*;[ \\t]*${TCHAR}+=(?:${TCHAR}+|"[^"\\\\]*"))*$`);

/** Whether a header value is plain: visible ASCII, spaces and tabs only. */
export function isPlainValue(value: string): boolean {
  return /^[\t\x20-\x7e]*$/.test(value);
}

/** Spaces and tabs off both ends (only those, as the Rust relay). */
function trimOws(value: string): string {
  return value.replace(/^[ \t]+|[ \t]+$/g, "");
}

/** Whether a media type's essence (lowercase) may be rendered or run: HTML, anything XML, scripts, multipart. */
export function isActiveMediaType(essence: string): boolean {
  return essence.startsWith("multipart/") || ["html", "xml", "xsl", "svg", "script"].some((word) => essence.includes(word));
}

/** The Content-Type a download goes out with: the hub's when it is one well-formed, non-active type, else opaque. */
export function downloadContentType(value: string | null): string {
  if (value === null) return OPAQUE_CONTENT_TYPE;
  const trimmed = trimOws(value);
  if (trimmed.includes(",") || !isPlainValue(trimmed)) return OPAQUE_CONTENT_TYPE;
  const match = MEDIA_TYPE.exec(trimmed);
  if (!match || isActiveMediaType(match[1]!.toLowerCase())) return OPAQUE_CONTENT_TYPE;
  return trimmed;
}

/**
 * `attachment`, with the link's filename segment (checked: no quote, backslash or separator in it) as `filename="…"`,
 * or as `filename*=UTF-8''…` when it is percent-encoded (`@`, `,` and `=` encoded too, as RFC 8187 asks).
 */
export function attachmentFor(filename: string | null): string {
  if (filename === null) return "attachment";
  if (!filename.includes("%")) return `attachment; filename="${filename}"`;
  const ext = filename.replace(/[@,=]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename*=UTF-8''${ext}`;
}

/**
 * The Content-Disposition a download goes out with: the hub's when it is plain and exactly the `attachment` type (any
 * case), followed only by spaces or tabs and then `;` or the end, else forced. `attachment inline` is not an attachment.
 */
export function downloadContentDisposition(value: string | null, filename: string | null): string {
  if (value !== null) {
    const trimmed = trimOws(value);
    if (/^attachment[ \t]*(?:;|$)/i.test(trimmed) && isPlainValue(trimmed)) return trimmed;
  }
  return attachmentFor(filename);
}

/** Whether a plain `content-length` is more than `max` (a number past 15 digits always is). */
function longerThan(value: string, max: number): boolean {
  const digits = value.replace(/^0+/, "");
  return digits.length > 15 || Number(digits || "0") > max;
}

/**
 * The headers a hub's download answer goes out with, before the security headers: the first of each of
 * {@link DOWNLOAD_ANSWER_HEADERS} with a plain value (`content-length` only as plain digits), then the checked
 * `content-type` and `content-disposition`, always. Nothing else. `"too-large"` when the hub declares more than `max`.
 */
export function downloadAnswerHeaders(
  pairs: readonly (readonly [string, string])[],
  max: number,
  filename: string | null,
): [string, string][] | "too-large" {
  const out: [string, string][] = [];
  let type: string | null = null;
  let disposition: string | null = null;
  for (const [rawName, rawValue] of pairs) {
    if (typeof rawName !== "string" || typeof rawValue !== "string") continue;
    const name = rawName.toLowerCase();
    const value = trimOws(rawValue);
    if (name === "content-type") {
      type ??= value;
    } else if (name === "content-disposition") {
      disposition ??= value;
    } else if (DOWNLOAD_ANSWER_HEADERS.includes(name)) {
      if (out.some(([n]) => n === name) || value.length === 0 || !isPlainValue(value)) continue;
      if (name === "content-length") {
        if (!/^\d{1,20}$/.test(value)) continue;
        if (longerThan(value, max)) return "too-large";
      }
      out.push([name, value]);
    }
  }
  out.push(["content-type", downloadContentType(type)]);
  out.push(["content-disposition", downloadContentDisposition(disposition, filename)]);
  return out;
}

/** The security headers on every download answer, the relay's own included (HSTS is added as on every route). */
export function downloadSecurityHeaders(): Record<string, string> {
  return {
    "Content-Security-Policy": DOWNLOAD_CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
    "Cache-Control": DOWNLOAD_CACHE_CONTROL,
  };
}

/** The headers a hub's download answer goes out with: its filtered ones, then the security headers over them. */
export function downloadAnswer(filtered: readonly [string, string][]): Headers {
  const out = new Headers();
  for (const [name, value] of filtered) {
    try {
      out.append(name, value);
    } catch {
      // A value the runtime refuses: dropped (plain values never are).
    }
  }
  for (const [name, value] of Object.entries(downloadSecurityHeaders())) out.set(name, value);
  return out;
}

/** A download answer of the relay's own: plain text, the download security headers. */
export function downloadError(status: number, message: string, extra: Record<string, string> = {}): Response {
  return new Response(`${message}\n`, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", ...downloadSecurityHeaders(), ...extra },
  });
}

/**
 * 307 to a download on the downloads origin: `downloads` is {@link downloadsOrigin}'s and `path` a raw path
 * {@link parseDownloadPath} took, so the target is never the caller's to choose. No body, and no query (it means nothing
 * to a download). Temporary, and `no-store`: a client keeps nothing of it once the redirect is turned off.
 */
export function downloadRedirect(downloads: string, path: string): Response {
  return new Response(null, { status: 307, headers: { ...downloadSecurityHeaders(), Location: `${downloads}${path}` } });
}

/** No hub with that id is connected, or it takes no downloads: 503, try again in 5 s. */
export function downloadOffline(): Response {
  return downloadError(503, "this Pill Hub is offline; try again shortly", { "Retry-After": String(DOWNLOAD_RETRY_AFTER_S) });
}

/** The hub is at its cap: 503 busy, try again in 5 s. */
export function downloadBusy(): Response {
  return downloadError(503, "this Pill Hub is busy; try again shortly", { "Retry-After": String(DOWNLOAD_RETRY_AFTER_S) });
}

/** Whether a hub's connect query (with or without its `?`) opts in to downloads: exactly `downloads=1`, as the Rust relay. */
export function takesDownloads(search: string): boolean {
  return (search.startsWith("?") ? search.slice(1) : search).split("&").includes(DOWNLOADS_QUERY);
}
