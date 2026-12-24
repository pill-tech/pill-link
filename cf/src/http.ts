// Plain HTTP helpers shared by the Worker and the Durable Object. Pure:
// no Workers-only imports, so cf/test runs them in Node.

import { type AddressTier, addressKey as addressKeyOf, addressTiers } from "./address.ts";
import { canonicalOrigin } from "./auth.ts";

/** What these helpers read from the Worker's environment. */
export interface OriginEnv {
  PILL_LINK_PUBLIC_URL?: string;
}

export function text(body: string, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(body, { status, headers: { "Content-Type": "text/plain; charset=utf-8", ...headers } });
}

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

/**
 * Whether an answer's CSP lets some ancestor frame it (a card answer:
 * `frame-ancestors 'self' https://app.pill.link`). X-Frame-Options DENY would
 * then forbid what the CSP allows, in the browsers that still read it first.
 */
function framedByCsp(headers: Headers): boolean {
  const ancestors = /(?:^|;)\s*frame-ancestors\s+([^;]*)/i.exec(headers.get("Content-Security-Policy") ?? "");
  return ancestors !== null && ancestors[1]!.trim().toLowerCase() !== "'none'";
}

/** Headers on every plain HTTP answer (never on a 101, which has its own). */
export function withSecurityHeaders(response: Response, https: boolean): Response {
  if (response.status === 101) return response;
  const out = new Response(response.body, response);
  out.headers.set("X-Content-Type-Options", "nosniff");
  out.headers.set("Referrer-Policy", "no-referrer");
  if (!framedByCsp(out.headers)) out.headers.set("X-Frame-Options", "DENY");
  if (https) out.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  return out;
}

/** As the Rust relay's percent_encode: everything but ALPHA / DIGIT / -._~ is %XX. */
export function percentEncode(value: string): string {
  let out = "";
  for (const b of new TextEncoder().encode(value)) {
    const c = String.fromCharCode(b);
    out += /[A-Za-z0-9\-_.~]/.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

/**
 * A setting usable as a redirect's base: http(s), no fragment (a fragment
 * in Location would replace the link's own `#k=…&t=…`), no backslash
 * (browsers read it as `/`, so the host would not be the one it seems), no
 * space or control character, trailing slashes trimmed. Anything else is treated as unset.
 */
export function redirectBase(value: string | undefined): string | null {
  const url = value?.trim().replace(/\/+$/, "") ?? "";
  if (!/^https?:\/\/[^/?#]/.test(url)) return null;
  if (url.includes("#") || url.includes("\\") || !/^[\x21-\x7e]+$/.test(url)) return null;
  return url;
}

/** A URL's hostname with no port and no trailing dot (`host.` is `host`, fully qualified), or null for no URL. */
export function hostnameOf(url: string | undefined): string | null {
  try {
    return new URL(url?.trim() ?? "").hostname.replace(/\.$/, "") || null;
  } catch {
    return null;
  }
}

/**
 * Whether `url` is on the host of the canonical `origin`, a user-content origin that must never answer the relay's own
 * routes. An origin with no port of its own has its hostname on every port: Cloudflare hands a Worker its other HTTPS
 * ports too (`:8443`, `:2053`). One that names a port, or shares its hostname with the relay's public URL (then only the
 * port tells them apart), is matched with its port.
 */
export function onHostOf(url: URL, origin: string, publicUrl?: string): boolean {
  const own = new URL(origin);
  if (hostnameOf(url.href) !== own.hostname) return false;
  return (own.port === "" && hostnameOf(publicUrl) !== own.hostname) || url.port === own.port;
}

/** `base` with `segment` appended to its path and `query` to its query (which it may already have). */
export function joinRedirect(base: string, segment: string, query: string): string {
  const at = base.indexOf("?");
  const path = (at < 0 ? base : base.slice(0, at)).replace(/\/+$/, "");
  const own = at < 0 ? "" : base.slice(at + 1);
  return `${path}/${segment}?${own ? `${own}&` : ""}${query}`;
}

/** What `/secret/{hub_id}` reads beyond the relay's own settings. */
export interface SecretEnv {
  /**
   * The isolated secret-intake form's origin (`https://secrets.pill.link`):
   * `/secret/{hub_id}` sends browsers to `<url>/{hub_id}?relay=…`. Unset:
   * `PILL_LINK_APP_URL/secret`.
   */
  PILL_LINK_SECRETS_URL?: string;
}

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

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/** The address a caller is limited by: IPv4, or the /64 of an IPv6 address. */
export function addressKey(request: Request): string {
  return addressKeyOf(clientAddress(request));
}

/** Every prefix a caller counts under (see {@link addressTiers}). */
export function requestAddressTiers(request: Request): AddressTier[] {
  return addressTiers(clientAddress(request));
}

function clientAddress(request: Request): string {
  return request.headers.get("CF-Connecting-IP") ?? "unknown";
}

/**
 * The relay's own canonical origin: its public URL, else the address it was
 * reached at (local development, and a self-hosted relay deployed as it is,
 * on its workers.dev address). A public URL that is not an origin (a path,
 * user info) matches no hub's proof, so a misconfigured relay refuses every
 * hub (4001, "signed for another relay") rather than guess.
 */
export function relayOrigin(env: OriginEnv, request: Request): string {
  if (env.PILL_LINK_PUBLIC_URL) {
    return canonicalOrigin(env.PILL_LINK_PUBLIC_URL, false) ?? "invalid:PILL_LINK_PUBLIC_URL";
  }
  const own = new URL(request.url).origin;
  return canonicalOrigin(own) ?? own;
}
