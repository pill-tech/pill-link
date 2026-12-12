// Hub identity and the hub's proof of its key, byte for byte as
// crates/protocol/src/{ids,auth,origin}.rs. Pure WebCrypto: runs in workerd
// and in Node 22+ (where cf/test checks it against web/test/vectors.json).

const encoder = new TextEncoder();

/** Domain separation for the hub's signature. */
export const AUTH_CONTEXT = encoder.encode("pill-link/v1/hub-auth\0");
/** Domain separation for hub ids. */
export const HUB_ID_CONTEXT = encoder.encode("pill-link/v1/hub-id");
export const CHALLENGE_LEN = 32;
export const HUB_NONCE_LEN = 16;
export const PROTOCOL_VERSION = 1;
/** How far a hub's clock may be from the relay's. */
export const MAX_SKEW_MS = 120_000;
/** The longest canonical origin. */
export const MAX_ORIGIN = 255;

// ---------------------------------------------------------------- encoding

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

export function base64urlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Strict unpadded base64url, as the Rust side's URL_SAFE_NO_PAD: no padding,
 * no stray trailing bits (the text must be the canonical encoding of its
 * bytes). Null when it is not.
 */
export function base64urlDecode(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return base64urlEncode(bytes) === text ? bytes : null;
}

export function base32Lower(bytes: Uint8Array): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const b of bytes) {
    buffer = ((buffer << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(buffer << (5 - bits)) & 31];
  return out;
}

export async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", concat(...parts)));
}

export function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

// ---------------------------------------------------------------- identity

const P = (1n << 255n) - 19n;
/** The order of the Ed25519 base point. */
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
/** An order-8 point's y; the other is P - this. */
const Y_ORDER_8 = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n;
/** The y-coordinates of Ed25519's eight small-order points. */
const SMALL_ORDER_Y = [1n, P - 1n, 0n, Y_ORDER_8, P - Y_ORDER_8];

function littleEndian(bytes: Uint8Array, maskTop: boolean): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    const b = i === bytes.length - 1 && maskTop ? bytes[i]! & 0x7f : bytes[i]!;
    n = (n << 8n) | BigInt(b);
  }
  return n;
}

/**
 * Whether 32 bytes are a usable Ed25519 point encoding: canonical (y below
 * p) and not one of the small-order points. Used for a hub's key (as the
 * Rust side's HubKey::from_bytes) and for a signature's R (as
 * ed25519-dalek's verify_strict).
 */
export function isUsablePoint(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  const y = littleEndian(bytes, true);
  return y < P && !SMALL_ORDER_Y.includes(y);
}

/** The curve's d: -121665 / 121666 mod p. */
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;

function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

/**
 * Whether 32 bytes decode to a point on Ed25519 (some x exists for y), as
 * ed25519-dalek's point decompression: x^2 = (y^2 - 1) / (d y^2 + 1) must
 * be a square mod p.
 */
export function isOnCurve(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  const y = littleEndian(bytes, true);
  if (y >= P) return false;
  const y2 = (y * y) % P;
  const u = (y2 - 1n + P) % P;
  const v = (D * y2 + 1n) % P;
  const x2 = (u * modPow(v, P - 2n, P)) % P;
  return x2 === 0n || modPow(x2, (P - 1n) / 2n, P) === 1n;
}

/** Whether a signature's S (32 bytes, little-endian) is a canonical scalar. */
export function isCanonicalScalar(bytes: Uint8Array): boolean {
  return bytes.length === 32 && littleEndian(bytes, false) < L;
}

/** A hub id: exactly 32 characters of a-z and 2-7. */
export function isHubId(text: string): boolean {
  return /^[a-z2-7]{32}$/.test(text);
}

/** The 32 bytes of a hub key (43 characters of unpadded base64url), or null. */
export function decodeHubKey(hubKey: string): Uint8Array | null {
  if (hubKey.length !== 43) return null;
  const bytes = base64urlDecode(hubKey);
  if (!bytes || bytes.length !== 32 || !isUsablePoint(bytes) || !isOnCurve(bytes)) return null;
  return bytes;
}

/** The id a relay routes the hub with these key bytes by. */
export async function hubIdFromKeyBytes(key: Uint8Array): Promise<string> {
  const digest = await sha256(HUB_ID_CONTEXT, key);
  return base32Lower(digest.subarray(0, 20));
}

// ---------------------------------------------------------------- origins

/**
 * The canonical origin of an http(s) or ws(s) address, as
 * crates/protocol/src/origin.rs: scheme http or https, host lower case,
 * default port dropped, no user info. With `allowPath` false (a setting
 * that must name an origin only), a path other than "/", a query or a
 * fragment is refused. Null when it is not an origin.
 */
export function canonicalOrigin(address: string, allowPath = true): string | null {
  const text = address.trim();
  const schemeAt = text.indexOf("://");
  if (schemeAt < 0) return null;
  const scheme = text.slice(0, schemeAt).toLowerCase();
  const [name, defaultPort] =
    scheme === "https" || scheme === "wss" ? ["https", 443] : scheme === "http" || scheme === "ws" ? ["http", 80] : ["", 0];
  if (!name) return null;
  const rest = text.slice(schemeAt + 3);
  const end = rest.search(/[/?#\\]/);
  const tail = end < 0 ? "" : rest.slice(end);
  if (!allowPath && !(tail === "" || tail === "/")) return null;
  const authority = (end < 0 ? rest : rest.slice(0, end)).toLowerCase();
  if (authority.includes("@")) return null;
  let host: string;
  let port: string | undefined;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close < 0) return null;
    const inside = authority.slice(1, close);
    if (!/^[0-9a-f:.]+$/.test(inside)) return null;
    host = `[${inside}]`;
    const after = authority.slice(close + 1);
    if (after) {
      if (!after.startsWith(":")) return null;
      port = after.slice(1);
    }
  } else {
    const colon = authority.indexOf(":");
    host = colon < 0 ? authority : authority.slice(0, colon);
    port = colon < 0 ? undefined : authority.slice(colon + 1);
    if (!/^[a-z0-9._-]+$/.test(host)) return null;
  }
  let suffix = "";
  if (port !== undefined) {
    if (!/^[0-9]{1,5}$/.test(port)) return null;
    const n = Number(port);
    if (n < 1 || n > 65535) return null;
    if (n !== defaultPort) suffix = `:${n}`;
  }
  const origin = `${name}://${host}${suffix}`;
  return origin.length > MAX_ORIGIN ? null : origin;
}

// ---------------------------------------------------------------- hub auth

/** `{"t":"auth",…}` as a hub sends it. */
export interface HubAuth {
  v: number;
  origin: string;
  hub_key: string;
  challenge: string;
  nonce: string;
  ts: number;
  sig: string;
}

/** Whether a parsed JSON value has the shape of an auth answer (as serde would read it). */
export function isHubAuth(value: unknown): value is HubAuth & { t: "auth" } {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    v.t === "auth" &&
    Number.isInteger(v.v) &&
    (v.v as number) >= 0 &&
    (v.v as number) <= 255 &&
    typeof v.origin === "string" &&
    typeof v.hub_key === "string" &&
    typeof v.challenge === "string" &&
    typeof v.nonce === "string" &&
    typeof v.sig === "string" &&
    Number.isInteger(v.ts) &&
    (v.ts as number) >= 0
  );
}

/** The bytes a hub signs. Only the origin's first MAX_ORIGIN bytes count. */
export function authMessage(
  origin: string,
  challenge: Uint8Array,
  hubNonce: Uint8Array,
  tsMs: number,
  hubKey: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const originBytes = encoder.encode(origin).subarray(0, MAX_ORIGIN);
  const fixed = new Uint8Array(2);
  new DataView(fixed.buffer).setUint16(0, originBytes.length);
  const ts = new Uint8Array(8);
  new DataView(ts.buffer).setBigUint64(0, BigInt(tsMs));
  return concat(AUTH_CONTEXT, fixed, originBytes, challenge, hubNonce, ts, hubKey);
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/**
 * Strict Ed25519 verification, as ed25519-dalek's verify_strict: the key
 * and the signature's R must be canonical, on the curve and not of small
 * order, S must be a canonical scalar, and WebCrypto checks the
 * (cofactorless) equation. As web/src/tunnel.ts checks a hub's handshake.
 */
export async function verifyStrict(key: Uint8Array, message: Uint8Array, sig: Uint8Array): Promise<boolean> {
  if (sig.length !== 64 || !isUsablePoint(key)) return false;
  const r = sig.subarray(0, 32);
  if (!isUsablePoint(r) || !isOnCurve(r) || !isCanonicalScalar(sig.subarray(32))) return false;
  let verifyKey: CryptoKey;
  try {
    verifyKey = await crypto.subtle.importKey("raw", new Uint8Array(key), { name: "Ed25519" }, false, ["verify"]);
  } catch {
    return false;
  }
  try {
    return await crypto.subtle.verify({ name: "Ed25519" }, verifyKey, new Uint8Array(sig), new Uint8Array(message));
  } catch {
    return false;
  }
}

export type AuthResult = { ok: true; hubKey: Uint8Array; hubId: string } | { ok: false; error: string };

export interface AuthCheck {
  /** The 32 bytes this relay sent on this connection (already marked spent by the caller). */
  challenge: Uint8Array;
  /** The relay's own canonical origin. */
  origin: string;
  /** The relay's clock. */
  nowMs: number;
  /** The hub id in the connect path: a proof for any other key is refused. */
  expectedHubId: string;
}

/**
 * Checks a hub's answer, in the order and with the words of the Rust
 * relay's Challenge::verify, then that the key's id is the one the hub
 * connected as.
 */
export async function verifyAuth(auth: HubAuth, check: AuthCheck): Promise<AuthResult> {
  const fail = (error: string): AuthResult => ({ ok: false, error });
  if (auth.v !== PROTOCOL_VERSION) return fail("unsupported protocol version");
  if (!constantTimeEqual(encoder.encode(auth.origin), encoder.encode(check.origin))) {
    return fail("signed for another relay");
  }
  const echoed = base64urlDecode(auth.challenge);
  if (!echoed || echoed.length !== CHALLENGE_LEN) return fail("malformed answer");
  if (!constantTimeEqual(echoed, check.challenge)) return fail("answer is for another challenge");
  if (Math.abs(check.nowMs - auth.ts) > MAX_SKEW_MS) return fail("timestamp too far from the relay's clock");
  const hubKey = decodeHubKey(auth.hub_key);
  if (!hubKey) return fail("bad hub key");
  const nonce = base64urlDecode(auth.nonce);
  if (!nonce || nonce.length !== HUB_NONCE_LEN) return fail("malformed answer");
  const sig = base64urlDecode(auth.sig);
  if (!sig || sig.length !== 64) return fail("malformed answer");
  const message = authMessage(check.origin, check.challenge, nonce, auth.ts, hubKey);
  if (!(await verifyStrict(hubKey, message, sig))) return fail("bad signature");
  const hubId = await hubIdFromKeyBytes(hubKey);
  if (hubId !== check.expectedHubId) return fail("the key is not the hub id in the path");
  return { ok: true, hubKey, hubId };
}
