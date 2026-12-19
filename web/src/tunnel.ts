// pill.link tunnel client for browsers (and Node 22+): opens an end-to-end
// encrypted stream to a Pill hub through a relay that cannot read it.
//
// The wire format is docs/protocol.md; web/test/vectors.json (made by the
// Rust implementation) pins every byte. X25519, Ed25519, SHA-256 and HKDF
// come from WebCrypto; ChaCha20-Poly1305 from ./chacha20poly1305.ts. Where
// WebCrypto lacks X25519 or Ed25519 (`NotSupportedError`: Chromium before 133
// or 137, as many Android WebViews, Safari before 17, Firefox before 130),
// ./curve25519.ts does them instead.
//
//   const link = await parsePairingLink(location.href);
//   const tunnel = await PillLinkTunnel.connect(link.relay, link.hubKey);
//   tunnel.send(JSON.stringify({ t: "pair", token: link.token, name: "Pixel 9" }));
//   for (let m = await tunnel.recv(); m !== null; m = await tunnel.recv()) { … }

import { open as aeadOpen, seal as aeadSeal } from "./chacha20poly1305.ts";
import { ed25519VerifyStrict, x25519, x25519PublicKey } from "./curve25519.ts";

export const MAGIC = new Uint8Array([0x50, 0x4c, 0x4b, 0x31]); // "PLK1"
export const KIND_FINAL = 0;
export const KIND_MORE = 1;
export const KIND_CLOSE = 2;
export const MAX_FRAGMENT = 16 * 1024;
/** The largest sealed frame: kind, a full fragment and the 16-byte tag. */
export const MAX_SEALED = 1 + MAX_FRAGMENT + 16;
export const DEFAULT_MAX_MESSAGE = 16 * 1024 * 1024;
/** The most received-but-unread bytes a tunnel holds before it fails. */
export const DEFAULT_MAX_QUEUED = 32 * 1024 * 1024;
/** The longest close reason, in UTF-8 bytes (what fits a WebSocket close frame). */
export const MAX_REASON = 123;

const HELLO = 1;
const REPLY = 2;
const REPLY_LEN = 101;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const strictDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Bytes backed by a plain ArrayBuffer, as WebCrypto and WebSocket take them. */
export type Bytes = Uint8Array<ArrayBuffer>;

/** A copy of `bytes` in its own ArrayBuffer. */
export function copy(bytes: Uint8Array): Bytes {
  return new Uint8Array(bytes);
}

/** Why a tunnel failed. `code` is a close code from docs/protocol.md when the relay gave one. */
export class TunnelError extends Error {
  readonly code: number;
  constructor(message: string, code = 0) {
    super(message);
    this.name = "TunnelError";
    this.code = code;
  }
}

// ---------------------------------------------------------------- encoding

export function concat(...parts: Uint8Array[]): Bytes {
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

export function base64urlDecode(text: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new TunnelError("not base64url");
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function base32Lower(bytes: Uint8Array): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const b of bytes) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(buffer << (5 - bits)) & 31];
  return out;
}

async function sha256(...parts: Uint8Array[]): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", concat(...parts)));
}

// ---------------------------------------------------------------- identity

const P = (1n << 255n) - 19n;
/** An order-8 point's y; the other is P - this. */
const Y_ORDER_8 = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n;
/**
 * The y-coordinates of Ed25519's eight small-order points: the identity
 * (y = 1), the order-2 point (y = -1), the two order-4 points (y = 0) and
 * the four order-8 points. With the sign bit, their eight encodings are
 * 01 00…00, ec ff…ff 7f, 00 00…00, 00 00…80, c7 17…03 7a, c7 17…03 fa,
 * 26 e8…fc 05 and 26 e8…fc 85.
 */
const SMALL_ORDER_Y = [1n, P - 1n, 0n, Y_ORDER_8, P - Y_ORDER_8];

/** The order of the Ed25519 base point. */
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
/** The curve's d: -121665 / 121666 mod p. */
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;

function littleEndian(bytes: Uint8Array, maskTop: boolean): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    const b = i === bytes.length - 1 && maskTop ? bytes[i]! & 0x7f : bytes[i]!;
    n = (n << 8n) | BigInt(b);
  }
  return n;
}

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
 * Whether 32 bytes are a usable Ed25519 point encoding: canonical (y below
 * p) and not one of the small-order points (which "verify" signatures they
 * never made under some implementations). Used for a hub's key (as the Rust
 * side's HubKey::from_bytes) and for a signature's R (as ed25519-dalek's
 * verify_strict); WebCrypto does not promise to refuse them. As the relay's
 * cf/src/auth.ts.
 */
export function isUsablePoint(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  const y = littleEndian(bytes, true);
  return y < P && !SMALL_ORDER_Y.includes(y);
}

/** Whether 32 bytes are an Ed25519 key a hub could hold: usable ({@link isUsablePoint}) and on the curve ({@link isOnCurve}), as decodeHubKey checks. */
export function isUsableHubKey(bytes: Uint8Array): boolean {
  return isUsablePoint(bytes) && isOnCurve(bytes);
}

/**
 * Whether 32 bytes decode to a point on Ed25519 (some x exists for y), as
 * ed25519-dalek's point decompression: x^2 = (y^2 - 1) / (d y^2 + 1) must
 * be a square mod p. As the relay's cf/src/auth.ts.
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

/** Whether a signature's S (32 bytes, little-endian) is a canonical scalar (below L). */
export function isCanonicalScalar(bytes: Uint8Array): boolean {
  return bytes.length === 32 && littleEndian(bytes, false) < L;
}

/**
 * Whether a 64-byte Ed25519 signature has the shape verify_strict accepts:
 * R a usable point on the curve, S a canonical scalar. Checked before
 * WebCrypto, which does not promise to refuse the others.
 */
export function isStrictSignature(sig: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  const r = sig.subarray(0, 32);
  return isUsablePoint(r) && isOnCurve(r) && isCanonicalScalar(sig.subarray(32));
}

/** The 32 bytes of a hub key (43 characters of unpadded base64url). */
export function decodeHubKey(hubKey: string): Bytes {
  if (hubKey.length !== 43) throw new TunnelError("a hub key is 43 characters of base64url");
  const bytes = base64urlDecode(hubKey);
  if (bytes.length !== 32 || base64urlEncode(bytes) !== hubKey) throw new TunnelError("bad hub key");
  if (!isUsablePoint(bytes) || !isOnCurve(bytes)) throw new TunnelError("not a usable hub key");
  return bytes;
}

/** The id a relay routes the hub with `hubKey` by. */
export async function hubIdFromKey(hubKey: string): Promise<string> {
  const digest = await sha256(encoder.encode("pill-link/v1/hub-id"), decodeHubKey(hubKey));
  return base32Lower(digest.subarray(0, 20));
}

export interface PairingLink {
  /** The relay's origin, such as https://pill.link, and any base path. */
  relay: string;
  hubId: string;
  hubKey: string;
  /** Pill's pairing token, for the hub only (sent inside the tunnel). */
  token?: string;
}

/**
 * The canonical origin of an http(s) or ws(s) address, as the Rust side
 * makes it: scheme http or https, host lower-cased, default port dropped,
 * no user info. Anything after the host is ignored.
 */
export function canonicalOrigin(address: string): string {
  const text = address.trim();
  const schemeAt = text.indexOf("://");
  if (schemeAt < 0) throw new TunnelError("no scheme");
  const scheme = text.slice(0, schemeAt).toLowerCase();
  const [name, defaultPort] =
    scheme === "https" || scheme === "wss" ? ["https", 443] : scheme === "http" || scheme === "ws" ? ["http", 80] : ["", 0];
  if (!name) throw new TunnelError("not an http(s) or ws(s) address");
  const rest = text.slice(schemeAt + 3);
  const end = rest.search(/[/?#\\]/);
  const authority = (end < 0 ? rest : rest.slice(0, end)).toLowerCase();
  if (authority.includes("@")) throw new TunnelError("user info is not allowed");
  let host: string;
  let port: string | undefined;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    const inside = authority.slice(1, close);
    if (close < 0 || !/^[0-9a-f:.]+$/.test(inside)) throw new TunnelError("bad host");
    host = `[${inside}]`;
    const after = authority.slice(close + 1);
    if (after) {
      if (!after.startsWith(":")) throw new TunnelError("bad port");
      port = after.slice(1);
    }
  } else {
    const colon = authority.indexOf(":");
    host = colon < 0 ? authority : authority.slice(0, colon);
    port = colon < 0 ? undefined : authority.slice(colon + 1);
    if (!/^[a-z0-9._-]+$/.test(host)) throw new TunnelError("bad host");
  }
  let suffix = "";
  if (port !== undefined) {
    if (!/^[0-9]{1,5}$/.test(port)) throw new TunnelError("bad port");
    const n = Number(port);
    if (n < 1 || n > 65535) throw new TunnelError("bad port");
    if (n !== defaultPort) suffix = `:${n}`;
  }
  const origin = `${name}://${host}${suffix}`;
  if (origin.length > 255) throw new TunnelError("origin too long");
  return origin;
}

/** Strict percent-decoding: `%` starts two hex digits, `+` is a plus, and the result must be UTF-8. */
function percentDecode(text: string): string {
  const bytes: number[] = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "%") {
      const hex = text.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) throw new TunnelError("bad percent-encoding");
      bytes.push(parseInt(hex, 16));
      i += 2;
    } else {
      bytes.push(text.charCodeAt(i));
    }
  }
  try {
    return strictDecoder.decode(new Uint8Array(bytes));
  } catch {
    throw new TunnelError("bad percent-encoding");
  }
}

/**
 * Reads `https://<relay>/pair/<hub_id>#k=<hub_key>&t=<token>`. Refused when
 * the key is missing or belongs to another hub than the path names, before
 * any token is spent.
 *
 * The rules match the Rust `PairingLink::parse` exactly: a plain ASCII
 * http(s) link with no user info, whose path ends in the segments `pair`
 * and the hub id (one trailing `/` allowed); the segments before it
 * (letters, digits, `-._~`) are kept as the relay's base path. The query is
 * ignored. In the fragment, `k` and `t` may each appear once; their values
 * are percent-decoded (`+` stays `+`).
 */
export async function parsePairingLink(href: string): Promise<PairingLink> {
  const text = href.trim();
  if (!/^[\x21-\x7e]+$/.test(text) || text.includes("\\")) throw new TunnelError("not a plain ASCII link");
  const hashAt = text.indexOf("#");
  if (hashAt < 0) throw new TunnelError("no #k= fragment");
  const address = text.slice(0, hashAt);
  const fragment = text.slice(hashAt + 1);
  const schemeAt = address.indexOf("://");
  if (schemeAt < 0) throw new TunnelError("no scheme");
  const scheme = address.slice(0, schemeAt).toLowerCase();
  if (scheme !== "https" && scheme !== "http") throw new TunnelError("not an http(s) link");
  const rest = address.slice(schemeAt + 3);
  const pathAt = rest.search(/[/?]/);
  const host = pathAt < 0 ? rest : rest.slice(0, pathAt);
  let origin: string;
  try {
    origin = canonicalOrigin(`${scheme}://${host}`);
  } catch {
    throw new TunnelError("bad host");
  }
  let path = pathAt < 0 ? "" : rest.slice(pathAt);
  const query = path.indexOf("?");
  if (query >= 0) path = path.slice(0, query);
  if (!path.startsWith("/")) throw new TunnelError("no /pair/<hub_id> path");
  path = path.slice(1);
  if (path.endsWith("/")) path = path.slice(0, -1);
  const segments = path.split("/");
  if (segments.length < 2 || segments[segments.length - 2] !== "pair") throw new TunnelError("no /pair/<hub_id> path");
  const hubId = segments[segments.length - 1]!;
  if (!/^[a-z2-7]{32}$/.test(hubId)) throw new TunnelError("bad hub id");
  const prefix = segments.slice(0, -2);
  if (prefix.some((s) => s === "" || s === "." || s === ".." || !/^[A-Za-z0-9._~-]+$/.test(s))) {
    throw new TunnelError("bad path");
  }
  const relay = prefix.length > 0 ? `${origin}/${prefix.join("/")}` : origin;

  let hubKey: string | undefined;
  let token: string | undefined;
  for (const part of fragment.split("&")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const name = part.slice(0, eq);
    if (name !== "k" && name !== "t") continue;
    if ((name === "k" ? hubKey : token) !== undefined) throw new TunnelError("k= or t= appears twice");
    const value = percentDecode(part.slice(eq + 1));
    if (name === "k") hubKey = value;
    else token = value;
  }
  if (hubKey === undefined) throw new TunnelError("no k= in the link");
  if ((await hubIdFromKey(hubKey)) !== hubId) throw new TunnelError("the key is for another hub");
  return { relay, hubId, hubKey, token: token || undefined };
}

/** `wss://<relay>/v1/tunnel/<hub_id>`. */
export function tunnelUrl(relay: string, hubId: string): string {
  const base = relay.trim().replace(/\/+$/, "");
  const ws = base.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:");
  if (!/^wss?:\/\/[^/]/i.test(ws)) throw new TunnelError("bad relay address");
  return `${ws}/v1/tunnel/${hubId}`;
}

/**
 * A close reason as the Rust side sends it: control characters dropped,
 * then cut to 123 UTF-8 bytes without splitting a character.
 */
export function sanitizeReason(reason: string): string {
  let out = "";
  let bytes = 0;
  for (const c of reason) {
    const code = c.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) continue;
    const size = encoder.encode(c).length;
    if (bytes + size > MAX_REASON) break;
    out += c;
    bytes += size;
  }
  return out;
}

// ---------------------------------------------------------------- handshake

function nonce(counter: bigint): Uint8Array {
  const out = new Uint8Array(12);
  new DataView(out.buffer).setBigUint64(4, counter);
  return out;
}

const MAX_COUNTER = (1n << 64n) - 1n;

/** Seals frames in one direction. */
export class Sealer {
  private readonly key: Uint8Array;
  private counter = 0n;
  constructor(key: Uint8Array) {
    this.key = key;
  }
  seal(kind: number, data: Uint8Array): Bytes {
    if (data.length > MAX_FRAGMENT) throw new TunnelError("fragment too large");
    if (this.counter === MAX_COUNTER) throw new TunnelError("nonce counter exhausted");
    const sealed = aeadSeal(this.key, nonce(this.counter), concat(new Uint8Array([kind]), data), MAGIC);
    this.counter++;
    return sealed;
  }
}

/** Opens frames in one direction. The first frame that fails ends it. */
export class Opener {
  private readonly key: Uint8Array;
  private counter = 0n;
  private dead = false;
  constructor(key: Uint8Array) {
    this.key = key;
  }
  open(sealed: Uint8Array): { kind: number; data: Uint8Array } {
    if (this.dead) throw new TunnelError("the session is closed");
    const plaintext = this.counter === MAX_COUNTER ? null : aeadOpen(this.key, nonce(this.counter), sealed, MAGIC);
    if (plaintext === null || plaintext.length === 0 || plaintext[0]! > KIND_CLOSE) {
      this.dead = true;
      throw new TunnelError("frame failed authentication");
    }
    this.counter++;
    return { kind: plaintext[0]!, data: plaintext.subarray(1) };
  }
}

export interface Session {
  sealer: Sealer;
  opener: Opener;
  sessionId: Uint8Array;
}

const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

async function hkdf(ikm: Bytes, salt: Bytes, info: string, bytes: number): Promise<Bytes> {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: encoder.encode(info) },
    key,
    bytes * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Whether WebCrypto refused because it does not know the algorithm (X25519 or
 * Ed25519 on an older engine): a `NotSupportedError`, never a key or data
 * error, which still fails.
 */
export function isAlgorithmUnsupported(err: unknown): boolean {
  return typeof err === "object" && err !== null && (err as { name?: unknown }).name === "NotSupportedError";
}

/** The device's side of the handshake. */
export class Initiator {
  /** The ephemeral X25519 key in WebCrypto; null where WebCrypto lacks X25519 (`secret` holds it instead). */
  private readonly privateKey: CryptoKey | null;
  /** The ephemeral X25519 secret's bytes, where WebCrypto lacks X25519: wiped once `finish()` is done, either way. */
  private secret: Bytes | null;
  private readonly publicKey: Bytes;
  private readonly hubKey: Bytes;
  /** Set by the first `finish()` (or `dispose()`): an ephemeral key makes one session, never two. */
  private finished = false;

  private constructor(privateKey: CryptoKey | null, secret: Bytes | null, publicKey: Bytes, hubKey: Bytes) {
    this.privateKey = privateKey;
    this.secret = secret;
    this.publicKey = publicKey;
    this.hubKey = hubKey;
  }

  /**
   * Starts a handshake with the hub whose key the pairing link named.
   * `ephemeralSecret` is for test vectors only: never reuse one.
   */
  static async create(hubKey: string, ephemeralSecret?: Uint8Array): Promise<Initiator> {
    const key = decodeHubKey(hubKey);
    try {
      if (ephemeralSecret) {
        const privateKey = await crypto.subtle.importKey(
          "pkcs8",
          concat(X25519_PKCS8_PREFIX, ephemeralSecret),
          { name: "X25519" },
          true,
          ["deriveBits"],
        );
        const jwk = await crypto.subtle.exportKey("jwk", privateKey);
        return new Initiator(privateKey, null, base64urlDecode(jwk.x ?? ""), key);
      }
      const pair = (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
      const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
      return new Initiator(pair.privateKey, null, publicKey, key);
    } catch (e) {
      if (!isAlgorithmUnsupported(e)) throw e;
    }
    // No X25519 in WebCrypto: the secret is kept as bytes (a copy: the caller's are never changed or wiped).
    if (ephemeralSecret && ephemeralSecret.length !== 32) throw new TunnelError("an ephemeral secret is 32 bytes");
    const secret = ephemeralSecret ? copy(ephemeralSecret) : crypto.getRandomValues(new Uint8Array(32));
    return new Initiator(null, secret, x25519PublicKey(secret), key);
  }

  /** The X25519 shared secret with the hub's ephemeral key: WebCrypto's, or ./curve25519.ts's from `secret`. */
  private async agree(hubEphemeral: Bytes): Promise<Bytes> {
    if (this.privateKey === null) {
      if (this.secret === null) throw new TunnelError("the handshake is already finished");
      return x25519(this.secret, hubEphemeral);
    }
    const peer = await crypto.subtle.importKey("raw", hubEphemeral, { name: "X25519" }, false, []);
    try {
      return new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: peer }, this.privateKey, 256));
    } catch {
      throw new TunnelError("non-contributory key exchange");
    }
  }

  /** Whether the hub signed `message` with its key: WebCrypto's Ed25519, or ./curve25519.ts's where it has none. */
  private async verified(signature: Bytes, message: Bytes): Promise<boolean> {
    try {
      const verifyKey = await crypto.subtle.importKey("raw", this.hubKey, { name: "Ed25519" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "Ed25519" }, verifyKey, signature, message);
    } catch (e) {
      if (!isAlgorithmUnsupported(e)) throw e;
    }
    return ed25519VerifyStrict(this.hubKey, signature, message);
  }

  /**
   * Done with this handshake, finished or not: wipes the ephemeral secret's
   * bytes (where WebCrypto lacks X25519) and refuses a later `finish()`. Safe
   * to call again, and after `finish()`.
   */
  dispose(): void {
    this.finished = true;
    this.secret?.fill(0);
    this.secret = null;
  }

  /** The 37-byte hello to send first. */
  hello(): Bytes {
    return concat(MAGIC, new Uint8Array([HELLO]), this.publicKey);
  }

  /**
   * Checks the hub's reply (its signature against the expected key) and makes
   * the session. Once only: a second call is refused.
   */
  async finish(reply: Uint8Array): Promise<Session> {
    if (this.finished) throw new TunnelError("the handshake is already finished");
    this.finished = true;
    const secrets: Uint8Array[] = [];
    try {
      return await this.finishOnce(reply, secrets);
    } finally {
      // Done with the ephemeral secret and the shared one, whatever came of
      // it: wipe these copies (WebCrypto keeps its own, where it holds them).
      for (const bytes of secrets) bytes.fill(0);
      this.secret?.fill(0);
      this.secret = null;
    }
  }

  /** `finish()`'s work; each secret it holds goes in `secrets`, for `finish()` to wipe. */
  private async finishOnce(reply: Uint8Array, secrets: Uint8Array[]): Promise<Session> {
    if (reply.length !== REPLY_LEN || !MAGIC.every((b, i) => reply[i] === b) || reply[4] !== REPLY) {
      throw new TunnelError("malformed handshake reply");
    }
    const hubEphemeral = copy(reply.subarray(5, 37));
    const signature = copy(reply.subarray(37));
    // As verify_strict (and the relay's check of a hub's auth): a signature
    // whose R or S no strict verifier accepts is refused before WebCrypto (or
    // ./curve25519.ts, which checks all of it again).
    if (!isStrictSignature(signature)) throw new TunnelError("the hub's signature does not match its key");
    const th = await sha256(encoder.encode("pill-link/v1/e2e-transcript"), this.hubKey, this.publicKey, hubEphemeral);
    const ok = await this.verified(signature, concat(encoder.encode("pill-link/v1/e2e-signature"), th));
    if (!ok) throw new TunnelError("the hub's signature does not match its key");
    const shared = await this.agree(hubEphemeral);
    secrets.push(shared);
    if (shared.every((b) => b === 0)) throw new TunnelError("non-contributory key exchange");
    const c2h = await hkdf(shared, th, "pill-link/v1 c2h", 32);
    const h2c = await hkdf(shared, th, "pill-link/v1 h2c", 32);
    const sessionId = await hkdf(shared, th, "pill-link/v1 sid", 16);
    return { sealer: new Sealer(c2h), opener: new Opener(h2c), sessionId };
  }
}

// ---------------------------------------------------------------- messages

/** Splits a message into sealed frames. */
export function sealMessage(sealer: Sealer, message: Uint8Array): Bytes[] {
  if (message.length === 0) return [sealer.seal(KIND_FINAL, message)];
  const frames: Bytes[] = [];
  for (let at = 0; at < message.length; at += MAX_FRAGMENT) {
    const end = Math.min(at + MAX_FRAGMENT, message.length);
    frames.push(sealer.seal(end === message.length ? KIND_FINAL : KIND_MORE, message.subarray(at, end)));
  }
  return frames;
}

export type TunnelEvent = { type: "message"; data: Uint8Array } | { type: "close"; reason: string };

/** Opens frames and puts messages back together. */
export class MessageOpener {
  private readonly opener: Opener;
  private readonly maxMessage: number;
  private parts: Uint8Array[] = [];
  private size = 0;
  private closed = false;
  constructor(opener: Opener, maxMessage = DEFAULT_MAX_MESSAGE) {
    this.opener = opener;
    this.maxMessage = maxMessage;
  }
  push(sealed: Uint8Array): TunnelEvent | null {
    if (this.closed) throw new TunnelError("the session is closed");
    const { kind, data } = this.opener.open(sealed);
    if (kind === KIND_CLOSE) {
      this.closed = true;
      this.parts = [];
      return { type: "close", reason: decoder.decode(data) };
    }
    if (this.size + data.length > this.maxMessage) {
      this.closed = true;
      throw new TunnelError("message too large");
    }
    this.parts.push(data);
    this.size += data.length;
    if (kind === KIND_MORE) return null;
    const message = this.parts.length === 1 ? this.parts[0]! : concat(...this.parts);
    this.parts = [];
    this.size = 0;
    return { type: "message", data: message };
  }
}

// ---------------------------------------------------------------- tunnel

export interface TunnelOptions {
  /** How long the relay and the hub get to answer the hello (default 15 s). */
  handshakeTimeoutMs?: number;
  /** The largest message taken from the hub (default 16 MiB). */
  maxMessage?: number;
  /**
   * The most received bytes held before `recv()` takes them (default 32 MiB).
   * A browser cannot push back on a WebSocket, so past this the tunnel fails
   * rather than grow.
   */
  maxQueued?: number;
  /** A WebSocket class, where there is no global one. */
  WebSocket?: typeof WebSocket;
}

type Item = { frame: Uint8Array } | { closed: { code: number; reason: string } };

/** Received items waiting for `recv()`, bounded in bytes. */
class Inbox {
  readonly items: Item[] = [];
  private bytes = 0;
  overflowed = false;
  private readonly max: number;
  constructor(max: number) {
    this.max = max;
  }
  /** Adds an item; false (and nothing added) when it would pass the bound. */
  push(item: Item): boolean {
    const size = "frame" in item ? item.frame.length : 0;
    if (this.bytes + size > this.max) {
      this.overflowed = true;
      return false;
    }
    this.bytes += size;
    this.items.push(item);
    return true;
  }
  shift(): Item | undefined {
    const item = this.items.shift();
    if (item && "frame" in item) this.bytes -= item.frame.length;
    return item;
  }
}

/** An end-to-end encrypted stream to a hub. */
export class PillLinkTunnel {
  /** 16 bytes the device and the hub share and the relay does not know. */
  readonly sessionId: Uint8Array;
  private readonly ws: WebSocket;
  private readonly sealer: Sealer;
  private readonly opener: MessageOpener;
  private readonly inbox: Inbox;
  private wake: (() => void) | null = null;
  private waiting = false;
  /** Set once the hub closed the stream on purpose: `recv()` answers null. */
  private ended = false;
  /** Set once the stream failed: every later `recv()` throws it. */
  private failure: TunnelError | null = null;
  /** What the hub said when it closed the stream on purpose. */
  private remoteReason: string | null = null;

  private constructor(ws: WebSocket, session: Session, inbox: Inbox, maxMessage: number) {
    this.ws = ws;
    this.sealer = session.sealer;
    this.opener = new MessageOpener(session.opener, maxMessage);
    this.sessionId = session.sessionId;
    this.inbox = inbox;
  }

  /** Opens a tunnel to the hub with `hubKey` through `relay` (such as https://pill.link). */
  static async connect(relay: string, hubKey: string, options: TunnelOptions = {}): Promise<PillLinkTunnel> {
    return PillLinkTunnel.connectUrl(tunnelUrl(relay, await hubIdFromKey(hubKey)), hubKey, options);
  }

  /** Opens a tunnel at a full `wss://…/v1/tunnel/<hub_id>` address. */
  static async connectUrl(url: string, hubKey: string, options: TunnelOptions = {}): Promise<PillLinkTunnel> {
    const initiator = await Initiator.create(hubKey);
    try {
      return await PillLinkTunnel.handshake(url, initiator, options);
    } finally {
      // However it ended (a session made, the relay or the hub not answering,
      // a close): the ephemeral secret is not kept past the attempt.
      initiator.dispose();
    }
  }

  private static async handshake(url: string, initiator: Initiator, options: TunnelOptions): Promise<PillLinkTunnel> {
    const WS = options.WebSocket ?? globalThis.WebSocket;
    const timeoutMs = options.handshakeTimeoutMs ?? 15_000;
    const ws = new WS(url);
    ws.binaryType = "arraybuffer";
    const inbox = new Inbox(options.maxQueued ?? DEFAULT_MAX_QUEUED);
    let notify: (() => void) | null = null;
    let tunnel: PillLinkTunnel | null = null;
    let done = false;
    const finish = (item: Item): void => {
      if (done) return;
      done = true;
      inbox.items.push(item);
      if (tunnel) tunnel.wakeUp();
      else notify?.();
    };
    const push = (item: Item): void => {
      if (done) return;
      if (!inbox.push(item)) {
        finish({ closed: { code: 4029, reason: "too much unread data" } });
        ws.close(4029, "too much unread data");
        return;
      }
      if (tunnel) tunnel.wakeUp();
      else notify?.();
    };
    ws.onmessage = (event: MessageEvent): void => {
      if (typeof event.data === "string") {
        finish({ closed: { code: 4000, reason: "text frame from the relay" } });
        ws.close(4000);
        return;
      }
      const frame = new Uint8Array(event.data as ArrayBuffer);
      // Nothing larger opens, and nothing empty is allowed.
      if (frame.length === 0 || frame.length > MAX_SEALED) {
        finish({ closed: { code: 4000, reason: "bad frame from the relay" } });
        ws.close(4000);
        return;
      }
      push({ frame });
    };
    ws.onclose = (event: CloseEvent): void => finish({ closed: { code: event.code, reason: event.reason } });
    ws.onerror = (): void => {};

    const next = (): Promise<Item> =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          notify = null;
          reject(new TunnelError("timed out waiting for the hub"));
        }, timeoutMs);
        const check = (): void => {
          const item = inbox.shift();
          if (item) {
            clearTimeout(timer);
            notify = null;
            resolve(item);
          }
        };
        notify = check;
        check();
      });

    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        notify = null;
        // Give up on the socket too, so it does not linger half-open.
        ws.close();
        reject(new TunnelError("timed out connecting to the relay"));
      }, timeoutMs);
      ws.onopen = (): void => {
        clearTimeout(timer);
        resolve();
      };
      notify = (): void => {
        const item = inbox.items[0];
        if (item && "closed" in item) {
          clearTimeout(timer);
          reject(new TunnelError(item.closed.reason || "the relay refused the tunnel", item.closed.code));
        }
      };
    });
    ws.send(initiator.hello());
    const reply = await next().catch((err: unknown) => {
      ws.close(4000);
      throw err;
    });
    if ("closed" in reply) throw new TunnelError(reply.closed.reason || "closed before the handshake", reply.closed.code);
    let session: Session;
    try {
      session = await initiator.finish(reply.frame);
    } catch (err) {
      ws.close(4000, "handshake failed");
      throw err;
    }
    tunnel = new PillLinkTunnel(ws, session, inbox, options.maxMessage ?? DEFAULT_MAX_MESSAGE);
    return tunnel;
  }

  /**
   * The reason the hub gave when it closed the stream on purpose, set once
   * `recv()` has answered `null` for it; `null` before then, when the stream
   * failed instead, or when this side closed it.
   */
  get closeReason(): string | null {
    return this.remoteReason;
  }

  private wakeUp(): void {
    const wake = this.wake;
    this.wake = null;
    wake?.();
  }

  /** Sends one message (bytes, or a string as UTF-8). */
  send(message: Uint8Array | string): void {
    if (this.ended || this.failure || this.ws.readyState !== 1) throw new TunnelError("the tunnel is closed");
    const bytes = typeof message === "string" ? encoder.encode(message) : message;
    for (const frame of sealMessage(this.sealer, bytes)) this.ws.send(frame);
  }

  private fail(error: TunnelError, code: number, reason: string): TunnelError {
    this.failure = error;
    this.ws.close(code, reason);
    return error;
  }

  /**
   * The next message; `null` once the hub closed the stream on purpose.
   * Rejects when the stream was cut short or anything was tampered with,
   * and keeps rejecting with the same error after that. One `recv()` at a
   * time: a second while the first waits is refused.
   */
  async recv(): Promise<Uint8Array | null> {
    if (this.waiting) throw new TunnelError("recv() is already waiting; call it again once it returns");
    this.waiting = true;
    try {
      for (;;) {
        if (this.failure) throw this.failure;
        if (this.ended) return null;
        const item = this.inbox.shift();
        if (!item) {
          await new Promise<void>((resolve) => (this.wake = resolve));
          continue;
        }
        if ("closed" in item) {
          this.failure = new TunnelError(item.closed.reason || "the tunnel was cut", item.closed.code);
          throw this.failure;
        }
        let event: TunnelEvent | null;
        try {
          event = this.opener.push(item.frame);
        } catch (err) {
          const error = err instanceof TunnelError ? err : new TunnelError(String(err));
          throw this.fail(error, 4000, "tampered");
        }
        if (event === null) continue;
        if (event.type === "close") {
          this.remoteReason = event.reason;
          this.ended = true;
          this.ws.close(1000);
          return null;
        }
        return event.data;
      }
    } finally {
      this.waiting = false;
    }
  }

  /** Closes the stream: the hub reads the end, not a cut. */
  close(reason = ""): void {
    if (this.ended || this.failure) return;
    this.ended = true;
    if (this.ws.readyState === 1) {
      this.ws.send(this.sealer.seal(KIND_CLOSE, encoder.encode(sanitizeReason(reason))));
      this.ws.close(1000);
    }
    this.wakeUp();
  }
}
