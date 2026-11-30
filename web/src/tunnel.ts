// pill.link tunnel client for browsers (and Node 22+): opens an end-to-end
// encrypted stream to a Pill hub through a relay that cannot read it.
//
// The wire format is docs/protocol.md; web/test/vectors.json (made by the
// Rust implementation) pins every byte. X25519, Ed25519, SHA-256 and HKDF
// come from WebCrypto; ChaCha20-Poly1305 from ./chacha20poly1305.ts.
//
//   const link = await parsePairingLink(location.href);
//   const tunnel = await PillLinkTunnel.connect(link.relay, link.hubKey);
//   tunnel.send(JSON.stringify({ t: "pair", token: link.token, name: "Pixel 9" }));
//   for (let m = await tunnel.recv(); m !== null; m = await tunnel.recv()) { … }

import { open as aeadOpen, seal as aeadSeal } from "./chacha20poly1305.ts";

export const MAGIC = new Uint8Array([0x50, 0x4c, 0x4b, 0x31]); // "PLK1"
export const KIND_FINAL = 0;
export const KIND_MORE = 1;
export const KIND_CLOSE = 2;
export const MAX_FRAGMENT = 16 * 1024;
export const DEFAULT_MAX_MESSAGE = 16 * 1024 * 1024;

const HELLO = 1;
const REPLY = 2;
const REPLY_LEN = 101;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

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

/** The 32 bytes of a hub key (43 characters of unpadded base64url). */
export function decodeHubKey(hubKey: string): Bytes {
  if (hubKey.length !== 43) throw new TunnelError("a hub key is 43 characters of base64url");
  const bytes = base64urlDecode(hubKey);
  if (bytes.length !== 32 || base64urlEncode(bytes) !== hubKey) throw new TunnelError("bad hub key");
  return bytes;
}

/** The id a relay routes the hub with `hubKey` by. */
export async function hubIdFromKey(hubKey: string): Promise<string> {
  const digest = await sha256(encoder.encode("pill-link/v1/hub-id"), decodeHubKey(hubKey));
  return base32Lower(digest.subarray(0, 20));
}

export interface PairingLink {
  /** The relay's origin, such as https://pill.link. */
  relay: string;
  hubId: string;
  hubKey: string;
  /** Pill's pairing token, for the hub only (sent inside the tunnel). */
  token?: string;
}

/**
 * Reads `https://<relay>/pair/<hub_id>#k=<hub_key>&t=<token>`. Refused when
 * the key is missing or belongs to another hub than the path names, before
 * any token is spent.
 */
export async function parsePairingLink(href: string): Promise<PairingLink> {
  const url = new URL(href);
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new TunnelError("not an http(s) link");
  const match = /^(.*)\/pair\/([a-z2-7]{32})\/?$/.exec(url.pathname);
  if (!match) throw new TunnelError("no /pair/<hub_id> path");
  const params = new URLSearchParams(url.hash.slice(1));
  const hubKey = params.get("k");
  if (!hubKey) throw new TunnelError("no k= in the link");
  const hubId = match[2];
  if ((await hubIdFromKey(hubKey)) !== hubId) throw new TunnelError("the key is for another hub");
  const token = params.get("t") || undefined;
  return { relay: url.origin + match[1], hubId, hubKey, token };
}

/** `wss://<relay>/v1/tunnel/<hub_id>`. */
export function tunnelUrl(relay: string, hubId: string): string {
  const base = relay.trim().replace(/\/+$/, "");
  const ws = base.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:");
  if (!/^wss?:\/\/[^/]/i.test(ws)) throw new TunnelError("bad relay address");
  return `${ws}/v1/tunnel/${hubId}`;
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
    if (plaintext === null || plaintext.length === 0 || plaintext[0] > KIND_CLOSE) {
      this.dead = true;
      throw new TunnelError("frame failed authentication");
    }
    this.counter++;
    return { kind: plaintext[0], data: plaintext.subarray(1) };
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

/** The device's side of the handshake. */
export class Initiator {
  private readonly privateKey: CryptoKey;
  private readonly publicKey: Bytes;
  private readonly hubKey: Bytes;

  private constructor(privateKey: CryptoKey, publicKey: Bytes, hubKey: Bytes) {
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.hubKey = hubKey;
  }

  /**
   * Starts a handshake with the hub whose key the pairing link named.
   * `ephemeralSecret` is for test vectors only: never reuse one.
   */
  static async create(hubKey: string, ephemeralSecret?: Uint8Array): Promise<Initiator> {
    const key = decodeHubKey(hubKey);
    if (ephemeralSecret) {
      const privateKey = await crypto.subtle.importKey(
        "pkcs8",
        concat(X25519_PKCS8_PREFIX, ephemeralSecret),
        { name: "X25519" },
        true,
        ["deriveBits"],
      );
      const jwk = await crypto.subtle.exportKey("jwk", privateKey);
      return new Initiator(privateKey, base64urlDecode(jwk.x ?? ""), key);
    }
    const pair = (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
    const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    return new Initiator(pair.privateKey, publicKey, key);
  }

  /** The 37-byte hello to send first. */
  hello(): Bytes {
    return concat(MAGIC, new Uint8Array([HELLO]), this.publicKey);
  }

  /** Checks the hub's reply (its signature against the expected key) and makes the session. */
  async finish(reply: Uint8Array): Promise<Session> {
    if (reply.length !== REPLY_LEN || !MAGIC.every((b, i) => reply[i] === b) || reply[4] !== REPLY) {
      throw new TunnelError("malformed handshake reply");
    }
    const hubEphemeral = copy(reply.subarray(5, 37));
    const signature = copy(reply.subarray(37));
    const th = await sha256(encoder.encode("pill-link/v1/e2e-transcript"), this.hubKey, this.publicKey, hubEphemeral);
    const verifyKey = await crypto.subtle.importKey("raw", this.hubKey, { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify(
      { name: "Ed25519" },
      verifyKey,
      signature,
      concat(encoder.encode("pill-link/v1/e2e-signature"), th),
    );
    if (!ok) throw new TunnelError("the hub's signature does not match its key");
    const peer = await crypto.subtle.importKey("raw", hubEphemeral, { name: "X25519" }, false, []);
    let shared: Bytes;
    try {
      shared = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "X25519", public: peer }, this.privateKey, 256),
      );
    } catch {
      throw new TunnelError("non-contributory key exchange");
    }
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
    const message = this.parts.length === 1 ? this.parts[0] : concat(...this.parts);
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
  /** A WebSocket class, where there is no global one. */
  WebSocket?: typeof WebSocket;
}

type Item = { frame: Uint8Array } | { closed: { code: number; reason: string } };

/** An end-to-end encrypted stream to a hub. */
export class PillLinkTunnel {
  /** 16 bytes the device and the hub share and the relay does not know. */
  readonly sessionId: Uint8Array;
  private readonly ws: WebSocket;
  private readonly sealer: Sealer;
  private readonly opener: MessageOpener;
  private readonly queue: Item[];
  private wake: (() => void) | null = null;
  private ended = false;

  private constructor(ws: WebSocket, session: Session, queue: Item[], maxMessage: number) {
    this.ws = ws;
    this.sealer = session.sealer;
    this.opener = new MessageOpener(session.opener, maxMessage);
    this.sessionId = session.sessionId;
    this.queue = queue;
  }

  /** Opens a tunnel to the hub with `hubKey` through `relay` (such as https://pill.link). */
  static async connect(relay: string, hubKey: string, options: TunnelOptions = {}): Promise<PillLinkTunnel> {
    return PillLinkTunnel.connectUrl(tunnelUrl(relay, await hubIdFromKey(hubKey)), hubKey, options);
  }

  /** Opens a tunnel at a full `wss://…/v1/tunnel/<hub_id>` address. */
  static async connectUrl(url: string, hubKey: string, options: TunnelOptions = {}): Promise<PillLinkTunnel> {
    const WS = options.WebSocket ?? globalThis.WebSocket;
    const timeoutMs = options.handshakeTimeoutMs ?? 15_000;
    const initiator = await Initiator.create(hubKey);
    const ws = new WS(url);
    ws.binaryType = "arraybuffer";
    const queue: Item[] = [];
    let notify: (() => void) | null = null;
    let tunnel: PillLinkTunnel | null = null;
    const push = (item: Item): void => {
      queue.push(item);
      if (tunnel) tunnel.wakeUp();
      else notify?.();
    };
    ws.onmessage = (event: MessageEvent): void => {
      if (typeof event.data === "string") {
        push({ closed: { code: 4000, reason: "text frame from the relay" } });
        ws.close(4000);
        return;
      }
      push({ frame: new Uint8Array(event.data as ArrayBuffer) });
    };
    ws.onclose = (event: CloseEvent): void => push({ closed: { code: event.code, reason: event.reason } });
    ws.onerror = (): void => {};

    const next = (): Promise<Item> =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          notify = null;
          reject(new TunnelError("timed out waiting for the hub"));
        }, timeoutMs);
        const check = (): void => {
          const item = queue.shift();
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
      const timer = setTimeout(() => reject(new TunnelError("timed out connecting to the relay")), timeoutMs);
      ws.onopen = (): void => {
        clearTimeout(timer);
        resolve();
      };
      notify = (): void => {
        const item = queue[0];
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
    tunnel = new PillLinkTunnel(ws, session, queue, options.maxMessage ?? DEFAULT_MAX_MESSAGE);
    return tunnel;
  }

  private wakeUp(): void {
    const wake = this.wake;
    this.wake = null;
    wake?.();
  }

  /** Sends one message (bytes, or a string as UTF-8). */
  send(message: Uint8Array | string): void {
    if (this.ended || this.ws.readyState !== 1) throw new TunnelError("the tunnel is closed");
    const bytes = typeof message === "string" ? encoder.encode(message) : message;
    for (const frame of sealMessage(this.sealer, bytes)) this.ws.send(frame);
  }

  /**
   * The next message; `null` once the hub closed the stream on purpose.
   * Rejects when the stream was cut short or anything was tampered with.
   */
  async recv(): Promise<Uint8Array | null> {
    for (;;) {
      if (this.ended) return null;
      const item = this.queue.shift();
      if (!item) {
        await new Promise<void>((resolve) => (this.wake = resolve));
        continue;
      }
      if ("closed" in item) {
        this.ended = true;
        throw new TunnelError(item.closed.reason || "the tunnel was cut", item.closed.code);
      }
      let event: TunnelEvent | null;
      try {
        event = this.opener.push(item.frame);
      } catch (err) {
        this.ended = true;
        this.ws.close(4000, "tampered");
        throw err;
      }
      if (event === null) continue;
      if (event.type === "close") {
        this.ended = true;
        this.ws.close(1000);
        return null;
      }
      return event.data;
    }
  }

  /** Closes the stream: the hub reads the end, not a cut. */
  close(reason = ""): void {
    if (this.ended) return;
    this.ended = true;
    if (this.ws.readyState === 1) {
      const bytes = encoder.encode(reason).subarray(0, 123);
      this.ws.send(this.sealer.seal(KIND_CLOSE, bytes));
      this.ws.close(1000);
    }
    this.wakeUp();
  }
}
