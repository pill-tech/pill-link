// Test peers for cf/test/live.test.ts: a WebSocket with a message queue, a
// hub speaking the protocol by hand (so a test holds its private key), and
// a raw RFC 6455 client that can send control frames.

import { Socket, connect } from "node:net";

import { authMessage, base64urlDecode, base64urlEncode, canonicalOrigin, hubIdFromKeyBytes } from "../src/auth.ts";
import { type Frame, decode, encode } from "../src/frame.ts";

export type Received = string | Uint8Array;

/** A WebSocket whose messages wait in a queue; `closed` resolves with the close code and reason. */
export class Peer {
  readonly ws: WebSocket;
  private readonly queue: Received[] = [];
  private readonly waiters: ((m: Received | null) => void)[] = [];
  private ended = false;
  readonly closed: Promise<{ code: number; reason: string }>;
  readonly opened: Promise<void>;

  constructor(url: string) {
    this.ws = new WebSocket(url);
    this.ws.binaryType = "arraybuffer";
    this.opened = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", () => resolve(), { once: true });
      this.ws.addEventListener("error", () => reject(new Error(`could not open ${url}`)), { once: true });
    });
    this.closed = new Promise((resolve) => {
      this.ws.addEventListener("close", (event) => {
        this.ended = true;
        for (const waiter of this.waiters.splice(0)) waiter(null);
        resolve({ code: event.code, reason: event.reason });
      });
    });
    this.ws.addEventListener("message", (event) => {
      const data: Received = typeof event.data === "string" ? event.data : new Uint8Array(event.data as ArrayBuffer);
      const waiter = this.waiters.shift();
      if (waiter) waiter(data);
      else this.queue.push(data);
    });
  }

  /** The next message, or null once the socket closed or `ms` passed. */
  next(ms = 5000): Promise<Received | null> {
    const queued = this.queue.shift();
    if (queued !== undefined) return Promise.resolve(queued);
    if (this.ended) return Promise.resolve(null);
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        const at = this.waiters.indexOf(waiter);
        if (at >= 0) this.waiters.splice(at, 1);
        resolve(null);
      }, ms);
      const waiter = (m: Received | null) => {
        clearTimeout(timer);
        resolve(m);
      };
      this.waiters.push(waiter);
    });
  }

  async nextJson(ms = 5000): Promise<Record<string, unknown>> {
    const message = await this.next(ms);
    if (typeof message !== "string") throw new Error(`expected text, got ${message === null ? "nothing" : "binary"}`);
    return JSON.parse(message);
  }

  /** The next binary frame, skipping relay pings (answered). Null when nothing comes. */
  async nextFrame(ms = 5000): Promise<Frame | null> {
    for (;;) {
      const message = await this.next(ms);
      if (message === null) return null;
      if (typeof message === "string") throw new Error(`expected a frame, got text ${message}`);
      const frame = decode(message);
      if (frame.kind === "ping") {
        this.ws.send(new Uint8Array(encode({ kind: "pong", nonce: frame.nonce })));
        continue;
      }
      return frame;
    }
  }

  send(data: string | Uint8Array): void {
    this.ws.send(typeof data === "string" ? data : new Uint8Array(data));
  }

  sendFrame(frame: Frame): void {
    this.ws.send(new Uint8Array(encode(frame)));
  }
}

export function wsBase(relay: string): string {
  return relay.replace(/^http/, "ws");
}

export interface HubKeys {
  privateKey: CryptoKey;
  publicKey: Uint8Array;
  hubKey: string;
  hubId: string;
}

export async function newHubKeys(): Promise<HubKeys> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { privateKey: pair.privateKey, publicKey, hubKey: base64urlEncode(publicKey), hubId: await hubIdFromKeyBytes(publicKey) };
}

/**
 * A hub speaking the protocol by hand on `/v1/hub/connect/{pathId}`. Answers
 * the challenge (unless `answer` is false); resolves with the peer and the
 * relay's first answer after that (welcome or bye). `query`: what it opts in to (`?downloads=1`).
 */
export async function rawHub(
  relay: string,
  keys: HubKeys,
  options: { pathId?: string; answer?: boolean; origin?: string; tsShift?: number; query?: string } = {},
): Promise<{ hub: Peer; answer: Record<string, unknown> | null; challenge: Record<string, unknown> }> {
  const hub = new Peer(`${wsBase(relay)}/v1/hub/connect/${options.pathId ?? keys.hubId}${options.query ?? ""}`);
  await hub.opened;
  const challenge = await hub.nextJson();
  if (options.answer === false) return { hub, answer: null, challenge };
  const challengeBytes = base64urlDecode(challenge.challenge as string)!;
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const origin = options.origin ?? canonicalOrigin(relay)!;
  const ts = Date.now() + (options.tsShift ?? 0);
  const message = authMessage(origin, challengeBytes, nonce, ts, keys.publicKey);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, keys.privateKey, new Uint8Array(message)));
  hub.send(
    JSON.stringify({
      t: "auth",
      v: 1,
      origin,
      hub_key: keys.hubKey,
      challenge: challenge.challenge,
      nonce: base64urlEncode(nonce),
      ts,
      sig: base64urlEncode(sig),
    }),
  );
  const answer = await hub.nextJson();
  return { hub, answer, challenge };
}

/** A device's raw tunnel. */
export async function rawDevice(relay: string, hubId: string): Promise<Peer> {
  const device = new Peer(`${wsBase(relay)}/v1/tunnel/${hubId}`);
  await device.opened;
  return device;
}

// ---------------------------------------------------------------- RFC 6455 by hand

/** A WebSocket client over a plain socket, for control frames a WebSocket API cannot send. */
export class RawWebSocket {
  private buffer: Uint8Array = new Uint8Array(0);
  private readonly frames: { opcode: number; payload: Uint8Array }[] = [];
  private readonly waiters: (() => void)[] = [];

  private readonly socket: Socket;

  private constructor(socket: Socket, initial: Uint8Array) {
    this.socket = socket;
    this.buffer = initial;
    socket.on("data", (chunk: Buffer) => {
      const merged = new Uint8Array(this.buffer.length + chunk.length);
      merged.set(this.buffer);
      merged.set(chunk, this.buffer.length);
      this.buffer = merged;
      this.parse();
    });
    socket.on("close", () => {
      for (const waiter of this.waiters.splice(0)) waiter();
    });
  }

  static async connect(url: string): Promise<RawWebSocket> {
    const target = new URL(url);
    const socket = connect(Number(target.port || 80), target.hostname);
    await new Promise<void>((resolve, reject) => {
      socket.once("connect", () => resolve());
      socket.once("error", reject);
    });
    const key = base64urlEncode(crypto.getRandomValues(new Uint8Array(16))).replace(/-/g, "+").replace(/_/g, "/") + "==";
    socket.write(
      `GET ${target.pathname} HTTP/1.1\r\nHost: ${target.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    );
    let head = "";
    let rest = new Uint8Array(0);
    await new Promise<void>((resolve, reject) => {
      const onData = (chunk: Buffer) => {
        head += chunk.toString("latin1");
        const end = head.indexOf("\r\n\r\n");
        if (end < 0) return;
        socket.off("data", onData);
        if (!head.startsWith("HTTP/1.1 101")) reject(new Error(`no upgrade: ${head.split("\r\n")[0]}`));
        rest = new Uint8Array(Buffer.from(head.slice(end + 4), "latin1"));
        resolve();
      };
      socket.on("data", onData);
    });
    const raw = new RawWebSocket(socket, rest);
    raw.parse();
    return raw;
  }

  private parse(): void {
    for (;;) {
      const b = this.buffer;
      if (b.length < 2) return;
      let len = b[1]! & 0x7f;
      let at = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = (b[2]! << 8) | b[3]!;
        at = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        len = Number(new DataView(b.buffer, b.byteOffset + 2, 8).getBigUint64(0));
        at = 10;
      }
      if (b.length < at + len) return;
      this.frames.push({ opcode: b[0]! & 0x0f, payload: b.slice(at, at + len) });
      this.buffer = b.slice(at + len);
      for (const waiter of this.waiters.splice(0)) waiter();
    }
  }

  /** Sends one masked frame. */
  sendFrame(opcode: number, payload: Uint8Array): void {
    const mask = crypto.getRandomValues(new Uint8Array(4));
    const header = payload.length < 126 ? [0x80 | opcode, 0x80 | payload.length] : [0x80 | opcode, 0x80 | 126, payload.length >> 8, payload.length & 0xff];
    const out = new Uint8Array(header.length + 4 + payload.length);
    out.set(header);
    out.set(mask, header.length);
    for (let i = 0; i < payload.length; i++) out[header.length + 4 + i] = payload[i]! ^ mask[i % 4]!;
    this.socket.write(out);
  }

  /** The next frame with `opcode` (others are dropped), or null after `ms`. */
  async next(opcode: number, ms = 5000): Promise<Uint8Array | null> {
    const deadline = Date.now() + ms;
    for (;;) {
      const at = this.frames.findIndex((f) => f.opcode === opcode);
      if (at >= 0) return this.frames.splice(at, 1)[0]!.payload;
      const left = deadline - Date.now();
      if (left <= 0 || this.socket.destroyed) return null;
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, left);
        this.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  /** Stops reading from the socket: the relay's writes back up into its buffers. */
  pause(): void {
    this.socket.pause();
  }

  resume(): void {
    this.socket.resume();
  }

  close(): void {
    this.socket.destroy();
  }
}
