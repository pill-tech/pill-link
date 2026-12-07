// HubRelay: one Durable Object per hub_id, holding the hub's connection and
// every device tunnel to it, on the WebSocket Hibernation API.
//
// Protocol v1 (docs/protocol.md), with the Rust relay's semantics. What
// differs, and why, is in cf/README.md ("Differences from the Rust relay").
//
// Idle cost. Everything a connection needs to survive hibernation lives in
// its socket's attachment (a few dozen bytes). Nothing recurs: no
// setInterval, no recurring alarm. The hub's heartbeat is an RFC 6455 ping,
// answered by Cloudflare's edge without waking this object, and browsers'
// text "ping" is answered by setWebSocketAutoResponse. The only alarm is a
// one-shot auth timeout while a hub has not answered its challenge; the only
// timer is a stall timeout while device data waits for the hub's credit
// (which also keeps the in-memory queue from being hibernated away). An
// authenticated hub with idle tunnels costs nothing.

import { DurableObject } from "cloudflare:workers";

import { base64urlDecode, base64urlEncode, isHubAuth, randomBytes, verifyAuth } from "./auth.ts";
import { addressKey, relayOrigin } from "./http.ts";
import { type Frame, FrameError, HEADER_LEN, dataCost, decode, encode, isSendable, sanitizeReason, sendable } from "./frame.ts";

export interface Env {
  HUB_RELAY: DurableObjectNamespace<HubRelay>;
  /** The relay's public origin, which hubs sign (`https://pill.link`). */
  PILL_LINK_PUBLIC_URL?: string;
  /** Where `/pair/{hub_id}` sends browsers (`https://app.pill.link`). */
  PILL_LINK_APP_URL?: string;
  /** Optional per-address limits (Workers rate limiting bindings). */
  HUB_CONNECT_LIMITER?: RateLimit;
  TUNNEL_LIMITER?: RateLimit;
  STATUS_LIMITER?: RateLimit;
}

/** Close codes (crates/protocol/src/close.rs). */
export const CODE = {
  NORMAL: 1000,
  GOING_AWAY: 1001,
  UNSUPPORTED_DATA: 1003,
  TOO_BIG: 1009,
  PROTOCOL: 4000,
  AUTH_FAILED: 4001,
  HUB_OFFLINE: 4004,
  IDLE_TIMEOUT: 4008,
  HUB_GONE: 4012,
  REPLACED: 4013,
  LIMIT: 4029,
} as const;

/** The limits announced in `welcome` and enforced here (the Rust relay's defaults). */
export const LIMITS = {
  max_frame: 17 * 1024,
  window: 64 * 1024,
  max_streams: 256,
  ping_interval_ms: 20_000,
  idle_timeout_ms: 300_000,
} as const;

/** How long a hub has to answer its challenge. */
export const AUTH_TIMEOUT_MS = 10_000;
/** How early an auth-timeout alarm may act (see `alarm`). */
const ALARM_SLACK_MS = 1_000;
/** The largest text message before `welcome`. */
const MAX_AUTH_MESSAGE = 4096;
/** Hubs still authenticating at once, per hub id. */
const MAX_PENDING_HUBS = 16;
/** Device bytes (flow-control cost) held for one stream while the hub grants no credit. */
const MAX_QUEUED_PER_STREAM = 1024 * 1024;
/** And for all of this hub's streams together (the Rust relay's per-hub share). */
const MAX_QUEUED_PER_HUB = 4 * 1024 * 1024;
/** Hub-bound credit is handed back once this much has been written to a device. */
const GRANT_AT = Math.min(LIMITS.window / 2, LIMITS.window - dataCost(LIMITS.max_frame));

/** A token bucket: `burst` at once, then one every `everyMs`. */
export class Bucket {
  readonly burst: number;
  readonly everyMs: number;
  tokens: number;
  at: number;
  constructor(burst: number, everyMs: number, now: number, tokens = burst) {
    this.burst = burst;
    this.everyMs = everyMs;
    this.tokens = tokens;
    this.at = now;
  }
  take(now: number): boolean {
    const refill = Math.max(0, now - this.at) / this.everyMs;
    this.tokens = Math.min(this.burst, this.tokens + refill);
    this.at = now;
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
}

/** Takeovers (every successful auth) per hub: 12 a minute, bursts of 6. */
const TAKEOVER = { burst: 6, everyMs: 5_000 };
/** New streams per hub from every address: 6,000 a minute, bursts of 1,200. */
const OPEN_PER_HUB = { burst: 1200, everyMs: 10 };
/** New streams per hub per address: 600 a minute, bursts of 120. */
const OPEN_PER_ADDRESS = { burst: 120, everyMs: 100 };
/** Pings from a hub: 10 at once, then one a second. */
const PINGS = { burst: 10, everyMs: 1_000 };
/** Addresses remembered for the per-address open limit. */
const MAX_TRACKED_ADDRESSES = 4096;

type HubAttachment = {
  r: "hub";
  /** pending: challenged, not answered; authed: the hub; done: closed or closing. */
  s: "pending" | "authed" | "done";
  /** The hub id this object serves. */
  id: string;
  /** The relay origin the hub must have signed. */
  o: string;
  /** The challenge, base64url, and when it was issued. */
  ch: string;
  at: number;
  /** Whether the challenge was answered (spent by its first answer, right or wrong). */
  sp: boolean;
  /** The next stream id to try. */
  ns: number;
};

type DeviceAttachment = {
  r: "dev";
  s: "open" | "done";
  id: number;
  /** Credit this relay holds toward the hub on this stream. */
  cr: number;
  /** Bytes written to the device not yet granted back to the hub. */
  ow: number;
};

type Attachment = HubAttachment | DeviceAttachment;

type Queue = { frames: Uint8Array[]; bytes: number; timer: ReturnType<typeof setTimeout> | undefined };

const TAG_HUB = "hub";
const TAG_DEVICE = "dev";
const streamTag = (id: number) => `s:${id}`;

function attachment(ws: WebSocket): Attachment | null {
  return (ws.deserializeAttachment() as Attachment | null) ?? null;
}

function safeClose(ws: WebSocket, code: number, reason: string): void {
  try {
    ws.close(sendable(code), sanitizeReason(reason));
  } catch {
    // Already closed.
  }
}

function safeSend(ws: WebSocket, data: string | Uint8Array): boolean {
  try {
    ws.send(data);
    return true;
  } catch {
    return false;
  }
}

export class HubRelay extends DurableObject<Env> {
  /** Device frames waiting for the hub's credit, by stream. In memory only (see `stall`). */
  private readonly queues = new Map<number, Queue>();
  private queued = 0;
  /** Rate limits that need not outlive a hibernation (it takes ~10 s of quiet). */
  private openRate: Bucket | null = null;
  private readonly addressRates = new Map<string, Bucket>();
  private readonly hubPings = new WeakMap<WebSocket, Bucket>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Browsers' keepalive, answered at the edge without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  // ------------------------------------------------------------ requests

  override async fetch(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    const parts = path.split("/");
    // /v1/hub/connect/{id}, /v1/tunnel/{id}, /v1/hub/{id}/status (checked by the Worker).
    if (path.startsWith("/v1/hub/connect/")) return await this.hubConnect(request, parts[4] ?? "");
    if (path.startsWith("/v1/tunnel/")) return this.tunnel(request, parts[3] ?? "");
    if (path.endsWith("/status")) {
      return Response.json({ online: this.hub() !== null });
    }
    return new Response("not found\n", { status: 404 });
  }

  private async hubConnect(request: Request, hubId: string): Promise<Response> {
    const pending = this.ctx
      .getWebSockets(TAG_HUB)
      .filter((ws) => (attachment(ws) as HubAttachment | null)?.s === "pending").length;
    if (pending >= MAX_PENDING_HUBS) {
      return new Response("too many hubs authenticating; try again\n", { status: 503 });
    }
    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    const challenge = base64urlEncode(randomBytes(32));
    const now = Date.now();
    const att: HubAttachment = {
      r: "hub",
      s: "pending",
      id: hubId,
      o: relayOrigin(this.env, request),
      ch: challenge,
      at: now,
      sp: false,
      ns: 1,
    };
    // The auth timeout is armed before the hub can answer.
    await this.armAlarm(now + AUTH_TIMEOUT_MS);
    this.ctx.acceptWebSocket(server, [TAG_HUB]);
    server.serializeAttachment(att);
    server.send(JSON.stringify({ t: "challenge", v: 1, challenge, ts: now }));
    return new Response(null, { status: 101, webSocket: client });
  }

  private tunnel(request: Request, _hubId: string): Response {
    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    const refuse = (code: number, reason: string): Response => {
      // Accepted and closed at once, so browsers can read the reason. Not
      // hibernatable: such a socket lives for one close handshake, and the
      // runtime tears its TCP connection down at once (a hibernatable one
      // lingers ~10 s after the handshake in workerd).
      server.accept();
      safeClose(server, code, reason);
      return new Response(null, { status: 101, webSocket: client });
    };
    const hub = this.hub();
    if (!hub) return refuse(CODE.HUB_OFFLINE, "hub offline");
    const now = Date.now();
    // Per address first, so one address flooding a hub uses up its own
    // opens and not the hub's for everyone else; then a ceiling for all.
    if (!this.addressRate(addressKey(request), now)) {
      return refuse(CODE.LIMIT, "too many new streams to this hub from this address");
    }
    this.openRate ??= new Bucket(OPEN_PER_HUB.burst, OPEN_PER_HUB.everyMs, now);
    if (!this.openRate.take(now)) return refuse(CODE.LIMIT, "too many new streams to this hub");
    const open = this.ctx.getWebSockets(TAG_DEVICE).filter((ws) => (attachment(ws) as DeviceAttachment | null)?.s === "open");
    if (open.length >= LIMITS.max_streams) return refuse(CODE.LIMIT, "too many streams to this hub");

    const hubAtt = hub.att;
    let id = hubAtt.ns >>> 0;
    for (;;) {
      if (id !== 0 && !this.device(id)) break;
      id = (id + 1) >>> 0;
    }
    hubAtt.ns = (id + 1) >>> 0;
    hub.ws.serializeAttachment(hubAtt);

    this.ctx.acceptWebSocket(server, [TAG_DEVICE, streamTag(id)]);
    server.serializeAttachment({ r: "dev", s: "open", id, cr: LIMITS.window, ow: 0 } satisfies DeviceAttachment);
    safeSend(hub.ws, encode({ kind: "open", stream: id, window: LIMITS.window }));
    return new Response(null, { status: 101, webSocket: client });
  }

  private addressRate(key: string, now: number): boolean {
    let bucket = this.addressRates.get(key);
    if (!bucket) {
      if (this.addressRates.size >= MAX_TRACKED_ADDRESSES) {
        const oldest = this.addressRates.keys().next().value;
        if (oldest !== undefined) this.addressRates.delete(oldest);
      }
      bucket = new Bucket(OPEN_PER_ADDRESS.burst, OPEN_PER_ADDRESS.everyMs, now);
      this.addressRates.set(key, bucket);
    }
    return bucket.take(now);
  }

  // ------------------------------------------------------------ lookups

  /** The authenticated hub, if one is connected. */
  private hub(): { ws: WebSocket; att: HubAttachment } | null {
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = attachment(ws);
      if (att?.r === "hub" && att.s === "authed") return { ws, att };
    }
    return null;
  }

  /** The open device socket of stream `id`. */
  private device(id: number): { ws: WebSocket; att: DeviceAttachment } | null {
    for (const ws of this.ctx.getWebSockets(streamTag(id))) {
      const att = attachment(ws);
      if (att?.r === "dev" && att.s === "open" && att.id === id) return { ws, att };
    }
    return null;
  }

  // ------------------------------------------------------------ alarms

  private async armAlarm(at: number): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    if (current === null || current > at) await this.ctx.storage.setAlarm(at);
  }

  /** One-shot: times out hubs that have not answered their challenge. Never recurs on its own. */
  override async alarm(): Promise<void> {
    const now = Date.now();
    let next: number | null = null;
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = attachment(ws);
      if (att?.r !== "hub" || att.s !== "pending") continue;
      const due = att.at + AUTH_TIMEOUT_MS;
      // An alarm may fire a little before its time (and the clock only
      // moves between I/O): within a second of the deadline counts as due,
      // so a late hub is never left for a second full round.
      if (due - now <= ALARM_SLACK_MS) this.bye(ws, att, CODE.AUTH_FAILED, "no answer to the challenge");
      else next = next === null ? due : Math.min(next, due);
    }
    if (next !== null) await this.ctx.storage.setAlarm(next);
  }

  // ------------------------------------------------------------ messages

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const att = attachment(ws);
    if (!att) return;
    if (att.r === "hub") {
      if (att.s === "pending") await this.onAuth(ws, att, message);
      else if (att.s === "authed") this.onHubMessage(ws, att, message);
    } else if (att.r === "dev" && att.s === "open") {
      this.onDeviceMessage(ws, att, message);
    }
  }

  private async onAuth(ws: WebSocket, att: HubAttachment, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") return this.bye(ws, att, CODE.PROTOCOL, "expected auth");
    if (message.length > MAX_AUTH_MESSAGE) return this.bye(ws, att, CODE.PROTOCOL, "auth message too large");
    if (att.sp) return this.bye(ws, att, CODE.AUTH_FAILED, "challenge already used");
    // Spent by its first answer, right or wrong, before anything is awaited.
    att.sp = true;
    ws.serializeAttachment(att);
    const now = Date.now();
    if (now - att.at > AUTH_TIMEOUT_MS) return this.bye(ws, att, CODE.AUTH_FAILED, "no answer to the challenge");
    let parsed: unknown;
    try {
      parsed = JSON.parse(message);
    } catch {
      return this.bye(ws, att, CODE.PROTOCOL, "expected auth");
    }
    if (!isHubAuth(parsed)) return this.bye(ws, att, CODE.PROTOCOL, "expected auth");
    const challenge = base64urlDecode(att.ch);
    if (!challenge) return this.bye(ws, att, CODE.AUTH_FAILED, "challenge expired");
    const result = await verifyAuth(parsed, { challenge, origin: att.o, nowMs: now, expectedHubId: att.id });
    if (!result.ok) return this.bye(ws, att, CODE.AUTH_FAILED, result.error);
    // The socket may have closed while the signature was checked.
    if ((attachment(ws) as HubAttachment | null)?.s !== "pending") return;
    if (!(await this.takeTakeover(Date.now()))) {
      return this.bye(ws, att, CODE.LIMIT, "this hub reconnects too often; wait a minute");
    }
    const current = attachment(ws) as HubAttachment | null;
    if (current?.s !== "pending") return;

    const old = this.hub();
    const replaced = old !== null && old.ws !== ws;
    if (old && replaced) {
      this.dropHub(old.ws, old.att, CODE.REPLACED, "replaced by a newer connection of this hub");
    }
    current.s = "authed";
    ws.serializeAttachment(current);
    safeSend(ws, JSON.stringify({ t: "welcome", v: 1, hub_id: current.id, replaced, limits: LIMITS }));
    // Nothing left to time out: no alarm while the hub is idle.
    const stillPending = this.ctx
      .getWebSockets(TAG_HUB)
      .some((other) => (attachment(other) as HubAttachment | null)?.s === "pending");
    if (!stillPending) await this.ctx.storage.deleteAlarm();
  }

  /** Every successful auth spends one token; persisted, so it outlives hibernation. */
  private async takeTakeover(now: number): Promise<boolean> {
    const saved = await this.ctx.storage.get<{ tokens: number; at: number }>("takeover");
    const bucket = new Bucket(TAKEOVER.burst, TAKEOVER.everyMs, saved?.at ?? now, saved?.tokens ?? TAKEOVER.burst);
    const ok = bucket.take(now);
    await this.ctx.storage.put("takeover", { tokens: bucket.tokens, at: bucket.at });
    return ok;
  }

  private onHubMessage(ws: WebSocket, att: HubAttachment, message: string | ArrayBuffer): void {
    if (typeof message === "string") return this.dropHub(ws, att, CODE.PROTOCOL, "unexpected text frame");
    const bytes = new Uint8Array(message);
    if (bytes.length > LIMITS.max_frame + HEADER_LEN) {
      return this.dropHub(ws, att, CODE.PROTOCOL, "frame larger than max_frame");
    }
    let frame: Frame;
    try {
      frame = decode(bytes);
    } catch (err) {
      return this.dropHub(ws, att, CODE.PROTOCOL, err instanceof FrameError ? err.message : "bad frame");
    }
    switch (frame.kind) {
      case "data":
        return this.dataToDevice(ws, att, frame.stream, frame.payload);
      case "window":
        return this.grant(frame.stream, frame.credit);
      case "close": {
        const device = this.device(frame.stream);
        if (device) {
          this.endDevice(device.ws, device.att);
          safeClose(device.ws, sendable(frame.code), sanitizeReason(frame.reason));
        }
        return;
      }
      case "ping": {
        let pings = this.hubPings.get(ws);
        if (!pings) {
          pings = new Bucket(PINGS.burst, PINGS.everyMs, Date.now());
          this.hubPings.set(ws, pings);
        }
        if (!pings.take(Date.now())) return this.dropHub(ws, att, CODE.LIMIT, "too many pings");
        safeSend(ws, encode({ kind: "pong", nonce: frame.nonce }));
        return;
      }
      case "pong":
        return;
      case "open":
        return this.dropHub(ws, att, CODE.PROTOCOL, "a hub does not open streams");
    }
  }

  /** Hub → device. The hub sends within its credit; it is handed back as frames are written. */
  private dataToDevice(hubWs: WebSocket, hubAtt: HubAttachment, stream: number, payload: Uint8Array): void {
    if (payload.length > LIMITS.max_frame) return this.dropHub(hubWs, hubAtt, CODE.PROTOCOL, "frame larger than max_frame");
    const device = this.device(stream);
    if (!device) return;
    const cost = dataCost(payload.length);
    if (device.att.ow + cost > LIMITS.window) {
      return this.closeStream(stream, CODE.PROTOCOL, "data beyond the window");
    }
    if (!safeSend(device.ws, payload.slice())) return this.closeStream(stream, CODE.GOING_AWAY, "device gone");
    device.att.ow += cost;
    if (device.att.ow >= GRANT_AT) {
      safeSend(hubWs, encode({ kind: "window", stream, credit: device.att.ow }));
      device.att.ow = 0;
    }
    device.ws.serializeAttachment(device.att);
  }

  /** The hub granted `credit` more on `stream`: forward what waits. */
  private grant(stream: number, credit: number): void {
    const device = this.device(stream);
    if (!device) return;
    if (device.att.cr + credit > LIMITS.window) {
      return this.closeStream(stream, CODE.PROTOCOL, "credit beyond the window");
    }
    device.att.cr += credit;
    this.drain(stream, device.att);
    device.ws.serializeAttachment(device.att);
  }

  /** Sends queued device frames on `stream` while there is credit. */
  private drain(stream: number, att: DeviceAttachment): void {
    const queue = this.queues.get(stream);
    if (!queue) return;
    const hub = this.hub();
    if (!hub) return;
    let sent = false;
    while (queue.frames.length > 0) {
      const next = queue.frames[0]!;
      const cost = dataCost(next.length);
      if (att.cr < cost) break;
      queue.frames.shift();
      queue.bytes -= cost;
      this.queued -= cost;
      att.cr -= cost;
      safeSend(hub.ws, encode({ kind: "data", stream, payload: next }));
      sent = true;
    }
    if (queue.frames.length === 0) this.dropQueue(stream);
    else if (sent) this.stall(stream, queue);
  }

  private onDeviceMessage(ws: WebSocket, att: DeviceAttachment, message: string | ArrayBuffer): void {
    const stream = att.id;
    // "ping" never gets here: the edge answers it.
    if (typeof message === "string") return this.closeStream(stream, CODE.UNSUPPORTED_DATA, "binary frames only");
    const bytes = new Uint8Array(message);
    if (bytes.length === 0) return this.closeStream(stream, CODE.PROTOCOL, "empty frame");
    if (bytes.length > LIMITS.max_frame) return this.closeStream(stream, CODE.TOO_BIG, "frame larger than max_frame");
    const hub = this.hub();
    if (!hub) return this.closeStream(stream, CODE.HUB_GONE, "hub disconnected");
    const cost = dataCost(bytes.length);
    let queue = this.queues.get(stream);
    if (!queue && att.cr >= cost) {
      att.cr -= cost;
      ws.serializeAttachment(att);
      safeSend(hub.ws, encode({ kind: "data", stream, payload: bytes }));
      return;
    }
    // No credit: a browser cannot be pushed back on, so the frame waits
    // here, within bounds. The hub's grants drain it.
    if ((queue?.bytes ?? 0) + cost > MAX_QUEUED_PER_STREAM || this.queued + cost > MAX_QUEUED_PER_HUB) {
      return this.closeStream(stream, CODE.LIMIT, "relay buffer full");
    }
    if (!queue) {
      queue = { frames: [], bytes: 0, timer: undefined };
      this.queues.set(stream, queue);
      this.stall(stream, queue);
    }
    queue.frames.push(bytes);
    queue.bytes += cost;
    this.queued += cost;
  }

  /**
   * (Re)starts the stall timeout of a stream with data waiting: a hub that
   * grants nothing for an idle timeout loses the stream (4008). The pending
   * timer also keeps this object from hibernating while the queue (memory
   * only) holds data.
   */
  private stall(stream: number, queue: Queue): void {
    if (queue.timer !== undefined) clearTimeout(queue.timer);
    queue.timer = setTimeout(() => this.closeStream(stream, CODE.IDLE_TIMEOUT, "the hub is not reading"), LIMITS.idle_timeout_ms);
  }

  private dropQueue(stream: number): void {
    const queue = this.queues.get(stream);
    if (!queue) return;
    if (queue.timer !== undefined) clearTimeout(queue.timer);
    this.queued -= queue.bytes;
    this.queues.delete(stream);
  }

  // ------------------------------------------------------------ endings

  /** Marks a device stream ended (no more frames either way). */
  private endDevice(ws: WebSocket, att: DeviceAttachment): void {
    att.s = "done";
    ws.serializeAttachment(att);
    this.dropQueue(att.id);
  }

  /** Ends a stream on both sides: the hub gets Close, the device the close code. */
  private closeStream(stream: number, code: number, reason: string): void {
    const device = this.device(stream);
    if (!device) return;
    this.endDevice(device.ws, device.att);
    safeClose(device.ws, code, reason);
    const hub = this.hub();
    if (hub) safeSend(hub.ws, encode({ kind: "close", stream, code, reason }));
  }

  /** Closes every device stream, telling each why. */
  private closeAllDevices(code: number, reason: string): void {
    for (const ws of this.ctx.getWebSockets(TAG_DEVICE)) {
      const att = attachment(ws);
      if (att?.r !== "dev" || att.s !== "open") continue;
      this.endDevice(ws, att);
      safeClose(ws, code, reason);
    }
  }

  /** Tells a hub socket why it is being closed (`bye`), then closes it; an authenticated hub takes its streams along (4012). */
  private bye(ws: WebSocket, att: HubAttachment, code: number, reason: string): void {
    const wasAuthed = att.s === "authed";
    att.s = "done";
    ws.serializeAttachment(att);
    safeSend(ws, JSON.stringify({ t: "bye", code, reason }));
    safeClose(ws, code, reason);
    if (wasAuthed) this.closeAllDevices(CODE.HUB_GONE, "hub disconnected");
  }

  /** Drops the authenticated hub, taking its streams with it (4012). */
  private dropHub(ws: WebSocket, att: HubAttachment, code: number, reason: string): void {
    this.bye(ws, att, code, reason);
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string, _wasClean: boolean): Promise<void> {
    // The close must be answered explicitly (it is a no-op once the
    // runtime has answered it itself).
    safeClose(ws, isSendable(code) ? code : CODE.NORMAL, reason);
    this.gone(ws, code === 1006 ? null : code);
  }

  override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    safeClose(ws, CODE.GOING_AWAY, "");
    this.gone(ws, null);
  }

  /** A socket ended from the far side: `code` null when it just broke. */
  private gone(ws: WebSocket, code: number | null): void {
    const att = attachment(ws);
    if (!att) return;
    if (att.r === "hub") {
      const wasAuthed = att.s === "authed";
      if (att.s === "done") return;
      att.s = "done";
      ws.serializeAttachment(att);
      if (wasAuthed) this.closeAllDevices(CODE.HUB_GONE, "hub disconnected");
    } else if (att.r === "dev" && att.s === "open") {
      this.endDevice(ws, att);
      // As the Rust relay: a device's own close code when it may be sent,
      // else 1000; 1001 when the socket just broke.
      const forHub = code === null ? CODE.GOING_AWAY : isSendable(code) ? code : CODE.NORMAL;
      const hub = this.hub();
      if (hub) safeSend(hub.ws, encode({ kind: "close", stream: att.id, code: forHub, reason: "device closed" }));
    }
  }
}
