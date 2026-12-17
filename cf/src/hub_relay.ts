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
// text "ping" is answered by setWebSocketAutoResponse. Alarms are one-shot:
// a hub's auth timeout, a liveness probe of a hub that has been quiet when a
// tunnel opens or its status is asked, and the expiry of its takeover
// bucket. The pump's timer runs only while bytes are in flight: written to a
// socket and not yet drained (`bufferedAmount`), or waiting for the hub's
// credit. The other, which writes what traffic changed to the attachments,
// runs only from inside a burst until it pauses for QUIET_MS. A pending timer
// keeps an object from hibernating, and so billed: neither outlives the
// traffic by more than a beat. An authenticated hub with idle tunnels costs
// nothing.
//
// Backpressure, as the Rust relay. Hub → device: the hub's credit comes back
// only as its bytes leave the device socket's buffer, so the hub never has
// more than one window unacknowledged to a device that stops reading, and
// the stream is closed (4008, "the device is not reading") after the write
// timeout. Cloudflare's edge buffers more on top (about 5 MB on staging)
// before the object's `bufferedAmount` stops draining. Device → hub: a frame
// goes to the hub only within the hub's credit and while the hub socket's own
// buffer has room; a hub that drains nothing for the write timeout is dropped
// (4014).
// What is held for one hub is capped per direction (4029): device → hub
// and hub → device each have a budget of their own, so devices flooding a
// hub that grants nothing can never starve (or end) the hub's own traffic
// to other devices. A full device → hub budget gives up its largest queue.
//
// Open tunnels are capped per hub (`maxStreams`) and per address: an IPv4
// address or IPv6 /64 holds at most MAX_STREAMS_PER_ADDRESS, its /56 twice
// that and its /48 four times. A hub at its cap gives up the oldest tunnel
// of the most crowded group to a caller from a less crowded one.

import { DurableObject } from "cloudflare:workers";

import { fullTier, pendingToEvict, streamToEvict } from "./address.ts";
import { base64urlDecode, base64urlEncode, isHubAuth, randomBytes, verifyAuth } from "./auth.ts";
import { relayOrigin, requestAddressTiers } from "./http.ts";
import { type Frame, FrameError, HEADER_LEN, dataCost, decode, encode, isSendable, sanitizeReason, sendable } from "./frame.ts";
import {
  COUNTRY_HEADER,
  HEARTBEAT_INTERVAL_MS,
  HubMetrics,
  type RelayEvent,
  type RelayPoint,
  cleanCountry,
  intensityBucket,
  metricsEnabled,
} from "./metrics.ts";

export interface Env {
  HUB_RELAY: DurableObjectNamespace<HubRelay>;
  /** The relay's public origin, which hubs sign (`https://pill.link`). */
  PILL_LINK_PUBLIC_URL?: string;
  /** Where `/pair/{hub_id}` sends browsers (`https://app.pill.link`). */
  PILL_LINK_APP_URL?: string;
  /** Optional tuning (tests use short values); defaults are the Rust relay's. */
  PILL_LINK_PING_INTERVAL_MS?: string;
  PILL_LINK_IDLE_TIMEOUT_MS?: string;
  PILL_LINK_WRITE_TIMEOUT_MS?: string;
  PILL_LINK_MAX_STREAMS?: string;
  /** Optional per-address limits (Workers rate limiting bindings). */
  HUB_CONNECT_LIMITER?: RateLimit;
  TUNNEL_LIMITER?: RateLimit;
  STATUS_LIMITER?: RateLimit;
  PAIR_LIMITER?: RateLimit;
  /**
   * Optional zero-knowledge metrics (src/metrics.ts): a Workers Analytics
   * Engine dataset and the secret pepper of hub cohort hashes. Both or
   * nothing: with either unset, no metrics are written.
   */
  RELAY_ANALYTICS?: AnalyticsEngineDataset;
  RELAY_METRICS_PEPPER?: string;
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
  HEARTBEAT_TIMEOUT: 4014,
  LIMIT: 4029,
} as const;

/**
 * The largest Data payload: a 256 KiB fragment sealed end to end (`PLK2`, docs/protocol.md), with room to spare, far
 * under Cloudflare's 1 MiB WebSocket message. Peers on `PLK1` still send 16 KiB fragments: a larger limit only lets
 * hubs that read it from `welcome` agree larger ones with their devices.
 */
export const MAX_FRAME = 256 * 1024 + 64;
/**
 * Credit per stream toward the hub (device → hub): what the relay may forward unacknowledged, as `welcome` announces.
 * Enough to keep a 160 ms leg full at ~25 MB/s. It costs this object nothing held: what it forwards waits in the hub
 * socket (bounded by MAX_HUB_BUFFERED), not here.
 */
export const WINDOW = 4 * 1024 * 1024;
/**
 * The hub's credit toward a device when a stream opens (the Open frame's window). Room for two of the largest frames
 * (`MAX_FRAME`), so a hub on 256 KiB fragments never waits on a single frame's credit.
 */
export const OPEN_WINDOW = 1024 * 1024;
/**
 * The most a stream's hub → device window grows to while bytes drain to its device: each grant handed back quadruples
 * it (1 → 4 MiB), within WINDOW_GROWTH per hub. A hub takes Window credit past its Open window (it only caps its sum).
 */
export const MAX_STREAM_WINDOW = 4 * 1024 * 1024;
/**
 * What the streams that move bytes may have grown past OPEN_WINDOW, together, per hub. A stream that has sent its device
 * nothing for STREAM_IDLE_MS gives its growth back to it, and its window shrinks back to OPEN_WINDOW as its next grants
 * withhold the excess (the hub may still hold that credit: what it sends with it is still taken).
 */
export const WINDOW_GROWTH = 8 * 1024 * 1024;
/** How long a stream may send its device nothing before its window's growth goes back to the hub's budget. */
export const STREAM_IDLE_MS = 10_000;

/** What can be tuned per deployment; defaults are the Rust relay's. */
export interface Config {
  pingIntervalMs: number;
  idleTimeoutMs: number;
  writeTimeoutMs: number;
  maxStreams: number;
}

function setting(value: string | undefined, fallback: number, min: number, max: number): number {
  const n = Number(value);
  return value !== undefined && value !== "" && Number.isInteger(n) && n >= min && n <= max ? n : fallback;
}

export function config(env: Env): Config {
  return {
    pingIntervalMs: setting(env.PILL_LINK_PING_INTERVAL_MS, 20_000, 1_000, 600_000),
    idleTimeoutMs: setting(env.PILL_LINK_IDLE_TIMEOUT_MS, 300_000, 1_000, 3_600_000),
    writeTimeoutMs: setting(env.PILL_LINK_WRITE_TIMEOUT_MS, 20_000, 1_000, 600_000),
    maxStreams: setting(env.PILL_LINK_MAX_STREAMS, 256, 1, 4096),
  };
}

/** The limits announced in `welcome`. */
export function limits(cfg: Config) {
  return {
    max_frame: MAX_FRAME,
    window: WINDOW,
    max_streams: cfg.maxStreams,
    ping_interval_ms: cfg.pingIntervalMs,
    idle_timeout_ms: cfg.idleTimeoutMs,
  };
}

/** How long a hub has to answer its challenge. */
export const AUTH_TIMEOUT_MS = 10_000;
/** How long a quiet hub has to answer a liveness probe. */
export const PROBE_TIMEOUT_MS = 10_000;
/** How early an alarm may act: alarms can fire a little before their time. */
const ALARM_SLACK_MS = 1_000;
/** The largest text message before `welcome`, in UTF-8 bytes. */
const MAX_AUTH_MESSAGE = 4096;
/**
 * Hubs still authenticating at once, per hub id; past it the oldest of the
 * most crowded group (an IPv4 address or IPv6 /48) goes.
 */
const MAX_PENDING_HUBS = 16;
/** And per address (IPv4, or IPv6 /64; twice that per /56 and four times per /48). */
const MAX_PENDING_PER_ADDRESS = 4;
/** Device bytes (flow-control cost) held for one stream while the hub grants no credit. */
export const MAX_QUEUED_PER_STREAM = 4 * 1024 * 1024;
/**
 * Everything held for one hub, per direction (the Rust relay's 4 MiB
 * per-hub share, split): device bytes waiting for the hub's credit or room,
 * and hub bytes written to devices and not yet drained. Separate, so one
 * direction filling up never refuses the other.
 */
export const MAX_HELD_FROM_DEVICES = 12 * 1024 * 1024;
/**
 * Hub → device: every stream's Open window and all the growth any may have had (WINDOW_GROWTH) fit 16 streams
 * sending at once, all in full; past that, only a hub with more than 16 streams in full flight is refused.
 */
export const MAX_HELD_TO_DEVICES = 16 * OPEN_WINDOW + WINDOW_GROWTH;
/**
 * Open tunnels per hub from one address (IPv4, or IPv6 /64; twice that per
 * /56 and four times per /48), never more than the hub's `maxStreams`.
 */
export const MAX_STREAMS_PER_ADDRESS = 32;
/** Device data waits while the hub socket has this much unsent. */
const MAX_HUB_BUFFERED = 4 * 1024 * 1024;
/** Hub-bound credit is handed back once a quarter of the stream's window has drained to its device (coalesced). */
function grantAt(window: number): number {
  return window / 4;
}
/**
 * The longest credit counters and liveness changed on the hot path may stay in memory only, while traffic never
 * pauses, before they are written to their sockets' attachments. Well under the ~10 s of quiet before an object
 * hibernates.
 */
export const FLUSH_MS = 2_000;
/**
 * How long the hot path must pause before what it changed is written (`flush`). A pending timer keeps the object from
 * hibernating, and an object that cannot hibernate is billed for its wall time (Durable Objects pricing): written as
 * soon as traffic pauses, the object is billed for at most this much past its last frame, and for no more than this
 * of each pause inside a transfer (a round trip waiting on the far side), not for FLUSH_MS of it.
 */
export const QUIET_MS = 50;
/** The pump's fastest and slowest beat while bytes are in flight: also how late it may see the last of them drain. */
const PUMP_MIN_MS = 5;
const PUMP_MAX_MS = 64;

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
  /** When the bucket is full again. */
  fullAt(): number {
    return this.at + (this.burst - this.tokens) * this.everyMs;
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
const TAKEOVER_KEY = "takeover";
/**
 * Tunnel points (`tunnel_open`, `tunnel_close`) per hub: 200 at once, then
 * one every 100 ms; past it they are dropped, however a hub's tunnels churn.
 * Hub points (`hub_online`, `hub_heartbeat`, `hub_offline`) never wait on
 * it: tunnels anyone can open must not starve them, and they are bounded on
 * their own (the persisted takeover bucket, the 15-minute throttle). The
 * most one invocation writes is a hub's offline point, 200 tunnel closes
 * and a new hub's online point: 202, under WAE's 250.
 */
const TUNNEL_POINTS = { burst: 200, everyMs: 100 };
/** After a heartbeat point that could not be written, how long until the next try. */
const HEARTBEAT_RETRY_MS = 60_000;

type HubAttachment = {
  r: "hub";
  /** pending: challenged, not answered; authed: the hub; done: closed or closing. */
  s: "pending" | "authed" | "done";
  /** The hub id this object serves. */
  id: string;
  /** The relay origin the hub must have signed. */
  o: string;
  /** The address key it connected from, IPv4 or IPv6 /64 (for the pending caps only). */
  ip: string;
  /** The challenge, base64url, and when it was issued. */
  ch: string;
  at: number;
  /** Whether the challenge was answered (spent by its first answer, right or wrong). */
  sp: boolean;
  /** The next stream id to try. */
  ns: number;
  /** When the hub was last heard (any message), and when a probe Ping was sent (0: none). */
  hd: number;
  pr: number;
  // Metrics only (src/metrics.ts), set only while metrics are on; counts and
  // times, never contents.
  /** The country Cloudflare gave the connect request (ISO 3166-1 alpha-2). */
  cc?: string;
  /** When it authenticated, and when its last heartbeat point was written. */
  ma?: number;
  mh?: number;
  /** Data frames and bytes of tunnels closed since that heartbeat, not yet reported by one. */
  mf?: number;
  mb?: number;
};

type DeviceAttachment = {
  r: "dev";
  s: "open" | "done";
  id: number;
  /** Credit this relay holds toward the hub on this stream. */
  cr: number;
  /** Credit the hub has spent on this stream and not had back. */
  ow: number;
  /** Of that, what has drained to the device and waits to be granted back (coalesced). */
  dr: number;
  /** The hub's window on this stream: OPEN_WINDOW at first, grown while it moves (absent: OPEN_WINDOW). */
  w?: number;
  /** When the hub last sent this stream's device anything (ms); absent: not since it opened. */
  la?: number;
  /**
   * Window given back while the hub may still hold its credit (the stream went idle grown): data within it is still
   * taken, and grants withhold it until it is paid off.
   */
  sh?: number;
  // Metrics only, set only while metrics are on.
  /** When the tunnel opened. */
  mo?: number;
  /** Data frames and payload bytes forwarded either way (counted, never read). */
  mf?: number;
  mb?: number;
  /** Of those, what the hub's heartbeat points have already reported. */
  hf?: number;
  hb?: number;
  /**
   * The address key it was opened from (IPv4, or IPv6 /64) and when, for
   * the per-address cap and fair eviction. Absent on tunnels opened before
   * they were kept: those count as one address ("unknown"), oldest first.
   */
  ip?: string;
  at?: number;
};

type Attachment = HubAttachment | DeviceAttachment;

/** The hub's window toward the device of `att`. */
function windowOf(att: DeviceAttachment): number {
  return att.w ?? OPEN_WINDOW;
}

/** What one stream has in flight, in memory: only while the pump runs, so never across hibernation. */
type Flow = {
  /** Device frames waiting for the hub's credit or room. */
  queue: Uint8Array[];
  queued: number;
  queuedSince: number;
  /** Payload sizes written to the device, not yet drained from its socket. */
  inflight: number[];
  inflightBytes: number;
  inflightCost: number;
  progressAt: number;
};

const TAG_HUB = "hub";
const TAG_DEVICE = "dev";
const streamTag = (id: number) => `s:${id}`;
const utf8 = new TextEncoder();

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

/** What `buffered` answers for a socket whose unsent bytes cannot be known: full. */
export const UNKNOWN_BUFFERED = Number.POSITIVE_INFINITY;

/**
 * The bytes written to `ws` and not yet sent. Fails closed: a count that is
 * not a finite number of zero or more, or a getter that throws, reads as
 * full (UNKNOWN_BUFFERED). Toward a device nothing then counts as drained,
 * so no credit goes back to the hub and the stream ends 4008; toward the hub
 * there is no room, so device data waits and a hub that stays full ends 4014.
 * Backpressure is never silently lost.
 */
export function buffered(ws: Pick<WebSocket, "bufferedAmount">): number {
  let n: unknown;
  try {
    n = ws.bufferedAmount;
  } catch {
    return UNKNOWN_BUFFERED;
  }
  return typeof n === "number" && Number.isFinite(n) && n >= 0 ? n : UNKNOWN_BUFFERED;
}

export class HubRelay extends DurableObject<Env> {
  private readonly cfg: Config;
  private readonly flows = new Map<number, Flow>();
  /** Bytes (flow-control cost) queued for this hub from its devices (every flow's `queued`). */
  private heldFromDevices = 0;
  /** Bytes (flow-control cost) written to this hub's devices, not yet drained (every flow's `inflightCost`). */
  private heldToDevices = 0;
  private pumpTimer: ReturnType<typeof setTimeout> | undefined;
  private pumpDelay = PUMP_MIN_MS;
  /** The hub socket's unsent bytes at the last beat, and when they last went down. */
  private hubBuffered = 0;
  private hubProgressAt = 0;
  /** Rate limits that need not outlive a hibernation (it takes ~10 s of quiet). */
  private openRate: Bucket | null = null;
  private readonly addressRates = new Map<string, Bucket>();
  private readonly hubPings = new WeakMap<WebSocket, Bucket>();
  /** Metrics, when on (src/metrics.ts); null leaves every path as it was. */
  private readonly metrics: HubMetrics | null;
  private tunnelPoints: Bucket | null = null;
  /** When the hub's next heartbeat point is due, once known (lost to hibernation, read back from the hub). */
  private heartbeatDue: number | undefined;
  /** The hub id this object serves, once seen. */
  private hubId: string | undefined;
  /**
   * Each socket's attachment as this object knows it, the copy every lookup reads and every change is made on.
   * Changes on the hot path (credit, counts, when the hub was heard) are written at once when they come after a pause
   * (the first frame of a burst, a lone ping), else only marked (`dirty`) and written by `flush` once the burst
   * pauses for QUIET_MS (within FLUSH_MS however long it lasts); every other change is written at once (`save`).
   * Lost to hibernation, read back from the sockets.
   */
  private readonly atts = new WeakMap<WebSocket, Attachment>();
  private readonly dirty = new Set<WebSocket>();
  private flushTimer: ReturnType<typeof setTimeout> | undefined;
  /** When the hot path last changed an attachment, and when the oldest change not yet written was made. */
  private hotAt = Number.NEGATIVE_INFINITY;
  private dirtySince = 0;
  /** In the first event after a pause: its changes are written at once. */
  private leading = false;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.cfg = config(env);
    this.metrics = metricsEnabled(env)
      ? new HubMetrics(env, (promise) => {
          // Not every runtime (or test double) offers it: the write completes either way.
          const state = ctx as { waitUntil?: (promise: Promise<unknown>) => void };
          if (typeof state.waitUntil === "function") state.waitUntil(promise);
        })
      : null;
    // Browsers' keepalive, answered at the edge without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  // ------------------------------------------------------------ attachments

  /** `ws`'s attachment: this object's copy, read from the socket the first time. */
  private att(ws: WebSocket): Attachment | null {
    const known = this.atts.get(ws);
    if (known) return known;
    const read = attachment(ws);
    if (read) this.atts.set(ws, read);
    return read;
  }

  /** Writes `att` to `ws` now: a change that must outlive a hibernation or a crash at once (open, close, auth). */
  private save(ws: WebSocket, att: Attachment): void {
    this.atts.set(ws, att);
    this.dirty.delete(ws);
    ws.serializeAttachment(att);
  }

  /**
   * Marks `att` changed on the hot path. After a pause of QUIET_MS (nothing marked, nothing waiting to be written) it is
   * written at once, so a lone frame leaves no timer keeping the object up; inside a burst it waits for the burst to
   * pause (`flush`), never written once per frame.
   */
  private mark(ws: WebSocket, att: Attachment): void {
    this.atts.set(ws, att);
    const now = Date.now();
    if (!this.leading && now - this.hotAt >= QUIET_MS && this.flushTimer === undefined) {
      // The first event after a pause: everything it changes (a frame touches the hub's attachment and a device's,
      // some more than once) is written once, as the event ends, with no timer.
      this.leading = true;
      queueMicrotask(() => {
        this.leading = false;
        if (this.flushTimer === undefined) this.flush();
      });
    }
    this.hotAt = now;
    if (this.leading) {
      this.dirty.add(ws);
      return;
    }
    if (this.dirty.size === 0) this.dirtySince = now;
    this.dirty.add(ws);
    this.flushTimer ??= setTimeout(() => this.flushWhenQuiet(), QUIET_MS);
  }

  /** The flush timer's beat: writes once the hot path has paused QUIET_MS, or FLUSH_MS after the oldest change. */
  private flushWhenQuiet(): void {
    this.flushTimer = undefined;
    const now = Date.now();
    const due = Math.min(this.hotAt + QUIET_MS, this.dirtySince + FLUSH_MS);
    if (now < due && this.dirty.size > 0) {
      this.flushTimer = setTimeout(() => this.flushWhenQuiet(), due - now);
      return;
    }
    this.flush();
  }

  /**
   * Writes what is marked at once, the quiet timer cancelled, when the pump finds nothing left in flight: no flow holds
   * bytes and no beat is due. A burst the pump watched to its end is written as it ends, not QUIET_MS later. (Not after
   * every message: an upload's frames, forwarded at once, would each be written; `mark` covers those.)
   */
  private flushIfIdle(): void {
    if (this.dirty.size > 0 && this.flows.size === 0 && this.pumpTimer === undefined) this.flush();
  }

  /** Writes every marked attachment. A socket already gone just drops its copy. */
  private flush(): void {
    if (this.flushTimer !== undefined) clearTimeout(this.flushTimer);
    this.flushTimer = undefined;
    for (const ws of this.dirty) {
      const att = this.atts.get(ws);
      try {
        if (att) ws.serializeAttachment(att);
      } catch {
        // Closed: nothing to keep.
      }
    }
    this.dirty.clear();
  }

  // ------------------------------------------------------------ requests

  override async fetch(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    const parts = path.split("/");
    // /v1/hub/connect/{id}, /v1/tunnel/{id}, /v1/hub/{id}/status (checked by the Worker).
    if (path.startsWith("/v1/hub/connect/")) return await this.hubConnect(request, parts[4] ?? "");
    if (path.startsWith("/v1/tunnel/")) {
      const answer = await this.tunnel(request);
      this.maybeHeartbeat();
      return answer;
    }
    if (path.endsWith("/status")) {
      const hub = this.hub();
      if (hub) await this.probeIfQuiet(hub.ws, hub.att);
      this.maybeHeartbeat();
      return Response.json({ online: hub !== null });
    }
    return new Response("not found\n", { status: 404 });
  }

  private async hubConnect(request: Request, hubId: string): Promise<Response> {
    const tiers = requestAddressTiers(request);
    const ip = tiers[0]?.key ?? "unknown";
    // A full share or a full room evicts an occupant: the oldest from this
    // address's /64, /56 or /48 first, else the oldest from the most crowded
    // address or /48. A flood of unanswered connects cannot keep the real hub
    // out, however many /64s it rotates through: it only ever evicts itself.
    const pending = this.ctx
      .getWebSockets(TAG_HUB)
      .map((ws) => ({ ws, att: this.att(ws) }))
      .filter((p): p is { ws: WebSocket; att: HubAttachment } => p.att?.r === "hub" && p.att.s === "pending")
      .map((p) => ({ ...p, key: p.att.ip, at: p.att.at }));
    const evict = pendingToEvict(pending, tiers, MAX_PENDING_PER_ADDRESS, MAX_PENDING_HUBS);
    if (evict) this.bye(evict.ws, evict.att, CODE.LIMIT, "too many hubs authenticating");

    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    const challenge = base64urlEncode(randomBytes(32));
    const now = Date.now();
    const att: HubAttachment = {
      r: "hub",
      s: "pending",
      id: hubId,
      o: relayOrigin(this.env, request),
      ip,
      ch: challenge,
      at: now,
      sp: false,
      ns: 1,
      hd: now,
      pr: 0,
    };
    if (this.metrics) {
      this.hubId = hubId;
      att.cc = cleanCountry(request.headers.get(COUNTRY_HEADER));
    }
    // The auth timeout is armed before the hub can answer.
    await this.armAlarm(now + AUTH_TIMEOUT_MS);
    this.ctx.acceptWebSocket(server, [TAG_HUB]);
    this.save(server, att);
    server.send(JSON.stringify({ t: "challenge", v: 1, challenge, ts: now }));
    return new Response(null, { status: 101, webSocket: client });
  }

  private async tunnel(request: Request): Promise<Response> {
    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    const refuse = (code: number, reason: string): Response => {
      // Accepted and closed at once, so browsers can read the reason. Not
      // hibernatable: such a socket lives for one close handshake, and the
      // runtime tears its TCP connection down at once (a hibernatable one
      // lingers after the handshake: ~10 s in workerd, 5-15 s at
      // Cloudflare's edge).
      server.accept();
      safeClose(server, code, reason);
      return new Response(null, { status: 101, webSocket: client });
    };
    const hub = this.hub();
    if (!hub) return refuse(CODE.HUB_OFFLINE, "hub offline");
    const now = Date.now();
    const tiers = requestAddressTiers(request);
    const ip = tiers[0]?.key ?? "unknown";
    // The caps first: a refused open spends no rate. A caller already
    // holding its address's share is refused, never let evict. A hub at its
    // cap admits a caller only by giving up the oldest tunnel of a group
    // more crowded than the caller's own (decided here, done once the rates
    // below let the caller in).
    const open = this.openDevices().map((d) => ({ ...d, key: d.att.ip ?? "unknown", at: d.att.at ?? 0 }));
    const ownFull = fullTier(open, tiers, MAX_STREAMS_PER_ADDRESS, this.cfg.maxStreams) !== undefined;
    let evict: (typeof open)[number] | undefined;
    if (open.length >= this.cfg.maxStreams) {
      evict = ownFull ? undefined : streamToEvict(open, tiers);
      if (!evict) return refuse(CODE.LIMIT, "too many streams to this hub");
    } else if (ownFull) {
      return refuse(CODE.LIMIT, "too many streams to this hub from this address");
    }
    // Per address first, so one address flooding a hub uses up its own
    // opens and not the hub's for everyone else; then a ceiling for all.
    if (!this.addressRate(ip, now)) {
      return refuse(CODE.LIMIT, "too many new streams to this hub from this address");
    }
    this.openRate ??= new Bucket(OPEN_PER_HUB.burst, OPEN_PER_HUB.everyMs, now);
    if (!this.openRate.take(now)) return refuse(CODE.LIMIT, "too many new streams to this hub");
    if (evict) this.closeStream(evict.att.id, CODE.LIMIT, "evicted: hub at stream limit");

    // Closing the evicted tunnel saved its unreported traffic (metrics) on
    // the hub's attachment: read it again, or the copy read above, saved
    // below, would wipe that.
    const hubAtt = evict ? ((this.att(hub.ws) as HubAttachment | null) ?? hub.att) : hub.att;
    let id = hubAtt.ns >>> 0;
    for (;;) {
      if (id !== 0 && !this.device(id)) break;
      id = (id + 1) >>> 0;
    }
    hubAtt.ns = (id + 1) >>> 0;
    this.save(hub.ws, hubAtt);

    this.ctx.acceptWebSocket(server, [TAG_DEVICE, streamTag(id)]);
    const devAtt: DeviceAttachment = { r: "dev", s: "open", id, cr: WINDOW, ow: 0, dr: 0, w: OPEN_WINDOW, ip, at: now };
    if (this.metrics) Object.assign(devAtt, { mo: now, mf: 0, mb: 0, hf: 0, hb: 0 });
    this.save(server, devAtt);
    safeSend(hub.ws, encode({ kind: "open", stream: id, window: OPEN_WINDOW }));
    if (this.metrics) {
      this.hubId = hubAtt.id;
      const country = cleanCountry(request.headers.get(COUNTRY_HEADER));
      this.quietly(() => this.emit("tunnel_open", { activeClients: open.length + (evict ? 0 : 1), country }));
    }
    // A hub that went quiet may be gone without a close: ask it.
    await this.probeIfQuiet(hub.ws, hubAtt);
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
      const att = this.att(ws);
      if (att?.r === "hub" && att.s === "authed") return { ws, att };
    }
    return null;
  }

  /** The open device socket of stream `id`. */
  private device(id: number): { ws: WebSocket; att: DeviceAttachment } | null {
    for (const ws of this.ctx.getWebSockets(streamTag(id))) {
      const att = this.att(ws);
      if (att?.r === "dev" && att.s === "open" && att.id === id) return { ws, att };
    }
    return null;
  }

  private flow(stream: number, now: number): Flow {
    let flow = this.flows.get(stream);
    if (!flow) {
      flow = { queue: [], queued: 0, queuedSince: now, inflight: [], inflightBytes: 0, inflightCost: 0, progressAt: now };
      this.flows.set(stream, flow);
    }
    return flow;
  }

  // ------------------------------------------------------------ liveness

  /**
   * The edge answers a hub's heartbeat, so this object never hears it: a hub
   * that vanished without closing would look online until the edge gives up
   * its TCP connection. When a tunnel opens or the hub's status is asked and
   * the hub has said nothing for a ping interval, it is sent a Ping frame
   * (every hub answers Pong) and has PROBE_TIMEOUT_MS to say anything.
   */
  private async probeIfQuiet(ws: WebSocket, att: HubAttachment): Promise<void> {
    const now = Date.now();
    if (att.pr !== 0 || now - att.hd <= this.cfg.pingIntervalMs) return;
    att.pr = now;
    this.save(ws, att);
    safeSend(ws, encode({ kind: "ping", nonce: randomBytes(8) }));
    try {
      await this.armAlarm(now + PROBE_TIMEOUT_MS);
    } catch {
      // Storage failed, so no alarm times this probe out. Unmark it, so the
      // next tunnel or status check probes again, and let the caller answer
      // as usual: a tunnel already accepted and announced to the hub must not
      // end in a 500 that orphans its socket. A hub that answers the Ping
      // already sent is heard as usual.
      const current = this.att(ws);
      if (current?.r === "hub" && current.pr === now) {
        current.pr = 0;
        this.save(ws, current);
        att.pr = 0;
      }
    }
  }

  // ------------------------------------------------------------ alarms

  private async armAlarm(at: number): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    if (current === null || current > at) await this.ctx.storage.setAlarm(at);
  }

  /**
   * One-shot deadlines: hubs that have not answered their challenge, a hub
   * that has not answered its liveness probe, and the takeover bucket's
   * expiry. Re-armed only for what is still due; never recurs on its own.
   */
  override async alarm(): Promise<void> {
    const now = Date.now();
    const due = (at: number) => at - now <= ALARM_SLACK_MS;
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = this.att(ws);
      if (att?.r !== "hub") continue;
      if (att.s === "pending" && due(att.at + AUTH_TIMEOUT_MS)) {
        this.bye(ws, att, CODE.AUTH_FAILED, "no answer to the challenge");
      } else if (att.s === "authed" && att.pr !== 0 && due(att.pr + PROBE_TIMEOUT_MS)) {
        this.bye(ws, att, CODE.HEARTBEAT_TIMEOUT, "no heartbeat");
      }
    }
    const takeover = await this.ctx.storage.get<{ tokens: number; at: number }>(TAKEOVER_KEY);
    if (takeover && due(new Bucket(TAKEOVER.burst, TAKEOVER.everyMs, takeover.at, takeover.tokens).fullAt())) {
      // Full again: nothing left worth keeping about this hub.
      await this.ctx.storage.delete(TAKEOVER_KEY);
    }
    await this.rearm();
    this.maybeHeartbeat();
  }

  /** Sets the alarm to the next deadline still ahead, or clears it. */
  private async rearm(): Promise<void> {
    let next: number | null = null;
    const consider = (at: number) => {
      next = next === null ? at : Math.min(next, at);
    };
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = this.att(ws);
      if (att?.r !== "hub") continue;
      if (att.s === "pending") consider(att.at + AUTH_TIMEOUT_MS);
      else if (att.s === "authed" && att.pr !== 0) consider(att.pr + PROBE_TIMEOUT_MS);
    }
    const takeover = await this.ctx.storage.get<{ tokens: number; at: number }>(TAKEOVER_KEY);
    if (takeover) consider(new Bucket(TAKEOVER.burst, TAKEOVER.everyMs, takeover.at, takeover.tokens).fullAt());
    if (next === null) await this.ctx.storage.deleteAlarm();
    else await this.ctx.storage.setAlarm(Math.max(next, Date.now() + 1));
  }

  // ------------------------------------------------------------ messages

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const att = this.att(ws);
    if (!att) return;
    if (att.r === "hub") {
      if (att.s === "pending") await this.onAuth(ws, att, message);
      else if (att.s === "authed") this.onHubMessage(ws, att, message);
    } else if (att.r === "dev" && att.s === "open") {
      this.onDeviceMessage(ws, att, message);
    }
    if (this.metrics) this.maybeHeartbeat();
  }

  private async onAuth(ws: WebSocket, att: HubAttachment, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") return this.bye(ws, att, CODE.PROTOCOL, "expected auth");
    if (utf8.encode(message).length > MAX_AUTH_MESSAGE) return this.bye(ws, att, CODE.PROTOCOL, "auth message too large");
    if (att.sp) return this.bye(ws, att, CODE.AUTH_FAILED, "challenge already used");
    // Spent by its first answer, right or wrong, before anything is awaited.
    att.sp = true;
    this.save(ws, att);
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
    if ((this.att(ws) as HubAttachment | null)?.s !== "pending") return;
    if (!(await this.takeTakeover(Date.now()))) {
      return this.bye(ws, att, CODE.LIMIT, "this hub reconnects too often; wait a minute");
    }
    const current = this.att(ws) as HubAttachment | null;
    if (current?.s !== "pending") return;

    const old = this.hub();
    const replaced = old !== null && old.ws !== ws;
    if (old && replaced) {
      this.bye(old.ws, old.att, CODE.REPLACED, "replaced by a newer connection of this hub");
    }
    current.s = "authed";
    current.hd = Date.now();
    current.pr = 0;
    if (this.metrics) Object.assign(current, { ma: current.hd, mh: current.hd, mf: 0, mb: 0 });
    this.save(ws, current);
    this.hubBuffered = 0;
    this.hubProgressAt = Date.now();
    safeSend(ws, JSON.stringify({ t: "welcome", v: 1, hub_id: current.id, replaced, limits: limits(this.cfg) }));
    if (this.metrics) {
      this.hubId = current.id;
      this.heartbeatDue = current.hd + HEARTBEAT_INTERVAL_MS;
      const country = current.cc ?? "";
      this.quietly(() => this.emit("hub_online", { activeClients: this.openDevices().length, country }));
    }
    // Only what is still due stays armed: no alarm while the hub is idle
    // (beyond its takeover bucket's one-shot expiry).
    await this.rearm();
  }

  /** Every successful auth spends one token; persisted (until full again), so it outlives hibernation. */
  private async takeTakeover(now: number): Promise<boolean> {
    const saved = await this.ctx.storage.get<{ tokens: number; at: number }>(TAKEOVER_KEY);
    const bucket = new Bucket(TAKEOVER.burst, TAKEOVER.everyMs, saved?.at ?? now, saved?.tokens ?? TAKEOVER.burst);
    const ok = bucket.take(now);
    await this.ctx.storage.put(TAKEOVER_KEY, { tokens: bucket.tokens, at: bucket.at });
    return ok;
  }

  private onHubMessage(ws: WebSocket, att: HubAttachment, message: string | ArrayBuffer): void {
    // Heard: a pending liveness probe is answered by anything. Written at once when it answers a probe (the alarm
    // reads it); else when the hub was last heard need only be about right (it decides whether to probe a hub quiet
    // for a ping interval), so it is marked, not written per frame.
    att.hd = Date.now();
    if (att.pr !== 0) {
      att.pr = 0;
      this.save(ws, att);
    } else {
      this.mark(ws, att);
    }
    if (typeof message === "string") return this.bye(ws, att, CODE.PROTOCOL, "unexpected text frame");
    const bytes = new Uint8Array(message);
    if (bytes.length > MAX_FRAME + HEADER_LEN) {
      return this.bye(ws, att, CODE.PROTOCOL, "frame larger than max_frame");
    }
    let frame: Frame;
    try {
      frame = decode(bytes);
    } catch (err) {
      return this.bye(ws, att, CODE.PROTOCOL, err instanceof FrameError ? err.message : "bad frame");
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
        if (!pings.take(Date.now())) return this.bye(ws, att, CODE.LIMIT, "too many pings");
        safeSend(ws, encode({ kind: "pong", nonce: frame.nonce }));
        return;
      }
      case "pong":
        return;
      case "open":
        return this.bye(ws, att, CODE.PROTOCOL, "a hub does not open streams");
    }
  }

  /**
   * Hub → device. The hub's credit comes back as the bytes drain from the device socket: checked here at once, as
   * each frame goes (`settle`), and by the pump only while some have not drained.
   */
  private dataToDevice(hubWs: WebSocket, hubAtt: HubAttachment, stream: number, payload: Uint8Array): void {
    if (payload.length > MAX_FRAME) return this.bye(hubWs, hubAtt, CODE.PROTOCOL, "frame larger than max_frame");
    const device = this.device(stream);
    if (!device) return;
    const cost = dataCost(payload.length);
    if (device.att.ow + cost > windowOf(device.att) + (device.att.sh ?? 0)) return this.closeStream(stream, CODE.PROTOCOL, "data beyond the window");
    // Only what the hub itself has in flight to devices counts here: devices
    // flooding the other direction cannot end the hub's streams.
    if (this.heldToDevices + cost > MAX_HELD_TO_DEVICES) return this.closeStream(stream, CODE.LIMIT, "relay buffer full");
    if (!safeSend(device.ws, payload.slice())) return this.closeStream(stream, CODE.GOING_AWAY, "device gone");
    device.att.ow += cost;
    if (this.metrics) countData(device.att, payload.length);
    const now = Date.now();
    device.att.la = now;
    const flow = this.flow(stream, now);
    if (flow.inflight.length === 0) flow.progressAt = now;
    flow.inflight.push(payload.length);
    flow.inflightBytes += payload.length;
    flow.inflightCost += cost;
    this.heldToDevices += cost;
    // What already drained goes back now, not a pump beat later; the pump runs only for what has not.
    this.settle(stream, device.ws, device.att, flow, now);
    this.mark(device.ws, device.att);
    if (flow.inflight.length > 0) this.kick();
    else if (flow.queue.length === 0) this.flows.delete(stream);
  }

  /**
   * Accounts what of `flow`'s bytes written to its device have drained from the socket: their credit is owed back to
   * the hub (`handBack`). Whether any drained.
   */
  private settle(stream: number, ws: WebSocket, att: DeviceAttachment, flow: Flow, now: number): boolean {
    if (flow.inflight.length === 0) return false;
    const drained = flow.inflightBytes - buffered(ws);
    let freedBytes = 0;
    let freedCost = 0;
    while (flow.inflight.length > 0 && freedBytes + flow.inflight[0]! <= drained) {
      const n = flow.inflight.shift()!;
      freedBytes += n;
      freedCost += dataCost(n);
    }
    if (freedCost === 0) return false;
    flow.inflightBytes -= freedBytes;
    flow.inflightCost -= freedCost;
    this.heldToDevices -= freedCost;
    flow.progressAt = now;
    this.handBack(stream, ws, att, freedCost);
    return true;
  }

  /** The hub granted `credit` more on `stream`: forward what waits. */
  private grant(stream: number, credit: number): void {
    const device = this.device(stream);
    if (!device) return;
    if (device.att.cr + credit > WINDOW) return this.closeStream(stream, CODE.PROTOCOL, "credit beyond the window");
    device.att.cr += credit;
    const flow = this.flows.get(stream);
    if (flow && flow.queue.length > 0) this.drainQueue(stream, device.att, flow, Date.now());
    this.mark(device.ws, device.att);
  }

  /** Whether the hub socket has room for `cost` more bytes now. */
  private hubHasRoom(hubWs: WebSocket, cost: number): boolean {
    return buffered(hubWs) + cost <= MAX_HUB_BUFFERED;
  }

  /** Sends queued device frames on `stream` while there is credit and room. */
  private drainQueue(stream: number, att: DeviceAttachment, flow: Flow, now: number): void {
    const hub = this.hub();
    if (!hub) return;
    let sent = false;
    while (flow.queue.length > 0) {
      const next = flow.queue[0]!;
      const cost = dataCost(next.length);
      if (att.cr < cost || !this.hubHasRoom(hub.ws, cost)) break;
      flow.queue.shift();
      flow.queued -= cost;
      this.heldFromDevices -= cost;
      att.cr -= cost;
      if (this.metrics) countData(att, next.length);
      safeSend(hub.ws, encode({ kind: "data", stream, payload: next }));
      sent = true;
    }
    if (sent) {
      flow.queuedSince = now;
      // The pump watches the hub socket only while it holds something unsent.
      if (buffered(hub.ws) > 0) this.kick();
    }
  }

  private onDeviceMessage(ws: WebSocket, att: DeviceAttachment, message: string | ArrayBuffer): void {
    const stream = att.id;
    // "ping" never gets here: the edge answers it.
    if (typeof message === "string") return this.closeStream(stream, CODE.UNSUPPORTED_DATA, "binary frames only");
    const bytes = new Uint8Array(message);
    if (bytes.length === 0) return this.closeStream(stream, CODE.PROTOCOL, "empty frame");
    if (bytes.length > MAX_FRAME) return this.closeStream(stream, CODE.TOO_BIG, "frame larger than max_frame");
    const hub = this.hub();
    if (!hub) return this.closeStream(stream, CODE.HUB_GONE, "hub disconnected");
    const cost = dataCost(bytes.length);
    const now = Date.now();
    const existing = this.flows.get(stream);
    if ((existing === undefined || existing.queue.length === 0) && att.cr >= cost && this.hubHasRoom(hub.ws, cost)) {
      att.cr -= cost;
      if (this.metrics) countData(att, bytes.length);
      this.mark(ws, att);
      safeSend(hub.ws, encode({ kind: "data", stream, payload: bytes }));
      // The pump watches the hub socket only while it holds something unsent.
      if (buffered(hub.ws) > 0) this.kick();
      return;
    }
    // No credit or no room: a browser cannot be pushed back on, so the
    // frame waits here, within bounds. Grants and the pump drain it.
    const wouldHold = (existing?.queued ?? 0) + cost;
    if (wouldHold > MAX_QUEUED_PER_STREAM) return this.closeStream(stream, CODE.LIMIT, "relay buffer full");
    while (this.heldFromDevices + cost > MAX_HELD_FROM_DEVICES) {
      // The hub's device budget is full: the stream holding the most gives
      // way, so one flooding device cannot keep the others from queueing.
      // This stream goes itself when nothing else holds strictly more than
      // it would.
      const largest = this.largestQueue(stream);
      if (largest === undefined || largest.queued <= wouldHold) {
        return this.closeStream(stream, CODE.LIMIT, "relay buffer full");
      }
      const before = this.heldFromDevices;
      this.closeStream(largest.stream, CODE.LIMIT, "relay buffer full");
      // A queue whose device is already gone: drop what it holds all the same.
      if (this.heldFromDevices === before) this.dropFlow(largest.stream);
    }
    const flow = this.flow(stream, now);
    if (flow.queue.length === 0) flow.queuedSince = now;
    flow.queue.push(bytes);
    flow.queued += cost;
    this.heldFromDevices += cost;
    this.kick();
  }

  /** The stream other than `except` with the most device bytes queued, if any holds some. */
  private largestQueue(except: number): { stream: number; queued: number } | undefined {
    let largest: { stream: number; queued: number } | undefined;
    for (const [stream, flow] of this.flows) {
      if (stream === except || flow.queued === 0) continue;
      if (largest === undefined || flow.queued > largest.queued) largest = { stream, queued: flow.queued };
    }
    return largest;
  }

  // ------------------------------------------------------------ the pump

  /** Starts the pump soon (it stops itself when nothing is in flight). */
  private kick(): void {
    this.pumpDelay = PUMP_MIN_MS;
    if (this.pumpTimer === undefined) this.pumpTimer = setTimeout(() => this.pump(), PUMP_MIN_MS);
  }

  /**
   * One beat while bytes are in flight: hands back credit for what drained
   * to devices, forwards what waits for the hub, and ends whatever stalled.
   * The pending timer also keeps this object from hibernating while the
   * in-memory flows hold anything.
   */
  private pump(): void {
    this.pumpTimer = undefined;
    const now = Date.now();
    let busy = false;
    let progressed = false;

    const hub = this.hub();
    if (hub) {
      const unsent = buffered(hub.ws);
      // The stall clock starts when a backlog appears and restarts whenever
      // it shrinks. A count that becomes readable again is no shrink: it
      // says nothing about whether the hub drained, and a getter that fails
      // now and then must not keep a stalled hub alive.
      const shrank = unsent < this.hubBuffered && this.hubBuffered !== UNKNOWN_BUFFERED;
      if (shrank) progressed = true;
      if (unsent === 0 || this.hubBuffered === 0 || shrank) this.hubProgressAt = now;
      this.hubBuffered = unsent;
      if (unsent > 0) {
        busy = true;
        if (now - this.hubProgressAt > this.cfg.writeTimeoutMs) {
          // As the Rust relay's write timeout toward a hub. With Workers
          // Logs off the reason is the only signal, so it says which.
          const reason = unsent === UNKNOWN_BUFFERED ? "the relay cannot read the hub socket's buffer" : "the hub is not reading";
          this.bye(hub.ws, hub.att, CODE.HEARTBEAT_TIMEOUT, reason);
          return;
        }
      }
    }

    for (const [stream, flow] of [...this.flows]) {
      const device = this.device(stream);
      if (!device) {
        this.dropFlow(stream);
        continue;
      }
      if (flow.inflight.length > 0) {
        if (this.settle(stream, device.ws, device.att, flow, now)) progressed = true;
        if (flow.inflight.length > 0) {
          if (now - flow.progressAt > this.cfg.writeTimeoutMs) {
            const unreadable = buffered(device.ws) === UNKNOWN_BUFFERED;
            const reason = unreadable ? "the relay cannot read the device socket's buffer" : "the device is not reading";
            this.closeStream(stream, CODE.IDLE_TIMEOUT, reason);
            continue;
          }
          busy = true;
        }
      }
      if (flow.queue.length > 0) {
        this.drainQueue(stream, device.att, flow, now);
        this.mark(device.ws, device.att);
        if (flow.queue.length > 0) {
          if (now - flow.queuedSince > this.cfg.idleTimeoutMs) {
            this.closeStream(stream, CODE.IDLE_TIMEOUT, "the hub is not reading");
            continue;
          }
          busy = true;
        }
      }
      if (flow.queue.length === 0 && flow.inflight.length === 0) this.flows.delete(stream);
    }

    if (busy) {
      this.pumpDelay = progressed ? PUMP_MIN_MS : Math.min(this.pumpDelay * 2, PUMP_MAX_MS);
      this.pumpTimer = setTimeout(() => this.pump(), this.pumpDelay);
    } else {
      this.flushIfIdle();
    }
  }

  /**
   * `cost` drained to the device: owed back to the hub, granted in coalesced Windows once a quarter of the stream's
   * window is owed. A grant also grows the window (`growth`) while it is under MAX_STREAM_WINDOW, so a stream that
   * moves bytes soon has a long pipe's worth in flight.
   */
  private handBack(stream: number, ws: WebSocket, att: DeviceAttachment, cost: number): void {
    att.dr += cost;
    const window = windowOf(att);
    if (att.dr >= grantAt(window)) {
      // Window given back while idle is paid off first: that much of what drained is not granted again.
      const withheld = Math.min(att.sh ?? 0, att.dr);
      if (withheld > 0) att.sh = (att.sh ?? 0) - withheld;
      const bonus = (att.sh ?? 0) > 0 ? 0 : this.growth(window, att);
      const credit = att.dr - withheld + bonus;
      const hub = this.hub();
      if (hub && credit > 0) safeSend(hub.ws, encode({ kind: "window", stream, credit }));
      att.ow -= att.dr;
      att.dr = 0;
      if (bonus > 0) att.w = window + bonus;
    }
    this.mark(ws, att);
  }

  /**
   * How much a stream's window of `window` grows by at a grant: to four times its size, at most MAX_STREAM_WINDOW, and
   * only as far as the hub's WINDOW_GROWTH has room (what every open stream has grown past OPEN_WINDOW, together).
   */
  private growth(window: number, self: DeviceAttachment): number {
    if (window >= MAX_STREAM_WINDOW) return 0;
    const now = Date.now();
    let grown = 0;
    for (const d of this.openDevices()) {
      const over = windowOf(d.att) - OPEN_WINDOW;
      if (over <= 0 || d.att === self) continue;
      if (now - (d.att.la ?? d.att.at ?? 0) > STREAM_IDLE_MS) {
        // Idle: its growth goes back to the budget, its window back to OPEN_WINDOW as its next grants pay it off.
        d.att.sh = (d.att.sh ?? 0) + over;
        d.att.w = OPEN_WINDOW;
        this.mark(d.ws, d.att);
        continue;
      }
      grown += over;
    }
    grown += Math.max(0, window - OPEN_WINDOW);
    return Math.max(0, Math.min(3 * window, MAX_STREAM_WINDOW - window, WINDOW_GROWTH - grown));
  }

  private dropFlow(stream: number): void {
    const flow = this.flows.get(stream);
    if (!flow) return;
    this.heldFromDevices -= flow.queued;
    this.heldToDevices -= flow.inflightCost;
    this.flows.delete(stream);
  }

  // ------------------------------------------------------------ endings

  /**
   * Marks a device stream ended (no more frames either way). `hubGone`: the
   * hub's own offline point already counts what this tunnel carried since
   * the last heartbeat, and `activeAfter` the tunnels still open after it.
   */
  private endDevice(ws: WebSocket, att: DeviceAttachment, hubGone?: { activeAfter: number }): void {
    att.s = "done";
    this.save(ws, att);
    this.dropFlow(att.id);
    if (this.metrics) this.quietly(() => this.tunnelClosed(att, hubGone));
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

  /** Closes every device stream, telling each why (the hub is gone). */
  private closeAllDevices(code: number, reason: string): void {
    const open = this.openDevices();
    let active = open.length;
    for (const { ws, att } of open) {
      active -= 1;
      this.endDevice(ws, att, { activeAfter: active });
      safeClose(ws, code, reason);
    }
  }

  /** Every open device stream. */
  private openDevices(): { ws: WebSocket; att: DeviceAttachment }[] {
    const out: { ws: WebSocket; att: DeviceAttachment }[] = [];
    for (const ws of this.ctx.getWebSockets(TAG_DEVICE)) {
      const att = this.att(ws);
      if (att?.r === "dev" && att.s === "open") out.push({ ws, att });
    }
    return out;
  }

  /**
   * Tells a hub socket why it is being closed (`bye`), then closes it; an
   * authenticated hub takes its streams along (4012).
   */
  private bye(ws: WebSocket, att: HubAttachment, code: number, reason: string): void {
    const wasAuthed = att.s === "authed";
    if (wasAuthed && this.metrics) this.quietly(() => this.hubOffline(ws));
    att.s = "done";
    this.save(ws, att);
    safeSend(ws, JSON.stringify({ t: "bye", code, reason }));
    safeClose(ws, code, reason);
    if (wasAuthed) this.closeAllDevices(CODE.HUB_GONE, "hub disconnected");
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
    const att = this.att(ws);
    if (!att) return;
    if (att.r === "hub") {
      const wasAuthed = att.s === "authed";
      if (att.s === "done") return;
      if (wasAuthed && this.metrics) this.quietly(() => this.hubOffline(ws));
      att.s = "done";
      this.save(ws, att);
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

  // ------------------------------------------------------------ metrics
  //
  // Lifecycle points only (src/metrics.ts), never one per frame. Every
  // method here runs only while metrics are on.

  /** Runs a metrics hook; whatever it throws stays here, so closes and cleanup always finish. */
  private quietly(hook: () => void): void {
    try {
      hook();
    } catch {
      // A metrics bug must never keep a hub or tunnel open.
    }
  }

  /**
   * Writes one point for this object's hub; tunnel points only within the
   * per-hub tunnel budget. Whether it was taken (written, or queued behind
   * the first hash).
   */
  private emit(event: RelayEvent, point: Omit<RelayPoint, "event" | "hubCohortHash">): boolean {
    const hubId = this.metricsHubId();
    if (!this.metrics || !hubId) return false;
    if (event === "tunnel_open" || event === "tunnel_close") {
      const now = Date.now();
      this.tunnelPoints ??= new Bucket(TUNNEL_POINTS.burst, TUNNEL_POINTS.everyMs, now);
      if (!this.tunnelPoints.take(now)) return false;
    }
    return this.metrics.emit(hubId, { ...point, event });
  }

  /** The hub id this object serves: seen already, else read off a hub socket. */
  private metricsHubId(): string | undefined {
    if (this.hubId) return this.hubId;
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = this.att(ws);
      if (att?.r === "hub" && att.id) return (this.hubId = att.id);
    }
    return undefined;
  }

  /**
   * The hub's heartbeat point, at most every HEARTBEAT_INTERVAL_MS and only
   * when something already woke this object: no alarm of its own, so an
   * idle hub stays hibernated and free. Carries the open tunnels and the
   * traffic since the last one.
   */
  private maybeHeartbeat(): void {
    if (this.metrics) this.quietly(() => this.heartbeat());
  }

  private heartbeat(): void {
    const now = Date.now();
    if (this.heartbeatDue !== undefined && now < this.heartbeatDue) return;
    const hub = this.hub();
    if (!hub) {
      this.heartbeatDue = undefined;
      return;
    }
    const last = hub.att.mh ?? hub.att.ma;
    if (last === undefined) {
      // Authenticated before metrics were on: start its clock now.
      hub.att.ma = hub.att.mh = now;
      hub.att.mf = hub.att.mb = 0;
      this.save(hub.ws, hub.att);
      this.heartbeatDue = now + HEARTBEAT_INTERVAL_MS;
      return;
    }
    if (now - last < HEARTBEAT_INTERVAL_MS) {
      this.heartbeatDue = last + HEARTBEAT_INTERVAL_MS;
      return;
    }
    const open = this.openDevices();
    let frames = hub.att.mf ?? 0;
    let bytes = hub.att.mb ?? 0;
    const unreported: { ws: WebSocket; att: DeviceAttachment }[] = [];
    for (const device of open) {
      const f = (device.att.mf ?? 0) - (device.att.hf ?? 0);
      const b = (device.att.mb ?? 0) - (device.att.hb ?? 0);
      if (f === 0 && b === 0) continue;
      frames += f;
      bytes += b;
      unreported.push(device);
    }
    const written = this.emit("hub_heartbeat", {
      durationMs: now - last,
      activeClients: open.length,
      intensity: intensityBucket(frames, bytes),
      frames,
      bytes,
    });
    if (!written) {
      // Nothing is marked reported: the next try carries the whole window.
      this.heartbeatDue = now + HEARTBEAT_RETRY_MS;
      return;
    }
    for (const { ws, att } of unreported) {
      att.hf = att.mf ?? 0;
      att.hb = att.mb ?? 0;
      this.save(ws, att);
    }
    hub.att.mh = now;
    hub.att.mf = 0;
    hub.att.mb = 0;
    this.save(hub.ws, hub.att);
    this.heartbeatDue = now + HEARTBEAT_INTERVAL_MS;
  }

  /**
   * The hub's offline point: how long it was online, the tunnels it had,
   * and the traffic not yet reported by a heartbeat. Read from the socket's
   * own attachment, the freshest copy, before it is marked done.
   */
  private hubOffline(ws: WebSocket): void {
    const att = this.att(ws);
    if (att?.r !== "hub" || att.s !== "authed") return;
    this.hubId ??= att.id;
    const now = Date.now();
    const open = this.openDevices();
    let frames = att.mf ?? 0;
    let bytes = att.mb ?? 0;
    for (const { att: dev } of open) {
      frames += (dev.mf ?? 0) - (dev.hf ?? 0);
      bytes += (dev.mb ?? 0) - (dev.hb ?? 0);
    }
    this.heartbeatDue = undefined;
    this.emit("hub_offline", {
      durationMs: att.ma === undefined ? 0 : now - att.ma,
      activeClients: open.length,
      intensity: intensityBucket(frames, bytes),
      frames,
      bytes,
    });
  }

  /**
   * A tunnel's close point (its whole life's traffic). What it carried
   * since the hub's last heartbeat is handed to the hub's next one, unless
   * the hub itself is going (its offline point counted it already).
   */
  private tunnelClosed(att: DeviceAttachment, hubGone?: { activeAfter: number }): void {
    const frames = att.mf ?? 0;
    const bytes = att.mb ?? 0;
    let activeAfter = hubGone?.activeAfter;
    if (!hubGone) {
      const f = frames - (att.hf ?? 0);
      const b = bytes - (att.hb ?? 0);
      const hub = this.hub();
      if (hub && (f > 0 || b > 0)) {
        hub.att.mf = (hub.att.mf ?? 0) + f;
        hub.att.mb = (hub.att.mb ?? 0) + b;
        this.save(hub.ws, hub.att);
      }
      activeAfter = this.openDevices().length;
    }
    this.emit("tunnel_close", {
      durationMs: att.mo === undefined ? 0 : Date.now() - att.mo,
      activeClients: activeAfter ?? 0,
      intensity: intensityBucket(frames, bytes),
      frames,
      bytes,
    });
  }
}

/** Counts one forwarded data frame of `bytes` payload bytes on a tunnel (its length only). */
function countData(att: DeviceAttachment, bytes: number): void {
  att.mf = (att.mf ?? 0) + 1;
  att.mb = (att.mb ?? 0) + bytes;
}
