// HubRelay: the Durable Object holding a hub's connection and every device
// tunnel to it, on the WebSocket Hibernation API. A hub's is named for the
// region it dials from (`<region>:<hub_id>`, src/region.ts); the one named by
// the hub id alone is its directory, which keeps only that region, and for a
// moment the one the hub left ("the directory", below). It held the connection itself before regions, and still
// does for a hub that comes through a Worker from then.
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
// tunnel opens or its status is asked, the expiry of its takeover bucket, and
// another try at telling its directory, or a region it left, where the hub is.
// The one timer (the pump) runs only while bytes are in flight: written to a socket
// and not yet drained (`bufferedAmount`), or waiting for the hub's credit.
// Another runs only while a socket this relay closed has not answered its
// close. An authenticated hub with idle tunnels costs nothing.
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

import { type AddressTier, type OpenStream, fullTier, pendingToEvict, streamToEvict } from "./address.ts";
import { base64urlDecode, base64urlEncode, isHubAuth, randomBytes, verifyAuth } from "./auth.ts";
import {
  CARD_HEAD_TIMEOUT_MS,
  CARD_IDLE_TIMEOUT_MS,
  type CardAuth,
  type CardRequestFacts,
  type GuardLockChange,
  type GuardRecord,
  MAX_CARD_RESPONSE,
  asGuardRecord,
  busyPage,
  CARD_ORIGIN_HEADER,
  cardAnswerHeaders,
  cardError,
  decodeAnswerHead,
  decodeCardEnvelope,
  decodeRequestHead,
  filterAnswerHeaders,
  guardCharge,
  guardEmpty,
  guardExpiry,
  guardKey,
  guardPrune,
  guardSettle,
  guardWait,
  isBodyless,
  isCardStatus,
  maxCardsPerHub,
  newGuardRecord,
  offlinePage,
  tooManyAttempts,
} from "./card.ts";
import {
  DOWNLOAD_LIFETIME_MS,
  DOWNLOAD_WINDOW,
  MAX_DOWNLOAD_LIFETIME_SECS,
  MAX_DOWNLOAD_LIMIT,
  MIN_DOWNLOAD_LIFETIME_SECS,
  MAX_DOWNLOAD_RESPONSE,
  MIN_DOWNLOAD_LIMIT,
  downloadAnswer,
  downloadAnswerHeaders,
  downloadBusy,
  downloadError,
  downloadFilename,
  downloadOffline,
  takesDownloads,
} from "./download.ts";
import { addressKey, relayOrigin, requestAddressTiers } from "./http.ts";
import {
  MAX_MCP_BODY,
  MAX_MCP_RESPONSE,
  MAX_MCP_UPLOADS,
  MAX_MCP_UPLOADS_PER_ADDRESS,
  MCP_HEAD_TIMEOUT_MS,
  MCP_UPLOAD_TIMEOUT_MS,
  type McpRoute,
  Pieces,
  mcpAnswer,
  mcpAnswerHeaders,
  mcpBodyLength,
  mcpBusy,
  mcpError,
  mcpHeadRoute,
  mcpOffline,
  mcpOpening,
  mcpTooManyUploads,
  takesMcp,
} from "./mcp.ts";
import {
  type Frame,
  FrameError,
  HEADER_LEN,
  MAX_CARD_BODY,
  MAX_CARD_HEAD,
  dataCost,
  decode,
  encode,
  isSendable,
  sanitizeReason,
  sendable,
} from "./frame.ts";
import { canonicalStub, objectStub, regionalObject } from "./locate.ts";
import { carriedHello, CARRIED_PROTOCOL, CARRIES_HEADER } from "./upgrade.ts";
import { isValidRegion, OFFLINE_HEADER, type Region, REGION_HEADER } from "./region.ts";
import {
  COUNTRY_HEADER,
  HEARTBEAT_INTERVAL_MS,
  HubMetrics,
  type RelayChannel,
  type RelayEvent,
  type RelayPoint,
  classifyHubUserAgent,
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
  /** How long a socket this relay closed has to finish its close handshake before it is taken for dead. */
  PILL_LINK_CLOSE_CONFIRM_MS?: string;
  /** Optional fair-use bound on the bytes one hub moves (both ways): its burst, and its sustained rate per second. */
  PILL_LINK_HUB_BYTES_BURST?: string;
  PILL_LINK_HUB_BYTES_PER_SEC?: string;
  /** The most a download's body (`/d/…`) may carry: 1 MiB to 16 GiB, 2 GiB by default (src/download.ts). */
  PILL_LINK_MAX_DOWNLOAD_BYTES?: string;
  /** How long a download may be open in all, in seconds: 60 to 14,400, 1,800 by default. */
  PILL_LINK_DOWNLOAD_LIFETIME_SECS?: string;
  /** Optional per-address limits (Workers rate limiting bindings). */
  HUB_CONNECT_LIMITER?: RateLimit;
  TUNNEL_LIMITER?: RateLimit;
  STATUS_LIMITER?: RateLimit;
  PAIR_LIMITER?: RateLimit;
  SECRET_LIMITER?: RateLimit;
  /** Card requests (`/c/…`) per address, before the hub id is read (src/card.ts). */
  CARD_LIMITER?: RateLimit;
  /** MCP requests (`/mcp/…`) per address, before the hub id is read (src/mcp.ts). */
  MCP_ADDRESS_LIMITER?: RateLimit;
  /** MCP requests per address and hub; unbound: CARD_LIMITER. */
  MCP_LIMITER?: RateLimit;
  /**
   * Where cards are served (`https://cards.pill.link`): `/c/…` elsewhere is a
   * 308 there, and that host answers only cards and `/healthz`. Unset: no
   * cards at all (404), unless PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN opts in.
   */
  PILL_LINK_CARDS_ORIGIN?: string;
  /**
   * `1` or `true`: serve cards on the relay's own origin when no cards origin
   * is set (a self-hosted relay; still sandboxed). Unset: `/c/…` is a 404 that
   * wakes no hub.
   */
  PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN?: string;
  /**
   * Where downloads are served (`https://dl.example.com`), on a host of its
   * own: it answers only `/d/…` and `/healthz`, and the relay's own host
   * serves no download. Unset: downloads are served on the relay's own origin.
   */
  PILL_LINK_DOWNLOADS_ORIGIN?: string;
  /**
   * `1` or `true`: with a downloads origin set, `/d/…` on the relay's own host
   * is a 307 there. Unset: a 404. Neither wakes the hub.
   */
  PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN?: string;
  /**
   * Where hubs' OAuth authorization pages (`/mcp/{hub_id}/oauth/authorize`)
   * are served (`https://auth.example.com`), on a host of its own: it answers
   * only those and `/healthz`, and they are a 404 elsewhere. Unset: a 404
   * everywhere, unless PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN opts in.
   */
  PILL_LINK_MCP_AUTHORIZE_ORIGIN?: string;
  /**
   * `1` or `true`: with no such origin set, serve them on the relay's own (a
   * self-hosted relay; still sandboxed).
   */
  PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN?: string;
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
 * The largest Data payload: a 512 KiB fragment sealed end to end (`PLK2`, docs/protocol.md), with room to spare, under
 * Cloudflare's 1 MiB WebSocket message. Twice the earlier 256 KiB: half the billed incoming messages per byte. Peers on
 * `PLK1` still send 16 KiB fragments, and hubs or devices that top out at 256 KiB still agree 256 KiB: a larger limit
 * only lets hubs that read it from `welcome` agree larger ones with their devices.
 */
export const MAX_FRAME = 512 * 1024 + 64;
/**
 * Credit per stream toward the hub (device → hub): what the relay may forward unacknowledged, as `welcome` announces.
 * Enough to keep a 160 ms leg full at ~50 MB/s. It costs this object nothing held: what it forwards waits in the hub
 * socket (bounded by MAX_HUB_BUFFERED), not here.
 */
export const WINDOW = 8 * 1024 * 1024;
/**
 * The least hub → device window a stream has, however many share the hub's budget. Room for two of the largest frames:
 * a hub agrees a fragment only when two of its sealed frames fit the window its stream opens with (`relay_fragment` in
 * crates/client/src/hub.rs: 2 × 524,433 > 1 MiB), so 512 KiB fragments need 2 MiB here.
 */
export const BASE_WINDOW = 2 * 1024 * 1024;
/**
 * The hub's credit toward a device when a stream opens (the Open frame's window), so a first burst moves 4 MiB before
 * any grant. What it has over BASE_WINDOW is growth it starts with, from the same budgets (`openWindow`): a stream
 * opened while they are spent opens with less, never under BASE_WINDOW.
 */
export const OPEN_WINDOW = 4 * 1024 * 1024;
/**
 * The most a stream's hub → device window grows to while bytes drain to its device: each grant handed back quadruples
 * it at most (2 or 4 → 8 MiB), within WINDOW_GROWTH per hub. A hub takes Window credit past its Open window (it only
 * caps its sum).
 */
export const MAX_STREAM_WINDOW = 8 * 1024 * 1024;
/**
 * What the streams that move bytes may have past BASE_WINDOW, together, per hub (two streams in full). A stream that
 * has sent its device nothing for STREAM_IDLE_MS gives its growth back to it, and so does one that is not established
 * (`isEstablishedDevice`) when another needs it: a tunnel anyone opened, a handshake answered at most, holds none back. Its window shrinks back to BASE_WINDOW as its
 * next grants withhold the excess (the hub may still hold that credit: what it sends with it is still taken), unless
 * there is room for it again by then.
 */
export const WINDOW_GROWTH = 12 * 1024 * 1024;
/** How long a stream may send its device nothing before its window's growth goes back to the hub's budget. */
export const STREAM_IDLE_MS = 10_000;

/** What can be tuned per deployment; defaults are the Rust relay's. */
export interface Config {
  pingIntervalMs: number;
  idleTimeoutMs: number;
  writeTimeoutMs: number;
  maxStreams: number;
  /** How long a socket this relay closed has to answer its close before it is taken for dead (black-holed). */
  closeConfirmMs: number;
  /** Fair use: the bytes one hub may move at once, and per second after (both ways, data payloads). */
  hubBytesBurst: number;
  hubBytesPerSec: number;
  /** The most a download's body may carry before it is cut off (4029). */
  maxDownloadBytes: number;
  /** How long a download may be open in all before it is cut off (4008). */
  downloadLifetimeMs: number;
}

/**
 * Fair-use defaults, far past any real transfer (a 2 GiB file at line speed never waits): they bound only abuse of a
 * hosted relay. 0 or unset in the environment keeps them.
 */
export const HUB_BYTES_BURST = 2 * 1024 * 1024 * 1024;
export const HUB_BYTES_PER_SEC = 100 * 1024 * 1024;

function setting(value: string | undefined, fallback: number, min: number, max: number): number {
  const n = Number(value);
  return value !== undefined && value !== "" && Number.isInteger(n) && n >= min && n <= max ? n : fallback;
}

export function config(env: Env): Config {
  return {
    pingIntervalMs: setting(env.PILL_LINK_PING_INTERVAL_MS, 20_000, 1_000, 600_000),
    idleTimeoutMs: setting(env.PILL_LINK_IDLE_TIMEOUT_MS, 300_000, 1_000, 3_600_000),
    writeTimeoutMs: setting(env.PILL_LINK_WRITE_TIMEOUT_MS, 45_000, 1_000, 600_000),
    maxStreams: setting(env.PILL_LINK_MAX_STREAMS, 256, 1, 4096),
    closeConfirmMs: setting(env.PILL_LINK_CLOSE_CONFIRM_MS, CLOSE_CONFIRM_MS, 100, 60_000),
    hubBytesBurst: setting(env.PILL_LINK_HUB_BYTES_BURST, HUB_BYTES_BURST, 1024 * 1024, 2 ** 40),
    hubBytesPerSec: setting(env.PILL_LINK_HUB_BYTES_PER_SEC, HUB_BYTES_PER_SEC, 64 * 1024, 2 ** 40),
    maxDownloadBytes: setting(env.PILL_LINK_MAX_DOWNLOAD_BYTES, MAX_DOWNLOAD_RESPONSE, MIN_DOWNLOAD_LIMIT, MAX_DOWNLOAD_LIMIT),
    downloadLifetimeMs:
      setting(env.PILL_LINK_DOWNLOAD_LIFETIME_SECS, DOWNLOAD_LIFETIME_MS / 1000, MIN_DOWNLOAD_LIFETIME_SECS, MAX_DOWNLOAD_LIFETIME_SECS) *
      1000,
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

/** How long a socket this relay closed has to finish its close handshake by default. */
export const CLOSE_CONFIRM_MS = 10_000;
/**
 * The least time between two resets for a dead socket (`shedDeadSocket`), persisted, so a socket that keeps dying
 * can never reset the object in a loop, nor spend its hub's takeover bucket on reconnects.
 */
export const SHED_COOLDOWN_MS = 120_000;
const SHED_KEY = "shed";
/**
 * What the hub must have sent a device (drained, or still in flight to it) before that device's socket may reset the
 * object: a quarter of the least window, its first grant. Anyone who knows a hub id can open a tunnel, so a tunnel that
 * never carried a real transfer must never be able to drop the hub by leaving a close unanswered.
 */
export const SHED_MIN_HUB_BYTES = BASE_WINDOW / 4;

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
export const MAX_QUEUED_PER_STREAM = 8 * 1024 * 1024;
/**
 * Everything held for one hub, per direction (the Rust relay's 4 MiB
 * per-hub share, split): device bytes waiting for the hub's credit or room,
 * and hub bytes written to devices and not yet drained. Separate, so one
 * direction filling up never refuses the other.
 */
export const MAX_HELD_FROM_DEVICES = 12 * 1024 * 1024;
/**
 * Hub → device: every stream's BASE_WINDOW and all the growth any may have (WINDOW_GROWTH, what they open with over
 * BASE_WINDOW included) fit 8 streams sending at once, all in full (two of them grown to MAX_STREAM_WINDOW: 2 × 8 +
 * 6 × 2 = 28 MiB); past that, only a hub with more streams in full flight, none of it drained, is refused. Growth an
 * idle stream gave back (`sh`) may still be spent by the hub while another stream grows into it, so for a moment a hub
 * may hold more than WINDOW_GROWTH grown in flight: this is then a cap on memory, not a promise (the frame past it ends
 * its stream with 4029, "relay buffer full").
 *
 * The three budgets (this, MAX_HELD_FROM_DEVICES, MAX_HUB_BUFFERED) are a memory ceiling: bytes written to a socket
 * and not yet sent count toward the object's 128 MiB isolate (workerd#8477), so together they stay within 48 MiB
 * (28 + 12 + 8 = 48 MiB).
 */
export const MAX_HELD_TO_DEVICES = 28 * 1024 * 1024;
/**
 * Open tunnels per hub from one address (IPv4, or IPv6 /64; twice that per
 * /56 and four times per /48), never more than the hub's `maxStreams`.
 */
export const MAX_STREAMS_PER_ADDRESS = 32;
/** Device data waits while the hub socket has this much unsent. */
export const MAX_HUB_BUFFERED = 8 * 1024 * 1024;
/** What the three held budgets may hold together: well under the 128 MiB isolate. */
export const MAX_HELD_TOTAL = 48 * 1024 * 1024;
/**
 * Card bodies waiting for their callers (`heldToCards`): a budget of their own, never the tunnels', so anonymous card
 * callers that stop reading can never shed a tunnel (4029). 32 cards' full windows, or 11 downloads' ({@link
 * downloadWindow}); past it, the card whose frame would not fit is cut off (4029, "card buffer full"). With the three
 * budgets above: 56 MiB, under the 128 MiB isolate.
 */
export const MAX_HELD_TO_CARDS = 8 * 1024 * 1024;
/** Hub-bound credit is handed back once a quarter of the stream's window has drained to its device (coalesced). */
function grantAt(window: number): number {
  return window / 4;
}
/**
 * How long credit counters and liveness changed on the hot path may stay in memory only before they are written to
 * their sockets' attachments. Well under the ~10 s of quiet before an object hibernates, and the timer that writes
 * them keeps it awake until then: nothing is lost to a hibernation.
 */
const FLUSH_MS = 2_000;
/**
 * The pump's fastest and slowest beat while bytes are in flight. The slowest is also how late it may see the last of
 * them drain, and so how long its timer (which keeps the object from hibernating, and billed) may outlive them.
 */
export const PUMP_MIN_MS = 2;
export const PUMP_MAX_MS = 64;

/** Where a hub's directory keeps its region ({@link RegionRecord}), in its storage. */
export const REGION_KEY = "region";
/**
 * Where the object a hub moved to keeps the ones it left that have yet to be told ({@link Evictions}), in its storage;
 * and the hub's directory, until that object has them.
 */
export const EVICT_KEY = "evict";
/** After a directory (or the region a hub left) could not be told of a hub's move, how long until the next try. */
export const PUBLISH_RETRY_MS = 10_000;
/** The most the wait for a region the hub left grows to ({@link evictRetryMs}). */
export const EVICT_RETRY_MAX_MS = 300_000;
/**
 * How long until the regions a hub left are told again, after `tries` alarms that did not reach them all: 10 s, then
 * twice as long each time, 5 minutes at most. Those tries go on with the hub gone, so one that never answers must not
 * wake this object every 10 s for good.
 */
export function evictRetryMs(tries: number): number {
  return Math.min(EVICT_RETRY_MAX_MS, PUBLISH_RETRY_MS * 2 ** tries);
}
const REPLACED_REASON = "replaced by a newer connection of this hub";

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

/**
 * A byte bucket: `burst` bytes at once, then `perSec` a second, refilled lazily when bytes are taken (no timer, so an
 * idle hub still costs nothing). In memory only: a hibernation (~10 s of quiet) starts it full again.
 */
export class ByteBucket {
  readonly burst: number;
  readonly perMs: number;
  tokens: number;
  at: number;
  constructor(burst: number, perSec: number, now: number) {
    this.burst = burst;
    this.perMs = perSec / 1000;
    this.tokens = burst;
    this.at = now;
  }
  take(bytes: number, now: number): boolean {
    this.tokens = Math.min(this.burst, this.tokens + Math.max(0, now - this.at) * this.perMs);
    this.at = now;
    if (this.tokens < bytes) return false;
    this.tokens -= bytes;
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
  /** The next stream id to try (tunnels and cards share the id space). */
  ns: number;
  /** The hub dialed with `?cards=1`: it answers CardOpen. Absent: never sent one. */
  cd?: boolean;
  /** The hub dialed with `?downloads=1`: it answers CardOpen for `/d` (apart from cards). Absent: never sent one. */
  dn?: 1;
  /** The hub dialed with `?mcp=1`: it answers CardOpen for `/mcp` (apart from both). Absent: never sent one. */
  mc?: 1;
  /** When the hub was last heard (any message), and when a probe Ping was sent (0: none). */
  hd: number;
  pr: number;
  /** The region it was placed in, by the Worker. Absent: this is the object named by the hub id alone. */
  rg?: Region;
  /** When it authenticated: of two connections of a hub in different regions, the later one stands. */
  aa?: number;
  /** The directory's revision this connection stands at, once told: it orders regions whatever their clocks say. */
  rv?: number;
  /** When to try again to tell the directory where it is. Absent: told. */
  pu?: number;
  // Metrics only (src/metrics.ts), set only while metrics are on; counts and
  // times, never contents.
  /** The country Cloudflare gave the connect request (ISO 3166-1 alpha-2). */
  cc?: string;
  /**
   * What its User-Agent said it is (`classifyHubUserAgent`): a `stable` or `redpill` release, or `x`, one of Pill's
   * own dev/QA/CI/sandbox hubs, which writes no point at all. Absent: unknown (no usable version, an older hub).
   */
  cl?: "stable" | "redpill" | "x";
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
  /** The hub's window on this stream: `openWindow`'s at first, grown while it moves (absent: BASE_WINDOW). */
  w?: number;
  /** When the hub last sent this stream's device anything (ms); absent: not since it opened. */
  la?: number;
  /**
   * Window given back while the hub may still hold its credit (the stream went idle grown): data within it is still
   * taken, and grants take it back into the window, or withhold it until it is paid off (`handBack`).
   */
  sh?: number;
  /** Set once the hub's bytes first drained to this device for a grant: an established stream (never cleared). */
  sd?: 1;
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

/** A hub's class for metrics: its channel, or `x` (never written). "" is unknown. */
type HubClass = RelayChannel | "x";

function classOf(att: HubAttachment): HubClass {
  return att.cl ?? "";
}

/** The hub's window toward the device of `att`. */
function windowOf(att: DeviceAttachment): number {
  return att.w ?? BASE_WINDOW;
}

/**
 * Whether the stream of `att` is established: the hub has had a grant back on it, or has sent it at least
 * SHED_MIN_HUB_BYTES that drained or are still in flight (`inflightBytes`). Only such a device's dead socket resets
 * the object.
 */
export function isEstablishedDevice(att: DeviceAttachment, inflightBytes = 0): boolean {
  return att.sd === 1 || att.dr + inflightBytes >= SHED_MIN_HUB_BYTES;
}

/**
 * All a hub's directory stores, but for the regions the hub left until they are handed on ({@link Evictions}): the region
 * of the hub's last connection to prove its key, how many times the hub moved, and when that connection did. Never an address, a token, a URL or anything a hub or device sent.
 */
export interface RegionRecord {
  region: Region;
  rev: number;
  updatedAt: number;
}

function asRegionRecord(value: unknown): RegionRecord | null {
  if (typeof value !== "object" || value === null) return null;
  const { region, rev, updatedAt } = value as Partial<Record<keyof RegionRecord, unknown>>;
  if (!isValidRegion(region)) return null;
  const count = (n: unknown) => (typeof n === "number" && Number.isFinite(n) && n >= 0 ? n : 0);
  return { region, rev: count(rev), updatedAt: count(updatedAt) };
}

/**
 * What an object still has to tell the regions its hub left, kept apart from the hub's socket: it is told whether that
 * connection lasts or not. `object`: Cloudflare's own name for the object, a hash of the region and hub id.
 */
interface Eviction {
  region: Region;
  object: string;
  rev: number;
  at: number;
}
interface Evictions {
  /** When to try next. */
  due: number;
  /** Alarms spent on them since the hub last moved or authenticated here ({@link evictRetryMs}). */
  tries: number;
  left: Eviction[];
}

function asEvictions(value: unknown): Evictions | null {
  const { due, tries, left } = (value ?? {}) as { due?: unknown; tries?: unknown; left?: unknown };
  if (typeof due !== "number" || !Array.isArray(left) || left.length === 0) return null;
  return { due, tries: typeof tries === "number" && tries >= 0 ? tries : 0, left: left as Eviction[] };
}

function isEviction(value: unknown): value is Eviction {
  const { region, object, rev, at } = (value ?? {}) as Partial<Record<keyof Eviction, unknown>>;
  return isValidRegion(region) && typeof object === "string" && Number.isFinite(rev) && Number.isFinite(at);
}

/** The directory's answer to the hub's newest connection. */
interface Claimed {
  /** Its revision now. */
  rev: number;
  /** The regions the hub left that the directory still keeps: this object is to keep them, then say so. */
  left: Eviction[];
}

/** When the hub of `att` authenticated (before that was kept: when it connected). */
function authedAt(att: HubAttachment): number {
  return att.aa ?? att.at;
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
  /** The device socket's unsent bytes when last read: any shrink is progress, even mid-frame. */
  lastBuffered: number;
};

/**
 * The hub's credit toward the relay on a card stream (CardOpen's window). A card body waits in this object only until
 * its caller reads it, charged to MAX_HELD_TO_CARDS (never the tunnels' budget). A hub sends frames of at most
 * window − 128 bytes on it, so 256 KiB still moves a card at a good pace while 32 cards fit the card budget in full.
 */
export const CARD_WINDOW = 256 * 1024;
/**
 * The window a download opens with: a quarter of the card budget the hub's open downloads were not promised (`promised`:
 * their windows, added up), at most DOWNLOAD_WINDOW and at least a card's. One alone gets 2 MiB, the next 1.5 MiB, then
 * 1.125 MiB, down to 256 KiB: the first 11 fit the budget in full however slowly they are read, so slow callers do not
 * cut each other off.
 */
export function downloadWindow(promised: number): number {
  return Math.max(CARD_WINDOW, Math.min(DOWNLOAD_WINDOW, Math.floor((MAX_HELD_TO_CARDS - promised) / 4)));
}
/** How long a card body may wait unread by its caller (some of it queued here) before the card is cut off (4008). */
export const CARD_DRAIN_TIMEOUT_MS = 30_000;
/** The longest a card may be open in all, however steadily its hub trickles (4008): it keeps the object awake. */
export const CARD_LIFETIME_MS = 300_000;
/** Where the earliest time a card's guard record may be forgotten is kept, for the alarm (never a recurring timer). */
export const GUARD_SWEEP_KEY = "cg-sweep";
/**
 * A sweep pass still under way: where it stopped (the last key it read) and the earliest expiry it has seen so far,
 * so the next alarm resumes there instead of starting over, and the pass ends armed for its earliest expiry.
 */
export const GUARD_PASS_KEY = "cg-pass";
/** How many guard records this hub's object holds (kept on every create and delete, recounted by each full sweep). */
export const GUARD_COUNT_KEY = "cg-count";
/**
 * The most guard records one hub's object stores, as the Rust relay's 1,000 cards per hub. Past it a new card's
 * unlocks are still guarded, in memory only (see `memGuards`), never refused: only fails on this hub's own real
 * protected cards ever create records that last, so only this hub can fill its own.
 */
export const GUARD_MAX_RECORDS = 1000;
/** The most cards guarded in memory only, past GUARD_MAX_RECORDS (oldest forgotten first). */
export const GUARD_MAX_MEMORY = 1000;
/** Guard records read per page of a sweep, pages per alarm, and how soon the next alarm comes when more are left. */
export const GUARD_SWEEP_PAGE = 128;
export const GUARD_SWEEP_PAGES = 16;
export const GUARD_SWEEP_AGAIN_MS = 5_000;

/**
 * A card's guard record while unlocks of it are in flight (`inflight`): their charges are counted here, in memory, so
 * parallel guesses are held back at once, and reach storage only with a verdict that stands (`fail`, or `ok` clearing
 * its caller). An answer with no verdict (a random token's 404) writes nothing. In memory is enough: each unlock in
 * flight is a request that keeps the object awake until it is settled. `stored`/`mem` as `loadGuard`; `dirty`: what was
 * last written still holds charges of unlocks in flight, so the last of them writes again to take back any refunded.
 */
type PendingGuard = { record: GuardRecord; stored: boolean; mem: boolean; inflight: number; dirty: boolean };

/** What a card stream is called in the reasons it is ended with: `card`, `download` or `mcp`. */
function cardName(card: Pick<CardStream, "download" | "mcp">): string {
  if (card.mcp) return "mcp";
  return card.download ? "download" : "card";
}

/** A card request in flight: in memory only (the caller's request keeps the object awake while it lasts). */
type CardStream = {
  stream: number;
  facts: CardRequestFacts;
  /** A download (`/d/…`): its filename segment from the link (null: none). Null: a card. */
  download: { filename: string | null } | null;
  /** An MCP request (`/mcp/…`): its route, its hub and the relay's origin, for the answer's headers. Null: not one. */
  mcp: { route: McpRoute; hubId: string; origin: string } | null;
  /** The most its body may carry: MAX_CARD_RESPONSE, MAX_MCP_RESPONSE, or the download cap. */
  maxBody: number;
  /** The hub's credit toward the relay on it (CardOpen's window): CARD_WINDOW, or {@link downloadWindow} for a download. */
  window: number;
  /** The caller's answer, until the hub's head (null after). */
  answer: ((response: Response) => void) | null;
  headTimer: ReturnType<typeof setTimeout> | undefined;
  /** Nothing has come from the hub, which may send, since this timer started; stopped while a body waits for the caller. */
  idleTimer: ReturnType<typeof setTimeout> | undefined;
  /** The caller has left queued body bytes unread since this timer started (cut off at CARD_DRAIN_TIMEOUT_MS). */
  drainTimer: ReturnType<typeof setTimeout> | undefined;
  /** The card's whole life (CARD_LIFETIME_MS). */
  lifeTimer: ReturnType<typeof setTimeout> | undefined;
  /** `/c/<hub_id>/<token>`: the only path the hub's cookies may be set for, and the card its CSP names. */
  cookieBase: string;
  /** The origin the card is served at (the Worker's {@link CARD_ORIGIN_HEADER}), for its CSP and redirects; null: `connect-src 'none'`. */
  servedAt: string | null;
  /** Nothing of a body goes to the caller: HEAD, 204, 205, 304, or a declared length of 0. */
  bodyless: boolean;
  /** The body length the hub declared (`content-length`): exactly this many bytes, or the body fails. Null: none declared. */
  expectedLength: number | null;
  controller: ReadableStreamDefaultController<Uint8Array> | null;
  /** Body frames from the hub, waiting for the caller to read them, and their cost (charged to heldToCards). */
  queue: Uint8Array[];
  queuedCost: number;
  /** A read waiting for the next frame. */
  waiting: (() => void) | null;
  /** Credit the hub spent and has not had back; of that, what the caller took and waits to be granted back. */
  owed: number;
  drained: number;
  /** Body bytes so far. */
  total: number;
  /** The hub closed with 1000: once the queue drains, the body ends. */
  complete: boolean;
  ended: boolean;
  /** An unlock charged to the brute-force guard, settled by the hub's head. */
  guard: { key: string; tiers: AddressTier[]; at: number; locks: GuardLockChange[] } | null;
};

/** The reason a stream past its hub's fair-use bucket is closed with (4029). */
export const HUB_RATE_LIMIT = "hub transfer rate limit";

/** The `content-length` an answer goes out with, or null: none, not one plain number, or more than `max`. */
function declaredLength(headers: Headers, max: number): number | null {
  const value = headers.get("content-length")?.trim() ?? "";
  if (!/^\d+$/.test(value)) return null;
  const length = Number(value);
  return Number.isSafeInteger(length) && length <= max ? length : null;
}

const TAG_HUB = "hub";
const TAG_DEVICE = "dev";
const streamTag = (id: number) => `s:${id}`;
const utf8 = new TextEncoder();

function attachment(ws: WebSocket): Attachment | null {
  return (ws.deserializeAttachment() as Attachment | null) ?? null;
}

/** Closes `ws`: whether a close was started (false when it was already closed). */
function safeClose(ws: WebSocket, code: number, reason: string): boolean {
  try {
    ws.close(sendable(code), sanitizeReason(reason));
    return true;
  } catch {
    // Already closed.
    return false;
  }
}

/** WebSocket.CLOSED: both close frames went, the handshake is over. */
const CLOSED = 3;

function isClosed(ws: WebSocket): boolean {
  try {
    return ws.readyState === CLOSED;
  } catch {
    return false;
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

/** Marks an answer "no hub is connected here", for the Worker to ask another region: nothing of the request reached one. */
function noHub(answer: Response): Response {
  answer.headers.set(OFFLINE_HEADER, "1");
  return answer;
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
  /** Bytes (flow-control cost) of card bodies waiting for their callers (every card's `queuedCost`). */
  private heldToCards = 0;
  private pumpTimer: ReturnType<typeof setTimeout> | undefined;
  /** When the pending pump beat is due. */
  private pumpDueAt = 0;
  private pumpDelay = PUMP_MIN_MS;
  /** Fair use: the bytes this hub moves, both ways (in memory, lazily refilled). */
  private hubBytes: ByteBucket | null = null;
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
  /** The class of the hub this object last served (metrics only), refreshed at each auth; lost to hibernation. */
  private hubClass: HubClass | undefined;
  /**
   * Each socket's attachment as this object knows it, the copy every lookup reads and every change is made on.
   * Changes on the hot path (credit, counts, when the hub was heard) are only marked (`dirty`) and written by `flush`
   * within FLUSH_MS; every other change is written at once (`save`). Lost to hibernation, read back from the sockets.
   */
  private readonly atts = new WeakMap<WebSocket, Attachment>();
  /**
   * The authenticated hub's socket and every open device's, by stream id: what each frame looks up, instead of a scan
   * of the object's sockets. Read once from the sockets and their attachments after a hibernation (`index`; null: not
   * yet), then kept as sockets are accepted, authenticated and ended. An entry is only where to look: `hub` and
   * `device` still check its attachment.
   */
  private sockets: { hub: WebSocket | null; devices: Map<number, WebSocket> } | null = null;
  /** Hubs whose region is being told right now (`publishRegion`): one try at a time. */
  private readonly publishing = new WeakSet<WebSocket>();
  /** The regions a hub left are being told right now (`sendEvictions`): one round at a time. */
  private evicting = false;
  /**
   * Changes to the evictions and the region record in storage, and every change of the alarm, one after another: none
   * is lost to another made meanwhile, and no region is kept without its alarm.
   */
  private evictionChain: Promise<unknown> = Promise.resolve();
  private readonly dirty = new Set<WebSocket>();
  private flushTimer: ReturnType<typeof setTimeout> | undefined;
  /**
   * Sockets this relay closed whose peer has not yet answered the close, each with its own deadline (`closeConfirmMs`
   * after its close), and the one timer, armed for the earliest of them. Armed only while a close is unanswered,
   * cleared by the last answer: a healthy close leaves nothing behind.
   */
  private readonly closingSockets = new Map<WebSocket, number>();
  private closeWatchTimer: ReturnType<typeof setTimeout> | undefined;
  /**
   * A socket is known dead (a close it never answered, or a device that stopped reading) and its stuck write may be
   * keeping this object awake: the object resets (`shedDeadSocket`) as soon as no device tunnel is open.
   */
  private deadSocket = false;
  /** A reset for a dead socket is under way: a second one waits for it. */
  private shedding = false;
  /** Card requests in flight, by stream id (in memory: a request in flight keeps the object awake). */
  private readonly cards = new Map<number, CardStream>();
  /** Every card not yet ended, its body's tail still unread included (`cards` lets go at the hub's Close). */
  private readonly liveCards = new Set<CardStream>();
  /** MCP requests whose bodies are still on their way to the hub, by the address they come from. */
  private readonly mcpUploads = new Set<OpenStream>();
  /** The guard's storage reads and writes, one after another: parallel unlocks never read a stale record. */
  private guardChain: Promise<unknown> = Promise.resolve();
  /** Guard records past GUARD_MAX_RECORDS, in memory only (lost to a hibernation; never refused an unlock for it). */
  private readonly memGuards = new Map<string, GuardRecord>();
  /** Guard records with unlocks in flight, their charges not yet written (see PendingGuard). */
  private readonly pendingGuards = new Map<string, PendingGuard>();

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
    this.clearFlushTimerIfClean();
  }

  /** Nothing marked is left (a save wrote the last of it): the backstop timer would only keep the object awake. */
  private clearFlushTimerIfClean(): void {
    if (this.dirty.size === 0 && this.flushTimer !== undefined) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
  }

  /** Marks `att` changed on the hot path: written within FLUSH_MS (`flush`), never once per frame. */
  private mark(ws: WebSocket, att: Attachment): void {
    this.atts.set(ws, att);
    this.dirty.add(ws);
    this.flushTimer ??= setTimeout(() => this.flush(), FLUSH_MS);
  }

  /**
   * Writes what is marked at once, the backstop timer cancelled, when nothing is in flight: no flow holds bytes and no
   * pump beat is due. The object may hibernate right after a burst, never kept awake 2 s for its writes.
   */
  private flushIfIdle(): void {
    if (this.dirty.size > 0 && this.flows.size === 0 && this.pumpTimer === undefined) this.flush();
    else this.clearFlushTimerIfClean();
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
    // /v1/hub/connect/{id}, /v1/tunnel/{id}, /v1/hub/{id}/status, /v1/hub/{id}/connected (checked by the Worker).
    if (path.startsWith("/v1/hub/connect/")) return await this.hubConnect(request, parts[4] ?? "");
    if (path.startsWith("/c/")) return await this.card(request, false);
    if (path.startsWith("/d/")) return await this.card(request, true);
    if (path.startsWith("/mcp/")) return await this.mcp(request);
    if (path.startsWith("/v1/tunnel/")) {
      const answer = await this.tunnel(request);
      this.maybeHeartbeat();
      return answer;
    }
    // Whether the hub is connected, for a push it signed (src/push.ts): nothing is probed, stored or kept.
    if (path.endsWith("/connected")) {
      const connected = this.hub() !== null;
      const answer = Response.json({ connected });
      return connected ? answer : noHub(answer);
    }
    if (path.endsWith("/status")) {
      const hub = this.hub();
      if (hub) await this.probeIfQuiet(hub.ws, hub.att);
      this.maybeHeartbeat();
      const answer = Response.json({ online: hub !== null });
      return hub ? answer : noHub(answer);
    }
    // Between the hub's own objects and from the Worker's lookup only: the Worker routes no caller to either.
    if (path.endsWith("/region")) {
      if (request.method === "PUT") return await this.recordRegion(request, parts[3] ?? "");
      if (request.method === "DELETE") return await this.handedOn(request);
      return await this.recordedRegion();
    }
    if (path.endsWith("/evict")) return await this.evictHub(request);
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
    // The Worker's, which sets it on every connect: never the caller's.
    const region = request.headers.get(REGION_HEADER);
    if (isValidRegion(region)) att.rg = region;
    if (new URL(request.url).searchParams.get("cards") === "1") att.cd = true;
    if (takesDownloads(new URL(request.url).search)) att.dn = 1;
    if (takesMcp(new URL(request.url).search)) att.mc = 1;
    if (this.metrics) {
      this.hubId = hubId;
      att.cc = cleanCountry(request.headers.get(COUNTRY_HEADER));
      // The class only, never the User-Agent itself.
      const cls = classifyHubUserAgent(request.headers.get("User-Agent"));
      if (cls === "excluded") att.cl = "x";
      else if (cls === "stable" || cls === "redpill") att.cl = cls;
    }
    // The auth timeout is armed before the hub can answer.
    await this.armAlarm(now + AUTH_TIMEOUT_MS);
    this.ctx.acceptWebSocket(server, [TAG_HUB]);
    this.save(server, att);
    server.send(JSON.stringify({ t: "challenge", v: 1, challenge, ts: now }));
    return new Response(null, { status: 101, webSocket: client });
  }

  private async tunnel(request: Request): Promise<Response> {
    const carried = carriedHello(request);
    // The Worker refuses these: one here all the same is never taken for a tunnel with no hello.
    if (carried === "malformed") return new Response("bad hello\n", { status: 400 });
    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    // A browser that offered subprotocols fails the WebSocket unless one is answered, so a refusal answers it too: the
    // device then reads why.
    const headers: Record<string, string> = { [CARRIES_HEADER]: "1", ...(carried ? { "Sec-WebSocket-Protocol": CARRIED_PROTOCOL } : {}) };
    const refuse = (code: number, reason: string): Response => {
      // Accepted and closed at once, so browsers can read the reason. Not
      // hibernatable: such a socket lives for one close handshake, and the
      // runtime tears its TCP connection down at once (a hibernatable one
      // lingers after the handshake: ~10 s in workerd, 5-15 s at
      // Cloudflare's edge).
      server.accept();
      safeClose(server, code, reason);
      return new Response(null, { status: 101, webSocket: client, headers });
    };
    const hub = this.hub();
    if (!hub) return noHub(refuse(CODE.HUB_OFFLINE, "hub offline"));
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
    // Card streams hold slots of the hub's cap too: a hub refuses a relay that opens more than it announced.
    if (open.length + this.liveCards.size >= this.cfg.maxStreams) {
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
    const id = this.nextStreamId(hub.ws, hubAtt);

    const window = this.openWindow(now);
    this.ctx.acceptWebSocket(server, [TAG_DEVICE, streamTag(id)]);
    const devAtt: DeviceAttachment = { r: "dev", s: "open", id, cr: WINDOW, ow: 0, dr: 0, w: window, ip, at: now };
    if (this.metrics) Object.assign(devAtt, { mo: now, mf: 0, mb: 0, hf: 0, hb: 0 });
    this.save(server, devAtt);
    this.index().devices.set(id, server);
    safeSend(hub.ws, encode({ kind: "open", stream: id, window }));
    if (this.metrics) {
      this.hubId = hubAtt.id;
      const country = cleanCountry(request.headers.get(COUNTRY_HEADER));
      this.quietly(() => this.emit("tunnel_open", { activeClients: open.length + (evict ? 0 : 1), country }, hubAtt));
    }
    // A hub that went quiet may be gone without a close: ask it. The Ping goes now; the device's upgrade never waits
    // for the alarm behind it to reach storage.
    this.untilDone(this.probeIfQuiet(hub.ws, hubAtt));
    // Its hello came with the upgrade: on to the hub now, as the first message it would otherwise be a round trip later.
    if (carried) {
      this.onDeviceMessage(server, devAtt, carried.slice().buffer);
      this.flushIfIdle();
    }
    return new Response(null, { status: 101, webSocket: client, headers });
  }

  /** The next free stream id, tunnels' and cards' alike, saved on the hub's attachment. */
  private nextStreamId(ws: WebSocket, att: HubAttachment): number {
    let id = att.ns >>> 0;
    for (;;) {
      if (id !== 0 && !this.device(id) && !this.cards.has(id)) break;
      id = (id + 1) >>> 0;
    }
    att.ns = (id + 1) >>> 0;
    this.save(ws, att);
    return id;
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

  /** Where the hub's and the devices' sockets are (`sockets`), read from the object's own once after a hibernation. */
  private index(): { hub: WebSocket | null; devices: Map<number, WebSocket> } {
    if (this.sockets) return this.sockets;
    const found = { hub: null as WebSocket | null, devices: new Map<number, WebSocket>() };
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = this.att(ws);
      if (att?.r === "hub" && att.s === "authed") found.hub ??= ws;
    }
    for (const ws of this.ctx.getWebSockets(TAG_DEVICE)) {
      const att = this.att(ws);
      if (att?.r === "dev" && att.s === "open") found.devices.set(att.id, ws);
    }
    return (this.sockets = found);
  }

  /** `ws` is done: no longer looked up. */
  private unindex(ws: WebSocket, att: Attachment): void {
    if (!this.sockets) return;
    if (att.r === "hub") {
      if (this.sockets.hub === ws) this.sockets.hub = null;
    } else if (this.sockets.devices.get(att.id) === ws) this.sockets.devices.delete(att.id);
  }

  /** The authenticated hub, if one is connected. */
  private hub(): { ws: WebSocket; att: HubAttachment } | null {
    const ws = this.index().hub;
    if (!ws) return null;
    const att = this.att(ws);
    return att?.r === "hub" && att.s === "authed" ? { ws, att } : null;
  }

  /** The open device socket of stream `id`. */
  private device(id: number): { ws: WebSocket; att: DeviceAttachment } | null {
    const ws = this.index().devices.get(id);
    if (!ws) return null;
    const att = this.att(ws);
    return att?.r === "dev" && att.s === "open" && att.id === id ? { ws, att } : null;
  }

  private flow(stream: number, now: number): Flow {
    let flow = this.flows.get(stream);
    if (!flow) {
      flow = {
        queue: [],
        queued: 0,
        queuedSince: now,
        inflight: [],
        inflightBytes: 0,
        inflightCost: 0,
        progressAt: now,
        lastBuffered: 0,
      };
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
   * (every hub answers Pong) and has PROBE_TIMEOUT_MS to say anything. The Ping is sent before anything is awaited, so
   * a caller need not wait for the alarm.
   */
  private async probeIfQuiet(ws: WebSocket, att: HubAttachment): Promise<void> {
    const now = Date.now();
    if (att.pr !== 0 || now - att.hd <= this.cfg.pingIntervalMs) return;
    att.pr = now;
    this.save(ws, att);
    safeSend(ws, encode({ kind: "ping", nonce: randomBytes(8) }));
    try {
      // Unconfirmed: nothing sent meanwhile (a device's upgrade, frames) is held back until the alarm is on disk.
      await this.armAlarm(now + PROBE_TIMEOUT_MS, { allowUnconfirmed: true });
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

  /**
   * Sets the alarm to `at` unless it is due sooner. In the evictions' order: an earlier alarm set between the read and
   * the write would be lost. Never called from what runs in that order already: waiting for its turn there would
   * never end.
   */
  private armAlarm(at: number, options?: DurableObjectSetAlarmOptions): Promise<void> {
    return this.inEvictionOrder(async () => {
      const current = await this.ctx.storage.getAlarm();
      if (current === null || current > at) await this.ctx.storage.setAlarm(at, options);
    });
  }

  /**
   * One-shot deadlines: hubs that have not answered their challenge, a hub
   * that has not answered its liveness probe, one whose directory is still to
   * be told its region, regions a hub left that are still to be told, and the
   * takeover bucket's expiry. Re-armed only for what is still due; never recurs
   * on its own.
   */
  override async alarm(): Promise<void> {
    const now = Date.now();
    const due = (at: number) => at - now <= ALARM_SLACK_MS;
    let dead: string | undefined;
    let deadHub: WebSocket | undefined;
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = this.att(ws);
      if (att?.r !== "hub") continue;
      // Neither answered in time: its socket may be black-holed, so it is told nothing (`dead`). A bye or close
      // queued on such a socket keeps this object awake, and billed, until TCP gives up on it (8 to 15 minutes).
      if (att.s === "pending" && due(att.at + AUTH_TIMEOUT_MS)) {
        this.bye(ws, att, CODE.AUTH_FAILED, "no answer to the challenge", { dead: true });
        dead ??= "dead pending hub";
      } else if (att.s === "authed" && att.pr !== 0 && due(att.pr + PROBE_TIMEOUT_MS)) {
        this.bye(ws, att, CODE.HEARTBEAT_TIMEOUT, "no heartbeat", { dead: true });
        dead = "dead hub";
        deadHub = ws;
      } else if (att.s === "authed" && att.pu !== undefined && due(att.pu)) {
        this.untilDone(this.publishRegion(ws));
      }
    }
    // Whether or not the hub that moved here is still connected.
    let tell = false;
    await this.editEvictions((kept) => {
      if (kept === null || !due(kept.due)) return kept;
      tell = true;
      const tries = kept.tries + 1;
      return { ...kept, tries, due: now + evictRetryMs(tries) };
    });
    if (tell) this.untilDone(this.sendEvictions());
    await this.forgetTakeoverIfFull(now);
    await this.sweepGuards(now);
    await this.rearm();
    this.maybeHeartbeat();
    this.flushIfIdle();
    // Last: nothing runs after an abort. What was re-armed is made durable first (an abort breaks the output gate).
    if (dead && !this.hasPeers()) {
      await this.settleStorage();
      this.resetIfNoPeers(dead);
    } else if (deadHub) {
      // A peer keeps the object for now: the dead hub's close is watched, and the object resets once it goes unanswered.
      this.watchClose(deadHub);
    }
  }

  /** Waits for the writes made so far to reach storage, where the runtime offers it (tests' doubles may not). */
  private async syncStorage(): Promise<void> {
    try {
      await this.ctx.storage.sync?.();
    } catch {
      // Not durable: the worst is an extra alarm wake or a takeover bucket kept a little longer.
    }
  }

  /**
   * Before a reset: waits for every guard write queued so far (a card's verdict settles after its caller may already
   * have its answer, so the card can be gone while its `fail` is still queued), and any queued meanwhile, then for
   * storage, until no guard work was queued while storage was awaited. What follows it up to the abort must not await:
   * a reset never cuts off a verdict's write.
   */
  private async settleStorage(): Promise<void> {
    for (;;) {
      let chain: Promise<unknown>;
      do {
        chain = this.guardChain;
        await chain;
      } while (chain !== this.guardChain);
      await this.syncStorage();
      if (chain === this.guardChain) return;
    }
  }

  /**
   * Deletes the takeover bucket once it is full again: nothing left worth keeping about this hub. A dead-socket
   * reset's cooldown past its time goes too, here and only here: no alarm is ever set for it alone.
   */
  private async forgetTakeoverIfFull(now: number): Promise<void> {
    const takeover = await this.ctx.storage.get<{ tokens: number; at: number }>(TAKEOVER_KEY);
    if (takeover && new Bucket(TAKEOVER.burst, TAKEOVER.everyMs, takeover.at, takeover.tokens).fullAt() - now <= ALARM_SLACK_MS) {
      await this.ctx.storage.delete(TAKEOVER_KEY);
    }
    const shed = await this.ctx.storage.get<number>(SHED_KEY);
    if (shed !== undefined && (typeof shed !== "number" || now - shed >= SHED_COOLDOWN_MS)) {
      await this.ctx.storage.delete(SHED_KEY);
    }
  }

  /**
   * What a reset for a dead socket must wait for: open device tunnels and cards in flight (a reset would cut either
   * off mid-transfer).
   */
  private transfers(): number {
    return this.openDevices().length + this.liveCards.size;
  }

  /** Whether any peer is still worth this object's life: a hub socket not done, or an open device stream. */
  private hasPeers(): boolean {
    if (this.liveCards.size > 0) return true;
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = this.att(ws);
      if (att?.r === "hub" && att.s !== "done") return true;
    }
    return this.openDevices().length > 0;
  }

  /**
   * After a dead socket's teardown, with no peer left: resets the object at once (`ctx.abort`), so the runtime drops
   * the dead socket's stuck write instead of keeping the object awake for it until TCP gives up. Its storage (the
   * alarm, the takeover bucket) is already as it must be: the alarm is not retried. A runtime without `abort` (tests'
   * doubles) carries on as before. Whether it aborted (it does not return then: nothing runs after it).
   */
  private resetIfNoPeers(reason: string): boolean {
    if (this.hasPeers()) return false;
    this.clearMemory();
    return this.abortIfSupported(reason);
  }

  /** Drops every timer and what is held in memory only, before a reset. */
  private clearMemory(): void {
    if (this.pumpTimer !== undefined) clearTimeout(this.pumpTimer);
    this.pumpTimer = undefined;
    if (this.flushTimer !== undefined) clearTimeout(this.flushTimer);
    this.flushTimer = undefined;
    if (this.closeWatchTimer !== undefined) clearTimeout(this.closeWatchTimer);
    this.closeWatchTimer = undefined;
    this.closingSockets.clear();
    this.deadSocket = false;
    this.dirty.clear();
    this.flows.clear();
    this.heldFromDevices = 0;
    this.heldToDevices = 0;
    this.heldToCards = 0;
    this.sockets = null;
  }

  private abortIfSupported(reason: string): boolean {
    if (typeof this.ctx.abort !== "function") return false;
    this.ctx.abort(reason, { retryAlarm: false });
    return true;
  }

  /** The pump's dead-socket teardown, out of the timer: the alarm set to what is still due, then a reset if no peer. */
  private async afterDeadSocket(reason: string): Promise<void> {
    if (this.hasPeers()) return;
    try {
      await this.forgetTakeoverIfFull(Date.now());
      await this.rearm();
    } catch {
      // Storage failed: the alarm still set covers it (it re-arms from the sockets).
    }
    if (this.hasPeers()) return;
    await this.settleStorage();
    this.resetIfNoPeers(reason);
  }

  /** Keeps the object's event alive until `work` ends, where the runtime offers it; never an unhandled rejection. */
  private untilDone(work: Promise<unknown>): void {
    const settled = work.catch(() => {});
    const state = this.ctx as { waitUntil?: (promise: Promise<unknown>) => void };
    if (typeof state.waitUntil === "function") state.waitUntil(settled);
  }

  // ------------------------------------------------------------ unanswered closes

  /** Closes `ws` and watches its close (`watchClose`). */
  private closeAndWatch(ws: WebSocket, code: number, reason: string): void {
    if (safeClose(ws, code, reason)) this.watchClose(ws);
  }

  /**
   * Gives a socket this relay closed `closeConfirmMs` to answer its close, from now. One timer covers every
   * unanswered close, armed for the earliest deadline only while there is one: a peer that answers clears it, so a
   * healthy close costs nothing after it.
   */
  private watchClose(ws: WebSocket): void {
    if (isClosed(ws) || this.closingSockets.has(ws)) return;
    const now = Date.now();
    this.closingSockets.set(ws, now + this.cfg.closeConfirmMs);
    // A timer already armed is for an earlier deadline: every new one is later.
    if (this.closeWatchTimer === undefined) this.armCloseWatch(now);
  }

  /** Arms the close watch for the earliest deadline left, or leaves it cleared when none is. */
  private armCloseWatch(now: number): void {
    if (this.closeWatchTimer !== undefined) clearTimeout(this.closeWatchTimer);
    this.closeWatchTimer = undefined;
    let next: number | undefined;
    for (const deadline of this.closingSockets.values()) next = next === undefined ? deadline : Math.min(next, deadline);
    if (next === undefined) return;
    // Never further out than one close's time, whatever the clock did since.
    const delay = Math.min(this.cfg.closeConfirmMs, Math.max(1, next - now));
    this.closeWatchTimer = setTimeout(() => this.closeWatchExpired(), delay);
  }

  /** `ws` finished its close (or broke): no longer watched, and the timer moves to the next deadline, or goes. */
  private closeAnswered(ws: WebSocket): void {
    if (this.closingSockets.delete(ws)) this.armCloseWatch(Date.now());
  }

  /**
   * A close still unanswered past its own deadline: its peer is black-holed, and the close frame queued on it keeps
   * this object awake until TCP gives up (8 to 15 minutes). The object resets once no device tunnel is open. Closes
   * still within their time stay watched.
   */
  private closeWatchExpired(): void {
    this.closeWatchTimer = undefined;
    const now = Date.now();
    let expired = false;
    for (const [ws, deadline] of this.closingSockets) {
      if (isClosed(ws)) {
        this.closingSockets.delete(ws);
      } else if (deadline <= now || deadline - now > this.cfg.closeConfirmMs) {
        // Past its time, or set by a clock that has since gone back: no close waits longer than closeConfirmMs.
        this.closingSockets.delete(ws);
        expired = true;
      }
    }
    this.armCloseWatch(now);
    if (!expired) return;
    this.deadSocket = true;
    this.shedIfDrained("dead socket close timeout");
  }

  /** With a dead socket known and no device tunnel left open: the reset, out of the current event. */
  private shedIfDrained(reason = "deferred dead socket shed"): void {
    if (this.deadSocket && !this.shedding && this.transfers() === 0) this.untilDone(this.shedDeadSocket(reason));
  }

  /**
   * Resets the object (`ctx.abort`) for a dead socket's stuck write, so it stops keeping the object awake. Never while
   * a device tunnel is open or a card is in flight (it would lose its transfer): it waits for the last one to close. An authenticated hub is
   * dropped with it and reconnects, so this is done at most once per SHED_COOLDOWN_MS (persisted). The alarm is set to
   * what is still due and made durable first. Nothing is given up before the last check that no tunnel opened: a
   * tunnel that did keeps the object, the cooldown written for this attempt is taken back, and the reset waits for it
   * to close. Whether it aborted (nothing runs after a real abort).
   */
  private async shedDeadSocket(reason: string): Promise<boolean> {
    if (this.shedding || this.transfers() > 0 || typeof this.ctx.abort !== "function") return false;
    this.shedding = true;
    try {
      const now = Date.now();
      const last = await this.ctx.storage.get<number>(SHED_KEY);
      if (typeof last === "number" && now - last < SHED_COOLDOWN_MS) {
        // Reset not long ago: this socket is left to the runtime rather than reset again, and further closes do not
        // retry it until another dead socket is found.
        this.deadSocket = false;
        return false;
      }
      if (this.transfers() > 0) return false;
      // The hub's cohort hash is worked out now, so its offline point is written at once at the reset, not queued.
      const hub = this.hub();
      if (hub && this.metrics && hub.att.cl !== "x") await this.metrics.cohort(hub.att.id).catch(() => null);
      if (this.transfers() > 0) return false;
      await this.ctx.storage.put(SHED_KEY, now);
      await this.forgetTakeoverIfFull(now);
      await this.rearm();
      await this.settleStorage();
      if (this.transfers() > 0) {
        // A tunnel opened while storage was awaited: it keeps the object. This attempt's cooldown is taken back, so
        // the reset still happens once that tunnel closes.
        if (typeof last === "number") await this.ctx.storage.put(SHED_KEY, last);
        else await this.ctx.storage.delete(SHED_KEY);
        await this.syncStorage();
        return false;
      }
      // Nothing is awaited from here: no tunnel can open before the abort.
      const current = this.hub();
      if (current && this.metrics) this.quietly(() => this.hubOffline(current.ws));
      this.clearMemory();
      return this.abortIfSupported(reason);
    } finally {
      this.shedding = false;
    }
  }

  /** Sets the alarm to the next deadline still ahead, or clears it: never while the evictions are being changed. */
  private rearm(): Promise<void> {
    return this.inEvictionOrder(() => this.rearmInOrder());
  }

  /** {@link rearm}, for what runs in the evictions' order already: waiting for its turn there would never end. */
  private async rearmInOrder(): Promise<void> {
    const [takeover, sweep, evictions] = await Promise.all([
      this.ctx.storage.get<{ tokens: number; at: number }>(TAKEOVER_KEY),
      this.ctx.storage.get<unknown>(GUARD_SWEEP_KEY),
      this.ctx.storage.get<unknown>(EVICT_KEY),
    ]);
    let next: number | null = null;
    const consider = (at: number) => {
      next = next === null ? at : Math.min(next, at);
    };
    if (takeover) consider(new Bucket(TAKEOVER.burst, TAKEOVER.everyMs, takeover.at, takeover.tokens).fullAt());
    if (typeof sweep === "number") consider(sweep);
    const pending = asEvictions(evictions);
    if (pending) consider(pending.due);
    // The sockets last, nothing awaited after them: a deadline marked while storage was read is not lost.
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = this.att(ws);
      if (att?.r !== "hub") continue;
      if (att.s === "pending") consider(att.at + AUTH_TIMEOUT_MS);
      if (att.s !== "authed") continue;
      if (att.pr !== 0) consider(att.pr + PROBE_TIMEOUT_MS);
      if (att.pu !== undefined) consider(att.pu);
    }
    if (next === null) await this.ctx.storage.deleteAlarm();
    else await this.ctx.storage.setAlarm(Math.max(next, Date.now() + 1));
  }

  // ------------------------------------------------------------ the directory
  //
  // Which region a hub is in, for callers that do not know (src/locate.ts). The object that has the hub tells the
  // directory once the hub has proved its key, never before: anyone can dial a hub's id. The connection that
  // authenticated last stands, whichever order its news arrives in, and the object in the region the hub left drops
  // the older one: a hub is never served from two regions. Between regions the directory's revision says which is the
  // older, not their clocks.
  //
  // A move and the region it left are recorded in one write. The directory names that region in its answer, and to
  // every later claim, until the object the hub moved to says it has it in its own storage. If that word never comes
  // (an object was reset, the hub is gone), the directory's alarm tells the region itself: a lost answer never leaves
  // an old connection live.

  /** The directory's record of where the hub is; `{"region":null}`: none, or the hub is connected to this very object. */
  private async recordedRegion(): Promise<Response> {
    const record = asRegionRecord(await this.ctx.storage.get<unknown>(REGION_KEY));
    return Response.json(this.hub() ? { region: null } : (record ?? { region: null }));
  }

  /**
   * A hub authenticated in `region` at `at`, says its object there. Answers whether that is its newest connection
   * (`current`) and, when it is, the revision it stands at and the regions the hub left that this object still keeps
   * (`left`; `handedOn` ends that). The time is kept at every newer connection, the region changed or not: this object
   * is soon forgotten from memory, and an older connection's news may come long after. The revision counts moves only.
   */
  private async recordRegion(request: Request, hubId: string): Promise<Response> {
    const claim = (await request.json().catch(() => null)) as { region?: unknown; at?: unknown } | null;
    const region = claim?.region;
    const claimed = claim?.at;
    if (!isValidRegion(region) || typeof claimed !== "number" || !Number.isFinite(claimed)) {
      return Response.json({ error: "bad region" }, { status: 400 });
    }
    // Never past this object's own clock: one that runs ahead must not outrank the hub's next connection.
    const at = Math.min(claimed, Date.now());
    const answer = await this.changeRecord((record) => {
      const moved = record?.region !== region;
      const newest = record?.updatedAt ?? 0;
      if (moved && at < newest) return null;
      // A hub connected to this object itself (from before regions, or through a Worker from then).
      const here = this.hub();
      if (here && authedAt(here.att) > at) return null;
      if (here) this.replaceHub(here);
      const rev = (record?.rev ?? 0) + (moved ? 1 : 0);
      return {
        record: moved || at > newest ? { region, rev, updatedAt: at } : record,
        left: moved && record ? { region: record.region, object: regionalObject(this.env, record.region, hubId), rev, at } : null,
        // Its object replaced what it had of this hub when the hub authenticated there.
        returned: region,
      };
    });
    this.flushIfIdle();
    return Response.json(answer ? { current: true, ...answer } : { current: false });
  }

  /**
   * Changes the record to `change`'s answer (null: nothing changes), and what is kept of the regions the hub left with
   * it: `left` is added, `returned` (where the hub is now) taken out. Answers the revision and all that is still kept.
   */
  private changeRecord(
    change: (record: RegionRecord | null) => { record: RegionRecord; left: Eviction | null; returned: Region | null } | null,
  ): Promise<Claimed | null> {
    return this.inEvictionOrder(async () => {
      const { storage } = this.ctx;
      const [stored, evictions, alarm] = await Promise.all([
        storage.get<unknown>(REGION_KEY),
        storage.get<unknown>(EVICT_KEY),
        storage.getAlarm(),
      ]);
      const before = asRegionRecord(stored);
      const kept = asEvictions(evictions);
      const changed = change(before);
      if (!changed) return null;
      const { record, left: gone, returned } = changed;
      const left = (kept?.left ?? []).filter((e) => e.region !== returned && e.region !== gone?.region);
      if (gone) left.push(gone);
      // Nothing is awaited between these writes: storage takes them all or none, so a move is never kept without the
      // region it left, nor that without its alarm.
      const writes: Promise<unknown>[] = [];
      if (record !== before) writes.push(storage.put(REGION_KEY, record));
      if (gone) {
        const due = Date.now() + PUBLISH_RETRY_MS;
        writes.push(storage.put(EVICT_KEY, { due, tries: 0, left } satisfies Evictions));
        if (alarm === null || alarm > due) writes.push(storage.setAlarm(due));
      } else if (kept && left.length !== kept.left.length) {
        // Its time stands: claims asked again and again must not put off this object's own try.
        writes.push(left.length > 0 ? storage.put(EVICT_KEY, { ...kept, left }) : storage.delete(EVICT_KEY));
      }
      await Promise.all(writes);
      if (kept && left.length === 0) await this.rearmInOrder();
      return { rev: record.rev, left };
    });
  }

  /** The object the hub moved to has these regions it left in its own storage: they are its to tell from now on. */
  private async handedOn(request: Request): Promise<Response> {
    const { left } = ((await request.json().catch(() => null)) ?? {}) as { left?: unknown };
    if (!Array.isArray(left) || !left.every(isEviction)) return Response.json({ error: "bad regions" }, { status: 400 });
    if (await this.forgetEvictions(left)) await this.rearm();
    return Response.json({ ok: true });
  }

  /**
   * The hub moved to another region, the directory's revision `rev`, with a connection that authenticated at `at`: an
   * older connection of it here is replaced, a newer one stays. Which is older is the revisions' to say. Until the
   * directory has given this one its own, only a time that is plainly older is enough: otherwise the caller is to ask
   * again (409).
   */
  private async evictHub(request: Request): Promise<Response> {
    const { at, rev } = ((await request.json().catch(() => null)) ?? {}) as { at?: unknown; rev?: unknown };
    if (typeof at !== "number" || !Number.isFinite(at) || typeof rev !== "number" || !Number.isFinite(rev)) {
      return Response.json({ error: "bad eviction" }, { status: 400 });
    }
    const hub = this.hub();
    if (!hub) return Response.json({ evicted: false });
    const { rv } = hub.att;
    if (rv === undefined ? authedAt(hub.att) > at : rv >= rev) {
      return Response.json({ evicted: false }, { status: rv === undefined ? 409 : 200 });
    }
    this.replaceHub(hub);
    this.flushIfIdle();
    return Response.json({ evicted: true });
  }

  /** As a takeover on one object (`onAuth`): told why, its tunnels closed, and its close watched. */
  private replaceHub(hub: { ws: WebSocket; att: HubAttachment }): void {
    this.bye(hub.ws, hub.att, CODE.REPLACED, REPLACED_REASON);
    this.watchClose(hub.ws);
  }

  /**
   * Tells the hub's directory that the hub of `ws` is here, then the objects in the regions it left to let its old
   * connection go (`sendEvictions`). Told there is a newer connection elsewhere, this one goes instead. What fails is
   * tried again (`pu`, on the alarm) for as long as the hub is connected: until then devices that do not know its
   * region miss it.
   */
  private async publishRegion(ws: WebSocket): Promise<void> {
    const authed = (): HubAttachment | null => {
      const att = this.att(ws);
      return att?.r === "hub" && att.s === "authed" ? att : null;
    };
    const att = authed();
    if (!att) return;
    // The next try is put off before this one is made: the alarm never finds it due while it is under way.
    if (att.pu !== undefined) {
      att.pu = Date.now() + PUBLISH_RETRY_MS;
      this.save(ws, att);
    }
    if (this.publishing.has(ws)) return;
    this.publishing.add(ws);
    try {
      const claimed = att.rg ? await this.claimRegion(att.id, att.rg, authedAt(att)) : await this.claimHere(att.id, authedAt(att));
      if (claimed === "newer") {
        const hub = authed();
        if (hub) this.replaceHub({ ws, att: hub });
        this.flushIfIdle();
        return;
      }
      // Kept before anything else, and told even if this connection has been taken over or closed meanwhile.
      // What is still owed from before is tried at once too, its waits short again: the hub is back.
      const left = claimed?.left ?? [];
      const owed = await this.keepEvictions(left);
      this.published(ws, claimed?.rev);
      await Promise.all([left.length > 0 && this.confirmKept(att.id, left), owed && this.sendEvictions()]);
    } catch {
      const hub = authed();
      if (!hub) return;
      hub.pu = Date.now() + PUBLISH_RETRY_MS;
      this.save(ws, hub);
      await this.armAlarm(hub.pu);
    } finally {
      this.publishing.delete(ws);
    }
  }

  /** The directory knows where the hub of `ws` is, at its revision `rev` (none: it keeps no record of this hub). */
  private published(ws: WebSocket, rev: number | undefined): void {
    const att = this.att(ws);
    if (att?.r !== "hub" || att.s !== "authed") return;
    const armed = att.pu !== undefined;
    delete att.pu;
    if (rev !== undefined) att.rv = rev;
    if (!armed && rev === undefined) return;
    this.save(ws, att);
    // The alarm set for another try has nothing to do now.
    if (armed) this.untilDone(this.rearm());
  }

  /** Tells the directory the hub is in `region`. `newer`: the hub has connected elsewhere since. */
  private async claimRegion(hubId: string, region: Region, at: number): Promise<Claimed | "newer"> {
    // A directory made now, for a hub never seen before, is made near it.
    const answer = await canonicalStub(this.env, hubId, region).fetch(
      new Request(`https://do/v1/hub/${hubId}/region`, { method: "PUT", body: JSON.stringify({ region, at }) }),
    );
    if (!answer.ok) {
      await answer.body?.cancel();
      throw new Error(`status ${answer.status}`);
    }
    const { current, rev, left } = (await answer.json()) as { current?: unknown; rev?: unknown; left?: unknown };
    if (current !== true) return "newer";
    if (typeof rev !== "number" || !Array.isArray(left) || !left.every(isEviction)) throw new Error("bad answer from the directory");
    return { rev, left };
  }

  /**
   * Tells the directory that `left` is in this object's storage. Never tried again: until it hears, the directory names
   * them to the hub's next claim, and tells them itself.
   */
  private async confirmKept(hubId: string, left: Eviction[]): Promise<void> {
    try {
      const answer = await canonicalStub(this.env, hubId).fetch(
        new Request(`https://do/v1/hub/${hubId}/region`, { method: "DELETE", body: JSON.stringify({ left }) }),
      );
      await answer.body?.cancel();
    } catch {
      // The directory's alarm sees to it.
    }
  }

  /**
   * The hub came to the directory's own object, through a Worker from before regions. While it is here the record is
   * not read (`recordedRegion`). It stays for its revision, which must never start over, one move on. The region the
   * hub left is this object's own to tell: there is nobody to hand it to.
   */
  private async claimHere(hubId: string, at: number): Promise<Claimed | null> {
    const claimed = await this.changeRecord((record) => {
      if (!record) return null;
      const { region } = record;
      const rev = record.rev + 1;
      const updatedAt = Math.max(at, record.updatedAt);
      const left = { region, object: regionalObject(this.env, region, hubId), rev, at: updatedAt };
      return { record: { region, rev, updatedAt }, left, returned: null };
    });
    return claimed && { rev: claimed.rev, left: [] };
  }

  /**
   * Keeps in storage that the objects of `evictions`, which the hub left, are to be told; the alarm sees to it. The
   * waits between tries start over for all that is kept, new or not. Answers whether there is any. The directory's
   * answers may arrive out of order: what is owed a region for a later move stays, as told of the earlier one only, it
   * would keep the connection the later move left there.
   */
  private async keepEvictions(evictions: Eviction[]): Promise<boolean> {
    const due = Date.now() + PUBLISH_RETRY_MS;
    let owed = false;
    await this.editEvictions((kept) => {
      const left = kept?.left ?? [];
      const news = evictions.filter(({ region, rev }) => !left.some((e) => e.region === region && e.rev >= rev));
      owed = left.length + news.length > 0;
      return owed ? { due, tries: 0, left: [...left.filter((e) => !news.some((n) => n.region === e.region)), ...news] } : kept;
    });
    if (owed) await this.armAlarm(due);
    return owed;
  }

  /** Forgets exactly `done`: a later move out of the same region is news of its own. Whether nothing is left to tell. */
  private async forgetEvictions(done: Eviction[]): Promise<boolean> {
    let none = false;
    await this.editEvictions((kept) => {
      const left = (kept?.left ?? []).filter((e) => !done.some((d) => d.region === e.region && d.rev === e.rev));
      none = left.length === 0;
      return kept && left.length !== kept.left.length ? { ...kept, left } : kept;
    });
    return none;
  }

  /** Changes what is kept to `edit`'s answer (null: nothing); the same one back writes nothing. */
  private editEvictions(edit: (kept: Evictions | null) => Evictions | null): Promise<void> {
    return this.inEvictionOrder(async () => {
      const kept = asEvictions(await this.ctx.storage.get<unknown>(EVICT_KEY));
      const next = edit(kept);
      if (next === kept) return;
      if (next === null || next.left.length === 0) await this.ctx.storage.delete(EVICT_KEY);
      else await this.ctx.storage.put(EVICT_KEY, next);
    });
  }

  /** Runs `work` once every change before it is made ({@link evictionChain}). */
  private inEvictionOrder<T>(work: () => Promise<T>): Promise<T> {
    const run = this.evictionChain.then(work);
    this.evictionChain = run.catch(() => {});
    return run;
  }

  /**
   * Tells every region the hub left that has yet to hear. One is forgotten only once its object said it is done with
   * that connection; what fails stays for the alarm. The storage decides, not a socket: the hub that moved may be gone.
   */
  private async sendEvictions(): Promise<void> {
    if (this.evicting) return;
    this.evicting = true;
    try {
      const tried = new Set<string>();
      for (;;) {
        const kept = asEvictions(await this.ctx.storage.get<unknown>(EVICT_KEY));
        const next = kept?.left.find((e) => !tried.has(`${e.region} ${e.rev}`));
        if (!next) break;
        tried.add(`${next.region} ${next.rev}`);
        if (await this.tellLeft(next)) await this.forgetEvictions([next]);
      }
    } finally {
      this.evicting = false;
    }
    if (asEvictions(await this.ctx.storage.get<unknown>(EVICT_KEY)) === null) await this.rearm();
  }

  /** Whether the object of `eviction` is done with the connection it had. */
  private async tellLeft({ object, rev, at }: Eviction): Promise<boolean> {
    try {
      const answer = await objectStub(this.env, object).fetch(new Request("https://do/evict", { method: "POST", body: JSON.stringify({ rev, at }) }));
      await answer.body?.cancel();
      return answer.status === 200;
    } catch {
      return false;
    }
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
    this.flushIfIdle();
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
      this.bye(old.ws, old.att, CODE.REPLACED, REPLACED_REASON);
      // Often the very socket that died: if its close goes unanswered, the object resets once no tunnel is open.
      this.watchClose(old.ws);
    }
    current.s = "authed";
    current.hd = Date.now();
    current.pr = 0;
    current.aa = current.hd;
    // Until its directory is told (below), kept with it: a move is never forgotten half told.
    if (current.rg) current.pu = current.hd + PUBLISH_RETRY_MS;
    if (this.metrics) Object.assign(current, { ma: current.hd, mh: current.hd, mf: 0, mb: 0 });
    this.save(ws, current);
    this.index().hub = ws;
    this.hubBuffered = 0;
    this.hubProgressAt = Date.now();
    const placed = current.rg ? { region: current.rg } : {};
    safeSend(ws, JSON.stringify({ t: "welcome", v: 1, hub_id: current.id, replaced, ...placed, limits: limits(this.cfg) }));
    // It has proved its key: devices are sent here from now on. Never awaited, and tried again until it is told.
    this.untilDone(this.publishRegion(ws));
    if (this.metrics) {
      this.hubId = current.id;
      this.hubClass = classOf(current);
      this.heartbeatDue = current.hd + HEARTBEAT_INTERVAL_MS;
      const country = current.cc ?? "";
      this.quietly(() => this.emit("hub_online", { activeClients: this.openDevices().length, country }, current));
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
    const card = "stream" in frame ? this.cards.get(frame.stream) : undefined;
    if (card) return this.onCardFrame(ws, att, card, frame);
    switch (frame.kind) {
      case "data":
        return this.dataToDevice(ws, att, frame.stream, frame.payload);
      case "window":
        return this.grant(frame.stream, frame.credit);
      case "card-head":
        // A card already ended (timed out, its caller gone): nothing waits for it.
        return;
      case "card-open":
        return this.bye(ws, att, CODE.PROTOCOL, "a hub does not open streams");
      case "close": {
        const device = this.device(frame.stream);
        if (device) {
          const established = this.established(device.att);
          this.endDevice(device.ws, device.att);
          if (established) this.closeAndWatch(device.ws, sendable(frame.code), sanitizeReason(frame.reason));
          else safeClose(device.ws, sendable(frame.code), sanitizeReason(frame.reason));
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
    if (device.att.ow + cost > windowOf(device.att) + (device.att.sh ?? 0)) {
      return this.closeStream(stream, CODE.PROTOCOL, "data beyond the window", true);
    }
    const now = Date.now();
    // Only what the hub itself has in flight to devices counts here: devices
    // flooding the other direction cannot end the hub's streams. Nor does what
    // has drained since the last look: a full budget is read again first.
    if (this.heldToDevices + cost > MAX_HELD_TO_DEVICES) this.settleAll(now);
    if (this.heldToDevices + cost > MAX_HELD_TO_DEVICES) {
      return this.closeStream(stream, CODE.LIMIT, "relay buffer full", true);
    }
    if (!this.fairUse(payload.length, now)) return this.closeStream(stream, CODE.LIMIT, HUB_RATE_LIMIT, true);
    // The payload is a view into the hub's message, past its header: sent as is, no copy (only its own bytes go).
    if (!safeSend(device.ws, payload)) return this.closeStream(stream, CODE.GOING_AWAY, "device gone");
    device.att.ow += cost;
    if (this.metrics) countData(device.att, payload.length);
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
    const unsent = buffered(ws);
    // Bytes leaving the socket mid-frame are progress too: the stall clock restarts, and the pump keeps its fastest
    // beat while a large frame drains. A count that becomes readable again is no shrink (as the hub socket's).
    const shrank = unsent < flow.lastBuffered && flow.lastBuffered !== UNKNOWN_BUFFERED;
    flow.lastBuffered = unsent;
    if (shrank) flow.progressAt = now;
    const drained = flow.inflightBytes - unsent;
    let freedBytes = 0;
    let freedCost = 0;
    while (flow.inflight.length > 0 && freedBytes + flow.inflight[0]! <= drained) {
      const n = flow.inflight.shift()!;
      freedBytes += n;
      freedCost += dataCost(n);
    }
    if (freedCost === 0) return shrank;
    flow.inflightBytes -= freedBytes;
    flow.inflightCost -= freedCost;
    this.heldToDevices -= freedCost;
    flow.progressAt = now;
    this.handBack(stream, ws, att, freedCost);
    return true;
  }

  /** `settle` for every stream with bytes in flight. */
  private settleAll(now: number): void {
    for (const [stream, flow] of this.flows) {
      if (flow.inflight.length === 0) continue;
      const device = this.device(stream);
      if (device) this.settle(stream, device.ws, device.att, flow, now);
    }
  }

  /** Takes `bytes` from the hub's fair-use bucket: whether they may go. */
  private fairUse(bytes: number, now: number): boolean {
    this.hubBytes ??= new ByteBucket(this.cfg.hubBytesBurst, this.cfg.hubBytesPerSec, now);
    return this.hubBytes.take(bytes, now);
  }

  /** The hub granted `credit` more on `stream`: forward what waits. */
  private grant(stream: number, credit: number): void {
    const device = this.device(stream);
    if (!device) return;
    if (device.att.cr + credit > WINDOW) {
      return this.closeStream(stream, CODE.PROTOCOL, "credit beyond the window", true);
    }
    device.att.cr += credit;
    const now = Date.now();
    const flow = this.flows.get(stream);
    if (flow && flow.queue.length > 0) this.drainQueue(stream, device.att, flow, now);
    this.mark(device.ws, device.att);
    // A hub that grants is reading: other streams that waited for room in its socket go now, not a pump beat later.
    if (this.heldFromDevices > 0) this.drainWaiting(stream, now);
  }

  /** Forwards what every stream but `except` has queued, once the hub's socket holds nothing unsent. */
  private drainWaiting(except: number, now: number): void {
    const hub = this.hub();
    if (!hub || buffered(hub.ws) !== 0) return;
    for (const [stream, flow] of this.flows) {
      if (stream === except || flow.queue.length === 0) continue;
      const device = this.device(stream);
      if (device && this.drainQueue(stream, device.att, flow, now)) this.mark(device.ws, device.att);
    }
  }

  /** Whether the hub socket has room for `cost` more bytes now. */
  private hubHasRoom(hubWs: WebSocket, cost: number): boolean {
    return buffered(hubWs) + cost <= MAX_HUB_BUFFERED;
  }

  /** Sends queued device frames on `stream` while there is credit and room. Whether any went. */
  private drainQueue(stream: number, att: DeviceAttachment, flow: Flow, now: number): boolean {
    const hub = this.hub();
    if (!hub) return false;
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
    return sent;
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
    if (!this.fairUse(bytes.length, now)) return this.closeStream(stream, CODE.LIMIT, HUB_RATE_LIMIT);
    const existing = this.flows.get(stream);
    // What waits before it goes first, now if it can: no frame waits for a pump beat while the hub has credit and room.
    if (existing && existing.queue.length > 0 && this.drainQueue(stream, att, existing, now)) this.mark(ws, att);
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
    const now = Date.now();
    // A beat backed off (up to PUMP_MAX_MS) is brought forward: new bytes in flight are looked at within PUMP_MIN_MS.
    if (this.pumpTimer !== undefined) {
      if (this.pumpDueAt <= now + PUMP_MIN_MS) return;
      clearTimeout(this.pumpTimer);
    }
    this.schedulePump(PUMP_MIN_MS, now);
  }

  private schedulePump(delay: number, now: number): void {
    this.pumpDueAt = now + delay;
    this.pumpTimer = setTimeout(() => this.pump(), delay);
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
          // It is not reading: a bye would only queue behind what it never took.
          this.bye(hub.ws, hub.att, CODE.HEARTBEAT_TIMEOUT, reason, { dead: true });
          // Its backlog went with it: a successor starts from nothing.
          this.hubBuffered = 0;
          this.hubProgressAt = now;
          this.flushIfIdle();
          // A successor still authenticating keeps the object for now: the reset waits for the close to go unanswered.
          if (this.hasPeers()) this.watchClose(hub.ws);
          this.untilDone(this.afterDeadSocket(reason));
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
            this.stalledDevice(stream, device.ws, device.att, reason);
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
            this.closeStream(stream, CODE.IDLE_TIMEOUT, "the hub is not reading", true);
            continue;
          }
          busy = true;
        }
      }
      if (flow.queue.length === 0 && flow.inflight.length === 0) this.flows.delete(stream);
    }

    if (busy) {
      this.pumpDelay = progressed ? PUMP_MIN_MS : Math.min(this.pumpDelay * 2, PUMP_MAX_MS);
      this.schedulePump(this.pumpDelay, now);
    } else {
      this.flushIfIdle();
    }
  }

  /**
   * A device that has drained nothing for the write timeout (4008): its stream ends, the hub is told (Close), and
   * nothing more is sent to the device. On an established stream its socket is dead, and what was written to it keeps
   * this object awake until TCP gives up. With a hub on and no other tunnel open, the object then resets at once
   * (`shedDeadSocket`): no close is queued behind what it never read, unless the reset does not happen (the cooldown,
   * a tunnel that opened meanwhile, or a runtime without `abort`). With other tunnels open, the device gets its close
   * code and the reset waits for the last of them to close. A stream that never carried a real transfer only gets its
   * close code. With no hub, the object resets once no peer is left.
   */
  private stalledDevice(stream: number, ws: WebSocket, att: DeviceAttachment, reason: string): void {
    const established = this.established(att);
    this.endDevice(ws, att);
    const hub = this.hub();
    if (!hub) {
      this.untilDone(this.afterDeadSocket(reason));
      return;
    }
    safeSend(hub.ws, encode({ kind: "close", stream, code: CODE.IDLE_TIMEOUT, reason }));
    if (!established) {
      safeClose(ws, CODE.IDLE_TIMEOUT, reason);
      return;
    }
    this.deadSocket = true;
    if (this.transfers() > 0) {
      safeClose(ws, CODE.IDLE_TIMEOUT, reason);
      return;
    }
    this.untilDone(
      this.shedDeadSocket(reason).then((aborted) => {
        if (!aborted) safeClose(ws, CODE.IDLE_TIMEOUT, reason);
      }),
    );
  }

  /**
   * `cost` drained to the device: owed back to the hub, granted in coalesced Windows once a quarter of the stream's
   * window is owed. A grant also grows the window (`growth`) while it is under MAX_STREAM_WINDOW, so a stream that
   * moves bytes soon has a long pipe's worth in flight.
   */
  private handBack(stream: number, ws: WebSocket, att: DeviceAttachment, cost: number): void {
    att.dr += cost;
    if (att.dr >= grantAt(windowOf(att))) {
      // Window given back while idle is taken again if the budget still has room: the hub never stopped holding it.
      // What has no room is paid off first: that much of what drained is not granted again.
      this.regrow(att);
      const window = windowOf(att);
      const withheld = Math.min(att.sh ?? 0, att.dr);
      if (withheld > 0) att.sh = (att.sh ?? 0) - withheld;
      const bonus = (att.sh ?? 0) > 0 ? 0 : this.growth(window, att);
      const credit = att.dr - withheld + bonus;
      const hub = this.hub();
      if (hub && credit > 0) safeSend(hub.ws, encode({ kind: "window", stream, credit }));
      att.ow -= att.dr;
      att.dr = 0;
      att.sd = 1;
      if (bonus > 0) att.w = window + bonus;
    }
    this.mark(ws, att);
  }

  /**
   * How much a stream's window of `window` grows by at a grant: to four times its size, at most MAX_STREAM_WINDOW, and
   * only as far as the hub's WINDOW_GROWTH has room (what every open stream has past BASE_WINDOW, together).
   */
  private growth(window: number, self: DeviceAttachment): number {
    const want = Math.min(3 * window, MAX_STREAM_WINDOW - window);
    if (want <= 0) return 0;
    const own = Math.max(0, window - BASE_WINDOW);
    return Math.max(0, Math.min(want, WINDOW_GROWTH - own - this.grown(self, own + want, Date.now())));
  }

  /** Takes back into a stream's window what it gave to the hub's budget (`shrink`), as far as that has room now. */
  private regrow(att: DeviceAttachment): void {
    const given = att.sh ?? 0;
    if (given === 0) return;
    const window = windowOf(att);
    const own = Math.max(0, window - BASE_WINDOW);
    const room = WINDOW_GROWTH - own - this.grown(att, own + given, Date.now());
    const back = Math.max(0, Math.min(given, room, MAX_STREAM_WINDOW - window));
    att.w = window + back;
    att.sh = given - back;
  }

  /**
   * The window a new stream opens with: OPEN_WINDOW, or as much of it over BASE_WINDOW as WINDOW_GROWTH has left, and
   * as keeps all the credit the hub holds toward its devices within MAX_HELD_TO_DEVICES. It takes none back from
   * streams that have yet to use theirs: the hub still holds that credit, and may be about to.
   */
  private openWindow(now: number): number {
    const grown = this.grown(null, 0, now);
    let promised = BASE_WINDOW;
    for (const d of this.openDevices()) promised += windowOf(d.att) + (d.att.sh ?? 0);
    return BASE_WINDOW + Math.max(0, Math.min(OPEN_WINDOW - BASE_WINDOW, WINDOW_GROWTH - grown, MAX_HELD_TO_DEVICES - promised));
  }

  /**
   * What every open stream but `self` has past BASE_WINDOW, together. Growth no stream uses is given back first: an
   * idle one's always, and, when `want` would not fit otherwise, that of streams not established: a hub answers any
   * stranger's handshake, so a few bytes sent prove no use for it.
   */
  private grown(self: DeviceAttachment | null, want: number, now: number): number {
    let grown = 0;
    const unproven: { ws: WebSocket; att: DeviceAttachment }[] = [];
    for (const d of this.openDevices()) {
      const over = windowOf(d.att) - BASE_WINDOW;
      if (over <= 0 || d.att === self) continue;
      if (now - (d.att.la ?? d.att.at ?? 0) > STREAM_IDLE_MS) {
        this.shrink(d.ws, d.att);
        continue;
      }
      if (!this.established(d.att)) unproven.push(d);
      grown += over;
    }
    for (const d of unproven) {
      if (grown + want <= WINDOW_GROWTH) break;
      grown -= windowOf(d.att) - BASE_WINDOW;
      this.shrink(d.ws, d.att);
    }
    return grown;
  }

  /** Gives a stream's growth back to the hub's budget: its window is BASE_WINDOW again as its next grants pay it off. */
  private shrink(ws: WebSocket, att: DeviceAttachment): void {
    att.sh = (att.sh ?? 0) + windowOf(att) - BASE_WINDOW;
    att.w = BASE_WINDOW;
    this.mark(ws, att);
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
   * the last heartbeat, `activeAfter` the tunnels still open after it, and
   * `hub` that hub's attachment (its class, for metrics).
   */
  private endDevice(ws: WebSocket, att: DeviceAttachment, hubGone?: { activeAfter: number; hub: HubAttachment }): void {
    att.s = "done";
    this.save(ws, att);
    this.unindex(ws, att);
    this.dropFlow(att.id);
    if (this.metrics) this.quietly(() => this.tunnelClosed(att, hubGone));
    // The last tunnel closed while a dead socket waits for the reset.
    this.shedIfDrained();
  }

  /**
   * Ends a stream on both sides: the hub gets Close, the device the close code. `watch`: the hub's own doing (its data
   * or credit), so an established device's close is watched. A close for the device's own fault, or an eviction, is
   * never watched: anyone can open a tunnel and earn one.
   */
  private closeStream(stream: number, code: number, reason: string, watch = false): void {
    const device = this.device(stream);
    if (!device) return;
    const established = watch && this.established(device.att);
    this.endDevice(device.ws, device.att);
    if (established) this.closeAndWatch(device.ws, code, reason);
    else safeClose(device.ws, code, reason);
    const hub = this.hub();
    if (hub) safeSend(hub.ws, encode({ kind: "close", stream, code, reason }));
  }

  /** Closes every device stream, telling each why (the hub of `hub` is gone). */
  private closeAllDevices(code: number, reason: string, hub: HubAttachment): void {
    // The hub is gone: its cards with it (a 502 for those still waiting for a head).
    for (const card of [...this.cards.values()]) this.cardAbort(card, 502, null, "hub disconnected");
    const open = this.openDevices();
    let active = open.length;
    for (const { ws, att } of open) {
      active -= 1;
      const established = this.established(att);
      this.endDevice(ws, att, { activeAfter: active, hub });
      if (established) this.closeAndWatch(ws, code, reason);
      else safeClose(ws, code, reason);
    }
  }

  /** Whether `att`'s stream is established (`isEstablishedDevice`), counting what is in flight to it now. */
  private established(att: DeviceAttachment): boolean {
    return isEstablishedDevice(att, this.flows.get(att.id)?.inflightBytes ?? 0);
  }

  /** Every open device stream. */
  private openDevices(): { ws: WebSocket; att: DeviceAttachment }[] {
    const out: { ws: WebSocket; att: DeviceAttachment }[] = [];
    for (const ws of this.index().devices.values()) {
      const att = this.att(ws);
      if (att?.r === "dev" && att.s === "open") out.push({ ws, att });
    }
    return out;
  }

  /**
   * Tells a hub socket why it is being closed (`bye`), then closes it; an
   * authenticated hub takes its streams along (4012). `dead`: the socket
   * timed out (auth, probe, or not reading), so no bye is sent: on a
   * black-holed socket it would never leave, and would keep this object
   * awake until TCP gives up.
   */
  private bye(ws: WebSocket, att: HubAttachment, code: number, reason: string, opts?: { dead?: boolean }): void {
    const wasAuthed = att.s === "authed";
    if (wasAuthed && this.metrics) this.quietly(() => this.hubOffline(ws));
    att.s = "done";
    this.save(ws, att);
    this.unindex(ws, att);
    if (!opts?.dead) safeSend(ws, JSON.stringify({ t: "bye", code, reason }));
    safeClose(ws, code, reason);
    if (wasAuthed) this.closeAllDevices(CODE.HUB_GONE, "hub disconnected", att);
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string, _wasClean: boolean): Promise<void> {
    // The close must be answered explicitly (it is a no-op once the
    // runtime has answered it itself).
    safeClose(ws, isSendable(code) ? code : CODE.NORMAL, reason);
    this.closeAnswered(ws);
    this.gone(ws, code === 1006 ? null : code);
    this.shedIfDrained();
    this.flushIfIdle();
  }

  override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    safeClose(ws, CODE.GOING_AWAY, "");
    this.closeAnswered(ws);
    this.gone(ws, null);
    this.shedIfDrained();
    this.flushIfIdle();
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
      this.unindex(ws, att);
      if (wasAuthed) this.closeAllDevices(CODE.HUB_GONE, "hub disconnected", att);
    } else if (att.r === "dev" && att.s === "open") {
      this.endDevice(ws, att);
      // As the Rust relay: a device's own close code when it may be sent,
      // else 1000; 1001 when the socket just broke.
      const forHub = code === null ? CODE.GOING_AWAY : isSendable(code) ? code : CODE.NORMAL;
      const hub = this.hub();
      if (hub) safeSend(hub.ws, encode({ kind: "close", stream: att.id, code: forHub, reason: "device closed" }));
    }
  }

  // ------------------------------------------------------------ cards
  //
  // A card request (docs/protocol.md, "Cards"): the Worker checked its path,
  // method and sizes and built the head; here it becomes a short stream to the
  // hub (CardOpen), answered by a CardHead and Data frames, streamed to the
  // caller. Unlocks pass the brute-force guard first. Nothing of it outlives
  // the request but the guard's record.

  private async card(request: Request, isDownload: boolean): Promise<Response> {
    const env = this.env;
    const envelope = decodeCardEnvelope(new Uint8Array(await request.arrayBuffer()));
    const head = envelope ? decodeRequestHead(new TextDecoder().decode(envelope.head)) : null;
    // A download's head names `/d` or `/d/<filename>` (the Worker built it), never a card's subpath.
    const filename = head && isDownload ? downloadFilename(head.path) : null;
    if (!envelope || !head || (isDownload && filename === null)) {
      return isDownload ? downloadError(400, "bad download request") : cardError(env, 400, "bad card request");
    }
    const facts: CardRequestFacts = {
      method: head.method,
      subpath: head.path,
      cookie: head.headers.some(([name]) => name === "cookie"),
    };
    // Cards and downloads are opted in to apart: a hub that takes one is never sent the other.
    const takes = (att: HubAttachment) => (isDownload ? att.dn === 1 : att.cd === true);
    const refuse = () => (isDownload ? downloadOffline() : offlinePage(env));
    // A hub that is here but takes none is no reason to ask another region.
    const offline = () => (this.hub() ? refuse() : noHub(refuse()));
    const busy = () => (isDownload ? downloadBusy() : busyPage(env));
    const first = this.hub();
    if (!first || !takes(first.att)) return offline();
    if (this.cardsFull()) return busy();

    let guard: CardStream["guard"] = null;
    if (!isDownload && head.method === "POST" && head.path === "/unlock") {
      const tiers = requestAddressTiers(request);
      const key = await guardKey(first.att.id, head.token);
      const charged = await this.guarded(async () => {
        const now = Date.now();
        // Charges of unlocks still in flight count too: the record as they left it, in memory.
        const pending = this.pendingGuards.get(key) ?? { ...(await this.loadGuard(key)), inflight: 0, dirty: false };
        guardPrune(pending.record, now);
        const wait = guardWait(pending.record, tiers, now);
        if (wait > 0) return { wait, at: now, locks: [] };
        const locks = guardCharge(pending.record, tiers, now);
        // Not written yet: the hub's verdict decides whether it stands (settleGuard).
        pending.inflight += 1;
        this.pendingGuards.set(key, pending);
        return { wait: 0, at: now, locks };
      });
      // Held back at the edge: the hub never sees it.
      if (charged.wait > 0) return tooManyAttempts(env, charged.wait);
      guard = { key, tiers, at: charged.at, locks: charged.locks };
    }

    // The hub may have gone, or filled up, while the guard was read.
    const hub = this.hub();
    if (!hub || !takes(hub.att) || this.cardsFull()) {
      if (guard) this.settleGuard(guard, null);
      return hub && takes(hub.att) ? busy() : offline();
    }
    const { card, answer } = this.openCard(hub, envelope.head, envelope.body, {
      facts,
      download: isDownload ? { filename: filename || null } : null,
      mcp: null,
      maxBody: isDownload ? this.cfg.maxDownloadBytes : MAX_CARD_RESPONSE,
      window: isDownload ? downloadWindow(this.promisedToDownloads()) : CARD_WINDOW,
      cookieBase: `/c/${hub.att.id}/${head.token}`,
      servedAt: request.headers.get(CARD_ORIGIN_HEADER),
      guard,
    });
    this.awaitHead(card);
    // A hub that went quiet may be gone without a close: ask it (its streams, this one too, end if it is).
    await this.probeIfQuiet(hub.ws, hub.att);
    return answer;
  }

  /** The windows of the downloads open now, added up: each counts until its caller has read the last of it. */
  private promisedToDownloads(): number {
    let promised = 0;
    for (const card of this.liveCards) if (card.download) promised += card.window;
    return promised;
  }

  /**
   * Opens a card stream to `hub` (CardOpen: `head` and `body`) and counts it. Its caller's answer is the hub's head
   * ({@link cardHead}), or what ends it first ({@link cardAbort}).
   */
  private openCard(
    hub: { ws: WebSocket; att: HubAttachment },
    head: Uint8Array,
    body: Uint8Array,
    init: Pick<CardStream, "facts" | "download" | "mcp" | "maxBody" | "window" | "cookieBase" | "servedAt" | "guard">,
  ): { card: CardStream; answer: Promise<Response> } {
    const stream = this.nextStreamId(hub.ws, hub.att);
    const card: CardStream = {
      ...init,
      stream,
      answer: null,
      headTimer: undefined,
      idleTimer: undefined,
      drainTimer: undefined,
      lifeTimer: undefined,
      bodyless: false,
      expectedLength: null,
      controller: null,
      queue: [],
      queuedCost: 0,
      waiting: null,
      owed: 0,
      drained: 0,
      total: 0,
      complete: false,
      ended: false,
    };
    const answer = new Promise<Response>((resolve) => {
      card.answer = resolve;
    });
    this.cards.set(stream, card);
    this.liveCards.add(card);
    // However steadily the hub trickles, a card never keeps the object awake (or a dead socket's reset waiting) longer.
    card.lifeTimer = setTimeout(
      () => this.cardAbort(card, 504, CODE.IDLE_TIMEOUT, `${cardName(card)} lifetime`),
      card.download ? this.cfg.downloadLifetimeMs : CARD_LIFETIME_MS,
    );
    safeSend(hub.ws, encode({ kind: "card-open", stream, window: card.window, head, body }));
    return { card, answer };
  }

  /** The hub has the whole request: starts the clock on its head. */
  private awaitHead(card: CardStream): void {
    if (card.answer === null) return;
    card.headTimer = setTimeout(
      () => this.cardAbort(card, 504, CODE.IDLE_TIMEOUT, "no answer from the hub"),
      card.mcp ? MCP_HEAD_TIMEOUT_MS : CARD_HEAD_TIMEOUT_MS,
    );
  }

  /**
   * An MCP request (docs/protocol.md, "MCP"): the Worker checked it and built the head, which holds the caller's
   * credential. It goes to the hub as a card does; a body longer than CardOpen takes follows as Data frames. Nothing of
   * it is stored, and nothing outlives the request.
   */
  private async mcp(request: Request): Promise<Response> {
    const pieces = new Pieces(request.body);
    const prefix = await pieces.take(4);
    const headLen = prefix.length === 4 ? new DataView(prefix.buffer).getUint32(0) : 0;
    const headBytes = await pieces.take(Math.min(headLen, MAX_CARD_HEAD));
    const head = decodeRequestHead(new TextDecoder().decode(headBytes));
    const total = head ? mcpBodyLength(head.headers) : 0;
    if (!head || !(total >= 0 && total <= MAX_MCP_BODY)) {
      pieces.cancel();
      return mcpError("endpoint", 400, "bad MCP request");
    }
    const route = mcpHeadRoute(head.path);
    const body = await pieces.take(mcpOpening(total));
    const rest = total - body.length;

    const hub = this.hub();
    if (!hub || hub.att.mc !== 1) {
      pieces.cancel();
      return hub ? mcpOffline(route) : noHub(mcpOffline(route));
    }
    if (this.cardsFull() || (rest > 0 && this.mcpUploads.size >= MAX_MCP_UPLOADS)) {
      pieces.cancel();
      return mcpBusy(route);
    }
    // Anyone may know a hub's id: one address must not hold every place the hub has for long bodies.
    if (rest > 0 && fullTier([...this.mcpUploads], requestAddressTiers(request), MAX_MCP_UPLOADS_PER_ADDRESS, MAX_MCP_UPLOADS)) {
      pieces.cancel();
      return mcpTooManyUploads(route);
    }
    const { card, answer } = this.openCard(hub, headBytes, body, {
      facts: { method: head.method, subpath: head.path, cookie: false },
      download: null,
      mcp: { route, hubId: hub.att.id, origin: head.origin },
      maxBody: MAX_MCP_RESPONSE,
      window: CARD_WINDOW,
      cookieBase: "",
      servedAt: null,
      guard: null,
    });
    if (rest > 0) void this.mcpUpload(hub.ws, card, pieces, rest, addressKey(request));
    else this.awaitHead(card);
    await this.probeIfQuiet(hub.ws, hub.att);
    return answer;
  }

  /**
   * Passes on the `left` bytes of a body that did not fit CardOpen. The caller is read only as the hub's socket drains,
   * so one piece (64 KiB) is held here at most. No credit is counted: a whole body and its frames' overhead fit the
   * window every stream starts with (MAX_MCP_BODY, WINDOW), so the hub never has to grant any.
   */
  private async mcpUpload(ws: WebSocket, card: CardStream, pieces: Pieces, left: number, from: string): Promise<void> {
    const place = { key: from, at: Date.now() };
    this.mcpUploads.add(place);
    let idle: ReturnType<typeof setTimeout> | null = null;
    // Cancelled, the read that waits for the caller ends too.
    const stop = (status: number, code: number, reason: string, message = reason) => {
      this.cardAbort(card, status, code, reason, message);
      pieces.cancel();
    };
    // However steadily it trickles: a place among the uploads is never held longer.
    const deadline = setTimeout(
      () => stop(408, CODE.IDLE_TIMEOUT, "the request body took too long"),
      MCP_UPLOAD_TIMEOUT_MS,
    );
    try {
      while (left > 0) {
        idle = setTimeout(() => stop(408, CODE.IDLE_TIMEOUT, "the request body stopped"), CARD_IDLE_TIMEOUT_MS);
        // Whole pieces, however the caller cut its own: a frame's overhead is paid once per 64 KiB.
        const want = Math.min(left, MAX_CARD_BODY);
        const piece = await pieces.take(want);
        clearTimeout(idle);
        if (piece.length < want) return stop(400, CODE.GOING_AWAY, "the request body was cut short");
        const until = Date.now() + CARD_IDLE_TIMEOUT_MS;
        while (!card.ended && !card.complete && !this.hubHasRoom(ws, dataCost(piece.length))) {
          if (Date.now() >= until) return stop(504, CODE.IDLE_TIMEOUT, "the hub is not reading", "the hub did not answer in time");
          await new Promise((resolve) => setTimeout(resolve, PUMP_MAX_MS));
        }
        // The hub may answer, or end the stream, without the rest.
        if (card.ended || card.complete) return pieces.cancel();
        if (!this.fairUse(piece.length, Date.now())) return stop(503, CODE.LIMIT, HUB_RATE_LIMIT);
        safeSend(ws, encode({ kind: "data", stream: card.stream, payload: piece }));
        left -= piece.length;
      }
      this.awaitHead(card);
    } catch {
      // The caller left partway.
      stop(400, CODE.GOING_AWAY, "the request body was cut short");
    } finally {
      if (idle !== null) clearTimeout(idle);
      clearTimeout(deadline);
      this.mcpUploads.delete(place);
    }
  }

  /**
   * Whether the hub has no room for another card: 64 at once and never more than a quarter of its stream cap (`maxCardsPerHub`), and never past its stream cap with its tunnels. A card
   * counts until its caller has read the last of it (`liveCards`), not only until the hub's Close.
   */
  private cardsFull(): boolean {
    return (
      this.liveCards.size >= maxCardsPerHub(this.cfg.maxStreams) ||
      this.openDevices().length + this.liveCards.size >= this.cfg.maxStreams
    );
  }

  /** Runs the guard's storage work after whatever is already running: one record is never read twice at once. */
  private guarded<T>(work: () => Promise<T>): Promise<T> {
    const run = this.guardChain.then(work, work);
    this.guardChain = run.catch(() => {});
    return run;
  }

  /**
   * A card's guard record: from storage (`stored`), or, past GUARD_MAX_RECORDS, from memory (`mem`), or a fresh one,
   * kept in memory when this object already stores as many records as it may.
   */
  private async loadGuard(key: string): Promise<{ record: GuardRecord; stored: boolean; mem: boolean }> {
    const inMemory = this.memGuards.get(key);
    if (inMemory) return { record: inMemory, stored: false, mem: true };
    const value = await this.ctx.storage.get<unknown>(key);
    if (value !== undefined) return { record: asGuardRecord(value), stored: true, mem: false };
    const count = await this.guardCount();
    return { record: newGuardRecord(), stored: false, mem: count >= GUARD_MAX_RECORDS };
  }

  private async guardCount(): Promise<number> {
    const count = await this.ctx.storage.get<unknown>(GUARD_COUNT_KEY);
    return typeof count === "number" && Number.isInteger(count) && count >= 0 ? count : 0;
  }

  /** Keeps the record count; none left leaves no key behind. */
  private async setGuardCount(count: number): Promise<void> {
    if (count > 0) await this.ctx.storage.put(GUARD_COUNT_KEY, count);
    else await this.ctx.storage.delete(GUARD_COUNT_KEY);
  }

  private async addGuardCount(delta: number): Promise<void> {
    await this.setGuardCount(Math.max(0, (await this.guardCount()) + delta));
  }

  /**
   * Writes a card's guard record (or deletes it, empty), and makes sure the alarm will sweep it once it expires.
   * `stored`: it was read from storage; `mem`: it lives in memory only (the object is at GUARD_MAX_RECORDS).
   */
  private async saveGuard(key: string, record: GuardRecord, stored: boolean, mem: boolean): Promise<void> {
    if (mem) {
      this.memGuards.delete(key);
      if (guardEmpty(record)) return;
      if (this.memGuards.size >= GUARD_MAX_MEMORY) {
        const oldest = this.memGuards.keys().next().value;
        if (oldest !== undefined) this.memGuards.delete(oldest);
      }
      this.memGuards.set(key, record);
      return;
    }
    if (guardEmpty(record)) {
      if (stored) {
        await this.ctx.storage.delete(key);
        await this.addGuardCount(-1);
      }
      return;
    }
    await this.ctx.storage.put(key, record);
    if (!stored) await this.addGuardCount(1);
    const expiry = guardExpiry(record);
    // A pass under way that has already gone past this key must still see its expiry when it ends.
    const pass = asSweepPass(await this.ctx.storage.get<unknown>(GUARD_PASS_KEY));
    if (pass && (pass.earliest === null || expiry < pass.earliest)) {
      await this.ctx.storage.put(GUARD_PASS_KEY, { ...pass, earliest: expiry });
    }
    const sweep = await this.ctx.storage.get<unknown>(GUARD_SWEEP_KEY);
    if (typeof sweep !== "number" || expiry < sweep) {
      await this.ctx.storage.put(GUARD_SWEEP_KEY, expiry);
      await this.armAlarm(expiry);
    }
  }

  /**
   * The hub's verdict on a charged unlock (or none), applied after any guard work already queued, to the record in
   * memory its charge went to (PendingGuard). A verdict that stands (`fail`, `ok`) is written at once; no verdict gives
   * the charge back in memory and writes nothing, unless what was written last still holds charges since given back
   * and this is the last unlock in flight.
   */
  private settleGuard(guard: NonNullable<CardStream["guard"]>, verdict: CardAuth | null): void {
    this.untilDone(
      this.guarded(async () => {
        const pending = this.pendingGuards.get(guard.key);
        if (!pending) return;
        const now = Date.now();
        guardSettle(pending.record, guard.tiers, guard.at, verdict, guard.locks, now);
        guardPrune(pending.record, now);
        pending.inflight -= 1;
        const last = pending.inflight <= 0;
        if (last) this.pendingGuards.delete(guard.key);
        // No verdict writes nothing, not even a card-wide cooldown its charge started (guardSettle): what is stored is
        // what verdicts that stood left, their burst history included, so the next real failure starts it again. The
        // one exception: the last unlock in flight after another wrote mid-flight (`last && pending.dirty`) writes the
        // record as it stands, to take back refunded charges, and with it any cooldown this charge started.
        if (verdict === null && !(last && pending.dirty)) return;
        await this.saveGuard(guard.key, pending.record, pending.stored, pending.mem);
        pending.stored = !pending.mem && !guardEmpty(pending.record);
        pending.dirty = !last;
      }),
    );
  }

  /**
   * Deletes guard records nothing in them still matters for, once the earliest is due; keeps the time of the next.
   * One-shot, on the alarm: an idle hub with no unlocks costs nothing. A page at a time (no sweep ever holds every
   * record in memory), at most GUARD_SWEEP_PAGES pages per alarm. A pass that has more to read keeps where it stopped
   * and the earliest expiry so far (GUARD_PASS_KEY), and the next alarm comes soon and resumes there; a finished pass
   * forgets its cursor, recounts the records, and arms for the earliest expiry it saw. Only records the sweep changed
   * are written back.
   */
  private async sweepGuards(now: number): Promise<void> {
    const due = await this.ctx.storage.get<unknown>(GUARD_SWEEP_KEY);
    if (typeof due !== "number" || due - now > ALARM_SLACK_MS) return;
    await this.guarded(async () => {
      const resumed = asSweepPass(await this.ctx.storage.get<unknown>(GUARD_PASS_KEY));
      let cursor = resumed?.cursor;
      let earliest = resumed?.earliest ?? null;
      let alive = resumed?.alive ?? 0;
      let more = false;
      for (let page = 0; page < GUARD_SWEEP_PAGES; page += 1) {
        const records = await this.ctx.storage.list<unknown>({
          prefix: "cg:",
          limit: GUARD_SWEEP_PAGE,
          ...(cursor === undefined ? {} : { startAfter: cursor }),
        });
        for (const [key, value] of records) {
          cursor = key;
          const record = asGuardRecord(value);
          const before = JSON.stringify(record);
          guardPrune(record, now);
          if (guardEmpty(record)) {
            await this.ctx.storage.delete(key);
            // Unlocks of it in flight write it again (and count it) if a verdict stands.
            const pending = this.pendingGuards.get(key);
            if (pending) pending.stored = false;
            continue;
          }
          alive += 1;
          if (JSON.stringify(record) !== before) await this.ctx.storage.put(key, record);
          const expiry = guardExpiry(record);
          earliest = earliest === null ? expiry : Math.min(earliest, expiry);
        }
        more = records.size === GUARD_SWEEP_PAGE;
        if (!more) break;
      }
      // What lives in memory only is swept along.
      for (const [key, record] of this.memGuards) {
        guardPrune(record, now);
        if (guardEmpty(record)) this.memGuards.delete(key);
      }
      if (more && cursor !== undefined) {
        await this.ctx.storage.put(GUARD_PASS_KEY, { cursor, earliest, alive });
        await this.ctx.storage.put(GUARD_SWEEP_KEY, now + GUARD_SWEEP_AGAIN_MS);
        return;
      }
      await this.ctx.storage.delete(GUARD_PASS_KEY);
      await this.setGuardCount(alive);
      if (earliest === null) await this.ctx.storage.delete(GUARD_SWEEP_KEY);
      else await this.ctx.storage.put(GUARD_SWEEP_KEY, Math.max(earliest, now + ALARM_SLACK_MS + 1));
    });
  }

  /** A frame from the hub on a card stream. Anything out of order ends that stream (4000, a 502), never the hub. */
  private onCardFrame(ws: WebSocket, att: HubAttachment, card: CardStream, frame: Frame): void {
    switch (frame.kind) {
      case "card-head":
        return this.cardHead(card, frame.status, frame.head);
      case "data":
        if (frame.payload.length > MAX_FRAME) return this.bye(ws, att, CODE.PROTOCOL, "frame larger than max_frame");
        return this.cardData(card, frame.payload);
      case "close":
        if (frame.code === CODE.NORMAL && card.answer === null) return this.cardComplete(card);
        return this.cardAbort(card, 502, null, `the hub ended the ${cardName(card)}`);
      case "window":
        // The request body went whole in CardOpen, or fits the window it started with (mcpUpload): nothing waits for
        // credit toward the hub.
        return;
      case "card-open":
      case "open":
        return this.bye(ws, att, CODE.PROTOCOL, "a hub does not open streams");
      case "ping":
      case "pong":
        return;
    }
  }

  private cardHead(card: CardStream, status: number, headBytes: Uint8Array): void {
    if (card.answer === null) return this.cardAbort(card, 502, CODE.PROTOCOL, `a second ${cardName(card)} head`);
    const pairs = decodeAnswerHead(headBytes);
    if (pairs === null || !isCardStatus(status)) return this.cardAbort(card, 502, CODE.PROTOCOL, `bad ${cardName(card)} head`);
    let headers: Headers;
    if (card.mcp) {
      const { route, origin, hubId } = card.mcp;
      const filtered = mcpAnswerHeaders(pairs, route, origin, hubId);
      if (filtered === "too-large") {
        return this.cardAbort(card, 502, CODE.LIMIT, "mcp body too large", "the answer is too large for this relay");
      }
      headers = mcpAnswer(filtered, route, origin, hubId);
      if (isBodyless(card.facts.method, status) && card.facts.method !== "HEAD") headers.delete("content-length");
    } else if (card.download) {
      // Only what a file transfer needs, always an attachment nothing can run; a declared length past the cap is
      // refused before any of the body.
      const filtered = downloadAnswerHeaders(pairs, card.maxBody, card.download.filename);
      if (filtered === "too-large") {
        return this.cardAbort(card, 502, CODE.LIMIT, "download body too large", "the file is too large for this relay");
      }
      headers = downloadAnswer(filtered);
      // A GET answered 204, 205 or 304 carries no body: no length is claimed for one. HEAD keeps the file's length.
      if (isBodyless(card.facts.method, status) && card.facts.method !== "HEAD") headers.delete("content-length");
    } else {
      const filtered = filterAnswerHeaders(pairs, card.cookieBase, card.servedAt);
      if (card.guard) {
        this.settleGuard(card.guard, filtered.auth);
        card.guard = null;
      }
      headers = cardAnswerHeaders(this.env, card.facts, status, filtered, card.servedAt, card.cookieBase);
    }
    if (card.headTimer !== undefined) clearTimeout(card.headTimer);
    card.headTimer = undefined;
    const answer = card.answer;
    card.answer = null;
    if (isBodyless(card.facts.method, status)) {
      // Nothing more to pass on: the stream ends here (1000), as on the Rust relay, so a hub that never closes it holds
      // no card slot.
      card.bodyless = true;
      answer(new Response(null, { status, headers }));
      this.cardEnd(card, CODE.NORMAL, "");
      return;
    }
    card.expectedLength = declaredLength(headers, card.maxBody);
    this.cardIdle(card);
    if (card.expectedLength === 0) {
      // Whole already. The stream stays open for the hub's Close, so a byte it sends after all is still caught.
      card.bodyless = true;
      answer(new Response(new Uint8Array(0), { status, headers }));
      return;
    }
    const body = new ReadableStream<Uint8Array>(
      {
        start: (controller) => {
          card.controller = controller;
        },
        pull: () => this.cardPull(card),
        cancel: () => this.cardEnd(card, CODE.GOING_AWAY, "caller gone"),
      },
      { highWaterMark: 0 },
    );
    if (card.expectedLength === null || typeof FixedLengthStream !== "function") {
      answer(new Response(body, { status, headers }));
      return;
    }
    // workerd sends a Content-Length only for a body whose length it knows; any other goes out unframed, and one cut
    // off partway can then read as whole. (Node, in the tests, has no FixedLengthStream and keeps the header as it is.)
    headers.set("content-length", String(card.expectedLength));
    answer(new Response(body.pipeThrough(new FixedLengthStream(card.expectedLength)), { status, headers }));
  }

  /** Hub → caller: a body frame waits until the caller reads it; its credit goes back as it is read. */
  private cardData(card: CardStream, payload: Uint8Array): void {
    if (card.answer !== null) return this.cardAbort(card, 502, CODE.PROTOCOL, `${cardName(card)} data before its head`);
    const cost = dataCost(payload.length);
    if (card.owed + cost > card.window) return this.cardAbort(card, 502, CODE.PROTOCOL, "data beyond the window");
    card.owed += cost;
    card.total += payload.length;
    if (card.expectedLength !== null && card.total > card.expectedLength) {
      return this.cardAbort(card, 502, CODE.PROTOCOL, `${cardName(card)} body exceeded content-length`);
    }
    if (card.bodyless) {
      // Nobody reads it: its credit goes straight back.
      card.drained += cost;
      this.cardGrant(card, true);
      return;
    }
    const now = Date.now();
    // Its own budget, never the tunnels': a caller that stops reading cuts off its own card, nothing else.
    if (this.heldToCards + cost > MAX_HELD_TO_CARDS) return this.cardAbort(card, 502, CODE.LIMIT, `${cardName(card)} buffer full`);
    if (!this.fairUse(payload.length, now)) return this.cardAbort(card, 502, CODE.LIMIT, HUB_RATE_LIMIT);
    if (card.total > card.maxBody) return this.cardAbort(card, 502, CODE.LIMIT, `${cardName(card)} body too large`);
    // A view into the hub's message, kept as it is: the message is this object's own, and nothing else reads it again.
    card.queue.push(payload);
    card.queuedCost += cost;
    this.heldToCards += cost;
    // From here the wait is the caller's, not the hub's: the idle clock stops until the caller has read it all.
    this.cardIdle(card);
    // The caller has this long to read it (the clock runs while anything of it waits here).
    card.drainTimer ??= setTimeout(() => this.cardAbort(card, 502, CODE.IDLE_TIMEOUT, "the caller is not reading"), CARD_DRAIN_TIMEOUT_MS);
    if (card.waiting) this.cardDeliver(card);
  }

  /** The caller wants more: the next frame, the end, or a wait for either. */
  private cardPull(card: CardStream): Promise<void> | void {
    if (card.queue.length > 0) return this.cardDeliver(card);
    if (card.complete) return this.cardFinish(card);
    if (card.ended) return;
    return new Promise<void>((resolve) => {
      card.waiting = resolve;
    });
  }

  /** Hands the caller the next frame, and its credit back to the hub (coalesced). */
  private cardDeliver(card: CardStream): void {
    const chunk = card.queue.shift();
    const waiting = card.waiting;
    card.waiting = null;
    if (chunk) {
      const cost = dataCost(chunk.length);
      card.queuedCost -= cost;
      this.heldToCards -= cost;
      card.drained += cost;
      // Read: the caller's clock starts again for what is left, or stops.
      if (card.drainTimer !== undefined) clearTimeout(card.drainTimer);
      card.drainTimer =
        card.queue.length > 0
          ? setTimeout(() => this.cardAbort(card, 502, CODE.IDLE_TIMEOUT, "the caller is not reading"), CARD_DRAIN_TIMEOUT_MS)
          : undefined;
      try {
        card.controller?.enqueue(chunk);
      } catch {
        // The caller is gone: cancel() ends the stream.
      }
      if (!card.complete) {
        this.cardGrant(card, false);
        this.cardIdle(card);
      } else if (card.queue.length === 0) this.cardFinish(card);
    }
    waiting?.();
  }

  /**
   * Grants the hub what the caller took, once a quarter of the window is owed, or nothing more waits for the caller (or
   * at once): the hub's next frame may need the whole window, and nothing else would come to grant the rest.
   */
  private cardGrant(card: CardStream, now: boolean): void {
    if (card.drained === 0 || card.ended || card.complete) return;
    if (!now && card.queue.length > 0 && card.drained < card.window / 4) return;
    const hub = this.hub();
    if (hub) safeSend(hub.ws, encode({ kind: "window", stream: card.stream, credit: card.drained }));
    card.owed -= card.drained;
    card.drained = 0;
  }

  /**
   * The hub said the body is complete (1000): its stream is over; the caller reads what is left, still within the
   * drain and lifetime clocks, and the card still counts against the hub's card cap (`maxCardsPerHub`) until it has.
   * Short of the length it declared, the body is cut off at once instead: never one that reads as whole.
   */
  private cardComplete(card: CardStream): void {
    card.complete = true;
    this.cards.delete(card.stream);
    if (this.cardShort(card)) return;
    if (card.idleTimer !== undefined) clearTimeout(card.idleTimer);
    card.idleTimer = undefined;
    if (card.bodyless || card.queue.length === 0) this.cardFinish(card);
  }

  /** Cuts off a body that ended short of its declared length. The hub is not told: it closed the stream itself. */
  private cardShort(card: CardStream): boolean {
    if (card.bodyless || card.expectedLength === null || card.total === card.expectedLength) return false;
    this.cardAbort(card, 502, null, `${cardName(card)} body shorter than content-length`);
    return true;
  }

  /** Closes the caller's body (all of it read) and lets go of the card. */
  private cardFinish(card: CardStream): void {
    if (this.cardShort(card)) return;
    try {
      card.controller?.close();
    } catch {
      // Already closed or errored.
    }
    const waiting = card.waiting;
    card.waiting = null;
    waiting?.();
    this.cardEnd(card, null, "");
  }

  /**
   * (Re)starts the body's idle clock: 30 s with nothing from the hub cuts it off (4008). It runs only while nothing
   * waits for the caller. While something does, the hub may be out of credit through no fault of its own, and the
   * caller's drain clock runs instead. With nothing waiting the hub has its whole window: all that was read is granted
   * by then ({@link cardGrant}).
   */
  private cardIdle(card: CardStream): void {
    if (card.idleTimer !== undefined) clearTimeout(card.idleTimer);
    card.idleTimer = undefined;
    if (card.ended || card.complete || card.queue.length > 0) return;
    card.idleTimer = setTimeout(() => this.cardAbort(card, 504, CODE.IDLE_TIMEOUT, `${cardName(card)} body idle`), CARD_IDLE_TIMEOUT_MS);
  }

  /**
   * Ends a card that failed: a caller still waiting for its head gets `status` (502, 504), one already reading has its
   * body cut off. The hub is told (`hubCode`) unless it ended the stream itself (null).
   */
  private cardAbort(card: CardStream, status: number, hubCode: number | null, reason: string, message?: string): void {
    if (card.ended) return;
    if (card.answer !== null) {
      const answer = card.answer;
      card.answer = null;
      const said = message ?? (status === 504 ? "the hub did not answer in time" : "bad answer from the hub");
      if (card.mcp) answer(mcpError(card.mcp.route, status, said));
      else answer(card.download ? downloadError(status, said) : cardError(this.env, status, said));
    } else {
      try {
        card.controller?.error(new Error(reason));
      } catch {
        // Already closed.
      }
    }
    const waiting = card.waiting;
    card.waiting = null;
    waiting?.();
    this.cardEnd(card, hubCode, reason);
  }

  /** Lets go of a card: its timers, what it held, its guard charge (not counted), and tells the hub when asked. */
  private cardEnd(card: CardStream, hubCode: number | null, reason: string): void {
    if (card.ended) return;
    card.ended = true;
    this.liveCards.delete(card);
    if (card.headTimer !== undefined) clearTimeout(card.headTimer);
    if (card.idleTimer !== undefined) clearTimeout(card.idleTimer);
    if (card.drainTimer !== undefined) clearTimeout(card.drainTimer);
    if (card.lifeTimer !== undefined) clearTimeout(card.lifeTimer);
    card.headTimer = card.idleTimer = card.drainTimer = card.lifeTimer = undefined;
    this.heldToCards -= card.queuedCost;
    card.queuedCost = 0;
    card.queue = [];
    if (card.guard) {
      this.settleGuard(card.guard, null);
      card.guard = null;
    }
    const open = this.cards.get(card.stream) === card;
    if (open) this.cards.delete(card.stream);
    const hub = this.hub();
    if (open && hubCode !== null && hub) safeSend(hub.ws, encode({ kind: "close", stream: card.stream, code: hubCode, reason }));
    // A reset for a dead socket that waited for this card may go now.
    this.shedIfDrained();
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
   * Writes one point for this object's hub, tagged with its channel; tunnel
   * points only within the per-hub tunnel budget. `from`: the attachment of
   * the hub the point is about (a closing or replaced socket's own), else the
   * hub's ({@link activeHubClass}). Nothing at all for one of Pill's own
   * dev/QA/CI/sandbox hubs. Whether it was taken (written, or queued behind
   * the first hash).
   */
  private emit(event: RelayEvent, point: Omit<RelayPoint, "event" | "hubCohortHash" | "channel">, from?: HubAttachment): boolean {
    const cl = from ? classOf(from) : this.activeHubClass();
    if (cl === "x") return false;
    const hubId = this.metricsHubId();
    if (!this.metrics || !hubId) return false;
    if (event === "tunnel_open" || event === "tunnel_close") {
      const now = Date.now();
      this.tunnelPoints ??= new Bucket(TUNNEL_POINTS.burst, TUNNEL_POINTS.everyMs, now);
      if (!this.tunnelPoints.take(now)) return false;
    }
    return this.metrics.emit(hubId, { ...point, event, channel: cl });
  }

  /**
   * The class of the hub this object serves: the authenticated hub's (kept), else the one kept, else (after a
   * hibernation with no hub authenticated) that of the hub socket that connected last and got past its challenge.
   */
  private activeHubClass(): HubClass {
    const hub = this.hub();
    if (hub) return (this.hubClass = classOf(hub.att));
    if (this.hubClass !== undefined) return this.hubClass;
    let last: HubAttachment | undefined;
    for (const ws of this.ctx.getWebSockets(TAG_HUB)) {
      const att = this.att(ws);
      if (att?.r === "hub" && att.s !== "pending" && (!last || att.at > last.at)) last = att;
    }
    return last ? classOf(last) : "";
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
    if (hub.att.cl === "x") {
      // Never written for Pill's own dev/QA/CI/sandbox hubs: nothing to count or keep.
      this.heartbeatDue = now + HEARTBEAT_INTERVAL_MS;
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
    const written = this.emit(
      "hub_heartbeat",
      {
        durationMs: now - last,
        activeClients: open.length,
        intensity: intensityBucket(frames, bytes),
        frames,
        bytes,
      },
      hub.att,
    );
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
   * own attachment, the freshest copy, before it is marked done, and tagged
   * with that socket's own class (a replaced hub's, not its successor's).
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
    this.emit(
      "hub_offline",
      {
        durationMs: att.ma === undefined ? 0 : now - att.ma,
        activeClients: open.length,
        intensity: intensityBucket(frames, bytes),
        frames,
        bytes,
      },
      att,
    );
  }

  /**
   * A tunnel's close point (its whole life's traffic). What it carried
   * since the hub's last heartbeat is handed to the hub's next one, unless
   * the hub itself is going (its offline point counted it already).
   */
  private tunnelClosed(att: DeviceAttachment, hubGone?: { activeAfter: number; hub: HubAttachment }): void {
    const frames = att.mf ?? 0;
    const bytes = att.mb ?? 0;
    let activeAfter = hubGone?.activeAfter;
    let from = hubGone?.hub;
    if (!hubGone) {
      const f = frames - (att.hf ?? 0);
      const b = bytes - (att.hb ?? 0);
      const hub = this.hub();
      from = hub?.att;
      if (hub && (f > 0 || b > 0)) {
        hub.att.mf = (hub.att.mf ?? 0) + f;
        hub.att.mb = (hub.att.mb ?? 0) + b;
        this.save(hub.ws, hub.att);
      }
      activeAfter = this.openDevices().length;
    }
    this.emit(
      "tunnel_close",
      {
        durationMs: att.mo === undefined ? 0 : Date.now() - att.mo,
        activeClients: activeAfter ?? 0,
        intensity: intensityBucket(frames, bytes),
        frames,
        bytes,
      },
      from,
    );
  }
}

/** Counts one forwarded data frame of `bytes` payload bytes on a tunnel (its length only). */
function countData(att: DeviceAttachment, bytes: number): void {
  att.mf = (att.mf ?? 0) + 1;
  att.mb = (att.mb ?? 0) + bytes;
}

/** A sweep pass under way, as stored (GUARD_PASS_KEY), or null. */
function asSweepPass(value: unknown): { cursor: string; earliest: number | null; alive: number } | null {
  if (typeof value !== "object" || value === null) return null;
  const pass = value as { cursor?: unknown; earliest?: unknown; alive?: unknown };
  if (typeof pass.cursor !== "string") return null;
  const earliest = typeof pass.earliest === "number" && Number.isFinite(pass.earliest) ? pass.earliest : null;
  const alive = typeof pass.alive === "number" && Number.isInteger(pass.alive) && pass.alive >= 0 ? pass.alive : 0;
  return { cursor: pass.cursor, earliest, alive };
}
