// Downloads through the real HubRelay with a hand-driven hub socket:
// `?downloads=1` recorded apart from cards, CardOpen with the Worker's `/d`
// head, the hub's head filtered to a non-executable attachment, the body
// streamed under the card window (a payload past a card's 64 MiB cap, one
// window at a time), the download cap enforced on the declared length (502
// before any byte) and on the streamed bytes (cut off, 4029), HEAD, the
// 30-minute lifetime, a body held to exactly its declared length, and every
// way a download ends leaving nothing held.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { type Frame, decode, encode } from "../src/frame.ts";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "cloudflare:workers") {
      const source = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
      return { url: `data:text/javascript,${encodeURIComponent(source)}`, shortCircuit: true };
    }
    return next(specifier, context);
  },
});

class FakeSocket {
  tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  readonly bufferedAmount = 0;
  private att: unknown = null;
  constructor(tags: string[] = [], att: unknown = null) {
    this.tags = tags;
    this.att = att;
  }
  accept(): void {}
  send(data: string | Uint8Array): void {
    if (this.closed) throw new Error("closed");
    // Only the frame kinds the tests read are kept whole: a big transfer's data never comes back this way.
    this.sent.push(typeof data === "string" ? data : data.slice());
  }
  close(code: number, reason: string): void {
    this.closed ??= { code, reason };
  }
  serializeAttachment(att: unknown): void {
    this.att = structuredClone(att);
  }
  deserializeAttachment(): unknown {
    return structuredClone(this.att);
  }
  frames(): Frame[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string").map((m) => decode(m));
  }
}

const NodeResponse = globalThis.Response;
const upgraded = new WeakSet<object>();
class UpgradeResponse extends NodeResponse {
  constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
    super(body, init?.status === 101 ? { ...init, status: 200 } : init);
    if (init?.status === 101) upgraded.add(this);
  }
  override get status(): number {
    return upgraded.has(this) ? 101 : super.status;
  }
}
let lastServer: FakeSocket | null = null;
Object.assign(globalThis, {
  Response: UpgradeResponse,
  WebSocketRequestResponsePair: class {
    constructor(_request: string, _response: string) {}
  },
  WebSocketPair: class {
    0 = new FakeSocket();
    1 = (lastServer = new FakeSocket());
  },
});

type Relay = {
  fetch(request: Request): Promise<Response>;
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
  webSocketClose(ws: FakeSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
};
const hubRelay = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  CARD_WINDOW: number;
  CARD_LIFETIME_MS: number;
  CARD_DRAIN_TIMEOUT_MS: number;
  MAX_FRAME: number;
  MAX_HELD_TO_CARDS: number;
  downloadWindow(promised: number): number;
  HUB_BYTES_BURST: number;
  HUB_BYTES_PER_SEC: number;
  ByteBucket: new (burst: number, perSec: number, now: number) => { take(bytes: number, now: number): boolean };
  config(env: Record<string, string>): { maxDownloadBytes: number; downloadLifetimeMs: number };
};
const { HubRelay, CARD_WINDOW } = hubRelay;
const card = (await import(new URL("../src/card.ts", import.meta.url).href)) as typeof import("../src/card.ts");
const download = (await import(new URL("../src/download.ts", import.meta.url).href)) as typeof import("../src/download.ts");

const HUB = "a".repeat(32);
const TOKEN = "Q2FyZHNBcmVQdWJsaWNMaW5r";
const utf8 = new TextEncoder();
/** The most one data frame may carry and still fit an empty card window. */
const FULL_FRAME = CARD_WINDOW - 128;

interface Options {
  cards?: boolean;
  downloads?: boolean;
  maxStreams?: number;
  maxDownloadBytes?: number;
  downloadLifetimeSecs?: number;
}

function setup(t: TestContext, options: Options = {}) {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket(["hub"], {
    r: "hub", s: "authed", id: HUB, o: "https://pill.link", ip: "ip", ch: "", at: now, sp: true, ns: 1, hd: now, pr: 0,
    ...(options.cards ? { cd: true } : {}),
    ...(options.downloads === false ? {} : { dn: 1 }),
  });
  const sockets: FakeSocket[] = [hub];
  const stored = new Map<string, unknown>();
  const ctx = {
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
      ws.tags = tags;
      sockets.push(ws);
    },
    waitUntil: () => {},
    storage: {
      getAlarm: async () => null,
      setAlarm: async () => {},
      deleteAlarm: async () => {},
      get: async (key: string) => stored.get(key),
      put: async (key: string, value: unknown) => {
        stored.set(key, value);
      },
      delete: async (key: string) => stored.delete(key),
      list: async () => new Map(),
    },
    abort: () => {},
  };
  const env: Record<string, string> = { PILL_LINK_APP_URL: "https://app.pill.link" };
  if (options.maxStreams !== undefined) env.PILL_LINK_MAX_STREAMS = String(options.maxStreams);
  if (options.maxDownloadBytes !== undefined) env.PILL_LINK_MAX_DOWNLOAD_BYTES = String(options.maxDownloadBytes);
  if (options.downloadLifetimeSecs !== undefined) env.PILL_LINK_DOWNLOAD_LIFETIME_SECS = String(options.downloadLifetimeSecs);
  const relay = new HubRelay(ctx, env);

  /** A download request as the Worker hands it over. */
  const ask = (init: { method?: string; filename?: string | null; headers?: [string, string][]; origin?: string } = {}): Promise<Response> => {
    const head = card.encodeRequestHead({
      method: init.method ?? "GET",
      token: TOKEN,
      path: download.downloadSubpath(init.filename ?? null),
      query: "",
      origin: init.origin ?? "https://pill.link",
      headers: init.headers ?? [],
    });
    const body = card.encodeCardEnvelope(head, new Uint8Array());
    return relay.fetch(new Request(`https://do/d/${HUB}`, { method: "POST", body }));
  };
  /** A card request as the Worker hands it over. */
  const askCard = (): Promise<Response> => {
    const head = card.encodeRequestHead({ method: "GET", token: TOKEN, path: "/", query: "", origin: "https://pill.link", headers: [] });
    return relay.fetch(
      new Request(`https://do/c/${HUB}`, {
        method: "POST",
        body: card.encodeCardEnvelope(head, new Uint8Array()),
        headers: { [card.CARD_ORIGIN_HEADER]: "https://pill.link" },
      }),
    );
  };
  const send = (frame: Frame) => {
    const bytes = encode(frame);
    return relay.webSocketMessage(hub, bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer);
  };
  const head = (stream: number, status: number, headers: [string, string][] = []) =>
    send({ kind: "card-head", stream, status, head: utf8.encode(JSON.stringify({ headers })) });
  const opens = () => hub.frames().filter((f) => f.kind === "card-open");
  const closes = () => hub.frames().filter((f) => f.kind === "close");
  /** What the object holds: bytes waiting for callers, and streams it still counts. */
  const held = () => {
    const r = relay as unknown as { heldToCards: number; heldToDevices: number; liveCards: Set<unknown>; cards: Map<number, unknown> };
    return { toCards: r.heldToCards, toDevices: r.heldToDevices, live: r.liveCards.size, open: r.cards.size };
  };
  return { relay, hub, ask, askCard, send, head, opens, closes, held };
}

async function settle(rounds = 20): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((resolve) => setImmediate(resolve));
}

/** A download asked for and answered with `headers`: its stream and the caller's answer. */
async function opened(s: ReturnType<typeof setup>, headers: [string, string][] = [["content-type", "application/zip"]], method = "GET") {
  const pending = s.ask({ method, filename: "app.zip" });
  await settle();
  const stream = s.opens().at(-1)!.stream;
  await s.head(stream, 200, headers);
  return { stream, answer: await pending };
}

function assertDownloadHeaders(answer: Response, what = ""): void {
  assert.equal(answer.headers.get("content-security-policy"), download.DOWNLOAD_CSP, what);
  assert.equal(answer.headers.get("x-content-type-options"), "nosniff", what);
  assert.equal(answer.headers.get("referrer-policy"), "no-referrer", what);
  assert.equal(answer.headers.get("x-robots-tag"), "noindex, nofollow", what);
  assert.equal(answer.headers.get("cache-control"), "private, no-store, no-transform", what);
}

const zeroHeld = { toCards: 0, toDevices: 0, live: 0, open: 0 };

test("a hub that dials ?downloads=1 is recorded as taking downloads, apart from cards", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  for (const [query, cd, dn] of [
    ["?downloads=1", undefined, 1],
    ["?cards=1&downloads=1", true, 1],
    ["?cards=1", true, undefined],
    ["?downloads=0", undefined, undefined],
    ["", undefined, undefined],
  ] as const) {
    const sockets: FakeSocket[] = [];
    const ctx = {
      getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
      setWebSocketAutoResponse: () => {},
      acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
        ws.tags = tags;
        sockets.push(ws);
      },
      storage: { getAlarm: async () => null, setAlarm: async () => {}, deleteAlarm: async () => {}, get: async () => undefined, put: async () => {} },
    };
    const relay = new HubRelay(ctx, {});
    lastServer = null;
    await relay.fetch(new Request(`https://pill.link/v1/hub/connect/${HUB}${query}`, { headers: { Upgrade: "websocket" } }));
    const server = lastServer as FakeSocket | null;
    assert.ok(server);
    const att = server.deserializeAttachment() as { cd?: boolean; dn?: number };
    assert.equal(att.cd, cd, query || "no query");
    assert.equal(att.dn, dn, query || "no query");
  }
});

test("a hub that takes cards but not downloads is offline for downloads: 503 plain text, Retry-After 5, nothing sent", async (t) => {
  const s = setup(t, { cards: true, downloads: false });
  const answer = await s.ask();
  assert.equal(answer.status, 503);
  assert.equal(answer.headers.get("retry-after"), "5");
  assert.equal(answer.headers.get("content-type"), "text/plain; charset=utf-8");
  assertDownloadHeaders(answer);
  assert.equal(s.hub.sent.length, 0);
});

test("a hub that takes downloads but not cards serves downloads, and is offline for cards", async (t) => {
  const s = setup(t, { cards: false, downloads: true });
  const offline = await s.askCard();
  assert.equal(offline.status, 503);
  assert.match(await offline.text(), /offline/);
  assert.equal(s.opens().length, 0);
  const { answer } = await opened(s);
  assert.equal(answer.status, 200);
});

test("CardOpen carries the /d head; the hub's answer goes out as an attachment nothing can run", async (t) => {
  const s = setup(t);
  const pending = s.ask({ filename: "page.html", headers: [["range", "bytes=0-10"], ["if-range", '"v3"']] });
  await settle();
  const [open] = s.opens();
  assert.ok(open && open.kind === "card-open");
  assert.equal(open.window, download.DOWNLOAD_WINDOW, "a download's window is 2 MiB, a card's 256 KiB");
  assert.equal(download.DOWNLOAD_WINDOW, 2 * 1024 * 1024);
  assert.ok(download.DOWNLOAD_WINDOW >= 3 * (hubRelay.MAX_FRAME + 128), "three of the hub's largest frames");
  assert.equal(open.body.length, 0, "no request body, ever");
  assert.deepEqual(JSON.parse(new TextDecoder().decode(open.head)), {
    method: "GET",
    token: TOKEN,
    path: "/d/page.html",
    query: "",
    origin: "https://pill.link",
    headers: [["range", "bytes=0-10"], ["if-range", '"v3"']],
  });
  await s.head(open.stream, 206, [
    ["content-type", "text/html"],
    ["content-disposition", "inline"],
    ["content-range", "bytes 0-10/100"],
    ["content-length", "11"],
    ["etag", '"v3"'],
    ["accept-ranges", "bytes"],
    ["set-cookie", "a=1; Path=/"],
    ["location", "https://evil.example"],
    ["link", "<https://evil.example>; rel=preload"],
    ["cache-control", "public, max-age=60"],
    ["content-encoding", "gzip"],
    ["x-pill-card-private", "1"],
    ["nel", "{}"],
    ["content-security-policy", "default-src *"],
  ]);
  const answer = await pending;
  assert.equal(answer.status, 206);
  assert.equal(answer.headers.get("content-type"), "application/octet-stream");
  assert.equal(answer.headers.get("content-disposition"), 'attachment; filename="page.html"');
  assert.equal(answer.headers.get("content-range"), "bytes 0-10/100");
  assert.equal(answer.headers.get("content-length"), "11");
  assert.equal(answer.headers.get("etag"), '"v3"');
  assert.equal(answer.headers.get("accept-ranges"), "bytes");
  for (const stripped of ["set-cookie", "location", "link", "content-encoding", "x-pill-card-private", "nel"]) {
    assert.equal(answer.headers.get(stripped), null, stripped);
  }
  assertDownloadHeaders(answer);
  const body = answer.text();
  await s.send({ kind: "data", stream: open.stream, payload: utf8.encode("hello world") });
  await s.send({ kind: "close", stream: open.stream, code: 1000, reason: "" });
  assert.equal(await body, "hello world");
  assert.deepEqual(s.held(), zeroHeld);
  assert.equal(s.hub.closed, null);
});

test("the hub is told the origin the download is served at, whichever origin it dialed", async (t) => {
  const s = setup(t);
  for (const origin of ["https://dl.example.net", "https://pill.link"]) {
    const pending = s.ask({ filename: "app.zip", origin });
    await settle();
    const open = s.opens().at(-1)!;
    assert.ok(open.kind === "card-open");
    assert.equal((JSON.parse(new TextDecoder().decode(open.head)) as { origin: string }).origin, origin);
    await s.head(open.stream, 200, [["content-type", "application/zip"]]);
    const answer = await pending;
    assertDownloadHeaders(answer, origin);
    await s.send({ kind: "close", stream: open.stream, code: 1000, reason: "" });
    await answer.arrayBuffer();
  }
  assert.deepEqual(s.held(), zeroHeld);
});

test("type and disposition rules: svg, scripts, xml and multi-types go opaque; inline goes attachment", async (t) => {
  const s = setup(t);
  for (const [type, disposition, wantType, wantDisposition] of [
    ["image/svg+xml", null, "application/octet-stream", 'attachment; filename="app.zip"'],
    ["text/javascript", "inline", "application/octet-stream", 'attachment; filename="app.zip"'],
    ["application/xml", "attachment", "application/octet-stream", "attachment"],
    ["text/plain, text/html", 'attachment; filename="x.txt"', "application/octet-stream", 'attachment; filename="x.txt"'],
    ["application/vnd.android.package-archive", null, "application/vnd.android.package-archive", 'attachment; filename="app.zip"'],
  ] as const) {
    const headers: [string, string][] = [["content-type", type]];
    if (disposition !== null) headers.push(["content-disposition", disposition]);
    const { stream, answer } = await opened(s, headers);
    assert.equal(answer.headers.get("content-type"), wantType, type);
    assert.equal(answer.headers.get("content-disposition"), wantDisposition, type);
    const body = answer.arrayBuffer();
    await s.send({ kind: "close", stream, code: 1000, reason: "" });
    await body;
  }
});

test("a payload past a card's 64 MiB cap streams one window at a time, never held whole", async (t) => {
  const s = setup(t);
  const total = card.MAX_CARD_RESPONSE + 3 * FULL_FRAME + 17;
  const { stream, answer } = await opened(s, [["content-type", "application/octet-stream"], ["content-length", String(total)]]);
  assert.equal(answer.headers.get("content-length"), String(total));
  const reader = answer.body!.getReader();
  const frame = new Uint8Array(FULL_FRAME).fill(7);
  let sent = 0;
  let received = 0;
  let peak = 0;
  while (sent < total) {
    const size = Math.min(FULL_FRAME, total - sent);
    // The caller reads each frame before the next: never more than one is held.
    await s.send({ kind: "data", stream, payload: size === FULL_FRAME ? frame : frame.subarray(0, size) });
    sent += size;
    peak = Math.max(peak, s.held().toCards);
    const { value, done } = await reader.read();
    assert.equal(done, false);
    received += value!.length;
  }
  await s.send({ kind: "close", stream, code: 1000, reason: "" });
  assert.equal((await reader.read()).done, true);
  assert.equal(received, total);
  assert.ok(peak <= download.DOWNLOAD_WINDOW, `at most one window held (${peak})`);
  const granted = s.hub.frames().filter((f) => f.kind === "window").reduce((sum, f) => sum + (f.kind === "window" ? f.credit : 0), 0);
  assert.ok(granted >= total, "every byte read was granted back to the hub");
  assert.deepEqual(s.held(), zeroHeld);
  assert.equal(s.hub.closed, null);
});

test("a hub that sends past the window before the caller reads is cut off (4000): backpressure is the hub's to keep", async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s);
  // A whole 2 MiB window may be in flight unread...
  const quarter = download.DOWNLOAD_WINDOW / 4 - 128;
  for (let i = 0; i < 4; i++) await s.send({ kind: "data", stream, payload: new Uint8Array(quarter) });
  assert.equal(s.closes().length, 0);
  assert.equal(s.held().toCards, download.DOWNLOAD_WINDOW);
  // ...and not a byte more.
  await s.send({ kind: "data", stream, payload: new Uint8Array(1) });
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4000, reason: "data beyond the window" });
  await assert.rejects(answer.arrayBuffer());
  assert.deepEqual(s.held(), zeroHeld);
});

test("cards are still capped at 64 MiB on the same object", async (t) => {
  const s = setup(t, { cards: true });
  const pending = s.askCard();
  await settle();
  const stream = s.opens().at(-1)!.stream;
  await s.head(stream, 200, [["content-type", "application/octet-stream"]]);
  const reader = (await pending).body!.getReader();
  const frame = new Uint8Array(FULL_FRAME);
  let sent = 0;
  while (sent + FULL_FRAME <= card.MAX_CARD_RESPONSE) {
    await s.send({ kind: "data", stream, payload: frame });
    sent += FULL_FRAME;
    await reader.read();
  }
  await s.send({ kind: "data", stream, payload: frame });
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4029, reason: "card body too large" });
  await assert.rejects(reader.read());
});

test("a declared length past the download cap is a 502 before any byte, and the hub is told 4029", async (t) => {
  const s = setup(t, { maxDownloadBytes: 1024 * 1024 });
  const pending = s.ask({ filename: "big.bin" });
  await settle();
  const stream = s.opens()[0]!.stream;
  await s.head(stream, 200, [["content-length", String(1024 * 1024 + 1)]]);
  const answer = await pending;
  assert.equal(answer.status, 502);
  assert.equal(answer.headers.get("content-type"), "text/plain; charset=utf-8");
  assert.match(await answer.text(), /too large/);
  assertDownloadHeaders(answer);
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4029, reason: "download body too large" });
  assert.deepEqual(s.held(), zeroHeld);
  // At the cap exactly: served.
  const { answer: ok } = await opened(s, [["content-length", String(1024 * 1024)]]);
  assert.equal(ok.status, 200);
});

test("streamed bytes past the download cap are cut off mid-stream (4029), whatever the hub declared", async (t) => {
  const s = setup(t, { maxDownloadBytes: 1024 * 1024 });
  const { stream, answer } = await opened(s, [["content-type", "application/octet-stream"]]);
  const reader = answer.body!.getReader();
  const frame = new Uint8Array(FULL_FRAME);
  let sent = 0;
  while (sent + FULL_FRAME <= 1024 * 1024) {
    await s.send({ kind: "data", stream, payload: frame });
    sent += FULL_FRAME;
    await reader.read();
  }
  await s.send({ kind: "data", stream, payload: frame });
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4029, reason: "download body too large" });
  await assert.rejects(reader.read());
  assert.deepEqual(s.held(), zeroHeld);
});

test("PILL_LINK_MAX_DOWNLOAD_BYTES: 1 MiB to 16 GiB, 2 GiB otherwise", () => {
  const cap = (value?: string) => hubRelay.config(value === undefined ? {} : { PILL_LINK_MAX_DOWNLOAD_BYTES: value }).maxDownloadBytes;
  assert.equal(cap(), 2 * 1024 * 1024 * 1024);
  assert.equal(cap("1048576"), 1024 * 1024);
  assert.equal(cap("17179869184"), 16 * 1024 * 1024 * 1024);
  for (const bad of ["1048575", "17179869185", "0", "-1", "x", "1.5", ""]) assert.equal(cap(bad), 2 * 1024 * 1024 * 1024, bad);
});

test("a full 2 GiB download fits the hub's fair-use burst", () => {
  const bucket = new hubRelay.ByteBucket(hubRelay.HUB_BYTES_BURST, hubRelay.HUB_BYTES_PER_SEC, 0);
  const frame = 16 * 1024 * 1024;
  for (let sent = 0; sent < download.MAX_DOWNLOAD_RESPONSE; sent += frame) assert.ok(bucket.take(frame, 0), `at ${sent}`);
});

/** workerd's FixedLengthStream, which Node lacks: errors on a byte too many, or an end too soon. */
class FakeFixedLengthStream extends TransformStream<Uint8Array, Uint8Array> {
  /** The length of each one made. */
  static made: number[] = [];
  constructor(length: number) {
    FakeFixedLengthStream.made.push(length);
    let left = length;
    super({
      transform(chunk, controller) {
        left -= chunk.length;
        if (left < 0) throw new TypeError("too many bytes");
        controller.enqueue(chunk);
      },
      flush() {
        if (left > 0) throw new TypeError("too few bytes");
      },
    });
  }
}

/**
 * Runs `check` with the body as Node has it, then through a FixedLengthStream, as in workerd: one is made for each of
 * `lengths`, in order, and no other. Without it workerd drops the Content-Length, which nothing else here would notice.
 */
function bothWays(name: string, lengths: number[], check: (t: TestContext) => Promise<void>): void {
  test(name, check);
  test(`${name} (through a FixedLengthStream)`, async (t) => {
    const scope = globalThis as { FixedLengthStream?: unknown };
    scope.FixedLengthStream = FakeFixedLengthStream;
    FakeFixedLengthStream.made = [];
    try {
      await check(t);
      assert.deepEqual(FakeFixedLengthStream.made, lengths);
    } finally {
      delete scope.FixedLengthStream;
    }
  });
}

/** Reads until the body ends or fails: the bytes that came, and whether it ended as a whole one does. */
async function drain(answer: Response): Promise<{ bytes: number; whole: boolean }> {
  const reader = answer.body!.getReader();
  let bytes = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return { bytes, whole: true };
      bytes += value.length;
    }
  } catch {
    return { bytes, whole: false };
  }
}

const sized = (length: number | string): [string, string][] => [["content-type", "application/zip"], ["content-length", String(length)]];

bothWays("a body of exactly its declared length is whole: many frames, one, or none", [2500, 7], async (t) => {
  const s = setup(t);
  for (const frames of [[1000, 1000, 500], [7], []]) {
    const length = frames.reduce((sum, n) => sum + n, 0);
    const { stream, answer } = await opened(s, sized(length));
    assert.equal(answer.headers.get("content-length"), String(length));
    const got = drain(answer);
    for (const n of frames) await s.send({ kind: "data", stream, payload: new Uint8Array(n) });
    await s.send({ kind: "close", stream, code: 1000, reason: "" });
    assert.deepEqual(await got, { bytes: length, whole: true }, String(frames));
    assert.deepEqual(s.held(), zeroHeld, String(frames));
  }
  assert.deepEqual(s.closes(), [], "each ended by the hub alone");
});

bothWays("a hub that ends normally (1000) short of the declared length: the body fails, and nothing stays held", [1000, 1000, 1000], async (t) => {
  const s = setup(t);
  for (const [read, sent] of [[true, 400], [false, 400], [true, 0]] as const) {
    const { stream, answer } = await opened(s, sized(1000));
    const early = read ? drain(answer) : null;
    if (sent > 0) await s.send({ kind: "data", stream, payload: new Uint8Array(sent) });
    await settle();
    await s.send({ kind: "close", stream, code: 1000, reason: "" });
    // Let go of at once, bytes still waiting for the caller or not.
    assert.deepEqual(s.held(), zeroHeld);
    const got = await (early ?? drain(answer));
    assert.equal(got.whole, false);
    assert.ok(got.bytes <= sent);
  }
  assert.deepEqual(s.closes(), [], "the hub ended the streams itself");
  assert.equal(s.hub.closed, null);
});

bothWays("a hub that sends past the declared length is cut off (4000), and none of that frame is passed on", [1000], async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s, sized(1000));
  const got = drain(answer);
  await s.send({ kind: "data", stream, payload: new Uint8Array(600) });
  await settle();
  await s.send({ kind: "data", stream, payload: new Uint8Array(401) });
  assert.deepEqual(s.closes(), [{ kind: "close", stream, code: 4000, reason: "download body exceeded content-length" }]);
  assert.deepEqual(await got, { bytes: 600, whole: false });
  assert.deepEqual(s.held(), zeroHeld);
  assert.equal(s.hub.closed, null, "that stream alone");
});

bothWays("an empty file is whole at once; its stream waits for the hub's Close, and a byte after all is cut off (4000)", [], async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s, sized(0));
  assert.equal(answer.headers.get("content-length"), "0");
  assert.equal((await answer.arrayBuffer()).byteLength, 0);
  assert.equal(s.held().live, 1);
  await s.send({ kind: "data", stream, payload: new Uint8Array(1) });
  assert.deepEqual(s.closes(), [{ kind: "close", stream, code: 4000, reason: "download body exceeded content-length" }]);
  assert.deepEqual(s.held(), zeroHeld);
  // A hub that never closes it holds a place no longer than a body gone quiet does.
  await opened(s, sized(0));
  t.mock.timers.tick(30_000);
  assert.equal(s.closes().at(-1)?.kind === "close" && s.closes().at(-1)?.reason, "download body idle");
  assert.deepEqual(s.held(), zeroHeld);
});

bothWays("a sized body the hub aborts (1011), or leaves quiet for 30 s, fails", [1000, 1000], async (t) => {
  const s = setup(t);
  for (const end of ["abort", "idle"]) {
    const { stream, answer } = await opened(s, sized(1000));
    const got = drain(answer);
    await s.send({ kind: "data", stream, payload: new Uint8Array(400) });
    await settle();
    if (end === "abort") await s.send({ kind: "close", stream, code: 1011, reason: "" });
    else t.mock.timers.tick(30_000);
    assert.deepEqual(await got, { bytes: 400, whole: false }, end);
    assert.deepEqual(s.held(), zeroHeld, end);
  }
});

bothWays("a caller that leaves a sized body: the hub is told 1001, and nothing stays held", [5000], async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s, sized(5000));
  const reader = answer.body!.getReader();
  await s.send({ kind: "data", stream, payload: new Uint8Array(1000) });
  await reader.read();
  await s.send({ kind: "data", stream, payload: new Uint8Array(1000) });
  await reader.cancel();
  await settle();
  assert.deepEqual(s.closes(), [{ kind: "close", stream, code: 1001, reason: "caller gone" }]);
  assert.deepEqual(s.held(), zeroHeld);
});

bothWays("a card is held to its declared length too, the first of several; one that declares none streams as it comes", [10, 5, 5], async (t) => {
  const s = setup(t, { cards: true });
  const ask = async (headers: [string, string][]) => {
    const pending = s.askCard();
    await settle();
    const stream = s.opens().at(-1)!.stream;
    await s.head(stream, 200, headers);
    return { stream, answer: await pending };
  };
  const short = await ask([["content-length", "10"]]);
  const got = drain(short.answer);
  await s.send({ kind: "close", stream: short.stream, code: 1000, reason: "" });
  assert.deepEqual(await got, { bytes: 0, whole: false });
  const two: [string, string][] = [["content-length", "5"], ["content-length", "6"]];
  for (const [headers, length, bytes] of [[two, "5", 5], [[], null, 6]] as const) {
    const { stream, answer } = await ask([...headers]);
    assert.equal(answer.headers.get("content-length"), length);
    const all = drain(answer);
    await s.send({ kind: "data", stream, payload: new Uint8Array(bytes) });
    await s.send({ kind: "close", stream, code: 1000, reason: "" });
    assert.deepEqual(await all, { bytes, whole: true });
  }
  const over = await ask(two);
  const cut = drain(over.answer);
  await s.send({ kind: "data", stream: over.stream, payload: new Uint8Array(6) });
  assert.deepEqual(s.closes(), [{ kind: "close", stream: over.stream, code: 4000, reason: "card body exceeded content-length" }]);
  assert.deepEqual(await cut, { bytes: 0, whole: false });
  assert.deepEqual(s.held(), zeroHeld);
});

test("HEAD: the head only, no body; the relay ends the stream itself (1000)", async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s, [["content-type", "application/zip"], ["content-length", "5"]], "HEAD");
  assert.equal(answer.status, 200);
  assert.equal(answer.body, null);
  assert.equal(answer.headers.get("content-length"), "5");
  assertDownloadHeaders(answer);
  assert.deepEqual(s.closes(), [{ kind: "close", stream, code: 1000, reason: "" }]);
  await s.send({ kind: "data", stream, payload: utf8.encode("hello") });
  assert.deepEqual(s.held(), zeroHeld);
  assert.equal(s.hub.closed, null);
});

test("a GET answered 204, 205 or 304 claims no length; HEAD keeps the file's", async (t) => {
  const s = setup(t);
  for (const status of [204, 205, 304]) {
    const pending = s.ask({ filename: "app.zip" });
    await settle();
    const stream = s.opens().at(-1)!.stream;
    await s.head(stream, status, [["content-length", "123"], ["etag", '"v3"']]);
    const answer = await pending;
    assert.equal(answer.status, status);
    assert.equal(answer.headers.get("content-length"), null, String(status));
    assert.equal(answer.headers.get("etag"), '"v3"', String(status));
    assertDownloadHeaders(answer, String(status));
    assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 1000, reason: "" });
  }
  const { answer } = await opened(s, [["content-length", "123"]], "HEAD");
  assert.equal(answer.headers.get("content-length"), "123");
  assert.deepEqual(s.held(), zeroHeld);
});

test("a download that is never read past the budget is cut off as a download (4029, download buffer full)", async (t) => {
  const s = setup(t);
  // 8 MiB of card budget: 11 unread downloads' full windows.
  for (let i = 0; i < 11; i++) {
    const { stream } = await opened(s);
    await fill(s, stream, windowOf(s, stream), 4);
  }
  assert.equal(s.closes().length, 0);
  assert.ok(s.held().toCards <= hubRelay.MAX_HELD_TO_CARDS);
  const { stream } = await opened(s);
  await fill(s, stream, windowOf(s, stream), 1);
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4029, reason: "download buffer full" });
});

test("PILL_LINK_DOWNLOAD_LIFETIME_SECS: 60 to 14,400 s, 1,800 otherwise; a download is cut off at it", async (t) => {
  const life = (value?: string) => hubRelay.config(value === undefined ? {} : { PILL_LINK_DOWNLOAD_LIFETIME_SECS: value }).downloadLifetimeMs;
  assert.equal(life(), 1_800_000);
  assert.equal(life("60"), 60_000);
  assert.equal(life("14400"), 14_400_000);
  for (const bad of ["59", "14401", "0", "-1", "1.5", "x", ""]) assert.equal(life(bad), 1_800_000, bad);
  const s = setup(t, { downloadLifetimeSecs: 60 });
  const { stream, answer } = await opened(s);
  const reader = answer.body!.getReader();
  for (let at = 20_000; at < 60_000; at += 20_000) {
    t.mock.timers.tick(20_000);
    await s.send({ kind: "data", stream, payload: utf8.encode("x") });
    assert.equal((await reader.read()).value?.length, 1);
  }
  t.mock.timers.tick(20_000);
  await assert.rejects(reader.read());
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4008, reason: "download lifetime" });
  assert.deepEqual(s.held(), zeroHeld);
});

test("a caller that goes away mid-download: the hub is told 1001, and nothing stays held", async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s);
  const reader = answer.body!.getReader();
  await s.send({ kind: "data", stream, payload: new Uint8Array(1000) });
  await s.send({ kind: "data", stream, payload: new Uint8Array(1000) });
  await reader.read();
  await reader.cancel();
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 1001, reason: "caller gone" });
  assert.deepEqual(s.held(), zeroHeld);
});

test("the hub going away fails a download waiting for its head (502) and cuts one in flight, leaving nothing held", async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s);
  await s.send({ kind: "data", stream, payload: new Uint8Array(1000) });
  const waiting = s.ask();
  await settle();
  await s.relay.webSocketClose(s.hub, 1006, "", false);
  const failed = await waiting;
  assert.equal(failed.status, 502);
  assertDownloadHeaders(failed);
  await assert.rejects(answer.arrayBuffer());
  assert.deepEqual(s.held(), zeroHeld);
});

test("no head within 30 s: 504 with the download headers, and the hub is told 4008", async (t) => {
  const s = setup(t);
  const pending = s.ask();
  await settle();
  const stream = s.opens()[0]!.stream;
  t.mock.timers.tick(30_000);
  const answer = await pending;
  assert.equal(answer.status, 504);
  assertDownloadHeaders(answer);
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4008, reason: "no answer from the hub" });
  assert.deepEqual(s.held(), zeroHeld);
});

test("a caller that stops reading is cut off after 30 s (4008), freeing what it held", async (t) => {
  const s = setup(t);
  const { stream } = await opened(s);
  await s.send({ kind: "data", stream, payload: new Uint8Array(1000) });
  assert.ok(s.held().toCards > 0);
  // The hub keeps sending (its idle clock starts again); the caller's clock does not, as it reads nothing.
  t.mock.timers.tick(15_000);
  await s.send({ kind: "data", stream, payload: new Uint8Array(10) });
  t.mock.timers.tick(hubRelay.CARD_DRAIN_TIMEOUT_MS - 15_000 - 1);
  assert.equal(s.closes().length, 0);
  t.mock.timers.tick(1);
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4008, reason: "the caller is not reading" });
  assert.deepEqual(s.held(), zeroHeld);
});

/** Sends `frames` equal frames that fill the stream's `window`. */
async function fill(s: ReturnType<typeof setup>, stream: number, window: number, frames: number): Promise<void> {
  for (let i = 0; i < frames; i++) await s.send({ kind: "data", stream, payload: new Uint8Array(window / frames - 128) });
}

/** The credit granted back on `stream` so far. */
function credited(s: ReturnType<typeof setup>, stream: number): number {
  return s.hub.frames().reduce((sum, f) => sum + (f.kind === "window" && f.stream === stream ? f.credit : 0), 0);
}

/** The window `stream` opened with. */
function windowOf(s: ReturnType<typeof setup>, stream: number): number {
  const open = s.opens().find((f) => f.stream === stream);
  assert.ok(open?.kind === "card-open");
  return open.window;
}

/**
 * A file on its way as pill-link-client's CardReply sends it: `pieces`, each in frames of at most MAX_FRAME and the
 * window, a frame only once there is credit for the whole of it. The caller reads when told to.
 */
class Transfer {
  readonly stream: number;
  readonly total: number;
  received = 0;
  done = false;
  failed: unknown = null;
  private readonly s: ReturnType<typeof setup>;
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly frames: number[] = [];
  private readonly window: number;
  private spent = 0;
  private closed = false;
  private reading = false;

  constructor(s: ReturnType<typeof setup>, stream: number, answer: Response, pieces: number[]) {
    this.s = s;
    this.stream = stream;
    this.reader = answer.body!.getReader() as ReadableStreamDefaultReader<Uint8Array>;
    this.window = windowOf(s, stream);
    this.total = pieces.reduce((sum, n) => sum + n, 0);
    const most = Math.min(hubRelay.MAX_FRAME, this.window - 128);
    for (const piece of pieces) for (let at = 0; at < piece; at += most) this.frames.push(Math.min(most, piece - at));
  }

  /** The hub sends all it has credit for, then its Close. */
  async send(): Promise<void> {
    if (this.closed || this.s.closes().some((f) => f.stream === this.stream)) return;
    const credit = this.window + credited(this.s, this.stream);
    while (this.frames.length > 0 && this.spent + this.frames[0]! + 128 <= credit) {
      const size = this.frames.shift()!;
      this.spent += size + 128;
      await this.s.send({ kind: "data", stream: this.stream, payload: new Uint8Array(size) });
    }
    if (this.frames.length > 0) return;
    this.closed = true;
    await this.s.send({ kind: "close", stream: this.stream, code: 1000, reason: "" });
  }

  /** The caller asks for one frame more, unless it still waits for the last. */
  async read(): Promise<void> {
    if (this.done || this.failed || this.reading) return;
    this.reading = true;
    this.reader.read().then(
      ({ value, done }) => {
        this.reading = false;
        this.received += value?.length ?? 0;
        this.done = done;
      },
      (error: unknown) => {
        this.failed = error;
      },
    );
    await settle(2);
  }

  get whole(): boolean {
    return this.done && this.received === this.total;
  }
}

async function transfer(s: ReturnType<typeof setup>, pieces: number[]): Promise<Transfer> {
  const total = pieces.reduce((sum, n) => sum + n, 0);
  const { stream, answer } = await opened(s, [["content-type", "application/zip"], ["content-length", String(total)]]);
  return new Transfer(s, stream, answer, pieces);
}

const KIB = 1024;
const MIB = 1024 * KIB;

test("a download's window is a quarter of the budget the others leave: 2 MiB alone, never below a card's, 11 in full", async (t) => {
  const s = setup(t);
  const windows: number[] = [];
  const streams: number[] = [];
  for (let i = 0; i < 14; i++) {
    const { stream } = await opened(s);
    streams.push(stream);
    windows.push(windowOf(s, stream));
  }
  assert.deepEqual(windows.slice(0, 5), [2048, 1536, 1152, 864, 648].map((k) => k * KIB));
  assert.deepEqual(windows.slice(8), Array(6).fill(CARD_WINDOW), "never below a card's");
  assert.ok(windows.slice(0, 11).reduce((sum, w) => sum + w, 0) <= hubRelay.MAX_HELD_TO_CARDS, "11 fit in full");
  // Given back as downloads end; cards take none of it.
  for (const stream of streams) await s.send({ kind: "close", stream, code: 1011, reason: "" });
  assert.equal(windowOf(s, (await opened(s)).stream), download.DOWNLOAD_WINDOW);
});

for (const [what, count, pieces] of [
  ["8 kept files (64 KiB frames)", 8, Array(48).fill(64 * KIB)],
  ["11 machine files (1 MiB pieces)", 11, Array(3).fill(MIB)],
] as [string, number, number[]][]) {
  test(`${what} to slow callers at once all arrive whole`, async (t) => {
    const s = setup(t);
    const all: Transfer[] = [];
    for (let i = 0; i < count; i++) all.push(await transfer(s, pieces));
    for (let second = 0; second < 200 && !all.every((x) => x.done || x.failed); second++) {
      for (const x of all) await x.send();
      t.mock.timers.tick(1000);
      for (const x of all) await x.read();
    }
    assert.deepEqual(s.closes(), [], "none cut off another");
    assert.deepEqual(all.map((x) => x.whole), all.map(() => true));
    assert.deepEqual(s.held(), zeroHeld);
  });
}

test("four callers that read a frame every 25 s leave room for a fast one; all five files arrive whole", async (t) => {
  const s = setup(t);
  const slow: Transfer[] = [];
  for (let i = 0; i < 4; i++) slow.push(await transfer(s, Array(48).fill(64 * KIB)));
  for (const x of slow) await x.send();
  t.mock.timers.tick(10_000);
  const fast = await transfer(s, Array(6).fill(MIB));
  for (let i = 0; i < 100 && !fast.done && !fast.failed; i++) {
    await fast.send();
    await fast.read();
  }
  assert.deepEqual(s.closes(), []);
  assert.ok(fast.whole);
  for (let i = 0; i < 60 && !slow.every((x) => x.done || x.failed); i++) {
    // The first of them 25 s after the hub sent, 10 s of it gone already.
    t.mock.timers.tick(i === 0 ? 15_000 : 25_000);
    for (const x of slow) {
      await x.read();
      await x.send();
    }
  }
  assert.deepEqual(s.closes(), []);
  assert.deepEqual(slow.map((x) => x.whole), [true, true, true, true]);
  assert.deepEqual(s.held(), zeroHeld);
});

test("a small frame, then one that needs the whole window: granted as soon as nothing waits, on a small download and a card", async (t) => {
  const s = setup(t, { cards: true });
  for (let i = 0; i < 4; i++) await opened(s);
  const small = await transfer(s, [150_000, hubRelay.MAX_FRAME]);
  const window = windowOf(s, small.stream);
  assert.ok(window < 683 * KIB && 150_128 < window / 4, `${window}`);
  const pending = s.askCard();
  await settle();
  const stream = s.opens().at(-1)!.stream;
  await s.head(stream, 200, [["content-type", "text/plain"]]);
  const carded = new Transfer(s, stream, await pending, [1000, FULL_FRAME]);
  for (const x of [small, carded]) {
    // The caller keeps up: no time passes.
    for (let i = 0; i < 4; i++) {
      await x.send();
      await x.read();
    }
    assert.ok(x.whole, `${x.received} of ${x.total}`);
  }
  assert.deepEqual(s.closes(), []);
});

test("a slow caller, a frame every 15 s, is never taken for an idle hub: the hub is out of credit, and the file arrives whole", async (t) => {
  const s = setup(t);
  const window = download.DOWNLOAD_WINDOW;
  const total = 20 * (window / 16 - 128);
  const { stream, answer } = await opened(s, [["content-type", "application/zip"], ["content-length", String(total)]]);
  const reader = answer.body!.getReader();
  // The whole window: the hub can send nothing more until a quarter of it (four frames, 60 s of reading) is granted.
  await fill(s, stream, window, 16);
  let received = 0;
  let sent = 16;
  let quiet = 0;
  let longest = 0;
  for (let read = 0; read < 20; read++) {
    t.mock.timers.tick(15_000);
    quiet += 15_000;
    longest = Math.max(longest, quiet);
    const { value } = await reader.read();
    received += value!.length;
    assert.deepEqual(s.closes(), [], `after ${(read + 1) * 15} s`);
    if (sent < 20 && credited(s, stream) >= window / 4) {
      for (; sent < 20; sent++) await s.send({ kind: "data", stream, payload: new Uint8Array(window / 16 - 128) });
      await s.send({ kind: "close", stream, code: 1000, reason: "" });
      quiet = Number.NEGATIVE_INFINITY;
    }
  }
  assert.ok(longest > 45_000, `the hub was quiet for ${longest} ms, past the idle timeout`);
  assert.equal((await reader.read()).done, true);
  assert.equal(received, total);
  assert.deepEqual(s.held(), zeroHeld);
});

for (const [what, isDownload] of [["download", true], ["card", false]] as const) {
  test(`a hub that stalls with credit left and nothing waiting is still cut off after 30 s (4008): a ${what}`, async (t) => {
    const s = setup(t, { cards: true });
    const window = isDownload ? download.DOWNLOAD_WINDOW : CARD_WINDOW;
    const pending = isDownload ? s.ask() : s.askCard();
    await settle();
    const stream = s.opens().at(-1)!.stream;
    await s.head(stream, 200, [["content-type", "application/octet-stream"]]);
    const reader = (await pending).body!.getReader();
    await fill(s, stream, window, 8);
    // The caller takes its time; the hub's clock starts only with the last of it read.
    for (let i = 0; i < 8; i++) {
      t.mock.timers.tick(20_000);
      assert.equal((await reader.read()).value?.length, window / 8 - 128);
    }
    t.mock.timers.tick(card.CARD_IDLE_TIMEOUT_MS - 1);
    assert.deepEqual(s.closes(), []);
    const next = reader.read();
    t.mock.timers.tick(1);
    assert.deepEqual(s.closes(), [{ kind: "close", stream, code: 4008, reason: `${what} body idle` }]);
    await assert.rejects(next);
    assert.deepEqual(s.held(), zeroHeld);
  });
}

test("a hub that sends nothing after its head is cut off after 30 s (4008)", async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s);
  const got = answer.arrayBuffer();
  t.mock.timers.tick(card.CARD_IDLE_TIMEOUT_MS - 1);
  assert.deepEqual(s.closes(), []);
  t.mock.timers.tick(1);
  assert.deepEqual(s.closes(), [{ kind: "close", stream, code: 4008, reason: "download body idle" }]);
  await assert.rejects(got);
});

test("a caller that stops reading a full window is cut off after 30 s as the one who stalled (4008)", async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s);
  const reader = answer.body!.getReader();
  await fill(s, stream, download.DOWNLOAD_WINDOW, 8);
  t.mock.timers.tick(20_000);
  await reader.read();
  // From its last read, not from the hub's last frame.
  t.mock.timers.tick(hubRelay.CARD_DRAIN_TIMEOUT_MS - 1);
  assert.deepEqual(s.closes(), []);
  t.mock.timers.tick(1);
  assert.deepEqual(s.closes(), [{ kind: "close", stream, code: 4008, reason: "the caller is not reading" }]);
  await assert.rejects(reader.read());
  assert.deepEqual(s.held(), zeroHeld);
});

test("a download outlives a card's 300 s, and is cut off at 30 minutes", async (t) => {
  const s = setup(t);
  const { stream, answer } = await opened(s);
  const reader = answer.body!.getReader();
  let at = 0;
  while (at + 20_000 < download.DOWNLOAD_LIFETIME_MS) {
    t.mock.timers.tick(20_000);
    at += 20_000;
    await s.send({ kind: "data", stream, payload: utf8.encode("x") });
    assert.equal((await reader.read()).value?.length, 1);
  }
  assert.ok(at > hubRelay.CARD_LIFETIME_MS, "well past a card's lifetime");
  assert.equal(s.closes().length, 0);
  t.mock.timers.tick(download.DOWNLOAD_LIFETIME_MS - at);
  await assert.rejects(reader.read());
  assert.deepEqual(s.closes().at(-1), { kind: "close", stream, code: 4008, reason: "download lifetime" });
  assert.deepEqual(s.held(), zeroHeld);
});

test("downloads count against the hub's card cap: past it, 503 busy as plain text", async (t) => {
  const s = setup(t, { maxStreams: 4 });
  const { answer } = await opened(s);
  void answer;
  const busy = await s.ask();
  assert.equal(busy.status, 503);
  assert.equal(busy.headers.get("retry-after"), "5");
  assert.match(await busy.text(), /busy/);
  assertDownloadHeaders(busy);
  assert.equal(s.opens().length, 1);
});

test("a head that is not a download's (a card subpath on the /d route) is refused without reaching the hub", async (t) => {
  const s = setup(t);
  const head = card.encodeRequestHead({ method: "GET", token: TOKEN, path: "/", query: "", origin: "https://pill.link", headers: [] });
  const answer = await s.relay.fetch(new Request(`https://do/d/${HUB}`, { method: "POST", body: card.encodeCardEnvelope(head, new Uint8Array()) }));
  assert.equal(answer.status, 400);
  assertDownloadHeaders(answer);
  assert.equal(s.hub.sent.length, 0);
});
