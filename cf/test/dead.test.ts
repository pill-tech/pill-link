// Dead sockets cost nothing. A `bye` or close queued on a black-holed socket
// keeps the object's WebSocket pump awake (and billed) until TCP gives up on
// it, 8 to 15 minutes later (workerd#8243). So a hub that timed out (auth,
// probe, or not reading its socket) is told nothing, and once no peer is
// left the object resets at once: `ctx.abort(reason, { retryAlarm: false })`,
// after its alarm is set to what is still due. A healthy peer keeps it.
//
// The same holds for a socket the relay closed while peers stay on: a close
// unanswered for `closeConfirmMs`, or a device that stopped reading, resets
// the object as soon as no device tunnel is open (never while one is), at
// most once every 2 minutes (SHED_COOLDOWN_MS).

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { authMessage, base64urlEncode, hubIdFromKeyBytes } from "../src/auth.ts";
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
Object.assign(globalThis, {
  WebSocketRequestResponsePair: class {
    constructor(_request: string, _response: string) {}
  },
});

type Relay = {
  alarm(): Promise<void>;
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
  webSocketClose(ws: FakeSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
  webSocketError(ws: FakeSocket, error: unknown): Promise<void>;
};
const relayModule = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, unknown>) => Relay;
  CODE: Record<string, number>;
  AUTH_TIMEOUT_MS: number;
  PROBE_TIMEOUT_MS: number;
  CLOSE_CONFIRM_MS: number;
  SHED_COOLDOWN_MS: number;
  SHED_MIN_HUB_BYTES: number;
};
const { HubRelay, CODE, AUTH_TIMEOUT_MS, PROBE_TIMEOUT_MS, CLOSE_CONFIRM_MS, SHED_COOLDOWN_MS, SHED_MIN_HUB_BYTES } = relayModule;
const PEPPER = "test-pepper-0123456789abcdef-0123456789";

const WRITE_TIMEOUT_MS = 1_000;

class FakeSocket {
  readonly tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  /** WebSocket.OPEN; CLOSING once closed here, CLOSED once the peer answered (`answer` in setup). */
  readyState = 1;
  unsent = 0;
  private att: unknown;
  constructor(tags: string[], att: unknown) {
    this.tags = tags;
    this.att = structuredClone(att);
  }
  get bufferedAmount(): number {
    return this.unsent;
  }
  send(data: string | Uint8Array): void {
    if (this.closed) throw new Error("closed");
    this.sent.push(typeof data === "string" ? data : data.slice());
  }
  close(code: number, reason: string): void {
    this.closed ??= { code, reason };
    if (this.readyState < 2) this.readyState = 2;
  }
  serializeAttachment(att: unknown): void {
    this.att = structuredClone(att);
  }
  deserializeAttachment(): unknown {
    return structuredClone(this.att);
  }
  texts(): string[] {
    return this.sent.filter((m): m is string => typeof m === "string");
  }
  frames(): Frame[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string").map((m) => decode(m));
  }
}

type Event = string;

/**
 * A relay over the given sockets. `abort`, `waitUntil`, `sync`: whether the runtime offers `ctx.abort`,
 * `ctx.waitUntil` and `storage.sync` (the tests' doubles of older suites do not). `metrics`: metrics on, every point's
 * event kept in `points`. Every storage write and the abort are logged in order.
 */
function setup(
  t: TestContext,
  opts: { abort?: boolean; waitUntil?: boolean; sync?: boolean; metrics?: boolean; onSync?: () => void } = {},
) {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
  const now = Date.now();
  const sockets: FakeSocket[] = [];
  const log: Event[] = [];
  const aborts: { reason: unknown; options: unknown }[] = [];
  const stored = new Map<string, unknown>();
  const storage: Record<string, unknown> = {
    getAlarm: async () => null,
    setAlarm: async (at: number) => void log.push(`setAlarm:${at - now}`),
    deleteAlarm: async () => void log.push("deleteAlarm"),
    get: async (key: string) => stored.get(key),
    put: async (key: string, value: unknown) => {
      stored.set(key, value);
      log.push(`put:${key}`);
    },
    delete: async (key: string) => {
      stored.delete(key);
      log.push(`delete:${key}`);
    },
  };
  if (opts.sync !== false) {
    storage.sync = async () => {
      log.push("sync");
      opts.onSync?.();
    };
  }
  const ctx: Record<string, unknown> = {
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: () => {},
    storage,
  };
  const waited: Promise<unknown>[] = [];
  if (opts.waitUntil !== false) ctx.waitUntil = (p: Promise<unknown>) => void waited.push(p);
  if (opts.abort !== false) {
    ctx.abort = (reason: unknown, options: unknown) => {
      log.push("abort");
      aborts.push({ reason, options });
    };
  }
  const points: string[] = [];
  const env: Record<string, unknown> = { PILL_LINK_WRITE_TIMEOUT_MS: String(WRITE_TIMEOUT_MS) };
  if (opts.metrics) {
    env.RELAY_ANALYTICS = { writeDataPoint: (point: { blobs: string[] }) => void points.push(point.blobs[0]!) };
    env.RELAY_METRICS_PEPPER = PEPPER;
  }
  const relay = new HubRelay(ctx, env);
  const internals = relay as unknown as {
    pumpTimer: unknown;
    flushTimer: unknown;
    closeWatchTimer: unknown;
    closingSockets: Map<unknown, number>;
    deadSocket: boolean;
    dirty: Set<unknown>;
    hubBuffered: number;
    mark(ws: FakeSocket, att: unknown): void;
    save(ws: FakeSocket, att: unknown): void;
  };
  const hubAtt = (s: "pending" | "authed", extra: Record<string, unknown> = {}) => ({
    r: "hub", s, id: "hub", o: "http://relay.test", ip: "ip", ch: "", at: now, sp: s === "authed", ns: 9, hd: now, pr: 0,
    ...extra,
  });
  const addHub = (s: "pending" | "authed", extra: Record<string, unknown> = {}) => {
    const ws = new FakeSocket(["hub"], hubAtt(s, extra));
    sockets.push(ws);
    return ws;
  };
  /** A device tunnel; `extra` adds to its attachment (`{ sd: 1 }`: an established stream). */
  const addDevice = (id: number, extra: Record<string, unknown> = {}) => {
    const ws = new FakeSocket(["dev", `s:${id}`], {
      r: "dev", s: "open", id, cr: 8 * 1024 * 1024, ow: 0, dr: 0, ip: "ip", at: now, ...extra,
    });
    sockets.push(ws);
    return ws;
  };
  /** Lets the pump's teardown (out of its timer, awaiting storage) finish. */
  const settle = async () => {
    for (let i = 0; i < 3; i++) await new Promise<void>((resolve) => setImmediate(resolve));
  };
  /**
   * Settles until `done` holds: for what waits on real work (the metrics' cohort hash, on the thread pool), not on
   * these doubles alone. Bounded by real time (`performance.now`, never mocked), not a count of turns, which a loaded
   * machine can use up before the hash is back.
   */
  const settleUntil = async (done: () => boolean) => {
    const until = performance.now() + 5_000;
    while (!done() && performance.now() < until) await new Promise<void>((resolve) => setImmediate(resolve));
    await settle();
  };
  /** The peer of `ws` answers the close the relay started: the handshake is over, and the runtime says so. */
  const answer = async (ws: FakeSocket) => {
    assert.ok(ws.closed, "the relay closed it");
    ws.readyState = 3;
    await relay.webSocketClose(ws, ws.closed.code, ws.closed.reason, true);
    await settle();
  };
  return {
    relay, log, aborts, waited, internals, now, stored, points, addHub, addDevice, settle, settleUntil, answer,
    tick: (ms: number) => t.mock.timers.tick(ms),
  };
}

const att = (ws: FakeSocket) => ws.deserializeAttachment() as { s: string };

test("a pending hub that never answers: no bye, closed 4001, and alone it resets the object after re-arming", async (t) => {
  const s = setup(t);
  const pending = s.addHub("pending", { at: s.now - AUTH_TIMEOUT_MS - 1 });
  await s.relay.alarm();
  assert.deepEqual(pending.texts(), [], "no bye on a socket that may be black-holed");
  assert.deepEqual(pending.closed, { code: CODE.AUTH_FAILED, reason: "no answer to the challenge" });
  assert.equal(att(pending).s, "done");
  assert.deepEqual(s.aborts, [{ reason: "dead pending hub", options: { retryAlarm: false } }]);
  // The alarm is settled (nothing left due: deleted) before the reset, never after.
  assert.ok(s.log.indexOf("deleteAlarm") >= 0 && s.log.indexOf("deleteAlarm") < s.log.indexOf("abort"), s.log.join());
  // Re-armed, then made durable, then reset: an abort breaks the output gate, so the sync goes first.
  assert.deepEqual(s.log.slice(-2), ["sync", "abort"], s.log.join());
});

test("a pending hub that never answers, while a healthy hub is on: no bye, and no reset", async (t) => {
  const s = setup(t);
  const healthy = s.addHub("authed");
  const device = s.addDevice(1);
  const pending = s.addHub("pending", { at: s.now - AUTH_TIMEOUT_MS - 1 });
  await s.relay.alarm();
  assert.deepEqual(pending.texts(), []);
  assert.equal(pending.closed?.code, CODE.AUTH_FAILED);
  assert.deepEqual(s.aborts, [], "the healthy hub keeps the object");
  assert.equal(healthy.closed, null);
  assert.equal(device.closed, null);
  assert.equal(att(healthy).s, "authed");
});

test("a pending hub that never answers, while another is still within its time: no reset", async (t) => {
  const s = setup(t);
  s.addHub("pending", { at: s.now - AUTH_TIMEOUT_MS - 1 });
  const fresh = s.addHub("pending", { at: s.now });
  await s.relay.alarm();
  assert.deepEqual(s.aborts, []);
  assert.equal(fresh.closed, null);
  // Its own deadline stays armed.
  assert.ok(s.log.includes(`setAlarm:${AUTH_TIMEOUT_MS}`), s.log.join());
});

test("an authenticated hub that misses its probe: no bye, tunnels 4012, timers gone, and the object resets", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed", { pr: s.now - PROBE_TIMEOUT_MS - 1 });
  const device = s.addDevice(1);
  // Something marked on the hot path, and its backstop timer pending.
  await s.relay.webSocketMessage(device, new Uint8Array(100).buffer);
  device.unsent = 0;
  await s.relay.alarm();
  assert.deepEqual(hub.texts(), [], "no bye");
  assert.deepEqual(hub.closed, { code: CODE.HEARTBEAT_TIMEOUT, reason: "no heartbeat" });
  assert.deepEqual(device.closed, { code: CODE.HUB_GONE, reason: "hub disconnected" });
  assert.deepEqual(s.aborts, [{ reason: "dead hub", options: { retryAlarm: false } }]);
  assert.ok(s.log.indexOf("deleteAlarm") < s.log.indexOf("abort"), s.log.join());
  assert.equal(s.internals.pumpTimer, undefined);
  assert.equal(s.internals.flushTimer, undefined);
});

test("an authenticated hub that misses its probe while its successor authenticates: no reset", async (t) => {
  const s = setup(t);
  const old = s.addHub("authed", { pr: s.now - PROBE_TIMEOUT_MS - 1 });
  const successor = s.addHub("pending", { at: s.now });
  await s.relay.alarm();
  assert.deepEqual(old.texts(), []);
  assert.equal(old.closed?.code, CODE.HEARTBEAT_TIMEOUT);
  assert.deepEqual(s.aborts, []);
  assert.equal(successor.closed, null);
});

test("a hub that stops reading its socket: no bye, and with no peer left the object resets", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  hub.unsent = 16 * 1024 * 1024;
  await s.relay.webSocketMessage(device, new Uint8Array(100).buffer);
  for (let left = WRITE_TIMEOUT_MS + 400; left > 0; left -= 10) s.tick(10);
  await s.settle();
  assert.deepEqual(hub.texts(), [], "no bye queued behind what it never took");
  assert.deepEqual(hub.closed, { code: CODE.HEARTBEAT_TIMEOUT, reason: "the hub is not reading" });
  assert.deepEqual(device.closed, { code: CODE.HUB_GONE, reason: "hub disconnected" });
  assert.deepEqual(s.aborts, [{ reason: "the hub is not reading", options: { retryAlarm: false } }]);
  assert.ok(s.log.indexOf("deleteAlarm") < s.log.indexOf("abort"), s.log.join());
  assert.deepEqual(s.log.slice(-2), ["sync", "abort"], s.log.join());
  // The teardown ran out of the pump's timer, kept alive by waitUntil; the hub's backlog went with the hub.
  assert.equal(s.waited.length, 1);
  assert.equal(s.internals.hubBuffered, 0);
});

test("a hub that stops reading while its successor authenticates: dropped, no reset", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const successor = s.addHub("pending", { at: s.now });
  const device = s.addDevice(1);
  hub.unsent = 16 * 1024 * 1024;
  await s.relay.webSocketMessage(device, new Uint8Array(100).buffer);
  for (let left = WRITE_TIMEOUT_MS + 400; left > 0; left -= 10) s.tick(10);
  await s.settle();
  assert.equal(hub.closed?.code, CODE.HEARTBEAT_TIMEOUT);
  assert.deepEqual(s.aborts, []);
  assert.equal(successor.closed, null);
});

test("a runtime without ctx.abort: the same teardown, no bye, nothing thrown", async (t) => {
  const s = setup(t, { abort: false });
  const pending = s.addHub("pending", { at: s.now - AUTH_TIMEOUT_MS - 1 });
  const hub = s.addHub("authed", { pr: s.now - PROBE_TIMEOUT_MS - 1 });
  await s.relay.alarm();
  assert.deepEqual(pending.texts(), []);
  assert.deepEqual(hub.texts(), []);
  assert.equal(pending.closed?.code, CODE.AUTH_FAILED);
  assert.equal(hub.closed?.code, CODE.HEARTBEAT_TIMEOUT);
  assert.ok(!s.log.includes("abort"));
});

test("a hub's own clean timeouts elsewhere still say bye: a refused auth is told why", async (t) => {
  const s = setup(t);
  const pending = s.addHub("pending");
  await s.relay.webSocketMessage(pending, new Uint8Array(4).buffer);
  assert.deepEqual(pending.texts(), [JSON.stringify({ t: "bye", code: CODE.PROTOCOL, reason: "expected auth" })]);
  assert.deepEqual(s.aborts, []);
});

test("a device closing cleanly leaves nothing marked and no flush timer to keep the object up", async (t) => {
  const s = setup(t);
  s.addHub("authed");
  const device = s.addDevice(1);
  await s.relay.webSocketMessage(device, new Uint8Array(100).buffer);
  await s.relay.webSocketClose(device, 1000, "done", true);
  assert.equal(s.internals.flushTimer, undefined);
  assert.equal(s.internals.dirty.size, 0);
  assert.deepEqual(s.aborts, [], "a clean close is no dead socket");
});

test("a mark then a save in one event: nothing is left marked, so no 2 s backstop timer keeps the object up", async (t) => {
  const s = setup(t);
  const device = s.addDevice(1);
  const att = device.deserializeAttachment();
  s.internals.mark(device, att);
  assert.notEqual(s.internals.flushTimer, undefined, "marked: the backstop is armed");
  s.internals.save(device, att);
  assert.equal(s.internals.dirty.size, 0);
  assert.equal(s.internals.flushTimer, undefined, "saved: nothing left for the backstop to write");
});

test("a runtime without waitUntil or storage.sync: the hub write-timeout teardown still resets", async (t) => {
  const s = setup(t, { waitUntil: false, sync: false });
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  hub.unsent = 16 * 1024 * 1024;
  await s.relay.webSocketMessage(device, new Uint8Array(100).buffer);
  for (let left = WRITE_TIMEOUT_MS + 400; left > 0; left -= 10) s.tick(10);
  await s.settle();
  assert.deepEqual(hub.texts(), []);
  assert.equal(s.aborts.length, 1);
  assert.ok(!s.log.includes("sync"), s.log.join());
  assert.equal(s.waited.length, 0);
});

// ---------------------------------------------------------------- closes the relay started

const closeFrame = (stream: number) =>
  encode({ kind: "close", stream, code: 1000, reason: "done" }).slice().buffer as ArrayBuffer;

/** A hub frame of `n` data bytes to `stream`. */
const hubData = (stream: number, n: number) =>
  encode({ kind: "data", stream, payload: new Uint8Array(n) }).slice().buffer as ArrayBuffer;

/** Runs the pump past the write timeout, then lets its teardown finish. */
async function pastWriteTimeout(s: ReturnType<typeof setup>): Promise<void> {
  for (let left = WRITE_TIMEOUT_MS + 400; left > 0; left -= 10) s.tick(10);
  await s.settle();
}

/** The reset happened as it must: cooldown persisted, alarm settled and made durable, then the abort. */
function assertShed(s: ReturnType<typeof setup>, reason: string): void {
  assert.deepEqual(s.aborts, [{ reason, options: { retryAlarm: false } }]);
  const order = ["put:shed", "deleteAlarm", "sync", "abort"].map((e) => s.log.lastIndexOf(e));
  assert.ok(order.every((at, i) => at >= 0 && (i === 0 || at > order[i - 1]!)), s.log.join());
  const shedAt = s.stored.get("shed");
  assert.ok(typeof shedAt === "number" && shedAt >= s.now && shedAt <= Date.now(), String(shedAt));
  assert.equal(s.internals.closeWatchTimer, undefined);
  assert.equal(s.internals.closingSockets.size, 0);
  assert.equal(s.internals.pumpTimer, undefined);
  assert.equal(s.internals.flushTimer, undefined);
}

test("the hub closes a stream and the device answers in time: the watch is cleared, no reset", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(1));
  assert.deepEqual(device.closed, { code: CODE.NORMAL, reason: "done" });
  assert.notEqual(s.internals.closeWatchTimer, undefined, "the close is watched");
  await s.answer(device);
  assert.equal(s.internals.closeWatchTimer, undefined, "answered: no timer left to keep the object up");
  assert.equal(s.internals.closingSockets.size, 0);
  s.tick(CLOSE_CONFIRM_MS * 2);
  await s.settle();
  assert.deepEqual(s.aborts, []);
  assert.equal(s.internals.deadSocket, false);
  assert.ok(!s.log.includes("put:shed"), s.log.join());
});

test("the hub closes a stream and the device never answers, no other tunnel: the object resets after closeConfirmMs", async (t) => {
  const s = setup(t, { metrics: true });
  const hub = s.addHub("authed", { ma: s.now, mh: s.now, mf: 0, mb: 0 });
  const device = s.addDevice(1, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(1));
  s.tick(CLOSE_CONFIRM_MS - 1);
  await s.settle();
  assert.deepEqual(s.aborts, [], "within its time");
  s.tick(1);
  await s.settleUntil(() => s.aborts.length > 0);
  assertShed(s, "dead socket close timeout");
  assert.equal(device.readyState, 2, "still unanswered");
  // The hub went with the object: its offline point is queued before the abort (these doubles keep it; in
  // production the abort may drop it, see the README's metrics).
  for (let i = 0; i < 5; i++) await s.settle();
  assert.ok(s.points.includes("hub_offline"), s.points.join());
});

test("the hub's 4013 takeover: an old socket that answers its close leaves nothing behind", async (t) => {
  const s = setup(t);
  const old = s.addHub("authed");
  const fresh = await authenticate(s);
  assert.equal(old.closed?.code, CODE.REPLACED);
  assert.notEqual(s.internals.closeWatchTimer, undefined);
  await s.answer(old);
  assert.equal(s.internals.closeWatchTimer, undefined);
  s.tick(CLOSE_CONFIRM_MS * 2);
  await s.settle();
  assert.deepEqual(s.aborts, []);
  assert.equal(fresh.closed, null);
});

test("the hub's 4013 takeover: a black-holed old socket resets the object once no tunnel is open", async (t) => {
  const s = setup(t);
  const old = s.addHub("authed");
  await authenticate(s);
  assert.equal(old.closed?.code, CODE.REPLACED);
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  assertShed(s, "dead socket close timeout");
});

test("an established device (SHED_MIN_HUB_BYTES in flight) that stops reading, alone on its hub: the hub is told 4008, no close queued, the object resets at once", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  device.unsent = Number.MAX_SAFE_INTEGER;
  await s.relay.webSocketMessage(hub, hubData(1, SHED_MIN_HUB_BYTES));
  const before = device.sent.length;
  await pastWriteTimeout(s);
  assert.deepEqual(hub.frames().filter((f) => f.kind === "close"), [
    { kind: "close", stream: 1, code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" },
  ]);
  assert.equal(device.closed, null, "no close frame queued behind what it never read");
  assert.equal(device.sent.length, before, "nothing sent to the stalled device");
  assert.equal(att(device).s, "done");
  assertShed(s, "the device is not reading");
});

test("a device that stops reading while another tunnel is open: 4008 both sides, no reset until that tunnel closes", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const stalled = s.addDevice(1, { sd: 1 });
  const healthy = s.addDevice(2);
  stalled.unsent = Number.MAX_SAFE_INTEGER;
  await s.relay.webSocketMessage(hub, hubData(1, 16 * 1024));
  await pastWriteTimeout(s);
  assert.deepEqual(stalled.closed, { code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" });
  assert.deepEqual(hub.frames().filter((f) => f.kind === "close").map((f) => f.kind === "close" && f.stream), [1]);
  s.tick(SHED_COOLDOWN_MS);
  await s.settle();
  assert.deepEqual(s.aborts, [], "the open tunnel is never interrupted");
  assert.equal(healthy.closed, null);
  assert.equal(hub.closed, null);
  // The last tunnel closes: the reset that waited runs at once.
  healthy.readyState = 3;
  await s.relay.webSocketClose(healthy, 1000, "bye", true);
  await s.settle();
  assertShed(s, "deferred dead socket shed");
});

test("an unanswered close while another tunnel is open: no reset until that tunnel closes", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  s.addDevice(1, { sd: 1 });
  const healthy = s.addDevice(2);
  await s.relay.webSocketMessage(hub, closeFrame(1));
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  assert.equal(s.internals.deadSocket, true);
  assert.deepEqual(s.aborts, []);
  assert.equal(healthy.closed, null);
  // The hub ends the healthy tunnel too: the last tunnel closed, the object resets.
  await s.relay.webSocketMessage(hub, closeFrame(2));
  await s.settle();
  assertShed(s, "deferred dead socket shed");
});

test("a broken socket (webSocketError) counts as an answered close", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(1));
  await s.relay.webSocketError(device, new Error("reset"));
  assert.equal(s.internals.closeWatchTimer, undefined);
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  assert.deepEqual(s.aborts, []);
});

test("the cooldown: no second reset within SHED_COOLDOWN_MS of the last, and one again after it", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  s.addDevice(1, { sd: 1 });
  s.stored.set("shed", s.now - 1_000);
  await s.relay.webSocketMessage(hub, closeFrame(1));
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  assert.deepEqual(s.aborts, [], "reset a second ago: not again");
  assert.equal(s.internals.deadSocket, false, "further closes do not retry it");
  assert.equal(s.stored.get("shed"), s.now - 1_000);
  assert.equal(hub.closed, null);
  s.tick(SHED_COOLDOWN_MS);
  s.addDevice(2, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(2));
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  assertShed(s, "dead socket close timeout");
});

test("the alarm deletes a cooldown past its time and never sets an alarm for one", async (t) => {
  const s = setup(t);
  s.stored.set("shed", s.now - SHED_COOLDOWN_MS + 5_000);
  await s.relay.alarm();
  assert.ok(s.stored.has("shed"), "within its time: kept");
  assert.deepEqual(s.log, ["deleteAlarm"], "and no alarm set for it");
  s.tick(5_000);
  s.log.length = 0;
  await s.relay.alarm();
  assert.ok(!s.stored.has("shed"));
  assert.deepEqual(s.log, ["delete:shed", "deleteAlarm"]);
  assert.deepEqual(s.aborts, []);
});

test("a reset waits for a tunnel opened while it awaited storage", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  s.addDevice(1, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(1));
  s.tick(CLOSE_CONFIRM_MS);
  // The reset is under way (awaiting storage) when a tunnel opens.
  const late = s.addDevice(2);
  await s.settle();
  assert.deepEqual(s.aborts, []);
  assert.equal(s.internals.deadSocket, true, "still owed");
  late.readyState = 3;
  await s.relay.webSocketClose(late, 1000, "bye", true);
  await s.settle();
  assertShed(s, "deferred dead socket shed");
});

/** A pending hub, signed for by a real key, takes over from the authenticated one: its socket. */
async function authenticate(s: ReturnType<typeof setup>): Promise<FakeSocket> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const id = await hubIdFromKeyBytes(publicKey);
  const pending = s.addHub("pending", { id, ch: base64urlEncode(challenge), at: Date.now() });
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const ts = Date.now();
  const message = authMessage("http://relay.test", challenge, nonce, ts, publicKey);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, message));
  const auth = {
    t: "auth", v: 1, origin: "http://relay.test", hub_key: base64urlEncode(publicKey),
    challenge: base64urlEncode(challenge), nonce: base64urlEncode(nonce), ts, sig: base64urlEncode(sig),
  };
  await s.relay.webSocketMessage(pending, JSON.stringify(auth));
  assert.equal(JSON.parse(pending.texts().at(-1)!).t, "welcome");
  return pending;
}

// ---------------------------------------------------------------- only established streams reset the object

test("the thresholds: an established stream has had SHED_MIN_HUB_BYTES (512 KiB) from its hub; resets are 2 minutes apart", () => {
  assert.equal(SHED_MIN_HUB_BYTES, 512 * 1024);
  assert.equal(SHED_COOLDOWN_MS, 120_000);
});

for (const [name, message, code] of [
  ["a text frame", "x", CODE.UNSUPPORTED_DATA],
  ["an empty frame", new ArrayBuffer(0), CODE.PROTOCOL],
  ["a frame past max_frame", new ArrayBuffer(512 * 1024 + 65), CODE.TOO_BIG],
] as const) {
  test(`a device closed for its own fault (${name}) is never watched, even on an established stream: no reset`, async (t) => {
    const s = setup(t);
    const hub = s.addHub("authed");
    const device = s.addDevice(1, { sd: 1 });
    await s.relay.webSocketMessage(device, message);
    assert.equal(device.closed?.code, code);
    assert.equal(s.internals.closingSockets.size, 0, "not watched");
    assert.equal(s.internals.closeWatchTimer, undefined);
    s.tick(CLOSE_CONFIRM_MS * 2);
    await s.settle();
    assert.deepEqual(s.aborts, []);
    assert.equal(hub.closed, null);
  });
}

test("a tunnel that never carried a real transfer cannot drop the hub: not right away, not deferred, not round after round", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const legit = s.addDevice(2, { sd: 1 });
  // A light stream the hub closes (under SHED_MIN_HUB_BYTES sent to it) and that never answers.
  s.addDevice(1);
  await s.relay.webSocketMessage(hub, hubData(1, 16 * 1024));
  await s.relay.webSocketMessage(hub, closeFrame(1));
  assert.equal(s.internals.closingSockets.size, 0, "a light stream's close is not watched");
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  // The user's last tunnel ends normally: nothing was owed.
  legit.readyState = 3;
  await s.relay.webSocketClose(legit, 1000, "bye", true);
  await s.settle();
  for (let round = 0; round < 3; round++) {
    const id = 10 + round;
    s.addDevice(id);
    await s.relay.webSocketMessage(hub, closeFrame(id));
    s.tick(SHED_COOLDOWN_MS);
    await s.settle();
  }
  assert.deepEqual(s.aborts, []);
  assert.equal(s.internals.deadSocket, false);
  assert.equal(hub.closed, null);
});

test("a light device that stops reading, alone on its hub: 4008 both sides, no reset", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  device.unsent = Number.MAX_SAFE_INTEGER;
  await s.relay.webSocketMessage(hub, hubData(1, 16 * 1024));
  await pastWriteTimeout(s);
  assert.deepEqual(device.closed, { code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" });
  assert.equal(hub.frames().filter((f) => f.kind === "close").length, 1);
  assert.deepEqual(s.aborts, []);
  assert.equal(s.internals.deadSocket, false);
});

test("a stream becomes established at its first grant, kept on its attachment; its unanswered close then resets the object", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  // A quarter window drains at once: the hub gets its grant, and the stream is established for good.
  await s.relay.webSocketMessage(hub, hubData(1, SHED_MIN_HUB_BYTES));
  assert.equal(hub.frames().filter((f) => f.kind === "window").length, 1);
  assert.equal((device.deserializeAttachment() as { sd?: number }).sd, 1);
  await s.relay.webSocketMessage(hub, closeFrame(1));
  assert.equal(s.internals.closingSockets.size, 1);
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  assertShed(s, "dead socket close timeout");
});

test("each close gets its own closeConfirmMs: one answered just in time never cuts short a later one", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const slow = s.addDevice(1, { sd: 1 });
  const healthy = s.addDevice(2, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(1));
  s.tick(CLOSE_CONFIRM_MS - 2);
  await s.relay.webSocketMessage(hub, closeFrame(2));
  s.tick(1);
  await s.answer(slow);
  s.tick(1);
  await s.settle();
  assert.deepEqual(s.aborts, [], "the later close has had 2 ms of its time");
  assert.equal(s.internals.deadSocket, false);
  assert.notEqual(s.internals.closeWatchTimer, undefined, "the watch moved on to its deadline");
  s.tick(CLOSE_CONFIRM_MS - 3);
  await s.settle();
  assert.deepEqual(s.aborts, [], "still within its own time");
  s.tick(1);
  await s.settle();
  assertShed(s, "dead socket close timeout");
  assert.equal(healthy.readyState, 2);
});

test("a tunnel opened while the reset syncs: abandoned with its cooldown taken back and no offline point, then done once it closes", async (t) => {
  let late: FakeSocket | undefined;
  const s = setup(t, { metrics: true, onSync: () => void (late ??= s.addDevice(7)) });
  const hub = s.addHub("authed", { ma: s.now, mh: s.now, mf: 0, mb: 0 });
  s.addDevice(1, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(1));
  s.tick(CLOSE_CONFIRM_MS);
  await s.settleUntil(() => s.log.includes("delete:shed"));
  assert.ok(late, "a tunnel opened while storage was synced");
  assert.deepEqual(s.aborts, []);
  assert.ok(!s.stored.has("shed"), "the cooldown this attempt wrote is taken back");
  assert.ok(s.log.indexOf("put:shed") < s.log.lastIndexOf("delete:shed"), s.log.join());
  assert.ok(!s.points.includes("hub_offline"), s.points.join());
  assert.equal(s.internals.deadSocket, true, "still owed");
  assert.equal(hub.closed, null);
  late!.readyState = 3;
  await s.relay.webSocketClose(late!, 1000, "bye", true);
  await s.settleUntil(() => s.aborts.length > 0 && s.points.includes("hub_offline"));
  assertShed(s, "deferred dead socket shed");
  assert.deepEqual(s.points.filter((p) => p === "hub_offline"), ["hub_offline"], "written once, at the reset");
});

test("a lone established device that stops reading gets its 4008 when the reset is skipped for the cooldown", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  s.stored.set("shed", s.now - 1_000);
  device.unsent = Number.MAX_SAFE_INTEGER;
  await s.relay.webSocketMessage(hub, hubData(1, SHED_MIN_HUB_BYTES));
  await pastWriteTimeout(s);
  assert.deepEqual(s.aborts, []);
  assert.deepEqual(device.closed, { code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" });
  assert.equal(hub.closed, null);
});

test("a lone established device that stops reading, on a runtime without ctx.abort: it gets its 4008, nothing written", async (t) => {
  const s = setup(t, { abort: false });
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  device.unsent = Number.MAX_SAFE_INTEGER;
  await s.relay.webSocketMessage(hub, hubData(1, SHED_MIN_HUB_BYTES));
  await pastWriteTimeout(s);
  assert.deepEqual(device.closed, { code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" });
  assert.ok(!s.stored.has("shed"));
  assert.equal(hub.closed, null);
});

test("a clock that goes back never stretches a close's time past closeConfirmMs", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(1));
  // Its deadline as a clock far ahead of the one the timer then reads would have set it.
  s.internals.closingSockets.set(device, Date.now() + 365 * 24 * 3600 * 1000);
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  assert.equal(s.aborts.length, 1, "due, not re-armed for a year");
  assert.equal(s.internals.closeWatchTimer, undefined);
});

// ---------------------------------------------------------------- the reset never left owed, never owed for nothing

test("a tunnel that closes during the rollback's own awaits: the reset is tried again at once, not left for a later close", async (t) => {
  let syncs = 0;
  let late: FakeSocket | undefined;
  const s = setup(t, {
    onSync: () => {
      syncs += 1;
      // Opens while the reset syncs: the attempt rolls back.
      if (syncs === 1) late = s.addDevice(7);
      else if (syncs === 2 && late) {
        // Closes while the rollback syncs its delete, with the reset still under way.
        late.readyState = 3;
        void s.relay.webSocketClose(late, 1000, "bye", true);
      }
    },
  });
  const hub = s.addHub("authed");
  const dead = s.addDevice(1, { sd: 1 });
  await s.relay.webSocketMessage(hub, closeFrame(1));
  s.tick(CLOSE_CONFIRM_MS);
  await s.settleUntil(() => s.aborts.length > 0);
  assert.ok(syncs >= 3, `rolled back, then retried: ${s.log.join()}`);
  assert.ok(s.log.indexOf("delete:shed") < s.log.lastIndexOf("put:shed"), s.log.join());
  assertShed(s, "deferred dead socket shed");
  assert.equal(dead.readyState, 2, "the dead socket never answered: the reset was owed and is done");
});

test("a lone established device that stops reading gets its 4008 when the reset's storage fails", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  const storage = (s.relay as unknown as { ctx: { storage: Record<string, unknown> } }).ctx.storage;
  const get = storage.get as (key: string) => Promise<unknown>;
  storage.get = async (key: string) => {
    if (key === "shed") throw new Error("storage unavailable");
    return get(key);
  };
  device.unsent = Number.MAX_SAFE_INTEGER;
  await s.relay.webSocketMessage(hub, hubData(1, SHED_MIN_HUB_BYTES));
  await pastWriteTimeout(s);
  assert.deepEqual(s.aborts, []);
  assert.deepEqual(device.closed, { code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" });
  assert.equal(hub.frames().filter((f) => f.kind === "close").length, 1, "the hub was told");
  assert.equal(hub.closed, null);
});

test("SHED_MIN_HUB_BYTES counts credit: tiny frames still in flight establish a stream as their credit does", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  // Nothing drains (no grant, so no `sd`): only what is in flight counts, in dataCost units (payload + 128).
  device.unsent = Number.MAX_SAFE_INTEGER;
  const frames = Math.ceil(SHED_MIN_HUB_BYTES / (1 + 128));
  for (let i = 0; i < frames - 1; i++) await s.relay.webSocketMessage(hub, hubData(1, 1));
  assert.equal((device.deserializeAttachment() as { sd?: number }).sd, undefined);
  const light = s.addDevice(2);
  light.unsent = Number.MAX_SAFE_INTEGER;
  for (let i = 0; i < frames - 1; i++) await s.relay.webSocketMessage(hub, hubData(2, 1));
  // One frame short on stream 2: light, its close not watched.
  await s.relay.webSocketMessage(hub, closeFrame(2));
  assert.equal(s.internals.closingSockets.has(light), false, "one frame short of the credit: light");
  // The last frame takes stream 1 past SHED_MIN_HUB_BYTES of credit, with ~4 KiB of payload.
  await s.relay.webSocketMessage(hub, hubData(1, 1));
  await s.relay.webSocketMessage(hub, closeFrame(1));
  assert.equal(s.internals.closingSockets.has(device), true, `established by ${frames} payload bytes in flight`);
});

test("a dead socket that still closes before the reset: the reset is no longer owed, unless another dead one is left", async (t) => {
  for (const ending of ["close", "error"] as const) {
    await t.test(ending, async (t) => {
      const s = setup(t);
      const hub = s.addHub("authed");
      const deadA = s.addDevice(1, { sd: 1 });
      const deadB = s.addDevice(2, { sd: 1 });
      const healthy = s.addDevice(3);
      await s.relay.webSocketMessage(hub, closeFrame(1));
      await s.relay.webSocketMessage(hub, closeFrame(2));
      s.tick(CLOSE_CONFIRM_MS);
      await s.settle();
      assert.equal(s.internals.deadSocket, true, "both unanswered: dead, the reset waits for the open tunnel");
      const end = async (ws: FakeSocket) => {
        ws.readyState = 3;
        if (ending === "close") await s.relay.webSocketClose(ws, CODE.NORMAL!, "done", true);
        else await s.relay.webSocketError(ws, new Error("reset"));
        await s.settle();
      };
      await end(deadA);
      assert.equal(s.internals.deadSocket, true, "the other dead socket still owes it");
      await end(deadB);
      assert.equal(s.internals.deadSocket, false, "no dead socket left: nothing owed");
      healthy.readyState = 3;
      await s.relay.webSocketClose(healthy, 1000, "bye", true);
      await s.settle();
      assert.deepEqual(s.aborts, []);
      assert.equal(hub.closed, null, "the hub is never dropped for a socket already gone");
      assert.ok(!s.log.includes("put:shed"), s.log.join());
    });
  }
});

test("a stalled device that still closes before the reset: no reset owed", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const stalled = s.addDevice(1, { sd: 1 });
  const healthy = s.addDevice(2);
  stalled.unsent = Number.MAX_SAFE_INTEGER;
  await s.relay.webSocketMessage(hub, hubData(1, 16 * 1024));
  await pastWriteTimeout(s);
  assert.equal(s.internals.deadSocket, true);
  await s.answer(stalled);
  assert.equal(s.internals.deadSocket, false);
  healthy.readyState = 3;
  await s.relay.webSocketClose(healthy, 1000, "bye", true);
  await s.settle();
  assert.deepEqual(s.aborts, []);
});

// ---------------------------------------------------------------- every watched close, established or light

/** Each of closeStream's `watch` sites (the hub's own doing): stream 1's attachment, how to drive it, the device's code. */
const watchedSites: {
  name: string;
  code: number;
  extra: Record<string, unknown>;
  drive: (s: ReturnType<typeof setup>, hub: FakeSocket, device: FakeSocket) => Promise<void>;
}[] = [
  {
    // The hub's window toward the device (OPEN_WINDOW) all owed: one more byte is past it.
    name: "data beyond the window",
    code: CODE.PROTOCOL!,
    extra: { ow: 2 * 1024 * 1024 },
    drive: async (s, hub) => s.relay.webSocketMessage(hub, hubData(1, 1)),
  },
  {
    // What the hub has in flight to its devices at MAX_HELD_TO_DEVICES (28 MiB).
    name: "relay buffer full",
    code: CODE.LIMIT!,
    extra: {},
    drive: async (s, hub) => {
      (s.internals as unknown as { heldToDevices: number }).heldToDevices = 28 * 1024 * 1024;
      await s.relay.webSocketMessage(hub, hubData(1, 1));
    },
  },
  {
    // The hub's fair-use bucket is empty.
    name: "hub transfer rate limit",
    code: CODE.LIMIT!,
    extra: {},
    drive: async (s, hub) => {
      (s.internals as unknown as { fairUse: () => boolean }).fairUse = () => false;
      await s.relay.webSocketMessage(hub, hubData(1, 1));
    },
  },
  {
    // The device's send window already full (WINDOW, 8 MiB): any grant is past it.
    name: "credit beyond the window",
    code: CODE.PROTOCOL!,
    extra: { cr: 8 * 1024 * 1024 },
    drive: async (s, hub) =>
      s.relay.webSocketMessage(hub, encode({ kind: "window", stream: 1, credit: 1 }).slice().buffer as ArrayBuffer),
  },
  {
    // Device data with no credit waits for the hub, and nothing of it goes on for idleTimeoutMs (300 s).
    name: "the hub is not reading",
    code: CODE.IDLE_TIMEOUT!,
    extra: { cr: 0 },
    drive: async (s, _hub, device) => {
      await s.relay.webSocketMessage(device, new Uint8Array(100).buffer);
      for (let left = 301_000; left > 0 && !device.closed; left -= 1_000) s.tick(1_000);
      await s.settle();
    },
  },
];

for (const site of watchedSites) {
  for (const established of [true, false]) {
    const kind = established ? "established" : "light";
    test(`a watched close (${site.name}) on a ${kind} stream: ${established ? "watched, then the reset" : "never watched"}`, async (t) => {
      const s = setup(t);
      const hub = s.addHub("authed");
      const device = s.addDevice(1, { ...site.extra, ...(established ? { sd: 1 } : {}) });
      await site.drive(s, hub, device);
      assert.deepEqual(device.closed, { code: site.code, reason: site.name });
      assert.equal(att(device).s, "done");
      assert.deepEqual(
        hub.frames().filter((f) => f.kind === "close"),
        [{ kind: "close", stream: 1, code: site.code, reason: site.name }],
        "the hub is told",
      );
      assert.equal(s.internals.closingSockets.has(device), established, "only an established stream's close is watched");
      s.tick(CLOSE_CONFIRM_MS);
      await s.settle();
      assert.equal(s.aborts.length, established ? 1 : 0, s.log.join());
      assert.equal(hub.closed, null);
    });
  }
}

test("the hub goes: an established tunnel's 4012 is watched, a light one's never", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const established = s.addDevice(1, { sd: 1 });
  const light = s.addDevice(2);
  hub.readyState = 3;
  await s.relay.webSocketClose(hub, 1000, "bye", true);
  assert.deepEqual(established.closed, { code: CODE.HUB_GONE, reason: "hub disconnected" });
  assert.deepEqual(light.closed, { code: CODE.HUB_GONE, reason: "hub disconnected" });
  assert.equal(s.internals.closingSockets.has(established), true);
  assert.equal(s.internals.closingSockets.has(light), false);
  // Its peer answers: nothing is owed.
  await s.answer(established);
  s.tick(CLOSE_CONFIRM_MS);
  await s.settle();
  assert.deepEqual(s.aborts, []);
});
