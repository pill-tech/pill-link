// Dead sockets cost nothing. A `bye` or close queued on a black-holed socket
// keeps the object's WebSocket pump awake (and billed) until TCP gives up on
// it, 8 to 15 minutes later (workerd#8243). So a hub that timed out (auth,
// probe, or not reading its socket) is told nothing, and once no peer is
// left the object resets at once: `ctx.abort(reason, { retryAlarm: false })`,
// after its alarm is set to what is still due. A healthy peer keeps it.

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
Object.assign(globalThis, {
  WebSocketRequestResponsePair: class {
    constructor(_request: string, _response: string) {}
  },
});

type Relay = {
  alarm(): Promise<void>;
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
  webSocketClose(ws: FakeSocket, code: number, reason: string, wasClean: boolean): Promise<void>;
};
const relayModule = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  CODE: Record<string, number>;
  AUTH_TIMEOUT_MS: number;
  PROBE_TIMEOUT_MS: number;
};
const { HubRelay, CODE, AUTH_TIMEOUT_MS, PROBE_TIMEOUT_MS } = relayModule;

const WRITE_TIMEOUT_MS = 1_000;

class FakeSocket {
  readonly tags: string[];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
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
 * A relay over the given sockets. `abort`: whether the runtime offers `ctx.abort` (the tests' doubles of older suites
 * do not). Every storage write and the abort are logged in order.
 */
function setup(t: TestContext, opts: { abort?: boolean; waitUntil?: boolean } = {}) {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
  const now = Date.now();
  const sockets: FakeSocket[] = [];
  const log: Event[] = [];
  const aborts: { reason: unknown; options: unknown }[] = [];
  const ctx: Record<string, unknown> = {
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: () => {},
    storage: {
      getAlarm: async () => null,
      setAlarm: async (at: number) => void log.push(`setAlarm:${at - now}`),
      deleteAlarm: async () => void log.push("deleteAlarm"),
      get: async () => undefined,
      put: async () => {},
      delete: async () => void log.push("delete"),
      sync: async () => void log.push("sync"),
    },
  };
  const waited: Promise<unknown>[] = [];
  if (opts.waitUntil !== false) ctx.waitUntil = (p: Promise<unknown>) => void waited.push(p);
  if (opts.abort !== false) {
    ctx.abort = (reason: unknown, options: unknown) => {
      log.push("abort");
      aborts.push({ reason, options });
    };
  }
  const relay = new HubRelay(ctx, { PILL_LINK_WRITE_TIMEOUT_MS: String(WRITE_TIMEOUT_MS) });
  const internals = relay as unknown as {
    pumpTimer: unknown;
    flushTimer: unknown;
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
  const addDevice = (id: number) => {
    const ws = new FakeSocket(["dev", `s:${id}`], { r: "dev", s: "open", id, cr: 8 * 1024 * 1024, ow: 0, dr: 0, ip: "ip", at: now });
    sockets.push(ws);
    return ws;
  };
  /** Lets the pump's teardown (out of its timer, awaiting storage) finish. */
  const settle = () => new Promise<void>((resolve) => setImmediate(resolve));
  return { relay, log, aborts, waited, internals, now, addHub, addDevice, settle, tick: (ms: number) => t.mock.timers.tick(ms) };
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

test("a device that stops reading, with the hub on: 4008 both sides, nothing more sent to it, no reset", async (t) => {
  const s = setup(t);
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  device.unsent = Number.MAX_SAFE_INTEGER;
  const data = encode({ kind: "data", stream: 1, payload: new Uint8Array(16 * 1024) });
  await s.relay.webSocketMessage(hub, data.slice().buffer as ArrayBuffer);
  const before = device.sent.length;
  for (let left = WRITE_TIMEOUT_MS + 400; left > 0; left -= 10) s.tick(10);
  await s.settle();
  assert.deepEqual(device.closed, { code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" });
  assert.equal(device.sent.length, before, "nothing sent to the stalled device");
  assert.deepEqual(hub.frames().filter((f) => f.kind === "close"), [
    { kind: "close", stream: 1, code: CODE.IDLE_TIMEOUT, reason: "the device is not reading" },
  ]);
  assert.equal(hub.closed, null);
  assert.deepEqual(s.aborts, []);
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
  const s = setup(t, { waitUntil: false });
  const hub = s.addHub("authed");
  const device = s.addDevice(1);
  hub.unsent = 16 * 1024 * 1024;
  await s.relay.webSocketMessage(device, new Uint8Array(100).buffer);
  for (let left = WRITE_TIMEOUT_MS + 400; left > 0; left -= 10) s.tick(10);
  await s.settle();
  assert.deepEqual(hub.texts(), []);
  assert.equal(s.aborts.length, 1);
});
