// A liveness probe whose alarm cannot be armed (storage throws) must not
// fail the request that asked for it. Before, a tunnel was accepted and
// announced to the hub, and then the probe's storage call threw: the Worker
// answered 500 and the device socket was left open with no one on it until
// the hub's handshake timeout. Now the probe is unmarked, so the next tunnel
// or status check probes again, and the request is answered as usual.

import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { type TestContext, test } from "node:test";

import { type Frame, decode, encode } from "../src/frame.ts";

// The Workers runtime is not here: `cloudflare:workers` becomes a stub, and
// the runtime globals the relay uses on these paths are stubbed too.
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
  tags: string[] = [];
  readonly sent: (string | Uint8Array)[] = [];
  closed: { code: number; reason: string } | null = null;
  accepted = false;
  private att: unknown = null;
  readonly bufferedAmount = 0;
  constructor(att: unknown = null) {
    this.serializeAttachment(att);
  }
  accept(): void {
    this.accepted = true;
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
  frames(): Frame[] {
    return this.sent.filter((m): m is Uint8Array => typeof m !== "string").map((m) => decode(m));
  }
}

// Node's Response refuses status 101; the Workers one carries the client
// socket of an accepted upgrade.
const NodeResponse = globalThis.Response;
class UpgradeResponse extends NodeResponse {
  readonly webSocket: unknown;
  readonly #status: number;
  constructor(body?: BodyInit | null, init?: ResponseInit & { webSocket?: unknown }) {
    super(body, init?.status === 101 ? { ...init, status: 200 } : init);
    this.#status = init?.status ?? 200;
    this.webSocket = init?.webSocket ?? null;
  }
  override get status(): number {
    return this.#status;
  }
}
Object.assign(globalThis, {
  Response: UpgradeResponse,
  WebSocketRequestResponsePair: class {
    constructor(_request: string, _response: string) {}
  },
  WebSocketPair: class {
    0 = new FakeSocket();
    1 = new FakeSocket();
  },
});

// Imported by URL so the test's type check does not pull in the Workers types.
type Relay = {
  fetch(request: Request): Promise<Response>;
  webSocketMessage(ws: FakeSocket, message: string | ArrayBuffer): Promise<void>;
};
const { HubRelay, PROBE_TIMEOUT_MS } = (await import(new URL("../src/hub_relay.ts", import.meta.url).href)) as {
  HubRelay: new (ctx: unknown, env: Record<string, string>) => Relay;
  PROBE_TIMEOUT_MS: number;
};

const PING_INTERVAL_MS = 20_000;
const HUB_ID = "hub";

/** Storage calls that can be made to fail. */
type Failing = "getAlarm" | "setAlarm" | null;

/** A relay holding one authenticated hub that has been quiet for over a ping interval. */
function setup(t: TestContext) {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const now = Date.now();
  const hub = new FakeSocket({
    r: "hub", s: "authed", id: HUB_ID, o: "http://relay.test", ip: "ip", ch: "", at: now - 60_000, sp: true, ns: 1,
    hd: now - 3 * PING_INTERVAL_MS, pr: 0,
  });
  hub.tags = ["hub"];
  const sockets: FakeSocket[] = [hub];
  const alarms: number[] = [];
  const alarmOptions: unknown[] = [];
  const waited: Promise<unknown>[] = [];
  let failing: Failing = null;
  let held: Promise<void> = Promise.resolve();
  const fail = (call: Exclude<Failing, null>) => {
    if (failing === call) throw new Error(`storage ${call} failed`);
  };
  const ctx = {
    waitUntil: (work: Promise<unknown>) => void waited.push(work),
    getWebSockets: (tag: string) => sockets.filter((ws) => ws.tags.includes(tag)),
    setWebSocketAutoResponse: () => {},
    acceptWebSocket: (ws: FakeSocket, tags: string[]) => {
      ws.tags = tags;
      sockets.push(ws);
    },
    storage: {
      getAlarm: async () => {
        await held;
        fail("getAlarm");
        return null;
      },
      setAlarm: async (at: number, options?: unknown) => {
        fail("setAlarm");
        alarms.push(at);
        alarmOptions.push(options);
      },
      deleteAlarm: async () => {},
      get: async () => undefined,
      put: async () => {},
      delete: async () => {},
    },
  };
  const relay = new HubRelay(ctx, {});
  const request = (path: string) =>
    new Request(`http://relay.test${path}`, { headers: { "CF-Connecting-IP": "192.0.2.1" } });
  return {
    relay, hub, sockets, alarms, alarmOptions, waited, now,
    /** Storage answers nothing until the function this returns is called. */
    holdStorage: () => {
      let go = () => {};
      held = new Promise((resolve) => (go = resolve));
      return go;
    },
    failStorage: (call: Failing) => {
      failing = call;
    },
    status: () => relay.fetch(request(`/v1/hub/${HUB_ID}/status`)),
    tunnel: () => relay.fetch(request(`/v1/tunnel/${HUB_ID}`)),
    probe: () => (hub.deserializeAttachment() as { pr: number }).pr,
    pings: () => hub.frames().filter((f) => f.kind === "ping").length,
  };
}

test("control: a quiet hub is probed when its status is asked, and the alarm is armed", async (t) => {
  const s = setup(t);
  const answer = await s.status();
  assert.equal(answer.status, 200);
  assert.deepEqual(await answer.json(), { online: true });
  assert.equal(s.pings(), 1);
  assert.equal(s.probe(), s.now);
  assert.deepEqual(s.alarms, [s.now + PROBE_TIMEOUT_MS]);
});

for (const call of ["getAlarm", "setAlarm"] as const) {
  test(`status: a probe whose ${call} throws still answers online, and is retried next time`, async (t) => {
    const s = setup(t);
    s.failStorage(call);
    const answer = await s.status();
    assert.equal(answer.status, 200);
    assert.deepEqual(await answer.json(), { online: true });
    assert.equal(s.pings(), 1, "the Ping still went out");
    assert.equal(s.probe(), 0, "no alarm stands behind the probe, so it is unmarked");
    assert.deepEqual(s.alarms, []);

    // Still failing: the next check probes again rather than wait on nothing.
    await s.status();
    assert.equal(s.pings(), 2);
    assert.equal(s.probe(), 0);

    // Storage back: the probe is marked and timed out as usual.
    s.failStorage(null);
    t.mock.timers.tick(1);
    await s.status();
    assert.equal(s.pings(), 3);
    assert.equal(s.probe(), s.now + 1);
    assert.deepEqual(s.alarms, [s.now + 1 + PROBE_TIMEOUT_MS]);
  });

  test(`tunnel: a probe whose ${call} throws still answers 101 with the accepted socket`, async (t) => {
    const s = setup(t);
    s.failStorage(call);
    const answer = (await s.tunnel()) as Response & { webSocket: unknown };
    assert.equal(answer.status, 101);
    assert.ok(answer.webSocket instanceof FakeSocket, "the client end of the pair is handed back");
    const device = s.sockets.find((ws) => ws.tags.includes("dev"));
    assert.ok(device, "the device socket was accepted");
    assert.deepEqual(device.tags, ["dev", "s:1"]);
    assert.equal(device.closed, null);
    assert.deepEqual(
      s.hub.frames().map((f) => f.kind),
      ["open", "ping"],
      "the hub hears the Open, then the probe",
    );
    // The upgrade never waited for storage: the probe is unmarked as its alarm fails, just after.
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(s.probe(), 0);
    assert.deepEqual(s.alarms, []);
  });
}

test("tunnel: the upgrade is answered, Open and Ping sent, while storage has yet to answer for the probe's alarm", async (t) => {
  const s = setup(t);
  const go = s.holdStorage();
  const answer = (await s.tunnel()) as Response & { webSocket: unknown };
  assert.equal(answer.status, 101);
  assert.ok(answer.webSocket instanceof FakeSocket);
  assert.deepEqual(s.hub.frames().map((f) => f.kind), ["open", "ping"]);
  assert.equal(s.probe(), s.now, "marked: one probe, however many tunnels open meanwhile");
  assert.deepEqual(s.alarms, [], "nothing of the alarm is stored yet");
  await s.tunnel();
  assert.equal(s.pings(), 1);
  go();
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(s.alarms, [s.now + PROBE_TIMEOUT_MS], "then the probe is timed out as ever");
  assert.equal(s.waited.length, 2, "the object's event is kept up until then");
  assert.deepEqual(s.alarmOptions, [{ allowUnconfirmed: true }], "and its write holds no message back");
});

test("a hub that answers a probe whose alarm failed is heard, and not probed again", async (t) => {
  const s = setup(t);
  s.failStorage("setAlarm");
  await s.status();
  assert.equal(s.pings(), 1);
  const ping = s.hub.frames().find((f) => f.kind === "ping");
  assert.ok(ping?.kind === "ping");
  const pong = encode({ kind: "pong", nonce: ping.nonce });
  await s.relay.webSocketMessage(s.hub, pong.slice().buffer as ArrayBuffer);
  assert.equal(s.hub.closed, null);
  // When the hub was heard is written within FLUSH_MS (never once per frame): written now, as its timer would.
  (s.relay as unknown as { flush(): void }).flush();
  assert.equal((s.hub.deserializeAttachment() as { hd: number }).hd, s.now);
  await s.status();
  assert.equal(s.pings(), 1, "heard within a ping interval: no new probe");
});
