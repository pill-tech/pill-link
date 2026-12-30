// The Cloudflare relay (cf/, under `wrangler dev` / workerd) end to end,
// beyond what web/test/live.test.ts covers. Run by scripts/interop-cf.sh,
// which starts the relay and a real Rust echo hub and sets:
//   PILL_LINK_LIVE_RELAY    http://127.0.0.1:<port>
//   PILL_LINK_LIVE_HUB_KEY  the echo hub's key
//   PILL_LINK_LIVE_CF=1
//   PILL_LINK_LIVE_{PING,IDLE,WRITE}_MS, PILL_LINK_LIVE_MAX_STREAMS
//                           what cf/wrangler.test.toml sets
//   PILL_LINK_LIVE_CLOSE_CONFIRM_MS (optional; the relay's default, 10 s)
// PILL_LINK_LIVE_SLOW=1 adds the slower tests (idle hub, hibernation round trip).

import assert from "node:assert/strict";
import { request } from "node:http";
import { test } from "node:test";

import { PillLinkTunnel } from "../../web/src/tunnel.ts";
import { decodeHubKey, hubIdFromKeyBytes } from "../src/auth.ts";
import { dataCost } from "../src/frame.ts";
import { REGION_HEADER, isValidRegion } from "../src/region.ts";
import { Peer, RawWebSocket, newHubKeys, rawDevice, rawHub, wsBase } from "./peers.ts";

const relay = process.env.PILL_LINK_LIVE_RELAY ?? "";
const hubKey = process.env.PILL_LINK_LIVE_HUB_KEY ?? "";
const live = { skip: !relay || !hubKey || process.env.PILL_LINK_LIVE_CF !== "1" ? "scripts/interop-cf.sh runs these" : false };
const slow = { skip: live.skip || (process.env.PILL_LINK_LIVE_SLOW !== "1" ? "set PILL_LINK_LIVE_SLOW=1" : false) };
const text = new TextDecoder();
/** Device → hub credit per stream (`welcome`'s window). */
const WINDOW = 8 * 1024 * 1024;
/** The hub's credit toward a device when a stream opens (its Open frame), and the most it grows to. */
const OPEN_WINDOW = 4 * 1024 * 1024;
const MAX_STREAM_WINDOW = 8 * 1024 * 1024;
/** The largest Data payload (`welcome`'s max_frame): a sealed 512 KiB fragment with room to spare. */
const MAX_FRAME = 512 * 1024 + 64;
/** Device bytes (flow-control cost) the relay queues for one stream while the hub grants nothing. */
const MAX_QUEUED_PER_STREAM = 8 * 1024 * 1024;
const PING_MS = Number(process.env.PILL_LINK_LIVE_PING_MS ?? 20_000);
const IDLE_MS = Number(process.env.PILL_LINK_LIVE_IDLE_MS ?? 300_000);
const WRITE_MS = Number(process.env.PILL_LINK_LIVE_WRITE_MS ?? 45_000);
const MAX_STREAMS = Number(process.env.PILL_LINK_LIVE_MAX_STREAMS ?? 256);
/** How long a socket the relay closed has to answer its close before the object resets for it. */
const CLOSE_CONFIRM_MS = Number(process.env.PILL_LINK_LIVE_CLOSE_CONFIRM_MS ?? 10_000);
/**
 * What one address may hold on a hub (MAX_STREAMS_PER_ADDRESS in
 * src/hub_relay.ts, for an IPv4 address or IPv6 /64): every test here runs
 * from one loopback address, so it can fill the hub only while MAX_STREAMS
 * is at most this (interop-cf.sh sets 8). Past it, the address's share is
 * what refuses.
 */
const ONE_ADDRESS_STREAMS = Math.min(MAX_STREAMS, 32);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function echoHubId(): Promise<string> {
  return hubIdFromKeyBytes(decodeHubKey(hubKey)!);
}

function securityHeaders(response: Response): void {
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  // Plain http in local dev: no HSTS.
  assert.equal(response.headers.get("strict-transport-security"), null);
}

test("GET / and /healthz", live, async () => {
  const root = await fetch(`${relay}/`);
  assert.equal(root.status, 200);
  assert.match(await root.text(), /^pill-link relay/);
  securityHeaders(root);

  const health = await fetch(`${relay}/healthz`);
  assert.equal(health.status, 200);
  assert.equal(await health.text(), `{"ok":true,"protocol":1,"version":"0.1.0"}`);
  assert.equal(health.headers.get("cache-control"), "no-store");
  securityHeaders(health);

  const missing = await fetch(`${relay}/metrics`);
  assert.equal(missing.status, 404);
  securityHeaders(missing);
});

test("/pair/{hub_id} redirects to the app with the relay and hub", live, async () => {
  const id = await echoHubId();
  const response = await fetch(`${relay}/pair/${id}`, { redirect: "manual" });
  assert.equal(response.status, 303);
  assert.equal(
    response.headers.get("location"),
    `https://app.pill.link?relay=${encodeURIComponent(relay).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)}&hub=${id}`,
  );
  assert.equal(
    response.headers.get("content-security-policy"),
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  );
  assert.equal(response.headers.get("cache-control"), "no-store");
  securityHeaders(response);

  const bad = await fetch(`${relay}/pair/NOPE`, { redirect: "manual" });
  assert.equal(bad.status, 400);
  assert.equal(await bad.text(), "bad hub id");
});

test("/v1/hub/{hub_id}/status says online and offline", live, async () => {
  const online = await fetch(`${relay}/v1/hub/${await echoHubId()}/status`);
  assert.equal(online.status, 200);
  assert.deepEqual(await online.json(), { online: true });
  assert.equal(online.headers.get("access-control-allow-origin"), "*");
  assert.equal(online.headers.get("cache-control"), "no-store");
  securityHeaders(online);

  const other = await newHubKeys();
  const offline = await fetch(`${relay}/v1/hub/${other.hubId}/status`);
  assert.deepEqual(await offline.json(), { online: false });

  const bad = await fetch(`${relay}/v1/hub/NOPE/status`);
  assert.equal(bad.status, 400);
  assert.deepEqual(await bad.json(), { error: "bad hub id" });
  assert.equal(bad.headers.get("access-control-allow-origin"), "*");
});

/** Waits (up to 15 s) until the echo hub is online again: other tests take it down and it reconnects. */
async function echoHubOnline(id: string): Promise<void> {
  for (let i = 0; i < 150; i++) {
    const status = (await (await fetch(`${relay}/v1/hub/${id}/status`)).json()) as { online?: boolean };
    if (status.online) return;
    await sleep(100);
  }
  assert.fail("the echo hub never came back online");
}

test("cards through the relay to the Rust echo hub: headers, Range, unlock verdicts stripped, and callers that leave", live, async () => {
  const id = await echoHubId();
  await echoHubOnline(id);
  const card = `${relay}/c/${id}/Q2FyZHNBcmVQdWJsaWNMaW5r`;

  const page = await fetch(`${card}?v=3`, { headers: { Range: "bytes=0-9" } });
  assert.equal(page.status, 200);
  assert.equal(await page.text(), `card path=/ query=v=3 range=bytes=0-9 origin=${new URL(relay).origin}`);
  // The card's own origin and path, where its sandboxed (opaque-origin) scripts may connect: `'self'` alone never
  // matches in WebKit.
  const scope = `${new URL(relay).origin}/c/${id}/Q2FyZHNBcmVQdWJsaWNMaW5r/`;
  assert.equal(
    page.headers.get("content-security-policy"),
    `sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src ${scope} data: blob:; form-action ${scope.slice(0, -1)} ${scope}; frame-ancestors 'self' https://app.pill.link; base-uri 'none'`,
  );
  assert.equal(page.headers.get("x-frame-options"), null);
  assert.equal(page.headers.get("x-robots-tag"), "noindex, nofollow");

  const wrong = await fetch(`${card}/unlock`, { method: "POST", body: "password=guess" });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.headers.get("x-pill-card-auth"), null, "the hub's verdict is the relay's alone");
  assert.equal(wrong.headers.get("cache-control"), "no-store");
  await wrong.arrayBuffer();
  const right = await fetch(`${card}/unlock`, { method: "POST", body: "password=open" });
  assert.equal(right.status, 200);
  assert.equal(await right.text(), "unlocked");

  // A caller that cancels its body, and one that aborts its request: the next card is served all the same.
  const cancelled = await fetch(`${card}/og.png`);
  await cancelled.body?.cancel();
  const aborter = new AbortController();
  const aborted = fetch(`${card}/assets/a.bin`, { signal: aborter.signal }).then((r) => r.arrayBuffer());
  aborter.abort();
  await assert.rejects(aborted);
  // The test relay's 8 streams allow 2 cards at once: the two that left may take a moment to let go of theirs.
  let next = await fetch(`${card}/action`, { method: "POST", body: "{}" });
  for (let i = 0; i < 30 && next.status === 503; i++) {
    await next.body?.cancel();
    await new Promise((resolve) => setTimeout(resolve, 100));
    next = await fetch(`${card}/action`, { method: "POST", body: "{}" });
  }
  assert.equal(next.status, 200);
  assert.match(await next.text(), /^card path=\/action /);
  const status = (await (await fetch(`${relay}/v1/hub/${id}/status`)).json()) as { online?: boolean };
  assert.equal(status.online, true, "the hub stayed connected throughout");
});

test("MCP requests through the relay to the Rust echo hub: 4 MiB each way in workerd, a body whose length is not said, preflights", live, async () => {
  const id = await echoHubId();
  await echoHubOnline(id);
  const mcp = `${relay}/mcp/${id}`;
  // The test relay's 8 streams allow 2 cards at once: another test's may take a moment to go.
  const call = async (body: BodyInit) => {
    for (let i = 0; ; i++) {
      const answer = await fetch(mcp, { method: "POST", body, duplex: "half", headers: { Authorization: "Bearer x" } } as RequestInit);
      if (answer.status !== 503 || i === 30) return answer;
      await answer.body?.cancel();
      await sleep(100);
    }
  };
  for (const size of [0, 64 * 1024, 64 * 1024 + 1, 4 * 1024 * 1024]) {
    const body = Uint8Array.from({ length: size }, (_, i) => i % 251);
    const answer = await call(body);
    assert.equal(answer.status, 200, `${size}`);
    assert.equal(answer.headers.get("cache-control"), "no-store");
    assert.equal(answer.headers.get("access-control-allow-origin"), "*");
    assert.ok(Buffer.from(await answer.arrayBuffer()).equals(body), `${size} bytes, unchanged`);
  }
  assert.equal((await fetch(mcp, { method: "POST", body: new Uint8Array(4 * 1024 * 1024 + 1) })).status, 413);
  const chunked = await call(new Blob(["{}"]).stream());
  assert.equal(await chunked.text(), "{}", "short, chunked: taken whole");
  assert.equal((await fetch(mcp, { method: "OPTIONS" })).status, 204);
  assert.equal((await fetch(`${mcp}/oauth/authorize`)).status, 404, "a hub's page needs an origin of its own");
  assert.equal((await fetch(`${relay}/agent/SKILL.md`)).headers.get("content-type"), "text/markdown; charset=utf-8");
  assert.equal(((await (await fetch(`${relay}/v1/hub/${id}/status`)).json()) as { online?: boolean }).online, true);
});

test("the legacy connect path, and connect paths without a valid id, are refused before the upgrade", live, async () => {
  const legacy = await fetch(`${relay}/v1/hub/connect`);
  assert.equal(legacy.status, 400);
  assert.match(await legacy.text(), /\/v1\/hub\/connect\/\{hub_id\}/);
  for (const path of ["/v1/hub/connect/NOPE", "/v1/tunnel/NOPE", `/v1/hub/connect/${"1".repeat(32)}`]) {
    const response = await fetch(`${relay}${path}`);
    assert.equal(response.status, 400, path);
  }
  const notUpgrade = await fetch(`${relay}/v1/tunnel/${await echoHubId()}`);
  assert.equal(notUpgrade.status, 426);
  // An old hub dialing the legacy path as a WebSocket never gets upgraded.
  const old = new WebSocket(`${wsBase(relay)}/v1/hub/connect`);
  const outcome = await new Promise<string>((resolve) => {
    old.addEventListener("open", () => resolve("open"));
    old.addEventListener("error", () => resolve("refused"));
  });
  assert.equal(outcome, "refused");
});

test("a hub proves its key and is welcomed with the relay's limits", live, async () => {
  const keys = await newHubKeys();
  const { hub, answer, challenge } = await rawHub(relay, keys);
  assert.equal(challenge.t, "challenge");
  assert.equal(challenge.v, 1);
  assert.equal(typeof challenge.ts, "number");
  // Where the relay placed it: whatever the local runtime says of this machine.
  assert.ok(isValidRegion(answer?.region), JSON.stringify(answer));
  assert.deepEqual(answer, {
    t: "welcome",
    v: 1,
    hub_id: keys.hubId,
    replaced: false,
    region: answer.region,
    limits: { max_frame: MAX_FRAME, window: WINDOW, max_streams: MAX_STREAMS, ping_interval_ms: PING_MS, idle_timeout_ms: IDLE_MS },
  });
  const status = await fetch(`${relay}/v1/hub/${keys.hubId}/status`);
  assert.deepEqual(await status.json(), { online: true });
  hub.ws.close(1000);
  await hub.closed;
});

/** The region a tunnel's upgrade names (a WebSocket API shows none of its headers), and what its status says. */
async function regionsOf(hubId: string, query = ""): Promise<{ tunnel: string | undefined; status: string | null; online: unknown }> {
  const target = new URL(`${relay}/v1/tunnel/${hubId}${query}`);
  const tunnel = await new Promise<string | undefined>((resolve, reject) => {
    const upgrade = request(target, {
      headers: { Connection: "Upgrade", Upgrade: "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "AAAAAAAAAAAAAAAAAAAAAA==" },
    });
    upgrade.on("upgrade", (response, socket) => {
      socket.destroy();
      resolve(response.headers[REGION_HEADER.toLowerCase()] as string | undefined);
    });
    upgrade.on("response", (response) => reject(new Error(`no upgrade: ${response.statusCode}`)));
    upgrade.on("error", reject);
    upgrade.end();
  });
  const status = await fetch(`${relay}/v1/hub/${hubId}/status${query}`);
  return { tunnel, status: status.headers.get(REGION_HEADER), online: ((await status.json()) as { online?: unknown }).online };
}

test("a hub is placed in its region, reached with a right, wrong or no ?r=, and served from one region when it moves", live, async () => {
  const keys = await newHubKeys();
  const first = await rawHub(relay, keys, { query: "?r=me" });
  assert.equal(first.answer?.region, "me");
  /** Its directory is told just after its welcome. */
  const until = async (region: string) => {
    for (let i = 0; i < 50; i++) {
      if ((await fetch(`${relay}/v1/hub/${keys.hubId}/status`)).headers.get(REGION_HEADER) === region) return;
      await sleep(100);
    }
    assert.fail(`the directory never said ${region}`);
  };
  await until("me");
  for (const query of ["", "?r=me", "?r=weur", "?r=nowhere"]) {
    assert.deepEqual(await regionsOf(keys.hubId, query), { tunnel: "me", status: "me", online: true }, query);
  }
  const device = await rawDevice(relay, keys.hubId);
  const next = await rawHub(relay, keys, { query: "?r=weur" });
  assert.equal(next.answer?.region, "weur");
  // The connection it left behind goes, told why, and takes its tunnel with it.
  assert.equal((await first.hub.closed).code, 4013);
  assert.equal((await device.closed).code, 4012);
  await until("weur");
  for (const query of ["", "?r=me", "?r=weur"]) {
    assert.deepEqual(await regionsOf(keys.hubId, query), { tunnel: "weur", status: "weur", online: true }, query);
  }
  // Bytes pass, both ways, through a stale ?r=.
  const stale = new Peer(`${wsBase(relay)}/v1/tunnel/${keys.hubId}?r=me`);
  await stale.opened;
  stale.send(Uint8Array.of(1, 2, 3));
  let frame = await next.hub.nextFrame();
  while (frame && frame.kind !== "data") frame = await next.hub.nextFrame();
  assert.ok(frame?.kind === "data");
  assert.deepEqual([...frame.payload], [1, 2, 3]);
  next.hub.sendFrame({ kind: "data", stream: frame.stream, payload: Uint8Array.of(4, 5) });
  assert.deepEqual(await stale.next(), Uint8Array.of(4, 5));
  next.hub.ws.close(1000);
  assert.equal((await stale.closed).code, 4012);
  assert.deepEqual(await regionsOf(keys.hubId, "?r=weur"), { tunnel: undefined, status: null, online: false });
});

test("wrong keys, origins and clocks are refused with 4001", live, async () => {
  const keys = await newHubKeys();
  const other = await newHubKeys();
  const cases: [Parameters<typeof rawHub>[2], RegExp][] = [
    [{ pathId: other.hubId }, /the key is not the hub id in the path/],
    [{ origin: "https://evil.example" }, /signed for another relay/],
    [{ tsShift: -10 * 60 * 1000 }, /timestamp/],
  ];
  for (const [options, reason] of cases) {
    const { hub, answer } = await rawHub(relay, keys, options);
    assert.equal(answer?.t, "bye", JSON.stringify(answer));
    assert.equal(answer?.code, 4001);
    assert.match(String(answer?.reason), reason);
    assert.equal((await hub.closed).code, 4001);
  }
  // Signed by one key while claiming another.
  const forged = await rawHub(relay, { ...keys, privateKey: other.privateKey });
  assert.equal(forged.answer?.code, 4001);
  assert.equal(forged.answer?.reason, "bad signature");
  assert.deepEqual(await (await fetch(`${relay}/v1/hub/${keys.hubId}/status`)).json(), { online: false });
});

test("a hub that does not answer its challenge is dropped after the auth timeout", live, async () => {
  const keys = await newHubKeys();
  const started = Date.now();
  const { hub } = await rawHub(relay, keys, { answer: false });
  // Timed out: told nothing (a bye on a dead socket would keep the object awake until TCP gives up), and with no
  // other peer the object resets, so the close may be abnormal.
  const message = await hub.next(20_000);
  const waited = Date.now() - started;
  assert.equal(message, null, `no bye: ${String(message)}`);
  assert.ok([4001, 1006].includes((await hub.closed).code));
  assert.ok(waited >= 8_500 && waited < 15_000, `${waited} ms`);
});

test("takeover: the old hub gets bye 4013, its tunnels 4012, the new one replaced:true", live, async () => {
  const keys = await newHubKeys();
  const first = await rawHub(relay, keys);
  assert.equal(first.answer?.replaced, false);
  const device = await rawDevice(relay, keys.hubId);
  const open = await first.hub.nextFrame();
  assert.equal(open?.kind, "open");

  const second = await rawHub(relay, keys);
  assert.equal(second.answer?.t, "welcome");
  assert.equal(second.answer?.replaced, true);
  assert.deepEqual(await first.hub.nextJson(), { t: "bye", code: 4013, reason: "replaced by a newer connection of this hub" });
  assert.equal((await first.hub.closed).code, 4013);
  const ended = await device.closed;
  assert.equal(ended.code, 4012);
  assert.equal(ended.reason, "hub disconnected");

  // The new connection serves new tunnels.
  const again = await rawDevice(relay, keys.hubId);
  const reopened = await second.hub.nextFrame();
  assert.equal(reopened?.kind, "open");
  again.ws.close(1000);
  second.hub.ws.close(1000);
});

test("a hub that disconnects takes its tunnels with it (4012), and devices then see 4004", live, async () => {
  const keys = await newHubKeys();
  const { hub } = await rawHub(relay, keys);
  const device = await rawDevice(relay, keys.hubId);
  assert.equal((await hub.nextFrame())?.kind, "open");
  hub.ws.close(1000);
  assert.equal((await device.closed).code, 4012);
  const asked = Date.now();
  const late = await rawDevice(relay, keys.hubId);
  const refused = await late.closed;
  assert.equal(refused.code, 4004);
  assert.equal(refused.reason, "hub offline");
  // A refused tunnel is torn down at once, not after a hibernation linger.
  assert.ok(Date.now() - asked < 3_000, `${Date.now() - asked} ms`);
});

test("flow control both ways, with the Rust relay's accounting", live, async () => {
  const keys = await newHubKeys();
  const { hub } = await rawHub(relay, keys);
  const device = await rawDevice(relay, keys.hubId);
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  assert.equal(open.window, OPEN_WINDOW);
  const stream = open.stream;

  // Device -> hub: a window's worth of 16,000-byte frames and two more, and the hub grants nothing yet.
  const size = 16_000;
  const fits = Math.floor(WINDOW / dataCost(size));
  const total = fits + 2;
  for (let i = 0; i < total; i++) device.send(new Uint8Array(size).fill((i + 1) & 255));
  for (let i = 0; i < fits; i++) {
    const frame = await hub.nextFrame();
    assert.ok(frame?.kind === "data" && frame.stream === stream, `frame ${i}`);
    assert.equal(frame.payload.length, size);
    assert.equal(frame.payload[0], (i + 1) & 255);
  }
  assert.equal(await hub.nextFrame(800), null, "nothing beyond the window");
  // A grant releases exactly what it covers.
  hub.sendFrame({ kind: "window", stream, credit: dataCost(size) });
  const released = await hub.nextFrame();
  assert.ok(released?.kind === "data" && released.payload[0] === ((fits + 1) & 255));
  assert.equal(await hub.nextFrame(500), null);
  hub.sendFrame({ kind: "window", stream, credit: (total - fits - 1) * dataCost(size) });
  const last = await hub.nextFrame();
  assert.ok(last?.kind === "data" && last.payload[0] === (total & 255));

  // Hub -> device: data arrives unchanged and credit comes back, once a quarter of the Open window has drained.
  const payload = new Uint8Array(17_000).map((_, i) => i & 255);
  const n = Math.ceil(OPEN_WINDOW / 4 / dataCost(payload.length));
  for (let i = 0; i < n; i++) hub.sendFrame({ kind: "data", stream, payload });
  let granted = 0;
  for (let i = 0; i < n; i++) {
    const got = await device.next();
    assert.ok(got instanceof Uint8Array);
    assert.deepEqual(got, payload);
  }
  for (;;) {
    const frame = await hub.nextFrame(800);
    if (frame === null) break;
    if (frame.kind === "window" && frame.stream === stream) granted += frame.credit;
  }
  // What drained (at least a quarter of the window), and the window's growth to MAX_STREAM_WINDOW.
  const growth = MAX_STREAM_WINDOW - OPEN_WINDOW;
  assert.ok(granted >= OPEN_WINDOW / 4 + growth && granted <= n * dataCost(17_000) + growth, `granted ${granted}`);

  // Granting beyond the window loses the stream (4000), on both sides.
  hub.sendFrame({ kind: "window", stream, credit: WINDOW });
  const closed = await device.closed;
  assert.equal(closed.code, 4000);
  assert.equal(closed.reason, "credit beyond the window");
  const close = await hub.nextFrame();
  assert.ok(close?.kind === "close" && close.stream === stream && close.code === 4000);
  hub.ws.close(1000);
});

test("device frames: text 1003, empty 4000, oversized 1009, and the hub is told", live, async () => {
  const keys = await newHubKeys();
  const { hub } = await rawHub(relay, keys);
  const cases: [string | Uint8Array, number][] = [
    ["hello", 1003],
    [new Uint8Array(0), 4000],
    [new Uint8Array(MAX_FRAME + 1), 1009],
  ];
  for (const [message, code] of cases) {
    const device = await rawDevice(relay, keys.hubId);
    const open = await hub.nextFrame();
    assert.ok(open?.kind === "open");
    device.send(message);
    assert.equal((await device.closed).code, code);
    const close = await hub.nextFrame();
    assert.ok(close?.kind === "close" && close.stream === open.stream && close.code === code, JSON.stringify(close));
  }
  // The largest frame that fits passes.
  const device = await rawDevice(relay, keys.hubId);
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  device.send(new Uint8Array(MAX_FRAME).fill(7));
  const data = await hub.nextFrame();
  assert.ok(data?.kind === "data" && data.payload.length === MAX_FRAME);
  // A device closing its end reaches the hub with its code.
  device.ws.close(4321, "bye");
  const close = await hub.nextFrame();
  assert.ok(close?.kind === "close" && close.code === 4321 && close.reason === "device closed", JSON.stringify(close));
  hub.ws.close(1000);
});

test("hub protocol errors drop the hub (4000), and Ping frames are answered", live, async () => {
  const keys = await newHubKeys();
  const { hub } = await rawHub(relay, keys);
  const nonce = Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8);
  hub.sendFrame({ kind: "ping", nonce });
  const pong = await hub.nextFrame();
  assert.ok(pong?.kind === "pong");
  assert.deepEqual([...pong.nonce], [...nonce]);
  hub.send(Uint8Array.of(9, 0, 0, 0, 1));
  assert.deepEqual(await hub.nextJson(), { t: "bye", code: 4000, reason: "unknown frame kind 9" });
  assert.equal((await hub.closed).code, 4000);
});

test("the edge answers RFC 6455 pings on a hub connection and browser \"ping\" text on a tunnel", live, async () => {
  // A hub socket: protocol-level ping with an 8-byte nonce, as the Rust hub's heartbeat.
  const keys = await newHubKeys();
  const raw = await RawWebSocket.connect(`${wsBase(relay)}/v1/hub/connect/${keys.hubId}`);
  assert.ok(await raw.next(0x1), "challenge");
  const nonce = crypto.getRandomValues(new Uint8Array(8));
  raw.sendFrame(0x9, nonce);
  const pong = await raw.next(0xa);
  assert.ok(pong, "pong");
  assert.deepEqual([...pong], [...nonce]);
  raw.close();

  // A device socket: the text "ping" is answered "pong" and the tunnel lives on.
  const hub = await rawHub(relay, keys);
  const device = await rawDevice(relay, keys.hubId);
  assert.equal((await hub.hub.nextFrame())?.kind, "open");
  device.send("ping");
  assert.equal(await device.next(), "pong");
  device.send(Uint8Array.of(1, 2, 3));
  const data = await hub.hub.nextFrame();
  assert.ok(data?.kind === "data" && data.payload.length === 3);
  // And a protocol-level ping on a tunnel is answered too.
  const rawTunnel = await RawWebSocket.connect(`${wsBase(relay)}/v1/tunnel/${keys.hubId}`);
  rawTunnel.sendFrame(0x9, nonce);
  assert.deepEqual([...((await rawTunnel.next(0xa)) ?? [])], [...nonce]);
  rawTunnel.close();
  hub.hub.ws.close(1000);
});

test("the Rust echo hub stays online on edge pongs alone, and answers a liveness probe", slow, async () => {
  // The CF relay never pings a hub; the hub drops a relay it hears nothing
  // from for three ping intervals. Its RFC 6455 pings, answered by the edge,
  // are all it hears, and they keep it connected. Then, quiet for over a
  // ping interval, a status check probes it with a Ping frame, which it answers.
  await sleep(4 * PING_MS);
  assert.deepEqual(await (await fetch(`${relay}/v1/hub/${await echoHubId()}/status`)).json(), { online: true });
  await sleep(11_000);
  assert.deepEqual(await (await fetch(`${relay}/v1/hub/${await echoHubId()}/status`)).json(), { online: true });
  const tunnel = await PillLinkTunnel.connect(relay, hubKey);
  tunnel.send("still here");
  assert.equal(text.decode((await tunnel.recv())!), "echo:still here");
  tunnel.close();
});

/** A raw hub, authenticated, for a test to drive. */
async function hubWithTunnel(): Promise<{ hub: Peer; keys: Awaited<ReturnType<typeof newHubKeys>> }> {
  const keys = await newHubKeys();
  const { hub } = await rawHub(relay, keys);
  return { hub, keys };
}

/**
 * Sends `stream`'s device data whenever the hub holds credit, as a hub does, until the relay ends the stream (its
 * Close, or the hub's own socket closing) or `ms` pass. What was sent and granted, when the last grant came, and how
 * it ended.
 */
async function sendUntilClosed(hub: Peer, stream: number, ms = WRITE_MS + 40_000) {
  const payload = new Uint8Array(17_000).fill(5);
  const cost = dataCost(payload.length);
  let credit = OPEN_WINDOW;
  let sent = 0;
  let granted = 0;
  let lastGrantAt = Date.now();
  let closed: { code: number; reason: string } | null = null;
  let hubGone = false;
  hub.closed.then(() => (hubGone = true));
  const started = Date.now();
  while (!closed && !hubGone && Date.now() - started < ms) {
    while (credit >= cost) {
      hub.sendFrame({ kind: "data", stream, payload });
      credit -= cost;
      sent += cost;
    }
    const frame = await hub.nextFrame(200);
    if (frame?.kind === "window" && frame.stream === stream) {
      credit += frame.credit;
      granted += frame.credit;
      lastGrantAt = Date.now();
    } else if (frame?.kind === "close" && frame.stream === stream) {
      closed = { code: frame.code, reason: frame.reason };
    }
  }
  return { sent, granted, lastGrantAt, closed };
}

test("a device that stops reading while another tunnel is open: 4008 on both sides, and the other tunnel carries on", live, async () => {
  const { hub, keys } = await hubWithTunnel();
  const other = await rawDevice(relay, keys.hubId);
  const otherOpen = await hub.nextFrame();
  assert.ok(otherOpen?.kind === "open");
  const device = await RawWebSocket.connect(`${wsBase(relay)}/v1/tunnel/${keys.hubId}`);
  device.pause();
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  const { sent, granted, lastGrantAt, closed } = await sendUntilClosed(hub, open.stream);
  assert.deepEqual(closed, { code: 4008, reason: "the device is not reading" });
  // The hub never had more than its (grown) window out, and it was cut off one write
  // timeout after the device's buffers filled: what it sent is bounded by
  // what the socket's buffers took, not by how long it kept trying.
  assert.ok(sent - granted <= MAX_STREAM_WINDOW, `${sent - granted} in flight`);
  const silence = Date.now() - lastGrantAt;
  assert.ok(silence >= WRITE_MS - 1000, `closed ${silence} ms after the last grant`);
  assert.ok(sent < 64 * 1024 * 1024, `sent ${sent}`);
  // The device, reading again, gets everything that drained and then the close.
  device.resume();
  const close = await device.next(0x8, 30_000);
  assert.ok(close, "close frame");
  assert.equal(new DataView(close.buffer, close.byteOffset).getUint16(0), 4008);
  device.close();
  // The other tunnel was never interrupted.
  hub.sendFrame({ kind: "data", stream: otherOpen.stream, payload: Uint8Array.of(42) });
  assert.deepEqual(await other.next(), Uint8Array.of(42));
  other.ws.close(1000);
  hub.ws.close(1000);
});

test("a device that stops reading, alone on its hub: the hub is told 4008, then the object resets and the hub reconnects", live, async () => {
  const { hub, keys } = await hubWithTunnel();
  const device = await RawWebSocket.connect(`${wsBase(relay)}/v1/tunnel/${keys.hubId}`);
  device.pause();
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  const { closed } = await sendUntilClosed(hub, open.stream);
  assert.deepEqual(closed, { code: 4008, reason: "the device is not reading" });
  // No close is queued behind what the device never read: the object resets at once, and the hub's connection with it.
  const ended = await Promise.race([hub.closed, sleep(10_000).then(() => null)]);
  assert.ok(ended, "the reset drops the hub's connection");
  assert.equal(ended.code, 1006);
  device.close();
  const again = await rawHub(relay, keys);
  assert.equal(again.answer?.t, "welcome");
  again.hub.ws.close(1000);
});

test("a close the relay starts and the device answers: no reset, the hub stays online past the close watch", live, async () => {
  const { hub, keys } = await hubWithTunnel();
  const device = await rawDevice(relay, keys.hubId);
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  // An established stream first (the device reads a quarter window, the hub gets its grant): its close is watched.
  const payload = new Uint8Array(16_000);
  const frames = Math.ceil(OPEN_WINDOW / 4 / payload.length);
  for (let i = 0; i < frames; i++) hub.sendFrame({ kind: "data", stream: open.stream, payload });
  for (let i = 0; i < frames; i++) assert.ok((await device.next()) instanceof Uint8Array, `frame ${i}`);
  let grant = await hub.nextFrame();
  while (grant && grant.kind !== "window") grant = await hub.nextFrame();
  assert.ok(grant?.kind === "window", "the stream is established");
  hub.sendFrame({ kind: "close", stream: open.stream, code: 1000, reason: "done" });
  assert.deepEqual(await device.closed, { code: 1000, reason: "done" });
  await sleep(CLOSE_CONFIRM_MS + 2_000);
  const nonce = Uint8Array.of(8, 7, 6, 5, 4, 3, 2, 1);
  hub.sendFrame({ kind: "ping", nonce });
  const pong = await hub.nextFrame();
  assert.ok(pong?.kind === "pong", JSON.stringify(pong));
  assert.deepEqual(await (await fetch(`${relay}/v1/hub/${keys.hubId}/status`)).json(), { online: true });
  hub.ws.close(1000);
});

test("a close queued behind a stalled device's full buffers, no other tunnel: the object resets after the close watch", live, async () => {
  const { hub, keys } = await hubWithTunnel();
  const device = await RawWebSocket.connect(`${wsBase(relay)}/v1/tunnel/${keys.hubId}`);
  device.pause();
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  // Fill the device's buffers until grants stop coming, then end the stream before the write timeout does.
  const payload = new Uint8Array(17_000);
  const cost = dataCost(payload.length);
  let credit = OPEN_WINDOW;
  let quietSince = Date.now();
  while (Date.now() - quietSince < 1_000) {
    while (credit >= cost) {
      hub.sendFrame({ kind: "data", stream: open.stream, payload });
      credit -= cost;
    }
    const frame = await hub.nextFrame(100);
    if (frame?.kind === "window") {
      credit += frame.credit;
      quietSince = Date.now();
    }
  }
  hub.sendFrame({ kind: "close", stream: open.stream, code: 1000, reason: "done" });
  const asked = Date.now();
  const ended = await Promise.race([hub.closed, sleep(CLOSE_CONFIRM_MS + 15_000).then(() => null)]);
  assert.ok(ended, "the reset drops the hub's connection");
  assert.equal(ended.code, 1006);
  const waited = Date.now() - asked;
  assert.ok(waited >= CLOSE_CONFIRM_MS - 1_000, `reset ${waited} ms after the close`);
  device.close();
});

test("a hub sending past its window to a stalled device loses the stream (4000)", live, async () => {
  const { hub, keys } = await hubWithTunnel();
  const device = await RawWebSocket.connect(`${wsBase(relay)}/v1/tunnel/${keys.hubId}`);
  device.pause();
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  const stream = open.stream;
  const payload = new Uint8Array(17_000);
  const cost = dataCost(payload.length);
  // Fill the device's buffers until grants stop coming.
  let credit = OPEN_WINDOW;
  let quietSince = Date.now();
  while (Date.now() - quietSince < 1_000) {
    while (credit >= cost) {
      hub.sendFrame({ kind: "data", stream, payload });
      credit -= cost;
    }
    const frame = await hub.nextFrame(100);
    if (frame?.kind === "window") {
      credit += frame.credit;
      quietSince = Date.now();
    }
  }
  // Now beyond the credit it holds: the relay counts what it has not handed back.
  for (let i = 0; i < 5; i++) hub.sendFrame({ kind: "data", stream, payload });
  let close = await hub.nextFrame(3_000);
  while (close && close.kind !== "close") close = await hub.nextFrame(3_000);
  assert.ok(close?.kind === "close" && close.stream === stream, JSON.stringify(close));
  assert.equal(close.code, 4000);
  assert.equal(close.reason, "data beyond the window");
  device.close();
  hub.ws.close(1000);
});

test("a hub that went quiet is probed when a tunnel opens: no answer, 4014, tunnels 4012, then 4004", live, async () => {
  const keys = await newHubKeys();
  const { hub } = await rawHub(relay, keys);
  // The hub now reads nothing and answers nothing (its socket stays open).
  await sleep(PING_MS + 500);
  const device = await rawDevice(relay, keys.hubId);
  const opened = Date.now();
  const ended = await device.closed;
  // 4012 "hub disconnected", or abnormal when the object reset (no peer left) before that close went out.
  assert.ok(ended.code === 1006 || (ended.code === 4012 && ended.reason === "hub disconnected"), JSON.stringify(ended));
  const waited = Date.now() - opened;
  assert.ok(waited >= 8_000 && waited < 30_000, `${waited} ms`);
  // What the hub was sent: Open and the probe Ping. No bye: it timed out, so it is told nothing.
  const frames: string[] = [];
  for (let m = await hub.next(1000); m !== null; m = await hub.next(1000)) {
    frames.push(typeof m === "string" ? m : `frame:${m[0]}`);
  }
  assert.deepEqual(frames, ["frame:1", "frame:5"]);
  assert.deepEqual(await (await fetch(`${relay}/v1/hub/${keys.hubId}/status`)).json(), { online: false });
  const late = await rawDevice(relay, keys.hubId);
  assert.equal((await late.closed).code, 4004);
});

test("a hub that answers the probe stays online", live, async () => {
  const keys = await newHubKeys();
  const { hub } = await rawHub(relay, keys);
  await sleep(PING_MS + 500);
  const status = await (await fetch(`${relay}/v1/hub/${keys.hubId}/status`)).json();
  assert.deepEqual(status, { online: true });
  // nextFrame answers the probe's Ping with a Pong.
  assert.equal(await hub.nextFrame(12_000), null);
  assert.deepEqual(await (await fetch(`${relay}/v1/hub/${keys.hubId}/status`)).json(), { online: true });
  hub.ws.close(1000);
});

test("silent pending connects cannot keep the real hub out", live, async () => {
  const keys = await newHubKeys();
  const squatters = await Promise.all(Array.from({ length: 16 }, () => rawHub(relay, keys, { answer: false })));
  const { hub, answer } = await rawHub(relay, keys);
  assert.equal(answer?.t, "welcome", JSON.stringify(answer));
  // Some squatters were evicted to make room, told why.
  let evicted = 0;
  for (const s of squatters) {
    const message = await s.hub.next(200);
    if (typeof message === "string" && JSON.parse(message).code === 4029) evicted++;
  }
  assert.ok(evicted >= 1, `${evicted} evicted`);
  for (const s of squatters) s.hub.ws.close(1000);
  hub.ws.close(1000);
});

test("device data past the per-stream queue is refused (4029)", live, async () => {
  const { hub, keys } = await hubWithTunnel();
  const device = await rawDevice(relay, keys.hubId);
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  // The hub grants nothing: past its welcome window's credit, MAX_QUEUED_PER_STREAM waits at most.
  const frames = Math.ceil((WINDOW + MAX_QUEUED_PER_STREAM) / dataCost(16_000)) + 20;
  for (let i = 0; i < frames; i++) device.send(new Uint8Array(16_000));
  const closed = await device.closed;
  assert.equal(closed.code, 4029);
  assert.equal(closed.reason, "relay buffer full");
  let close = await hub.nextFrame();
  while (close && close.kind !== "close") close = await hub.nextFrame();
  assert.ok(close?.kind === "close" && close.code === 4029);
  hub.ws.close(1000);
});

test("device data the hub never grants for is dropped after the idle timeout (4008)", live, async () => {
  const { hub, keys } = await hubWithTunnel();
  const device = await rawDevice(relay, keys.hubId);
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  // Past the welcome window's credit (forwarded at once), six frames wait for a grant that never comes.
  const forwarded = Math.floor(WINDOW / dataCost(16_000));
  for (let i = 0; i < forwarded + 6; i++) device.send(new Uint8Array(16_000));
  const started = Date.now();
  let close = await hub.nextFrame(IDLE_MS + 5_000);
  while (close && close.kind !== "close") close = await hub.nextFrame(IDLE_MS + 5_000);
  assert.ok(close?.kind === "close" && close.code === 4008 && close.reason === "the hub is not reading", JSON.stringify(close));
  assert.ok(Date.now() - started >= IDLE_MS - 1500, `${Date.now() - started} ms`);
  assert.equal((await device.closed).code, 4008);
  hub.ws.close(1000);
});

test("the stream cap per hub (4029), checked before any rate", live, async () => {
  const { hub, keys } = await hubWithTunnel();
  const devices = await Promise.all(Array.from({ length: ONE_ADDRESS_STREAMS }, () => rawDevice(relay, keys.hubId)));
  let opens = 0;
  while (opens < ONE_ADDRESS_STREAMS && (await hub.nextFrame())?.kind === "open") opens++;
  assert.equal(opens, ONE_ADDRESS_STREAMS);
  const over = await rawDevice(relay, keys.hubId);
  const closed = await over.closed;
  assert.equal(closed.code, 4029);
  // One address filling the hub is refused by the hub's cap; one stopped by
  // its own share first (a cap above 32) by the share.
  assert.equal(
    closed.reason,
    MAX_STREAMS <= ONE_ADDRESS_STREAMS ? "too many streams to this hub" : "too many streams to this hub from this address",
  );
  for (const d of devices) d.ws.close(1000);
  hub.ws.close(1000);
});

test("hub limits: a Ping flood (4029), an oversized frame (4000), too many takeovers (4029)", live, async () => {
  let keys = await newHubKeys();
  let { hub } = await rawHub(relay, keys);
  for (let i = 0; i < 20; i++) hub.sendFrame({ kind: "ping", nonce: new Uint8Array(8) });
  let bye: Record<string, unknown> | null = null;
  for (let m = await hub.next(); m !== null; m = await hub.next()) {
    if (typeof m === "string") bye = JSON.parse(m);
  }
  assert.deepEqual(bye, { t: "bye", code: 4029, reason: "too many pings" });

  keys = await newHubKeys();
  ({ hub } = await rawHub(relay, keys));
  hub.sendFrame({ kind: "data", stream: 1, payload: new Uint8Array(MAX_FRAME + 1) });
  assert.deepEqual(await hub.nextJson(), { t: "bye", code: 4000, reason: "frame larger than max_frame" });

  // Six connections in a burst are fine; the seventh within the minute is not.
  keys = await newHubKeys();
  const answers: unknown[] = [];
  const hubs: Peer[] = [];
  for (let i = 0; i < 7; i++) {
    const connected = await rawHub(relay, keys);
    answers.push(connected.answer);
    hubs.push(connected.hub);
  }
  assert.ok(answers.slice(0, 6).every((a) => (a as { t: string }).t === "welcome"), JSON.stringify(answers));
  assert.deepEqual(answers[6], { t: "bye", code: 4029, reason: "this hub reconnects too often; wait a minute" });
  for (const h of hubs) h.ws.close(1000);
});

test("an open tunnel survives a long quiet spell: data both ways and credit after it", slow, async () => {
  const { hub, keys } = await hubWithTunnel();
  const device = await rawDevice(relay, keys.hubId);
  const open = await hub.nextFrame();
  assert.ok(open?.kind === "open");
  const stream = open.stream;
  // All but one large frame of the device's credit is spent, and half of what makes the relay hand the hub's back.
  const large = 512 * 1024;
  const spent = Math.floor(WINDOW / dataCost(large));
  for (let i = 0; i < spent; i++) device.send(new Uint8Array(large).fill(1));
  for (let i = 0; i < spent; i++) {
    const frame = await hub.nextFrame();
    assert.ok(frame?.kind === "data" && frame.payload.length === large, `frame ${i}`);
  }
  hub.sendFrame({ kind: "data", stream, payload: new Uint8Array(large).fill(7) });
  assert.equal(((await device.next()) as Uint8Array).length, large);
  // Quiet for longer than a Durable Object stays awake without events
  // (~10 s): on Cloudflare the object hibernates here, and everything the
  // stream needs comes back from its attachments.
  await sleep(15_000);
  for (let i = 0; i < 4; i++) device.send(new Uint8Array(16_000).fill(i + 2));
  for (let i = 0; i < 4; i++) {
    const frame = await hub.nextFrame();
    assert.ok(frame?.kind === "data" && frame.stream === stream && frame.payload[0] === i + 2, `frame ${i}`);
  }
  // Credit carried across: what is left covers no other large frame, so one waits until the hub grants.
  assert.ok(WINDOW - spent * dataCost(large) - 4 * dataCost(16_000) < dataCost(large));
  device.send(new Uint8Array(large).fill(9));
  assert.equal(await hub.nextFrame(800), null);
  hub.sendFrame({ kind: "window", stream, credit: dataCost(large) });
  const waited = await hub.nextFrame();
  assert.ok(waited?.kind === "data" && waited.payload[0] === 9);
  // And the other way: a quarter of the Open window has drained only with what did before the quiet.
  assert.ok(dataCost(large) < OPEN_WINDOW / 4 && 2 * dataCost(large) >= OPEN_WINDOW / 4);
  hub.sendFrame({ kind: "data", stream, payload: new Uint8Array(large).fill(7) });
  assert.equal(((await device.next()) as Uint8Array).length, large);
  const grant = await hub.nextFrame();
  assert.ok(grant?.kind === "window" && grant.stream === stream, `expected a grant, got ${grant?.kind}`);
  assert.equal(grant.credit, 2 * dataCost(large) + MAX_STREAM_WINDOW - OPEN_WINDOW);
  device.ws.close(1000);
  hub.ws.close(1000);
});

test("a hello carried in the upgrade reaches the hub with its stream, through workerd", live, async () => {
  const keys = await newHubKeys();
  const { hub } = await rawHub(relay, keys);
  const hello = new Uint8Array(41).fill(7);
  hello.set(new TextEncoder().encode("PLK2"));
  const offer = ["pill-link", `plk2.${Buffer.from(hello).toString("base64url")}`];
  const device = new WebSocket(`${wsBase(relay)}/v1/tunnel/${keys.hubId}`, offer);
  await new Promise((resolve, reject) => {
    device.addEventListener("open", resolve, { once: true });
    device.addEventListener("error", () => reject(new Error("the upgrade failed")), { once: true });
  });
  assert.equal(device.protocol, "pill-link");
  const open = await hub.nextFrame();
  const data = await hub.nextFrame();
  assert.ok(open?.kind === "open" && data?.kind === "data");
  assert.equal(data.stream, open.stream);
  assert.deepEqual(new Uint8Array(data.payload), hello);
  device.close();

  // With no hub there, why is read all the same.
  const nobody = new WebSocket(`${wsBase(relay)}/v1/tunnel/${(await newHubKeys()).hubId}`, offer);
  const closed = await new Promise<CloseEvent>((resolve) => nobody.addEventListener("close", resolve, { once: true }));
  assert.equal(closed.code, 4004);
  const status = await fetch(`${relay}/v1/hub/${keys.hubId}/status`);
  assert.equal(status.headers.get("x-pill-relay-hello"), "1");
  assert.match(status.headers.get("access-control-expose-headers") ?? "", /X-Pill-Relay-Hello/i);
  await status.arrayBuffer();
  hub.ws.close();
});
