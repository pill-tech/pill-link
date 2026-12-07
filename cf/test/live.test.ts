// The Cloudflare relay (cf/, under `wrangler dev` / workerd) end to end,
// beyond what web/test/live.test.ts covers. Run by scripts/interop-cf.sh,
// which starts the relay and a real Rust echo hub and sets:
//   PILL_LINK_LIVE_RELAY    http://127.0.0.1:<port>
//   PILL_LINK_LIVE_HUB_KEY  the echo hub's key
//   PILL_LINK_LIVE_CF=1
// PILL_LINK_LIVE_SLOW=1 adds the idle-hub test (over a minute).

import assert from "node:assert/strict";
import { test } from "node:test";

import { PillLinkTunnel } from "../../web/src/tunnel.ts";
import { decodeHubKey, hubIdFromKeyBytes } from "../src/auth.ts";
import { dataCost } from "../src/frame.ts";
import { RawWebSocket, newHubKeys, rawDevice, rawHub, wsBase } from "./peers.ts";

const relay = process.env.PILL_LINK_LIVE_RELAY ?? "";
const hubKey = process.env.PILL_LINK_LIVE_HUB_KEY ?? "";
const live = { skip: !relay || !hubKey || process.env.PILL_LINK_LIVE_CF !== "1" ? "scripts/interop-cf.sh runs these" : false };
const slow = { skip: live.skip || (process.env.PILL_LINK_LIVE_SLOW !== "1" ? "set PILL_LINK_LIVE_SLOW=1" : false) };
const text = new TextDecoder();
const WINDOW = 65536;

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
  assert.deepEqual(answer, {
    t: "welcome",
    v: 1,
    hub_id: keys.hubId,
    replaced: false,
    limits: { max_frame: 17408, window: 65536, max_streams: 256, ping_interval_ms: 20000, idle_timeout_ms: 300000 },
  });
  const status = await fetch(`${relay}/v1/hub/${keys.hubId}/status`);
  assert.deepEqual(await status.json(), { online: true });
  hub.ws.close(1000);
  await hub.closed;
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
  const bye = await hub.nextJson(20_000);
  const waited = Date.now() - started;
  assert.deepEqual(bye, { t: "bye", code: 4001, reason: "no answer to the challenge" });
  assert.equal((await hub.closed).code, 4001);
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
  assert.equal(open.window, WINDOW);
  const stream = open.stream;

  // Device -> hub: six 16,000-byte frames, and the hub grants nothing yet.
  const size = 16_000;
  for (let i = 0; i < 6; i++) device.send(new Uint8Array(size).fill(i + 1));
  const fits = Math.floor(WINDOW / dataCost(size));
  for (let i = 0; i < fits; i++) {
    const frame = await hub.nextFrame();
    assert.ok(frame?.kind === "data" && frame.stream === stream, `frame ${i}`);
    assert.equal(frame.payload.length, size);
    assert.equal(frame.payload[0], i + 1);
  }
  assert.equal(await hub.nextFrame(800), null, "nothing beyond the window");
  // A grant releases exactly what it covers.
  hub.sendFrame({ kind: "window", stream, credit: dataCost(size) });
  const released = await hub.nextFrame();
  assert.ok(released?.kind === "data" && released.payload[0] === fits + 1);
  assert.equal(await hub.nextFrame(500), null);
  hub.sendFrame({ kind: "window", stream, credit: (6 - fits - 1) * dataCost(size) });
  const last = await hub.nextFrame();
  assert.ok(last?.kind === "data" && last.payload[0] === 6);

  // Hub -> device: data arrives unchanged and credit comes back.
  const payload = new Uint8Array(17_000).map((_, i) => i & 255);
  for (let i = 0; i < 3; i++) hub.sendFrame({ kind: "data", stream, payload });
  let granted = 0;
  for (let i = 0; i < 3; i++) {
    const got = await device.next();
    assert.ok(got instanceof Uint8Array);
    assert.deepEqual(got, payload);
  }
  for (;;) {
    const frame = await hub.nextFrame(800);
    if (frame === null) break;
    if (frame.kind === "window" && frame.stream === stream) granted += frame.credit;
  }
  assert.ok(granted >= 2 * dataCost(17_000) && granted <= 3 * dataCost(17_000), `granted ${granted}`);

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
    [new Uint8Array(17_409), 1009],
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
  device.send(new Uint8Array(17_408).fill(7));
  const data = await hub.nextFrame();
  assert.ok(data?.kind === "data" && data.payload.length === 17_408);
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

test("the Rust echo hub stays online on edge pongs alone, past three ping intervals", slow, async () => {
  // The CF relay never pings a hub; the hub drops a relay it hears nothing
  // from for 3 x 20 s. Its RFC 6455 pings, answered by the edge, are all it
  // hears, and they keep it connected.
  await new Promise((resolve) => setTimeout(resolve, 65_000));
  assert.deepEqual(await (await fetch(`${relay}/v1/hub/${await echoHubId()}/status`)).json(), { online: true });
  const tunnel = await PillLinkTunnel.connect(relay, hubKey);
  tunnel.send("still here");
  assert.equal(text.decode((await tunnel.recv())!), "echo:still here");
  tunnel.close();
});
