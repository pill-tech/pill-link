// The TypeScript client against the vectors the Rust implementation made
// (web/test/vectors.json): same handshake, same keys, same bytes.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  Initiator,
  KIND_CLOSE,
  KIND_FINAL,
  KIND_MORE,
  MAGIC,
  MAX_FRAGMENT,
  MessageOpener,
  Opener,
  PillLinkTunnel,
  Sealer,
  TunnelError,
  base64urlDecode,
  base64urlEncode,
  canonicalOrigin,
  concat,
  decodeHubKey,
  hubIdFromKey,
  isUsableHubKey,
  parsePairingLink,
  sanitizeReason,
  sealMessage,
  tunnelUrl,
} from "../src/tunnel.ts";

interface Frame {
  kind: number;
  data: string;
  sealed: string;
}
const v = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8")) as {
  hub_secret: string;
  hub_key: string;
  hub_id: string;
  client_ephemeral_secret: string;
  hello: string;
  reply: string;
  session_id: string;
  c2h_key: string;
  h2c_key: string;
  client_to_hub: Frame[];
  hub_to_client: Frame[];
  auth: { origin: string; message: string; sig: string };
};
const b = base64urlDecode;

test("hub id from hub key", async () => {
  assert.equal(await hubIdFromKey(v.hub_key), v.hub_id);
  assert.throws(() => decodeHubKey("short"));
});

test("handshake matches the Rust side byte for byte", async () => {
  const initiator = await Initiator.create(v.hub_key, b(v.client_ephemeral_secret));
  assert.equal(base64urlEncode(initiator.hello()), v.hello);
  const session = await initiator.finish(b(v.reply));
  assert.equal(base64urlEncode(session.sessionId), v.session_id);

  // Frames the device seals are the ones Rust sealed.
  for (const frame of v.client_to_hub) {
    assert.equal(base64urlEncode(session.sealer.seal(frame.kind, b(frame.data))), frame.sealed);
  }
  // Frames from the hub open to what Rust put in.
  for (const frame of v.hub_to_client) {
    const opened = session.opener.open(b(frame.sealed));
    assert.equal(opened.kind, frame.kind);
    assert.deepEqual(opened.data, b(frame.data));
  }
});

test("a reply from another key is refused", async () => {
  const other = new Uint8Array(32).fill(7);
  const initiator = await Initiator.create(base64urlEncode(await ed25519PublicKey(other)), b(v.client_ephemeral_secret));
  await assert.rejects(initiator.finish(b(v.reply)), /signature/);
});

test("a tampered reply is refused", async () => {
  for (const i of [0, 4, 5, 20, 36, 37, 60, 100]) {
    const initiator = await Initiator.create(v.hub_key, b(v.client_ephemeral_secret));
    const reply = b(v.reply);
    reply[i] ^= 1;
    await assert.rejects(initiator.finish(reply), `byte ${i}`);
  }
});

test("frames are refused when tampered, replayed or reordered", async () => {
  const fresh = async () => (await (await Initiator.create(v.hub_key, b(v.client_ephemeral_secret))).finish(b(v.reply))).opener;
  const [first, second] = v.hub_to_client.map((f) => b(f.sealed));

  const tampered = first.slice();
  tampered[3] ^= 0x80;
  const o1 = await fresh();
  assert.throws(() => o1.open(tampered));
  assert.throws(() => o1.open(first), /closed/, "dead after a failure");

  const o2 = await fresh();
  o2.open(first);
  assert.throws(() => o2.open(first), "replay");

  const o3 = await fresh();
  assert.throws(() => o3.open(second), "reordered");
});

test("messages are split and joined like the Rust side", () => {
  const key = new Uint8Array(32).fill(1);
  const message = Uint8Array.from({ length: 3 * MAX_FRAGMENT + 5 }, (_, i) => i & 255);
  const frames = sealMessage(new Sealer(key), message);
  assert.equal(frames.length, 4);
  const opener = new MessageOpener(new Opener(key));
  const events = frames.map((frame) => opener.push(frame));
  assert.deepEqual(events.slice(0, 3), [null, null, null]);
  assert.deepEqual(events[3], { type: "message", data: message });
  assert.equal(sealMessage(new Sealer(key), new Uint8Array(0)).length, 1);

  const small = new MessageOpener(new Opener(key), 100);
  const big = sealMessage(new Sealer(key), new Uint8Array(101));
  assert.throws(() => small.push(big[0]), /too large/);
});

test("close frames end the stream", () => {
  const key = new Uint8Array(32).fill(2);
  const sealer = new Sealer(key);
  const opener = new MessageOpener(new Opener(key));
  assert.deepEqual(opener.push(sealer.seal(KIND_FINAL, new Uint8Array([1]))), { type: "message", data: new Uint8Array([1]) });
  assert.equal(opener.push(sealer.seal(KIND_MORE, new Uint8Array([2]))), null);
  assert.deepEqual(opener.push(sealer.seal(KIND_CLOSE, new TextEncoder().encode("bye"))), { type: "close", reason: "bye" });
  assert.throws(() => opener.push(sealer.seal(KIND_FINAL, new Uint8Array(0))), /closed/);
});

test("pairing links", async () => {
  const link = await parsePairingLink(`https://pill.link/pair/${v.hub_id}#k=${v.hub_key}&t=tok_1`);
  assert.deepEqual(link, { relay: "https://pill.link", hubId: v.hub_id, hubKey: v.hub_key, token: "tok_1" });
  await assert.rejects(parsePairingLink(`https://pill.link/pair/${"a".repeat(32)}#k=${v.hub_key}`), /another hub/);
  await assert.rejects(parsePairingLink(`https://pill.link/pair/${v.hub_id}`), /k=/);
  assert.equal(tunnelUrl("https://pill.link/", v.hub_id), `wss://pill.link/v1/tunnel/${v.hub_id}`);
  assert.equal(tunnelUrl("http://127.0.0.1:8080", v.hub_id), `ws://127.0.0.1:8080/v1/tunnel/${v.hub_id}`);
});

test("hub auth signature checks out in WebCrypto", async () => {
  const key = await crypto.subtle.importKey("raw", decodeHubKey(v.hub_key), { name: "Ed25519" }, false, ["verify"]);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, key, b(v.auth.sig), b(v.auth.message)));
  assert.ok(new TextDecoder().decode(b(v.auth.message)).startsWith("pill-link/v1/hub-auth\0"));
  assert.equal(concat(new Uint8Array([1]), new Uint8Array([2])).length, 2);
});

async function ed25519PublicKey(seed: Uint8Array): Promise<Uint8Array> {
  const pkcs8 = concat(Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]), seed);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  return base64urlDecode(jwk.x ?? "");
}

// ------------------------------------------------------------ hub keys

const hexBytes = (s: string): Uint8Array => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));

test("the eight small-order keys, and non-canonical ones, are refused", async () => {
  const smallOrder = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  ];
  const nonCanonical = [
    "0100000000000000000000000000000000000000000000000000000000000080", // -0 for the identity
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // y = p - 1 with the sign bit
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = 2^255 - 1
  ];
  for (const key of [...smallOrder, ...nonCanonical]) {
    const text = base64urlEncode(hexBytes(key));
    assert.equal(isUsableHubKey(hexBytes(key)), false, key);
    assert.throws(() => decodeHubKey(text), /usable/, key);
    await assert.rejects(hubIdFromKey(text), /usable/, key);
  }
  assert.equal(isUsableHubKey(decodeHubKey(v.hub_key)), true);
});

// ------------------------------------------------------------ pairing links

test("pairing links are read exactly like the Rust side", async () => {
  const link = await parsePairingLink(
    `HTTPS://Pill.Link:443/base/pair/${v.hub_id}/?x=1#k=${v.hub_key}&t=a+b%20c%2Bd&z=9`,
  );
  // "+" stays a plus; %20 is a space.
  assert.deepEqual(link, { relay: "https://pill.link/base", hubId: v.hub_id, hubKey: v.hub_key, token: "a+b c+d" });
  const empty = await parsePairingLink(`http://127.0.0.1:8080/pair/${v.hub_id}#k=${v.hub_key}&t=`);
  assert.deepEqual(empty, { relay: "http://127.0.0.1:8080", hubId: v.hub_id, hubKey: v.hub_key, token: undefined });

  for (const bad of [
    // "pair" must be a whole segment, and the hub id the last one.
    `https://pill.link/repair/${v.hub_id}#k=${v.hub_key}`,
    `https://pill.link/pair/${v.hub_id}/x#k=${v.hub_key}`,
    `https://pill.link//pair/${v.hub_id}#k=${v.hub_key}`,
    `https://pill.link/../pair/${v.hub_id}#k=${v.hub_key}`,
    `https://pill.link/${v.hub_id}#k=${v.hub_key}`,
    `https://user@pill.link/pair/${v.hub_id}#k=${v.hub_key}`,
    `https://pill.link\\pair\\${v.hub_id}#k=${v.hub_key}`,
    `https://pill.link/pa ir/${v.hub_id}#k=${v.hub_key}`,
    `ftp://pill.link/pair/${v.hub_id}#k=${v.hub_key}`,
    `https://pill.link/pair/${v.hub_id}#k=${v.hub_key}&k=${v.hub_key}`,
    `https://pill.link/pair/${v.hub_id}#k=${v.hub_key}&t=%zz`,
    `https://pill.link/pair/${v.hub_id}#k=${v.hub_key}&t=%ff`,
    `https://pill.link/pair/${v.hub_id}#t=x`,
    `https://pill.link/pair/nope#k=${v.hub_key}`,
  ]) {
    await assert.rejects(parsePairingLink(bad), TunnelError, bad);
  }
});

test("canonical origins match the Rust side", () => {
  for (const [address, want] of [
    ["https://pill.link", "https://pill.link"],
    ["HTTPS://Pill.LINK:443/", "https://pill.link"],
    ["wss://pill.link:443/v1/hub/connect", "https://pill.link"],
    ["ws://127.0.0.1:8080", "http://127.0.0.1:8080"],
    ["http://localhost:08080", "http://localhost:8080"],
    ["https://[2001:DB8::1]:8443/x", "https://[2001:db8::1]:8443"],
  ]) {
    assert.equal(canonicalOrigin(address), want, address);
  }
  for (const bad of ["pill.link", "https://", "https://u@pill.link", "https://pill.link:0", "https://pill.link:99999"]) {
    assert.throws(() => canonicalOrigin(bad), TunnelError, bad);
  }
});

test("close reasons are cleaned like the Rust side", () => {
  assert.equal(sanitizeReason("a\nb\u0000c\u0085d"), "abcd");
  const cut = sanitizeReason("é".repeat(100));
  assert.equal(new TextEncoder().encode(cut).length, 122);
  assert.ok([...cut].every((c) => c === "é"));
  assert.equal(sanitizeReason("x".repeat(500)).length, 123);
  assert.equal(sanitizeReason("😀".repeat(40)), "😀".repeat(30));
});

test("the hub auth vector binds the relay origin", () => {
  assert.equal(v.auth.origin, "https://pill.link");
  const message = b(v.auth.message);
  const at = "pill-link/v1/hub-auth\0".length;
  assert.equal((message[at] << 8) | message[at + 1], v.auth.origin.length);
  assert.equal(new TextDecoder().decode(message.subarray(at + 2, at + 2 + v.auth.origin.length)), v.auth.origin);
});

// ------------------------------------------------------------ tunnel lifecycle

/** A WebSocket stand-in, driven by the test. */
class FakeSocket {
  static opens = true;
  static last: FakeSocket | null = null;
  static created: ((socket: FakeSocket) => void) | null = null;
  binaryType = "blob";
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  sent: Uint8Array[] = [];
  closed: { code?: number; reason?: string } | null = null;
  onSend: ((data: Uint8Array) => void) | null = null;
  readonly url: string;
  constructor(url: string) {
    this.url = url;
    FakeSocket.last = this;
    FakeSocket.created?.(this);
    if (FakeSocket.opens) {
      setTimeout(() => {
        this.readyState = 1;
        this.onopen?.();
      }, 0);
    }
  }
  send(data: Uint8Array): void {
    this.sent.push(data);
    this.onSend?.(data);
  }
  close(code?: number, reason?: string): void {
    if (this.closed) return;
    this.closed = { code, reason };
    this.readyState = 3;
  }
  deliver(bytes: Uint8Array): void {
    this.onmessage?.({ data: bytes.slice().buffer });
  }
  end(code: number, reason: string): void {
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }
}

async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: string, n: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: new TextEncoder().encode(info) },
    key,
    n * 8,
  );
  return new Uint8Array(bits);
}

/** The hub's side of the handshake, in the test, with the vectors' hub key. */
async function hubAnswer(hello: Uint8Array): Promise<{ reply: Uint8Array; toDevice: Sealer; fromDevice: Opener }> {
  const enc = new TextEncoder();
  const pair = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const eh = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const ec = hello.subarray(5, 37);
  const th = new Uint8Array(
    await crypto.subtle.digest("SHA-256", concat(enc.encode("pill-link/v1/e2e-transcript"), decodeHubKey(v.hub_key), ec, eh)),
  );
  const pkcs8 = concat(
    Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]),
    b(v.hub_secret),
  );
  const signing = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, signing, concat(enc.encode("pill-link/v1/e2e-signature"), th)),
  );
  const peer = await crypto.subtle.importKey("raw", concat(ec), { name: "X25519" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: peer }, pair.privateKey, 256));
  return {
    reply: concat(MAGIC, new Uint8Array([2]), eh, sig),
    toDevice: new Sealer(await hkdf(shared, th, "pill-link/v1 h2c", 32)),
    fromDevice: new Opener(await hkdf(shared, th, "pill-link/v1 c2h", 32)),
  };
}

async function openTunnel(maxQueued?: number) {
  FakeSocket.opens = true;
  let hub: Awaited<ReturnType<typeof hubAnswer>> | null = null;
  // Answer the hello once it is sent.
  FakeSocket.created = (socket) => {
    FakeSocket.created = null;
    socket.onSend = (hello) => {
      socket.onSend = null;
      void hubAnswer(hello).then((answer) => {
        hub = answer;
        socket.deliver(answer.reply);
      });
    };
  };
  const connecting = PillLinkTunnel.connectUrl("wss://relay.test/v1/tunnel/x", v.hub_key, {
    WebSocket: FakeSocket as unknown as typeof WebSocket,
    handshakeTimeoutMs: 2000,
    maxQueued,
  });
  const tunnel = await connecting;
  return { tunnel, socket: FakeSocket.last!, hub: hub! };
}

test("a tunnel that never opens closes its socket", async () => {
  FakeSocket.opens = false;
  FakeSocket.last = null;
  await assert.rejects(
    PillLinkTunnel.connectUrl("wss://relay.test/v1/tunnel/x", v.hub_key, {
      WebSocket: FakeSocket as unknown as typeof WebSocket,
      handshakeTimeoutMs: 30,
    }),
    /timed out connecting/,
  );
  assert.ok(FakeSocket.last?.closed, "the socket was closed");
  FakeSocket.opens = true;
});

test("one recv() at a time, and a cut stays a cut", async () => {
  const { tunnel, socket, hub } = await openTunnel();
  const first = tunnel.recv();
  await assert.rejects(tunnel.recv(), /already waiting/);
  socket.deliver(hub.toDevice.seal(KIND_FINAL, new TextEncoder().encode("hi")));
  assert.equal(new TextDecoder().decode((await first)!), "hi");

  socket.end(4012, "hub disconnected");
  for (let i = 0; i < 3; i++) {
    await assert.rejects(tunnel.recv(), (err: unknown) => {
      assert.ok(err instanceof TunnelError);
      assert.equal(err.code, 4012);
      return true;
    });
  }
  assert.throws(() => tunnel.send("x"), /closed/);
});

test("a tampered frame fails the tunnel for good", async () => {
  const { tunnel, socket, hub } = await openTunnel();
  const sealed = hub.toDevice.seal(KIND_FINAL, new Uint8Array([1, 2, 3]));
  sealed[0] ^= 1;
  socket.deliver(sealed);
  await assert.rejects(tunnel.recv(), /authentication/);
  await assert.rejects(tunnel.recv(), /authentication/);
  assert.equal(socket.closed?.code, 4000);
});

test("unread data is bounded", async () => {
  const { tunnel, socket, hub } = await openTunnel(40_000);
  // One message of three full fragments: the third passes the bound.
  for (const frame of sealMessage(hub.toDevice, new Uint8Array(3 * MAX_FRAGMENT))) socket.deliver(frame);
  assert.equal(socket.closed?.code, 4029);
  await assert.rejects(tunnel.recv(), (err: unknown) => err instanceof TunnelError && err.code === 4029);
  await assert.rejects(tunnel.recv(), (err: unknown) => err instanceof TunnelError && err.code === 4029);
});

test("frames no session could open are refused at once", async () => {
  const { tunnel, socket } = await openTunnel();
  socket.deliver(new Uint8Array(MAX_FRAGMENT + 18));
  assert.equal(socket.closed?.code, 4000);
  await assert.rejects(tunnel.recv(), TunnelError);
});

test("a clean close reads as the end, and close() sends a clean reason", async () => {
  const { tunnel, socket, hub } = await openTunnel();
  assert.equal(tunnel.closeReason, null, "no reason before the hub closes");
  socket.deliver(hub.toDevice.seal(KIND_CLOSE, new TextEncoder().encode("bye")));
  assert.equal(await tunnel.recv(), null);
  assert.equal(tunnel.closeReason, "bye", "the hub's reason is kept");
  assert.equal(await tunnel.recv(), null);

  const second = await openTunnel();
  second.tunnel.close("done\n" + "é".repeat(100));
  const last = second.socket.sent[second.socket.sent.length - 1];
  const opened = second.hub.fromDevice.open(last);
  assert.equal(opened.kind, KIND_CLOSE);
  const reason = new TextDecoder().decode(opened.data);
  assert.ok(reason.startsWith("doneé"));
  assert.ok(opened.data.length <= 123);
  assert.equal(second.socket.closed?.code, 1000);
  assert.equal(second.tunnel.closeReason, null, "a close from this side has no hub reason");
});
