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
  MAX_FRAGMENT,
  MessageOpener,
  Opener,
  Sealer,
  base64urlDecode,
  base64urlEncode,
  concat,
  decodeHubKey,
  hubIdFromKey,
  parsePairingLink,
  sealMessage,
  tunnelUrl,
} from "../src/tunnel.ts";

interface Frame {
  kind: number;
  data: string;
  sealed: string;
}
const v = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8")) as {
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
  auth: { message: string; sig: string };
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
