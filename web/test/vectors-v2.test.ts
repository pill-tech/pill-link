// The version 2 vectors the Rust implementation made (web/test/vectors-v2.json)
// against docs/protocol.md, "Version 2", worked out here on WebCrypto alone:
// ./src/tunnel.ts speaks version 1 only, and Pill's client, which speaks both,
// checks its copy of the file itself.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { KIND_CLOSE, KIND_MORE, MAX_FRAGMENT, base64urlDecode, base64urlEncode, concat } from "../src/tunnel.ts";

interface Frame {
  kind: number;
  data: string;
  sealed: string;
}
const v = JSON.parse(readFileSync(new URL("./vectors-v2.json", import.meta.url), "utf8")) as {
  hub_key: string;
  client_ephemeral_secret: string;
  hub_ephemeral_secret: string;
  max_fragment: number;
  fragment: number;
  hello: string;
  reply: string;
  transcript: string;
  c2h_key: string;
  h2c_key: string;
  session_id: string;
  client_to_hub: Frame[];
  hub_to_client: Frame[];
};
const b = base64urlDecode;
const text = (s: string) => new TextEncoder().encode(s);
const MAGIC_V2 = text("PLK2");

function u32(n: number) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
}

/** An X25519 secret's private key, and its public key's bytes. */
async function x25519(secret: Uint8Array) {
  const prefix = Uint8Array.from(Buffer.from("302e020100300506032b656e04220420", "hex"));
  const key = await crypto.subtle.importKey("pkcs8", concat(prefix, secret), { name: "X25519" }, true, ["deriveBits"]);
  return { key, pub: b((await crypto.subtle.exportKey("jwk", key)).x!) };
}

test("version 2 handshake: the hello, the reply, the hub's signature and the keys are the spec's", async () => {
  const client = await x25519(b(v.client_ephemeral_secret));
  const hub = await x25519(b(v.hub_ephemeral_secret));
  const hello = concat(MAGIC_V2, new Uint8Array([1]), client.pub, u32(v.max_fragment));
  assert.equal(base64urlEncode(hello), v.hello);
  const reply = b(v.reply);
  assert.equal(reply.length, 105);
  assert.deepEqual(reply.subarray(0, 41), concat(MAGIC_V2, new Uint8Array([2]), hub.pub, u32(v.fragment)));

  const signed = concat(text("pill-link/v2/e2e-transcript"), b(v.hub_key), hello, hub.pub, u32(v.fragment));
  const th = new Uint8Array(await crypto.subtle.digest("SHA-256", signed));
  assert.equal(base64urlEncode(th), v.transcript);
  const hubKey = await crypto.subtle.importKey("raw", b(v.hub_key), { name: "Ed25519" }, false, ["verify"]);
  const message = concat(text("pill-link/v2/e2e-signature"), th);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, hubKey, reply.slice(41), message));

  const peer = await crypto.subtle.importKey("raw", hub.pub, { name: "X25519" }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "X25519", public: peer }, client.key, 256);
  const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  for (const [label, bytes, expected] of [
    ["c2h", 32, v.c2h_key],
    ["h2c", 32, v.h2c_key],
    ["sid", 16, v.session_id],
  ] as const) {
    const params = { name: "HKDF", hash: "SHA-256", salt: th, info: text(`pill-link/v2 ${label}`) };
    const derived = new Uint8Array(await crypto.subtle.deriveBits(params, ikm, bytes * 8));
    assert.equal(base64urlEncode(derived), expected, label);
  }
});

test("version 2 frames: WebCrypto's AES-256-GCM seals the same bytes, and opens them", async () => {
  // What the file must keep covering: a full fragment past version 1's, an empty frame, and every kind.
  const sizes = v.client_to_hub.map((f) => b(f.data).length);
  assert.ok(v.fragment > MAX_FRAGMENT && v.fragment < v.max_fragment);
  assert.ok(sizes.includes(v.fragment) && sizes.includes(0));
  assert.deepEqual(new Set(v.client_to_hub.map((f) => f.kind)), new Set([0, KIND_MORE, KIND_CLOSE]));

  for (const [raw, frames] of [
    [v.c2h_key, v.client_to_hub],
    [v.h2c_key, v.hub_to_client],
  ] as const) {
    const key = await crypto.subtle.importKey("raw", b(raw), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    for (const [i, frame] of frames.entries()) {
      const iv = new Uint8Array(12);
      new DataView(iv.buffer).setBigUint64(4, BigInt(i));
      const params = { name: "AES-GCM", iv, additionalData: MAGIC_V2, tagLength: 128 };
      const plain = concat(new Uint8Array([frame.kind]), b(frame.data));
      const sealed = new Uint8Array(await crypto.subtle.encrypt(params, key, plain));
      assert.equal(base64urlEncode(sealed), frame.sealed, `frame ${i}`);
      assert.deepEqual(new Uint8Array(await crypto.subtle.decrypt(params, key, b(frame.sealed))), plain);
    }
  }
});
