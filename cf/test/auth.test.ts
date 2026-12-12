// Hub ids, origins and the hub's proof, checked byte for byte against
// web/test/vectors.json (made by crates/crypto/src/vectors.rs).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  type HubAuth,
  authMessage,
  base32Lower,
  base64urlDecode,
  base64urlEncode,
  canonicalOrigin,
  concat,
  decodeHubKey,
  hubIdFromKeyBytes,
  isCanonicalScalar,
  isHubAuth,
  isHubId,
  isOnCurve,
  isUsablePoint,
  verifyAuth,
  verifyStrict,
} from "../src/auth.ts";

const vectors = JSON.parse(readFileSync(new URL("../../web/test/vectors.json", import.meta.url), "utf8"));
const b = (text: string) => {
  const bytes = base64urlDecode(text);
  assert.ok(bytes, text);
  return bytes;
};
const ORIGIN = "https://pill.link";
const ED25519_PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

async function signer(seed: Uint8Array) {
  const key = await crypto.subtle.importKey("pkcs8", concat(ED25519_PKCS8_PREFIX, seed), { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  const publicKey = b(jwk.x!);
  return {
    publicKey,
    sign: async (message: Uint8Array) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, new Uint8Array(message))),
  };
}

/** A hub's answer, as crates/protocol/src/auth.rs sign_auth_with makes it. */
async function answer(seed: Uint8Array, origin: string, challenge: Uint8Array, nonce: Uint8Array, ts: number): Promise<HubAuth> {
  const hub = await signer(seed);
  const sig = await hub.sign(authMessage(origin, challenge, nonce, ts, hub.publicKey));
  return {
    v: 1,
    origin,
    hub_key: base64urlEncode(hub.publicKey),
    challenge: base64urlEncode(challenge),
    nonce: base64urlEncode(nonce),
    ts,
    sig: base64urlEncode(sig),
  };
}

test("hub id from the vector key", async () => {
  const key = decodeHubKey(vectors.hub_key);
  assert.ok(key);
  assert.equal(await hubIdFromKeyBytes(key), vectors.hub_id);
  assert.ok(isHubId(vectors.hub_id));
  for (const bad of ["", "a".repeat(31), "a".repeat(33), "A".repeat(32), "1".repeat(32), "8".repeat(32), `${"a".repeat(31)}=`]) {
    assert.equal(isHubId(bad), false, bad);
  }
  assert.equal(base32Lower(new Uint8Array(20)), "a".repeat(32));
});

test("the vector auth message, byte for byte, and its signature", async () => {
  const v = vectors.auth;
  const key = b(vectors.hub_key);
  const message = authMessage(v.origin, b(v.challenge), b(v.nonce), v.ts, key);
  assert.equal(base64urlEncode(message), v.message);
  assert.ok(await verifyStrict(key, message, b(v.sig)));
  // The vector's seed signs it the same way.
  const again = await answer(b(vectors.hub_secret), v.origin, b(v.challenge), b(v.nonce), v.ts);
  assert.equal(again.sig, v.sig);
  assert.equal(again.hub_key, vectors.hub_key);
});

test("the vector answer is accepted, for its relay, challenge and id only", async () => {
  const v = vectors.auth;
  const auth: HubAuth = { v: 1, origin: v.origin, hub_key: vectors.hub_key, challenge: v.challenge, nonce: v.nonce, ts: v.ts, sig: v.sig };
  const check = { challenge: b(v.challenge), origin: ORIGIN, nowMs: v.ts + 5_000, expectedHubId: vectors.hub_id };
  const ok = await verifyAuth(auth, check);
  assert.ok(ok.ok);
  assert.equal(ok.ok && ok.hubId, vectors.hub_id);

  const refused = async (changed: Partial<HubAuth>, over: Partial<typeof check>, error: string) => {
    const result = await verifyAuth({ ...auth, ...changed }, { ...check, ...over });
    assert.deepEqual(result, { ok: false, error });
  };
  await refused({ v: 2 }, {}, "unsupported protocol version");
  await refused({}, { origin: "https://evil.example" }, "signed for another relay");
  await refused({ origin: "https://evil.example" }, {}, "signed for another relay");
  await refused({}, { challenge: new Uint8Array(32).fill(7) }, "answer is for another challenge");
  await refused({ challenge: "AAAA" }, {}, "malformed answer");
  await refused({}, { nowMs: v.ts + 120_001 }, "timestamp too far from the relay's clock");
  await refused({}, { nowMs: v.ts - 120_001 }, "timestamp too far from the relay's clock");
  await refused({ ts: v.ts + 1 }, {}, "bad signature");
  await refused({ nonce: base64urlEncode(new Uint8Array(16)) }, {}, "bad signature");
  await refused({ sig: "AAAA" }, {}, "malformed answer");
  await refused({ hub_key: "not-a-key" }, {}, "bad hub key");
  await refused({}, { expectedHubId: "a".repeat(32) }, "the key is not the hub id in the path");
  // At the edge of the skew, still fine.
  assert.ok((await verifyAuth(auth, { ...check, nowMs: v.ts + 120_000 })).ok);
});

test("an answer signed by another key than it claims is refused", async () => {
  const challenge = new Uint8Array(32).fill(9);
  const nonce = new Uint8Array(16).fill(1);
  const ts = 1_800_000_000_000;
  const forged = await answer(new Uint8Array(32).fill(2), ORIGIN, challenge, nonce, ts);
  forged.hub_key = vectors.hub_key;
  const result = await verifyAuth(forged, { challenge, origin: ORIGIN, nowMs: ts, expectedHubId: vectors.hub_id });
  assert.deepEqual(result, { ok: false, error: "bad signature" });
});

test("a fresh answer from any seed verifies, and its id must match", async () => {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const now = Date.now();
  const auth = await answer(seed, "http://127.0.0.1:8787", challenge, crypto.getRandomValues(new Uint8Array(16)), now);
  const id = await hubIdFromKeyBytes(b(auth.hub_key));
  assert.ok((await verifyAuth(auth, { challenge, origin: "http://127.0.0.1:8787", nowMs: now, expectedHubId: id })).ok);
});

test("strict verification refuses small-order keys and R, and a non-canonical S", async () => {
  const v = vectors.auth;
  const key = b(vectors.hub_key);
  const message = b(v.message);
  const sig = b(v.sig);
  // The eight small-order encodings.
  const smallOrder = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  ].map((hex) => Uint8Array.from(hex.match(/../g)!, (h) => parseInt(h, 16)));
  for (const point of smallOrder) {
    assert.equal(isUsablePoint(point), false);
    assert.equal(decodeHubKey(base64urlEncode(point)), null);
    assert.equal(await verifyStrict(point, message, sig), false);
    assert.equal(await verifyStrict(key, message, concat(point, sig.subarray(32))), false);
  }
  // y >= p is not canonical.
  assert.equal(isUsablePoint(new Uint8Array(32).fill(0xff).map((x, i) => (i === 31 ? 0x7f : x))), false);
  // S + L encodes the same scalar non-canonically: refused.
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  let s = 0n;
  for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(sig[32 + i]!);
  const bumped = s + L;
  assert.ok(bumped < 1n << 256n);
  const sBytes = new Uint8Array(32);
  for (let i = 0, n = bumped; i < 32; i++, n >>= 8n) sBytes[i] = Number(n & 0xffn);
  assert.equal(isCanonicalScalar(sBytes), false);
  assert.equal(await verifyStrict(key, message, concat(sig.subarray(0, 32), sBytes)), false);
  assert.ok(isCanonicalScalar(sig.subarray(32)));
});

test("strict verification refuses an off-curve R itself, even under a WebCrypto that accepts anything", async () => {
  const v = vectors.auth;
  const key = b(vectors.hub_key);
  const message = b(v.message);
  const sig = b(v.sig);
  // y = 2: canonical, of no small order, but not on the curve.
  const offCurve = new Uint8Array(32);
  offCurve[0] = 2;
  assert.equal(isUsablePoint(offCurve), true);
  assert.equal(isOnCurve(offCurve), false);
  // A lax WebCrypto (Node's own refuses an off-curve R already, so without
  // this the test could not tell the relay's check from WebCrypto's).
  const subtle = crypto.subtle as SubtleCrypto & { verify: SubtleCrypto["verify"] };
  let verifyCalls = 0;
  Object.defineProperty(subtle, "verify", {
    configurable: true,
    writable: true,
    value: async () => {
      verifyCalls++;
      return true;
    },
  });
  try {
    assert.equal(await verifyStrict(key, message, sig), true, "control: the stub is reached");
    assert.equal(verifyCalls, 1);
    assert.equal(await verifyStrict(key, message, concat(offCurve, sig.subarray(32))), false);
    assert.equal(verifyCalls, 1, "refused before WebCrypto is asked");
  } finally {
    delete (subtle as { verify?: unknown }).verify;
  }
  assert.equal(Object.hasOwn(crypto.subtle, "verify"), false);
});

test("base64url is strict: no padding, no stray bits", () => {
  assert.deepEqual([...b("AQID")], [1, 2, 3]);
  assert.equal(base64urlDecode("AQI="), null);
  assert.equal(base64urlDecode("AQJ"), null);
  assert.equal(base64urlDecode("AQ+/"), null);
  assert.equal(base64urlDecode("A"), null);
  assert.equal(decodeHubKey(`${vectors.hub_key.slice(0, 42)}d`), null);
});

test("auth messages are read as serde would", () => {
  const v = vectors.auth;
  const good = { t: "auth", v: 1, origin: v.origin, hub_key: vectors.hub_key, challenge: v.challenge, nonce: v.nonce, ts: v.ts, sig: v.sig };
  assert.ok(isHubAuth(good));
  for (const bad of [null, 1, "x", { ...good, t: "bye" }, { ...good, ts: "1" }, { ...good, ts: -1 }, { ...good, ts: 1.5 }, { ...good, v: 256 }, { ...good, sig: 1 }]) {
    assert.equal(isHubAuth(bad), false, JSON.stringify(bad));
  }
});

test("canonical origins, as the Rust side", () => {
  const cases: [string, string | null][] = [
    ["https://pill.link", "https://pill.link"],
    ["https://Pill.Link:443/", "https://pill.link"],
    ["wss://pill.link:443/v1/hub/connect", "https://pill.link"],
    ["ws://127.0.0.1:8787", "http://127.0.0.1:8787"],
    ["http://[::1]:80", "http://[::1]"],
    ["https://user@pill.link", null],
    ["ftp://pill.link", null],
    ["https://pill.link:0", null],
  ];
  for (const [address, origin] of cases) assert.equal(canonicalOrigin(address), origin, address);
  assert.equal(canonicalOrigin("https://pill.link/a", false), null);
  assert.equal(canonicalOrigin("https://pill.link/", false), "https://pill.link");
});

test("an off-curve key is a bad hub key, as Rust's decompression", async () => {
  assert.ok(isOnCurve(b(vectors.hub_key)));
  // Some y has no x: find one, and it is refused before any signature.
  let off: Uint8Array | null = null;
  for (let y = 2; y < 64 && !off; y++) {
    const candidate = new Uint8Array(32);
    candidate[0] = y;
    if (!isOnCurve(candidate)) off = candidate;
  }
  assert.ok(off, "an off-curve y below 64");
  assert.equal(decodeHubKey(base64urlEncode(off)), null);
  const v = vectors.auth;
  const result = await verifyAuth(
    { v: 1, origin: v.origin, hub_key: base64urlEncode(off), challenge: v.challenge, nonce: v.nonce, ts: v.ts, sig: v.sig },
    { challenge: b(v.challenge), origin: ORIGIN, nowMs: v.ts, expectedHubId: vectors.hub_id },
  );
  assert.deepEqual(result, { ok: false, error: "bad hub key" });
  // Many random keys from WebCrypto are all on the curve.
  for (let i = 0; i < 16; i++) {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign"])) as CryptoKeyPair;
    assert.ok(isOnCurve(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))));
  }
});

test("on-curve keys match the Rust side's table (crates/protocol/src/ids.rs)", () => {
  const on = [3, 4, 5, 6, 9, 10, 14, 15, 16, 18, 19, 21, 23, 24, 25, 26, 27, 28, 29, 30, 32, 33, 35, 37, 39];
  for (let y = 2; y < 40; y++) {
    const bytes = new Uint8Array(32);
    bytes[0] = y;
    assert.equal(decodeHubKey(base64urlEncode(bytes)) !== null, on.includes(y), `y = ${y}`);
  }
});
