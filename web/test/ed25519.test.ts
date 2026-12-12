// Strict Ed25519 checks in the browser client, as the relay's
// (cf/src/auth.ts) and the Rust side's (HubKey::from_bytes, ed25519-dalek's
// verify_strict): a hub key must be a canonical, on-curve point of large
// order, and a handshake signature's R likewise, with S a canonical scalar.
// WebCrypto does not promise to refuse any of these, so the client does.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  Initiator,
  base64urlDecode,
  base64urlEncode,
  decodeHubKey,
  hubIdFromKey,
  isCanonicalScalar,
  isOnCurve,
  isStrictSignature,
  isUsableHubKey,
  isUsablePoint,
} from "../src/tunnel.ts";

const v = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8")) as {
  hub_key: string;
  client_ephemeral_secret: string;
  reply: string;
};
const b = base64urlDecode;
const hex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g) ?? [], (x) => Number.parseInt(x, 16));

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (n: bigint): Uint8Array => {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((n >> BigInt(8 * i)) & 0xffn);
  return out;
};
const toBig = (bytes: Uint8Array): bigint => {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
};

/** The eight small-order points: identity, order 2, the two order-4 and four order-8 encodings. */
const SMALL_ORDER = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];
/** y at or above p (non-canonical encodings). */
const NON_CANONICAL = [
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1
  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = 2^255 - 1
];
/** y = 2: canonical and of no small order, but (y² - 1) / (d y² + 1) is not a square mod p. */
const OFF_CURVE = "0200000000000000000000000000000000000000000000000000000000000000";

test("isOnCurve: the hub key and every small-order point decode; y = 2 and y >= p do not", () => {
  assert.equal(isOnCurve(decodeHubKey(v.hub_key)), true);
  for (const point of SMALL_ORDER) assert.equal(isOnCurve(hex(point)), true, point);
  assert.equal(isOnCurve(le(3n)), true, "y = 3 is on the curve");
  assert.equal(isOnCurve(hex(OFF_CURVE)), false);
  for (const point of NON_CANONICAL) assert.equal(isOnCurve(hex(point)), false, point);
  assert.equal(isOnCurve(new Uint8Array(31)), false);
});

test("isUsablePoint refuses the small-order and non-canonical points", () => {
  for (const point of [...SMALL_ORDER, ...NON_CANONICAL]) assert.equal(isUsablePoint(hex(point)), false, point);
  assert.equal(isUsablePoint(decodeHubKey(v.hub_key)), true);
  assert.equal(isUsablePoint(new Uint8Array(33)), false);
});

test("isCanonicalScalar: below L only", () => {
  assert.equal(isCanonicalScalar(le(0n)), true);
  assert.equal(isCanonicalScalar(le(L - 1n)), true);
  assert.equal(isCanonicalScalar(le(L)), false);
  assert.equal(isCanonicalScalar(le(L + 1n)), false);
  assert.equal(isCanonicalScalar(le((1n << 256n) - 1n)), false);
  assert.equal(isCanonicalScalar(new Uint8Array(31)), false);
});

test("decodeHubKey refuses an off-curve key, as well as small-order and non-canonical ones", async () => {
  // isUsableHubKey agrees with decodeHubKey (M1): an off-curve key is not one a hub could hold.
  assert.equal(isUsablePoint(hex(OFF_CURVE)), true);
  assert.equal(isUsableHubKey(hex(OFF_CURVE)), false);
  assert.equal(isUsableHubKey(decodeHubKey(v.hub_key)), true);
  for (const key of [OFF_CURVE, ...SMALL_ORDER, ...NON_CANONICAL]) {
    assert.equal(isUsableHubKey(hex(key)), false, key);
    const text = base64urlEncode(hex(key));
    assert.throws(() => decodeHubKey(text), /usable/, key);
    await assert.rejects(hubIdFromKey(text), /usable/, key);
    await assert.rejects(Initiator.create(text), /usable/, key);
  }
});

/** The vector reply with its signature's R or S replaced. */
function withSig(r: Uint8Array | null, s: Uint8Array | null): Uint8Array {
  const reply = b(v.reply).slice();
  if (r) reply.set(r, 37);
  if (s) reply.set(s, 69);
  return reply;
}

test("isStrictSignature: the vector's signature passes; bad R or S fail", () => {
  const sig = b(v.reply).slice(37);
  assert.equal(sig.length, 64);
  assert.equal(isStrictSignature(sig), true);
  const s = toBig(sig.subarray(32));
  assert.ok(s < L);
  // S + L is the same scalar mod L: a malleated copy a lax verifier accepts.
  const malleated = withSig(null, le(s + L)).slice(37);
  assert.equal(isStrictSignature(malleated), false);
  for (const r of [...SMALL_ORDER, ...NON_CANONICAL, OFF_CURVE]) {
    assert.equal(isStrictSignature(withSig(hex(r), null).slice(37)), false, r);
  }
  assert.equal(isStrictSignature(sig.subarray(0, 63)), false);
});

test("Initiator.finish refuses a reply whose signature has a bad R or a non-canonical S, before WebCrypto", async () => {
  const fresh = () => Initiator.create(v.hub_key, b(v.client_ephemeral_secret));
  // Control: the vector reply finishes under the real WebCrypto.
  await (await fresh()).finish(b(v.reply));
  const s = toBig(b(v.reply).subarray(69));
  const bad: [string, Uint8Array][] = [
    ["S + L (malleated)", withSig(null, le(s + L))],
    ["S = L", withSig(null, le(L))],
    ["S = 2^256 - 1", withSig(null, le((1n << 256n) - 1n))],
    ["R off the curve", withSig(hex(OFF_CURVE), null)],
    ...SMALL_ORDER.map((r): [string, Uint8Array] => [`R small-order ${r}`, withSig(hex(r), null)]),
    ...NON_CANONICAL.map((r): [string, Uint8Array] => [`R y >= p ${r}`, withSig(hex(r), null)]),
    // The all-zero signature: R of order 4, S = 0.
    ["all-zero signature", withSig(new Uint8Array(32), new Uint8Array(32))],
    // R the identity with S = 0: "verifies" under any key for lax verifiers.
    ["identity R, zero S", withSig(hex(SMALL_ORDER[0]!), new Uint8Array(32))],
  ];
  assert.equal(bad.length, 17);
  // A lax WebCrypto, as a browser's may be: it accepts every signature. Node's
  // own refuses all 17, so without this the test could not tell the strict
  // check in finish() from WebCrypto's.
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
    // Control: the stub is what finish() asks once a signature passes the strict check.
    await (await fresh()).finish(b(v.reply));
    assert.equal(verifyCalls, 1, "the stubbed verify is reached");
    verifyCalls = 0;
    for (const [name, reply] of bad) {
      await assert.rejects((await fresh()).finish(reply), /signature/, name);
    }
    assert.equal(verifyCalls, 0, "every bad signature is refused before WebCrypto is asked");
  } finally {
    delete (subtle as { verify?: unknown }).verify;
  }
  // Restored: the prototype's real verify again.
  assert.equal(Object.hasOwn(crypto.subtle, "verify"), false);
  await (await fresh()).finish(b(v.reply));
});

test("the non-canonical encodings really are at or above p", () => {
  for (const point of NON_CANONICAL) {
    const bytes = hex(point);
    bytes[31] = bytes[31]! & 0x7f;
    assert.ok(toBig(bytes) >= P, point);
  }
});
