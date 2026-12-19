// The tunnel client where WebCrypto lacks X25519 or Ed25519 (src/curve25519.ts): Android System WebView 133 (X25519
// but no Ed25519, which came in Chromium 137) and older engines with neither (Chromium before 133, Safari before 17,
// Firefox before 130). The module against RFC 7748 and RFC 8032 and every strict refusal of ed25519-dalek's
// verify_strict; and the handshake against the Rust side's vectors (test/vectors.json), with WebCrypto refusing those
// algorithms as an older engine does.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { ED_BASE, edAdd, edDecode, edEncode, edEquals, edMul, ed25519VerifyStrict, x25519, x25519PublicKey } from "../src/curve25519.ts";
import type { EdPoint } from "../src/curve25519.ts";
import {
  Initiator,
  PillLinkTunnel,
  TunnelError,
  base64urlDecode,
  base64urlEncode,
  concat,
  isAlgorithmUnsupported,
} from "../src/tunnel.ts";

const hex = (h: string) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const b = base64urlDecode;
const text = new TextEncoder();

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (n: bigint) => {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
};
const scalarOf = (bytes: Uint8Array) => {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
};
const modP = (n: bigint) => ((n % P) + P) % P;
const inv = (n: bigint) => {
  let r = 1n;
  let base = modP(n);
  for (let e = P - 2n; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * base) % P;
    base = (base * base) % P;
  }
  return r;
};
const randomScalar = () => scalarOf(crypto.getRandomValues(new Uint8Array(64))) % L;

// ---------------------------------------------------------------- WebCrypto as an older engine

/** Algorithms WebCrypto refuses as unknown while set: as Android WebView 133 (`Ed25519`) or older (`X25519` too). */
let refusing = new Set<string>();
/** How many times each was refused. */
const refused = new Map<string, number>();
const subtle = crypto.subtle as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>;
/** WebCrypto's own methods, bound: what the stubs below pass through to, and the made-up hub's side uses. */
const bound = <K extends "importKey" | "generateKey" | "exportKey" | "deriveBits" | "sign" | "verify">(k: K) =>
  (crypto.subtle[k] as (...args: unknown[]) => unknown).bind(crypto.subtle) as unknown as SubtleCrypto[K];
const real = {
  importKey: bound("importKey"),
  generateKey: bound("generateKey"),
  exportKey: bound("exportKey"),
  deriveBits: bound("deriveBits"),
  sign: bound("sign"),
  verify: bound("verify"),
};
/** Which argument of each method names the algorithm. */
const ALGORITHM_AT: Record<keyof typeof real, number> = { importKey: 2, generateKey: 0, exportKey: -1, deriveBits: 0, sign: 0, verify: 0 };

function nameOf(algorithm: unknown): string {
  if (typeof algorithm === "string") return algorithm;
  if (typeof algorithm === "object" && algorithm !== null) {
    const name = (algorithm as { name?: unknown }).name;
    if (typeof name === "string") return name;
    // exportKey's CryptoKey
    const keyAlgorithm = (algorithm as { algorithm?: { name?: unknown } }).algorithm?.name;
    if (typeof keyAlgorithm === "string") return keyAlgorithm;
  }
  return "";
}

/** Runs `fn` with WebCrypto refusing `algorithms` (`NotSupportedError`, as Chromium does), then puts it back. */
async function olderEngine<T>(algorithms: string[], fn: () => Promise<T>): Promise<T> {
  for (const [method, at] of Object.entries(ALGORITHM_AT) as [keyof typeof real, number][]) {
    Object.defineProperty(crypto.subtle, method, {
      configurable: true,
      writable: true,
      value: (...args: unknown[]) => {
        const name = nameOf(at < 0 ? args[1] : args[at]).toUpperCase();
        for (const alg of refusing) {
          if (alg.toUpperCase() === name) {
            refused.set(alg, (refused.get(alg) ?? 0) + 1);
            return Promise.reject(new DOMException(`Algorithm: Unrecognized name`, "NotSupportedError"));
          }
        }
        return (real[method] as unknown as (...a: unknown[]) => Promise<unknown>)(...args);
      },
    });
  }
  refusing = new Set(algorithms);
  refused.clear();
  try {
    return await fn();
  } finally {
    refusing = new Set();
    for (const method of Object.keys(ALGORITHM_AT)) delete subtle[method];
    assert.equal(Object.hasOwn(crypto.subtle, "verify"), false, "WebCrypto put back");
  }
}

/** Runs `fn` with WebCrypto whole again (the hub's own side, made up here). */
async function asHub<T>(fn: () => Promise<T>): Promise<T> {
  const was = refusing;
  refusing = new Set();
  try {
    return await fn();
  } finally {
    refusing = was;
  }
}

const CHROMIUM_133 = ["Ed25519"];
const OLDER = ["X25519", "Ed25519"];

// ---------------------------------------------------------------- X25519, RFC 7748

const PKCS8_X25519 = hex("302e020100300506032b656e04220420");
const PKCS8_ED25519 = hex("302e020100300506032b657004220420");

async function webcryptoX25519(k: Uint8Array, u: Uint8Array): Promise<string> {
  const priv = await real.importKey("pkcs8", concat(PKCS8_X25519, k), { name: "X25519" }, false, ["deriveBits"]);
  const pub = await real.importKey("raw", u as Uint8Array<ArrayBuffer>, { name: "X25519" }, false, []);
  return toHex(new Uint8Array(await real.deriveBits({ name: "X25519", public: pub }, priv, 256)));
}

test("X25519: RFC 7748 section 5.2's vectors, once and 1000 times over", () => {
  assert.equal(
    toHex(x25519(hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))),
    "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
  );
  assert.equal(
    toHex(x25519(hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"), hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"))),
    "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
  );
  let k = le(9n);
  let u = le(9n);
  for (let i = 1; i <= 1000; i++) {
    const next = x25519(k, u);
    u = k;
    k = next;
    if (i === 1) assert.equal(toHex(k), "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
  }
  assert.equal(toHex(k), "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
});

test("X25519: RFC 7748 section 6.1's exchange, and the same as WebCrypto for random keys", async () => {
  const alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const bob = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  assert.equal(toHex(x25519PublicKey(alice)), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  assert.equal(toHex(x25519PublicKey(bob)), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  const shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
  assert.equal(toHex(x25519(alice, x25519PublicKey(bob))), await webcryptoX25519(alice, x25519PublicKey(bob)));
  assert.equal(toHex(x25519(alice, x25519PublicKey(bob))), toHex(x25519(bob, x25519PublicKey(alice))));
  assert.equal(toHex(x25519(bob, x25519PublicKey(alice))), shared);
  for (let i = 0; i < 16; i++) {
    const k = crypto.getRandomValues(new Uint8Array(32));
    const u = x25519PublicKey(crypto.getRandomValues(new Uint8Array(32)));
    assert.equal(toHex(x25519(k, u)), await webcryptoX25519(k, u));
  }
});

test("X25519: bit 255 of u is ignored, u is taken mod p, the caller's bytes are never changed, and sizes are checked", () => {
  const k = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
  const u = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
  const kBefore = toHex(k);
  const uBefore = toHex(u);
  const want = toHex(x25519(k, u));
  const high = u.slice();
  high[31] = high[31]! | 0x80;
  assert.equal(toHex(x25519(k, high)), want, "bit 255 masked");
  assert.equal(toHex(k), kBefore, "scalar not clamped in place");
  assert.equal(toHex(u), uBefore);
  // u + p (still below 2^255) is the same u.
  const n = scalarOf(u);
  if (n + P < 1n << 255n) assert.equal(toHex(x25519(k, le(n + P))), want);
  // 9 + p written long: the base point.
  assert.equal(toHex(x25519(k, le(9n + P))), toHex(x25519PublicKey(k)));
  assert.throws(() => x25519(k.subarray(1), u), RangeError);
  assert.throws(() => x25519(k, u.subarray(1)), RangeError);
  assert.throws(() => x25519PublicKey(new Uint8Array(33)), RangeError);
});

/** Edwards y to Montgomery u: (1 + y) / (1 - y). */
const toU = (y: bigint) => le((modP(1n + y) * inv(1n - y)) % P);
const Y_ORDER_8 = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n;

test("X25519: every low-order u (on the curve and its twist, canonical or not, bit 255 set or not) gives all zero", () => {
  const lowOrder = [
    le(0n), // order 2 (and the identity, as x only)
    le(1n), // order 4
    toU(Y_ORDER_8), // order 8
    toU(P - Y_ORDER_8), // order 8
    hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    le(P - 1n), // the twist's order-4 point
    le(P), // 0 written long
    le(P + 1n), // 1 written long
  ];
  const [, , u8a, u8b, lit8a, lit8b] = lowOrder;
  assert.deepEqual(new Set([u8a!, u8b!].map(toHex)), new Set([lit8a!, lit8b!].map(toHex)), "the order-8 u from Edwards' y");
  const all = [...lowOrder, ...lowOrder.map((u) => {
    const high = u.slice();
    high[31] = high[31]! | 0x80;
    return high;
  })];
  for (let i = 0; i < 4; i++) {
    const k = crypto.getRandomValues(new Uint8Array(32));
    for (const u of all) assert.ok(x25519(k, u).every((x) => x === 0), `u = ${toHex(u)}`);
  }
});

// ---------------------------------------------------------------- Ed25519, RFC 8032

const RFC8032 = [
  {
    secret: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    pub: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    msg: "",
    sig: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  },
  {
    secret: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    pub: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    msg: "72",
    sig: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
  },
  {
    secret: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    pub: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    msg: "af82",
    sig: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
  },
];

test("Ed25519: RFC 8032 section 7.1's TEST 1-3 verify, as WebCrypto signs them; any change to M, R, S or A does not", async () => {
  for (const tv of RFC8032) {
    const key = await real.importKey("pkcs8", concat(PKCS8_ED25519, hex(tv.secret)), "Ed25519", true, ["sign"]);
    assert.equal(toHex(base64urlDecode((await real.exportKey("jwk", key)).x ?? "")), tv.pub);
    assert.equal(toHex(new Uint8Array(await real.sign("Ed25519", key, hex(tv.msg)))), tv.sig);
    const pub = hex(tv.pub);
    const sig = hex(tv.sig);
    const msg = hex(tv.msg);
    assert.equal(await ed25519VerifyStrict(pub, sig, msg), true);
    assert.equal(await ed25519VerifyStrict(pub, sig, concat(msg, new Uint8Array([0]))), false, "message longer");
    if (msg.length > 0) {
      const m = msg.slice();
      m[0] = m[0]! ^ 1;
      assert.equal(await ed25519VerifyStrict(pub, sig, m), false, "message changed");
    }
    for (const at of [0, 17, 31, 32, 50, 63]) {
      const s = sig.slice();
      s[at] = s[at]! ^ 1;
      assert.equal(await ed25519VerifyStrict(pub, s, msg), false, `signature byte ${at}`);
    }
    for (const at of [0, 16, 31]) {
      const a = pub.slice();
      a[at] = a[at]! ^ 1;
      assert.equal(await ed25519VerifyStrict(a, sig, msg), false, `key byte ${at}`);
    }
    // Inputs untouched.
    assert.equal(toHex(pub), tv.pub);
    assert.equal(toHex(sig), tv.sig);
  }
});

test("Ed25519: agrees with WebCrypto for random keys and messages", async () => {
  for (let i = 0; i < 24; i++) {
    const pair = (await real.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const pub = new Uint8Array(await real.exportKey("raw", pair.publicKey));
    const msg = crypto.getRandomValues(new Uint8Array(i * 13));
    const sig = new Uint8Array(await real.sign("Ed25519", pair.privateKey, msg));
    assert.equal(await ed25519VerifyStrict(pub, sig, msg), true);
    const other = crypto.getRandomValues(new Uint8Array(i * 13 + 1));
    assert.equal(await ed25519VerifyStrict(pub, sig, other), await real.verify("Ed25519", pair.publicKey, sig, other));
  }
});

/** As test/ed25519.test.ts: the eight small-order encodings, then two with the sign bit set (negative zero). */
const SMALL_ORDER = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
].map(hex);
const NON_CANONICAL = [le(P), le(P + 1n), le((1n << 255n) - 1n), le(P + 9n)];

function offCurve(): Uint8Array {
  for (let y = 2; y < 64; y++) {
    const candidate = le(BigInt(y));
    if (edDecode(candidate) === null) return candidate;
  }
  throw new Error("no off-curve y below 64");
}

const TV1 = RFC8032[0]!;

test("Ed25519 strict: a small-order, non-canonical or off-curve A or R, and an S at or above L, are refused", async () => {
  const pub = hex(TV1.pub);
  const sig = hex(TV1.sig);
  const msg = hex(TV1.msg);
  for (const [i, point] of SMALL_ORDER.entries()) {
    // Each of the eight decodes (but the two negative zeros): the refusal is its small order.
    if (i < 8) assert.ok(edDecode(point) !== null, `small-order #${i} decodes`);
    else assert.equal(edDecode(point), null, `negative zero #${i}`);
    assert.equal(await ed25519VerifyStrict(point, sig, msg), false, `small-order A #${i}`);
    assert.equal(await ed25519VerifyStrict(pub, concat(point, sig.subarray(32)), msg), false, `small-order R #${i}`);
  }
  for (const [i, point] of NON_CANONICAL.entries()) {
    assert.equal(edDecode(point), null, `y >= p #${i}`);
    assert.equal(await ed25519VerifyStrict(point, sig, msg), false);
    assert.equal(await ed25519VerifyStrict(pub, concat(point, sig.subarray(32)), msg), false);
  }
  const off = offCurve();
  assert.equal(await ed25519VerifyStrict(off, sig, msg), false, "off-curve A");
  assert.equal(await ed25519VerifyStrict(pub, concat(off, sig.subarray(32)), msg), false, "off-curve R");
  // S + L is the same scalar, so the equation would hold: refused for not being canonical.
  const s = scalarOf(sig.subarray(32));
  assert.ok(s + L < 1n << 256n);
  for (const big of [le(s + L), le(L), le((1n << 256n) - 1n)]) {
    assert.equal(await ed25519VerifyStrict(pub, concat(sig.subarray(0, 32), big), msg), false);
  }
  // Wrong sizes, and never a throw.
  assert.equal(await ed25519VerifyStrict(pub.subarray(1), sig, msg), false);
  assert.equal(await ed25519VerifyStrict(pub, sig.subarray(1), msg), false);
  assert.equal(await ed25519VerifyStrict(pub, concat(sig, new Uint8Array(1)), msg), false);
});

test("Ed25519 strict: the identity as A and R with S = 0 satisfies the equation, and is refused all the same", async () => {
  const identity = SMALL_ORDER[0]!;
  const a = edDecode(identity)!;
  // [0]B = R + [h]A holds for any h when A and R are the identity: what a lax verifier accepts under any key.
  assert.ok(edEquals(edMul(0n, ED_BASE), edAdd(a, edMul(12345n, a))));
  assert.equal(await ed25519VerifyStrict(identity, concat(identity, new Uint8Array(32)), text.encode("anything")), false);
});

test("Ed25519 negative zero: x = 0 with the sign bit set never decodes; with it clear, it does", () => {
  // x = 0 only for y = 1 (the identity) and y = -1 (order 2).
  for (const y of [1n, P - 1n]) {
    const plain = le(y);
    assert.ok(edDecode(plain) !== null);
    const negative = plain.slice();
    negative[31] = negative[31]! | 0x80;
    assert.equal(edDecode(negative), null);
  }
  // Every other point decodes either way, its encoding kept.
  for (let i = 0; i < 8; i++) {
    const point = edMul(randomScalar(), ED_BASE);
    const bytes = edEncode(point);
    assert.ok(edEquals(edDecode(bytes)!, point));
    assert.equal(toHex(edEncode(edDecode(bytes)!)), toHex(bytes));
  }
});

/** h = SHA-512(R || A || M) mod L. */
async function challenge(r: Uint8Array, a: Uint8Array, m: Uint8Array): Promise<bigint> {
  return scalarOf(new Uint8Array(await crypto.subtle.digest("SHA-512", concat(r, a, m)))) % L;
}

/** Signs `m` by hand: key aB + `aTorsion`, nonce rB + `rTorsion`, S = r + h a. */
async function handSigned(aTorsion: EdPoint, rTorsion: EdPoint, m: Uint8Array) {
  const a = randomScalar();
  const r = randomScalar();
  const A = edAdd(edMul(a, ED_BASE), aTorsion);
  const R = edAdd(edMul(r, ED_BASE), rTorsion);
  const aBytes = edEncode(A);
  const rBytes = edEncode(R);
  const h = await challenge(rBytes, aBytes, m);
  const s = (r + h * a) % L;
  return { A, R, aBytes, sig: concat(rBytes, le(s)), h, s };
}

test("Ed25519 strict is cofactorless: a torsion component in A or R that only [8S]B = [8]R + [8h]A forgives is refused", async () => {
  const identity = edDecode(SMALL_ORDER[0]!)!;
  const t8 = edDecode(SMALL_ORDER[4]!)!;
  assert.ok(!edEquals(edMul(4n, t8), identity) && edEquals(edMul(8n, t8), identity), "an order-8 point");
  // Control: signed by hand with no torsion, it verifies.
  const m = text.encode("pill-link cofactor");
  const plain = await handSigned(identity, identity, m);
  assert.equal(await ed25519VerifyStrict(plain.aBytes, plain.sig, m), true);

  // R = rB + T8: [S]B = R - T8 + [h]A, so only the cofactored equation holds.
  const withR = await handSigned(identity, t8, m);
  const cofactored = (x: { A: EdPoint; R: EdPoint; h: bigint; s: bigint }) =>
    edEquals(edMul(8n * x.s, ED_BASE), edAdd(edMul(8n, x.R), edMul(8n * x.h, x.A)));
  const cofactorless = (x: { A: EdPoint; R: EdPoint; h: bigint; s: bigint }) => edEquals(edMul(x.s, ED_BASE), edAdd(x.R, edMul(x.h, x.A)));
  assert.ok(cofactored(withR) && !cofactorless(withR));
  assert.equal(await ed25519VerifyStrict(withR.aBytes, withR.sig, m), false, "torsion in R");

  // A = aB + T8 (of mixed order, so not small-order itself): [S]B = R + [h]A - [h]T8, which holds only when 8 | h.
  for (let tries = 0; ; tries++) {
    assert.ok(tries < 64, "a message whose h is not a multiple of 8");
    const mm = text.encode(`pill-link cofactor ${tries}`);
    const withA = await handSigned(t8, identity, mm);
    if (withA.h % 8n === 0n) continue;
    assert.ok(cofactored(withA) && !cofactorless(withA));
    assert.equal(await ed25519VerifyStrict(withA.aBytes, withA.sig, mm), false, "torsion in A");
    break;
  }
  // And WebCrypto (Node's) agrees: neither verifies there either.
  const key = await real.importKey("raw", withR.aBytes, { name: "Ed25519" }, false, ["verify"]);
  assert.equal(await real.verify("Ed25519", key, withR.sig, m), false);
});

// ---------------------------------------------------------------- the handshake, WebCrypto missing algorithms

interface Frame {
  kind: number;
  data: string;
  sealed: string;
}
const v = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8")) as {
  hub_key: string;
  hub_secret: string;
  hub_ephemeral_secret: string;
  client_ephemeral_secret: string;
  hello: string;
  reply: string;
  session_id: string;
  client_to_hub: Frame[];
  hub_to_client: Frame[];
};

/** The private ephemeral secret an Initiator holds as bytes (where WebCrypto lacks X25519); null once finished. */
const heldSecret = (init: Initiator) => (init as unknown as { secret: Uint8Array | null }).secret;

async function v1Handshake(algorithms: string[]) {
  return olderEngine(algorithms, async () => {
    const ephemeral = b(v.client_ephemeral_secret);
    const init = await Initiator.create(v.hub_key, ephemeral);
    assert.equal(base64urlEncode(init.hello()), v.hello, "the same hello");
    const held = heldSecret(init);
    if (algorithms.includes("X25519")) assert.ok(held !== null && toHex(held) === toHex(ephemeral), "a copy of the secret is held");
    else assert.equal(held, null, "WebCrypto holds the secret");
    const session = await init.finish(b(v.reply));
    assert.equal(base64urlEncode(session.sessionId), v.session_id);
    for (const frame of v.client_to_hub) assert.equal(base64urlEncode(session.sealer.seal(frame.kind, b(frame.data))), frame.sealed);
    for (const frame of v.hub_to_client) {
      const opened = session.opener.open(b(frame.sealed));
      assert.equal(opened.kind, frame.kind);
      assert.deepEqual(opened.data, b(frame.data));
    }
    if (held) assert.ok(held.every((x) => x === 0), "the held secret is wiped once finished");
    assert.equal(heldSecret(init), null);
    assert.equal(toHex(ephemeral), toHex(b(v.client_ephemeral_secret)), "the caller's secret is untouched");
    await assert.rejects(init.finish(b(v.reply)), (e: unknown) => e instanceof TunnelError && /already finished/.test(e.message), "a second finish");
    return new Map(refused);
  });
}

test("handshake v1, Android WebView 133 (X25519, no Ed25519): matches the Rust side's vectors byte for byte", async () => {
  const counts = await v1Handshake(CHROMIUM_133);
  assert.ok((counts.get("Ed25519") ?? 0) >= 1, "WebCrypto's Ed25519 was asked and refused");
  assert.equal(counts.get("X25519"), undefined);
});

test("handshake v1, no X25519 and no Ed25519 (older WebViews, Safari, Firefox): matches the vectors byte for byte", async () => {
  const counts = await v1Handshake(OLDER);
  assert.ok((counts.get("Ed25519") ?? 0) >= 1 && (counts.get("X25519") ?? 0) >= 1);
});

const mismatch = (e: unknown) => {
  assert.ok(e instanceof TunnelError, String(e));
  assert.match(e.message, /does not match its key/);
  return true;
};

test("without WebCrypto's Ed25519 a changed or forged reply is still a key mismatch, and the secret is wiped", async () => {
  for (const algorithms of [CHROMIUM_133, OLDER]) {
    await olderEngine(algorithms, async () => {
      const reply = b(v.reply);
      const cases: [string, Uint8Array][] = [];
      for (const at of [5, 36, 37, 60, 69, 100]) {
        const t = reply.slice();
        t[at] = t[at]! ^ 1;
        cases.push([`byte ${at}`, t]);
      }
      // Signed by another key.
      const otherSig = hex(TV1.sig);
      cases.push(["another key's signature", concat(reply.subarray(0, 37), otherSig)]);
      // A small-order R, refused before any verification.
      cases.push(["small-order R", concat(reply.subarray(0, 37), SMALL_ORDER[0]!, new Uint8Array(32))]);
      for (const [name, bad] of cases) {
        const init = await Initiator.create(v.hub_key, b(v.client_ephemeral_secret));
        const held = heldSecret(init);
        // A changed hub ephemeral key (bytes 5..36) fails the signature too: the transcript covers it.
        await assert.rejects(init.finish(bad), mismatch, `${algorithms.join("+")}: ${name}`);
        if (held) assert.ok(held.every((x) => x === 0), "wiped after a failed finish too");
        await assert.rejects(init.finish(b(v.reply)), /already finished/);
      }
    });
  }
});

test("only NotSupportedError falls back: WebCrypto's other errors and a false verify still fail as before", async () => {
  assert.equal(isAlgorithmUnsupported(new DOMException("x", "NotSupportedError")), true);
  assert.equal(isAlgorithmUnsupported({ name: "NotSupportedError" }), true);
  for (const other of [new DOMException("x", "DataError"), new DOMException("x", "OperationError"), new TypeError("x"), new Error("NotSupportedError"), null, undefined, "NotSupportedError"]) {
    assert.equal(isAlgorithmUnsupported(other), false, String(other));
  }
  const stub = (method: "importKey" | "verify" | "generateKey", value: (...args: unknown[]) => Promise<unknown>) =>
    Object.defineProperty(crypto.subtle, method, { configurable: true, writable: true, value });
  try {
    // A DataError importing the hub's key is not masked by the fallback.
    stub("importKey", (...args) => (nameOf(args[2]) === "Ed25519" ? Promise.reject(new DOMException("bad key", "DataError")) : (real.importKey as unknown as (...a: unknown[]) => Promise<unknown>)(...args)));
    await assert.rejects((await Initiator.create(v.hub_key, b(v.client_ephemeral_secret))).finish(b(v.reply)), (e: unknown) => e instanceof DOMException && e.name === "DataError");
    delete subtle.importKey;
    // WebCrypto's false is final: the fallback (which would say true) is never asked.
    stub("verify", async () => false);
    await assert.rejects((await Initiator.create(v.hub_key, b(v.client_ephemeral_secret))).finish(b(v.reply)), mismatch);
    delete subtle.verify;
    // An X25519 key WebCrypto fails to make for another reason fails the handshake.
    stub("generateKey", () => Promise.reject(new DOMException("no", "OperationError")));
    await assert.rejects(Initiator.create(v.hub_key), (e: unknown) => e instanceof DOMException && e.name === "OperationError");
  } finally {
    for (const method of ["importKey", "verify", "generateKey"]) delete subtle[method];
  }
  await (await Initiator.create(v.hub_key, b(v.client_ephemeral_secret))).finish(b(v.reply));
});


/** The vectors' hub answering a hello as docs/protocol.md says, with its own WebCrypto whole: its reply. */
async function vectorHub(hello: Uint8Array): Promise<Uint8Array> {
  return asHub(async () => {
    const hubKey = b(v.hub_key);
    const signing = await real.importKey("pkcs8", concat(PKCS8_ED25519, b(v.hub_secret)), "Ed25519", true, ["sign"]);
    assert.equal((await real.exportKey("jwk", signing)).x, v.hub_key, "the vectors' hub secret is its key's");
    const eph = (await real.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
    const ephPub = new Uint8Array(await real.exportKey("raw", eph.publicKey));
    const th = new Uint8Array(
      await crypto.subtle.digest("SHA-256", concat(text.encode("pill-link/v1/e2e-transcript"), hubKey, hello.subarray(5, 37), ephPub)),
    );
    const sig = new Uint8Array(await real.sign("Ed25519", signing, concat(text.encode("pill-link/v1/e2e-signature"), th)));
    return concat(hello.subarray(0, 4), new Uint8Array([2]), ephPub, sig);
  });
}

test("a random ephemeral key (no vectors) under both older engines: drawn from getRandomValues, used once, wiped", async () => {
  for (const algorithms of [CHROMIUM_133, OLDER]) {
    await olderEngine(algorithms, async () => {
      const init = await Initiator.create(v.hub_key);
      const held = heldSecret(init);
      if (algorithms.includes("X25519")) {
        assert.ok(held !== null && held.some((x) => x !== 0));
        assert.equal(toHex(x25519PublicKey(held)), toHex(init.hello().subarray(5, 37)));
      }
      const reply = await vectorHub(init.hello());
      const session = await init.finish(reply);
      assert.equal(session.sessionId.length, 16);
      if (held) assert.ok(held.every((x) => x === 0));
      await assert.rejects(init.finish(reply), /already finished/);
    });
  }
});

// ---------------------------------------------------------------- dispose, and a tunnel attempt that never finishes

test("Initiator.dispose wipes the ephemeral secret, refuses a later finish, and may be called again", async () => {
  await olderEngine(OLDER, async () => {
    const init = await Initiator.create(v.hub_key, b(v.client_ephemeral_secret));
    const held = heldSecret(init);
    assert.ok(held !== null && held.some((x) => x !== 0));
    init.dispose();
    assert.ok(held.every((x) => x === 0), "wiped");
    assert.equal(heldSecret(init), null);
    await assert.rejects(init.finish(b(v.reply)), (e: unknown) => e instanceof TunnelError && /already finished/.test(e.message));
    init.dispose();
  });
  // After a finish, and where WebCrypto holds the key: nothing to wipe, still safe.
  const whole = await Initiator.create(v.hub_key, b(v.client_ephemeral_secret));
  await whole.finish(b(v.reply));
  whole.dispose();
  const unused = await Initiator.create(v.hub_key, b(v.client_ephemeral_secret));
  unused.dispose();
  await assert.rejects(unused.finish(b(v.reply)), /already finished/);
});


/** A WebSocket that never opens: the tunnel attempt times out before the hub answers. */
class SilentSocket {
  binaryType = "blob";
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  readonly url: string;
  constructor(url: string) {
    this.url = url;
  }
  send(): void {}
  close(): void {
    this.readyState = 3;
  }
}

test("a tunnel attempt that ends before the hub answers wipes the ephemeral secret it drew", async () => {
  const drawn: Uint8Array[] = [];
  const realRandom = crypto.getRandomValues.bind(crypto);
  Object.defineProperty(crypto, "getRandomValues", {
    configurable: true,
    writable: true,
    value: <T extends ArrayBufferView | null>(array: T): T => {
      const out = realRandom(array as never) as T;
      if (out instanceof Uint8Array && out.length === 32) drawn.push(out);
      return out;
    },
  });
  try {
    await olderEngine(OLDER, async () => {
      await assert.rejects(
        PillLinkTunnel.connectUrl("wss://relay.test/v1/tunnel/x", v.hub_key, {
          WebSocket: SilentSocket as unknown as typeof WebSocket,
          handshakeTimeoutMs: 30,
        }),
        /timed out connecting/,
      );
    });
  } finally {
    delete (crypto as unknown as Record<string, unknown>).getRandomValues;
  }
  assert.ok(drawn.length >= 1, "the fallback drew its secret from getRandomValues");
  for (const secret of drawn) assert.ok(secret.every((x) => x === 0), "wiped once the attempt ended");
});
