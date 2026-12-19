// X25519 (RFC 7748) and strict Ed25519 verification (RFC 8032, as ed25519-dalek's `verify_strict`) in plain
// TypeScript, for WebViews and browsers whose WebCrypto lacks them: Chromium before 133 (X25519) or 137 (Ed25519),
// as Android System WebView on many phones, Safari before 17 and Firefox before 130. `tunnel.ts` asks WebCrypto
// first and comes here only when WebCrypto says it does not know the algorithm (`NotSupportedError`).
//
// No dependencies: field and group arithmetic on BigInt, SHA-512 from WebCrypto (which every one of those has).
// BigInt arithmetic is not constant-time. X25519 keeps to a fixed 255-step ladder with a branch-free swap, so its
// steps do not follow the secret scalar's bits; that is as far as JavaScript goes. Ed25519 here only verifies, on
// public data.

/** Bytes backed by a plain ArrayBuffer, as WebCrypto takes them. */
type Bytes = Uint8Array<ArrayBuffer>;

/** The field prime, 2^255 - 19. */
const P = (1n << 255n) - 19n;
/** The order of Ed25519's base point. */
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
/** Edwards d: -121665 / 121666 mod p. */
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const D2 = (2n * D) % P;
/** A square root of -1 mod p: 2^((p - 1) / 4). */
const SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752n;
/** (A - 2) / 4 for Curve25519's A = 486662. */
const A24 = 121665n;

function mod(a: bigint): bigint {
  const r = a % P;
  return r < 0n ? r + P : r;
}

function pow(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

function invert(a: bigint): bigint {
  return pow(a, P - 2n);
}

/** Little-endian bytes as a number; `maskTop` drops bit 255. */
function decodeLE(bytes: Uint8Array, maskTop = false): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    const b = i === bytes.length - 1 && maskTop ? bytes[i]! & 0x7f : bytes[i]!;
    n = (n << 8n) | BigInt(b);
  }
  return n;
}

function encodeLE(n: bigint): Bytes {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 0; i < 32; i++, v >>= 8n) out[i] = Number(v & 0xffn);
  return out;
}

// ---------------------------------------------------------------- X25519

/** Swaps `a` and `b` when `swap` is 1n, without branching on it. */
function cswap(swap: bigint, a: bigint, b: bigint): [bigint, bigint] {
  const mask = -swap; // 0n or -1n (every bit set)
  const t = mask & (a ^ b);
  return [a ^ t, b ^ t];
}

/**
 * X25519(scalar, u), RFC 7748 section 5: the scalar clamped (on a copy: the caller's bytes are never changed), bit
 * 255 of `u` ignored and `u` taken mod p. The answer is 32 bytes, little-endian; all zero for a low-order `u`, which
 * the caller refuses (as a non-contributory exchange).
 */
export function x25519(scalar: Uint8Array, u: Uint8Array): Bytes {
  if (scalar.length !== 32) throw new RangeError("an X25519 scalar is 32 bytes");
  if (u.length !== 32) throw new RangeError("an X25519 u-coordinate is 32 bytes");
  const k = new Uint8Array(scalar);
  k[0] = k[0]! & 248;
  k[31] = (k[31]! & 127) | 64;
  const n = decodeLE(k);
  k.fill(0);
  const x1 = decodeLE(u, true) % P;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;
  for (let t = 254n; t >= 0n; t--) {
    const bit = (n >> t) & 1n;
    swap ^= bit;
    [x2, x3] = cswap(swap, x2, x3);
    [z2, z3] = cswap(swap, z2, z3);
    swap = bit;
    const a = (x2 + z2) % P;
    const aa = (a * a) % P;
    const b = mod(x2 - z2);
    const bb = (b * b) % P;
    const e = mod(aa - bb);
    const c = (x3 + z3) % P;
    const d = mod(x3 - z3);
    const da = (d * a) % P;
    const cb = (c * b) % P;
    const sum = (da + cb) % P;
    const diff = mod(da - cb);
    x3 = (sum * sum) % P;
    z3 = (x1 * ((diff * diff) % P)) % P;
    x2 = (aa * bb) % P;
    z2 = (e * ((aa + A24 * e) % P)) % P;
  }
  [x2, x3] = cswap(swap, x2, x3);
  [z2, z3] = cswap(swap, z2, z3);
  return encodeLE((x2 * invert(z2)) % P);
}

const BASE_U = encodeLE(9n);

/** The X25519 public key of a 32-byte secret: X25519(scalar, 9). */
export function x25519PublicKey(scalar: Uint8Array): Bytes {
  return x25519(scalar, BASE_U);
}

// ---------------------------------------------------------------- Ed25519

/** A point on edwards25519 in extended coordinates: x = X/Z, y = Y/Z, xy = T/Z. */
export interface EdPoint {
  readonly X: bigint;
  readonly Y: bigint;
  readonly Z: bigint;
  readonly T: bigint;
}

const IDENTITY: EdPoint = { X: 0n, Y: 1n, Z: 1n, T: 0n };

/** RFC 8032 section 5.1.4, a = -1. */
export function edAdd(p: EdPoint, q: EdPoint): EdPoint {
  const a = (mod(p.Y - p.X) * mod(q.Y - q.X)) % P;
  const b = ((p.Y + p.X) * (q.Y + q.X)) % P;
  const c = (((p.T * D2) % P) * q.T) % P;
  const d = (2n * p.Z * q.Z) % P;
  const e = mod(b - a);
  const f = mod(d - c);
  const g = (d + c) % P;
  const h = (b + a) % P;
  return { X: (e * f) % P, Y: (g * h) % P, T: (e * h) % P, Z: (f * g) % P };
}

function edDouble(p: EdPoint): EdPoint {
  const a = (p.X * p.X) % P;
  const b = (p.Y * p.Y) % P;
  const c = (2n * p.Z * p.Z) % P;
  const h = (a + b) % P;
  const xy = (p.X + p.Y) % P;
  const e = mod(h - xy * xy);
  const g = mod(a - b);
  const f = (c + g) % P;
  return { X: (e * f) % P, Y: (g * h) % P, T: (e * h) % P, Z: (f * g) % P };
}

/** [n]p, for n >= 0. Variable-time: for public scalars only (verification). */
export function edMul(n: bigint, p: EdPoint): EdPoint {
  let result = IDENTITY;
  let addend = p;
  let k = n;
  while (k > 0n) {
    if (k & 1n) result = edAdd(result, addend);
    addend = edDouble(addend);
    k >>= 1n;
  }
  return result;
}

/** Whether two points are the same: X1 Z2 = X2 Z1 and Y1 Z2 = Y2 Z1 (mod p). */
export function edEquals(p: EdPoint, q: EdPoint): boolean {
  return (p.X * q.Z) % P === (q.X * p.Z) % P && (p.Y * q.Z) % P === (q.Y * p.Z) % P;
}

function isIdentity(p: EdPoint): boolean {
  return edEquals(p, IDENTITY);
}

/** The canonical 32-byte encoding: y, with x's low bit in bit 255. */
export function edEncode(p: EdPoint): Bytes {
  const zInv = invert(p.Z);
  const x = (p.X * zInv) % P;
  const y = (p.Y * zInv) % P;
  const out = encodeLE(y);
  out[31] = out[31]! | (Number(x & 1n) << 7);
  return out;
}

/**
 * Decodes a point as RFC 8032 section 5.1.3, strictly: null for a length other than 32, y >= p, a y with no x on the
 * curve, or x = 0 with the sign bit set (a "negative zero"). Small-order points decode: `ed25519VerifyStrict` refuses
 * them itself.
 */
export function edDecode(bytes: Uint8Array): EdPoint | null {
  if (bytes.length !== 32) return null;
  const sign = BigInt(bytes[31]! >> 7);
  const y = decodeLE(bytes, true);
  if (y >= P) return null;
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = (D * y2 + 1n) % P;
  // x = (u / v)^((p + 3) / 8), as u v^3 (u v^7)^((p - 5) / 8).
  const v3 = (((v * v) % P) * v) % P;
  const v7 = (((v3 * v3) % P) * v) % P;
  let x = (((u * v3) % P) * pow((u * v7) % P, (P - 5n) / 8n)) % P;
  const vx2 = (v * ((x * x) % P)) % P;
  if (vx2 === u) {
    // x is a root.
  } else if (vx2 === mod(-u)) {
    x = (x * SQRT_M1) % P;
  } else {
    return null;
  }
  if (x === 0n && sign === 1n) return null;
  if ((x & 1n) !== sign) x = P - x;
  return { X: x, Y: y, Z: 1n, T: (x * y) % P };
}

/** The base point B: y = 4/5, x even. */
export const ED_BASE: EdPoint = edDecode(
  Uint8Array.from([
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
  ]),
)!;

/** Whether [8]p is the identity: p is one of the eight small-order points. */
function isSmallOrder(p: EdPoint): boolean {
  return isIdentity(edDouble(edDouble(edDouble(p))));
}

/** `bytes` decoded strictly (`edDecode`) and not of small order; null otherwise. */
function strictPoint(bytes: Uint8Array): EdPoint | null {
  const point = edDecode(bytes);
  return point === null || isSmallOrder(point) ? null : point;
}

/**
 * Verifies an Ed25519 signature as ed25519-dalek's `verify_strict`: the key A and the signature's R must each be
 * canonical (y < p), on the curve (no negative zero) and not of small order, S must be below L, and the cofactorless
 * equation [S]B = R + [h]A must hold, h = SHA-512(R || A || M) mod L. Never throws on bad input: false.
 */
export async function ed25519VerifyStrict(publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array): Promise<boolean> {
  try {
    if (publicKey.length !== 32 || signature.length !== 64) return false;
    const rBytes = signature.subarray(0, 32);
    const s = decodeLE(signature.subarray(32));
    if (s >= L) return false;
    const a = strictPoint(publicKey);
    const r = strictPoint(rBytes);
    if (a === null || r === null) return false;
    const input = new Uint8Array(64 + message.length);
    input.set(rBytes, 0);
    input.set(publicKey, 32);
    input.set(message, 64);
    const h = decodeLE(new Uint8Array(await crypto.subtle.digest("SHA-512", input))) % L;
    return edEquals(edMul(s, ED_BASE), edAdd(r, edMul(h, a)));
  } catch {
    return false;
  }
}
