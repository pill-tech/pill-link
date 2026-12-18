// ChaCha20-Poly1305 for pill.link tunnels, rewritten for speed: same API, same bytes.
// ChaCha20-Poly1305 AEAD (RFC 8439), for browsers: WebCrypto has no ChaCha20. Dependency-free.
//
// ChaCha20 runs its 20 rounds on 16 local 32-bit words (no array, no closure, nothing allocated per 64-byte block) and
// XORs the keystream in a word at a time. Poly1305 is poly1305-donna-16's construction (as TweetNaCl's nacl-fast): ten
// 13-bit limbs, the multiply unrolled. Not 26-bit limbs: a 26 x 29-bit product needs 55 bits, past what a JS number
// holds exactly (53); 13-bit limbs keep every sum under 2^32. Constant-time as before: no branch or index on secrets.

const SIGMA0 = 0x61707865;
const SIGMA1 = 0x3320646e;
const SIGMA2 = 0x79622d32;
const SIGMA3 = 0x6b206574;

function readU32(bytes: Uint8Array, at: number): number {
  return (bytes[at]! | (bytes[at + 1]! << 8) | (bytes[at + 2]! << 16) | (bytes[at + 3]! << 24)) >>> 0;
}

/** The 16 input words of a block (key, counter, nonce), filled once per call. */
const STATE = new Int32Array(16);
/** One block of keystream, for a block that is not whole. */
const BLOCK = new Int32Array(16);
const BLOCK_BYTES = new Uint8Array(BLOCK.buffer);
const LITTLE_ENDIAN = new Uint8Array(new Uint32Array([1]).buffer)[0] === 1;

function setState(key: Uint8Array, counter: number, nonce: Uint8Array): void {
  STATE[0] = SIGMA0;
  STATE[1] = SIGMA1;
  STATE[2] = SIGMA2;
  STATE[3] = SIGMA3;
  for (let i = 0; i < 8; i++) STATE[4 + i] = readU32(key, i * 4);
  STATE[12] = counter;
  STATE[13] = readU32(nonce, 0);
  STATE[14] = readU32(nonce, 4);
  STATE[15] = readU32(nonce, 8);
}

/**
 * XORs `data` with the keystream of STATE (its counter advanced per block) into `out` at `outAt`. `out` may be
 * `data` itself.
 */
function xorStream(data: Uint8Array, out: Uint8Array, outAt: number): void {
  const j0 = STATE[0]!, j1 = STATE[1]!, j2 = STATE[2]!, j3 = STATE[3]!;
  const j4 = STATE[4]!, j5 = STATE[5]!, j6 = STATE[6]!, j7 = STATE[7]!;
  const j8 = STATE[8]!, j9 = STATE[9]!, j10 = STATE[10]!, j11 = STATE[11]!;
  let j12 = STATE[12]!;
  const j13 = STATE[13]!, j14 = STATE[14]!, j15 = STATE[15]!;
  const n = data.length;
  for (let at = 0; at < n; at += 64) {
    let x0 = j0, x1 = j1, x2 = j2, x3 = j3, x4 = j4, x5 = j5, x6 = j6, x7 = j7;
    let x8 = j8, x9 = j9, x10 = j10, x11 = j11, x12 = j12, x13 = j13, x14 = j14, x15 = j15;
    let t: number;
    for (let round = 0; round < 10; round++) {
    x0 = (x0 + x4) | 0; t = x12 ^ x0; x12 = (t << 16) | (t >>> 16);
    x8 = (x8 + x12) | 0; t = x4 ^ x8; x4 = (t << 12) | (t >>> 20);
    x0 = (x0 + x4) | 0; t = x12 ^ x0; x12 = (t << 8) | (t >>> 24);
    x8 = (x8 + x12) | 0; t = x4 ^ x8; x4 = (t << 7) | (t >>> 25);
    x1 = (x1 + x5) | 0; t = x13 ^ x1; x13 = (t << 16) | (t >>> 16);
    x9 = (x9 + x13) | 0; t = x5 ^ x9; x5 = (t << 12) | (t >>> 20);
    x1 = (x1 + x5) | 0; t = x13 ^ x1; x13 = (t << 8) | (t >>> 24);
    x9 = (x9 + x13) | 0; t = x5 ^ x9; x5 = (t << 7) | (t >>> 25);
    x2 = (x2 + x6) | 0; t = x14 ^ x2; x14 = (t << 16) | (t >>> 16);
    x10 = (x10 + x14) | 0; t = x6 ^ x10; x6 = (t << 12) | (t >>> 20);
    x2 = (x2 + x6) | 0; t = x14 ^ x2; x14 = (t << 8) | (t >>> 24);
    x10 = (x10 + x14) | 0; t = x6 ^ x10; x6 = (t << 7) | (t >>> 25);
    x3 = (x3 + x7) | 0; t = x15 ^ x3; x15 = (t << 16) | (t >>> 16);
    x11 = (x11 + x15) | 0; t = x7 ^ x11; x7 = (t << 12) | (t >>> 20);
    x3 = (x3 + x7) | 0; t = x15 ^ x3; x15 = (t << 8) | (t >>> 24);
    x11 = (x11 + x15) | 0; t = x7 ^ x11; x7 = (t << 7) | (t >>> 25);
    x0 = (x0 + x5) | 0; t = x15 ^ x0; x15 = (t << 16) | (t >>> 16);
    x10 = (x10 + x15) | 0; t = x5 ^ x10; x5 = (t << 12) | (t >>> 20);
    x0 = (x0 + x5) | 0; t = x15 ^ x0; x15 = (t << 8) | (t >>> 24);
    x10 = (x10 + x15) | 0; t = x5 ^ x10; x5 = (t << 7) | (t >>> 25);
    x1 = (x1 + x6) | 0; t = x12 ^ x1; x12 = (t << 16) | (t >>> 16);
    x11 = (x11 + x12) | 0; t = x6 ^ x11; x6 = (t << 12) | (t >>> 20);
    x1 = (x1 + x6) | 0; t = x12 ^ x1; x12 = (t << 8) | (t >>> 24);
    x11 = (x11 + x12) | 0; t = x6 ^ x11; x6 = (t << 7) | (t >>> 25);
    x2 = (x2 + x7) | 0; t = x13 ^ x2; x13 = (t << 16) | (t >>> 16);
    x8 = (x8 + x13) | 0; t = x7 ^ x8; x7 = (t << 12) | (t >>> 20);
    x2 = (x2 + x7) | 0; t = x13 ^ x2; x13 = (t << 8) | (t >>> 24);
    x8 = (x8 + x13) | 0; t = x7 ^ x8; x7 = (t << 7) | (t >>> 25);
    x3 = (x3 + x4) | 0; t = x14 ^ x3; x14 = (t << 16) | (t >>> 16);
    x9 = (x9 + x14) | 0; t = x4 ^ x9; x4 = (t << 12) | (t >>> 20);
    x3 = (x3 + x4) | 0; t = x14 ^ x3; x14 = (t << 8) | (t >>> 24);
    x9 = (x9 + x14) | 0; t = x4 ^ x9; x4 = (t << 7) | (t >>> 25);
    }
    x0 = (x0 + j0) | 0;
    x1 = (x1 + j1) | 0;
    x2 = (x2 + j2) | 0;
    x3 = (x3 + j3) | 0;
    x4 = (x4 + j4) | 0;
    x5 = (x5 + j5) | 0;
    x6 = (x6 + j6) | 0;
    x7 = (x7 + j7) | 0;
    x8 = (x8 + j8) | 0;
    x9 = (x9 + j9) | 0;
    x10 = (x10 + j10) | 0;
    x11 = (x11 + j11) | 0;
    x12 = (x12 + j12) | 0;
    x13 = (x13 + j13) | 0;
    x14 = (x14 + j14) | 0;
    x15 = (x15 + j15) | 0;
    j12 = (j12 + 1) | 0;
    if (n - at >= 64) {
      const o = outAt + at;
      xorWord(data, at, out, o, x0);
      xorWord(data, at + 4, out, o + 4, x1);
      xorWord(data, at + 8, out, o + 8, x2);
      xorWord(data, at + 12, out, o + 12, x3);
      xorWord(data, at + 16, out, o + 16, x4);
      xorWord(data, at + 20, out, o + 20, x5);
      xorWord(data, at + 24, out, o + 24, x6);
      xorWord(data, at + 28, out, o + 28, x7);
      xorWord(data, at + 32, out, o + 32, x8);
      xorWord(data, at + 36, out, o + 36, x9);
      xorWord(data, at + 40, out, o + 40, x10);
      xorWord(data, at + 44, out, o + 44, x11);
      xorWord(data, at + 48, out, o + 48, x12);
      xorWord(data, at + 52, out, o + 52, x13);
      xorWord(data, at + 56, out, o + 56, x14);
      xorWord(data, at + 60, out, o + 60, x15);
    } else {
      BLOCK[0] = x0;
      BLOCK[1] = x1;
      BLOCK[2] = x2;
      BLOCK[3] = x3;
      BLOCK[4] = x4;
      BLOCK[5] = x5;
      BLOCK[6] = x6;
      BLOCK[7] = x7;
      BLOCK[8] = x8;
      BLOCK[9] = x9;
      BLOCK[10] = x10;
      BLOCK[11] = x11;
      BLOCK[12] = x12;
      BLOCK[13] = x13;
      BLOCK[14] = x14;
      BLOCK[15] = x15;
      const left = n - at;
      for (let i = 0; i < left; i++) out[outAt + at + i] = data[at + i]! ^ keystreamByte(i);
    }
  }
  STATE[12] = j12;
}

function xorWord(data: Uint8Array, at: number, out: Uint8Array, o: number, w: number): void {
  out[o] = data[at]! ^ (w & 0xff);
  out[o + 1] = data[at + 1]! ^ ((w >>> 8) & 0xff);
  out[o + 2] = data[at + 2]! ^ ((w >>> 16) & 0xff);
  out[o + 3] = data[at + 3]! ^ (w >>> 24);
}

/** Byte `i` of BLOCK in ChaCha20's (little-endian) order, whatever this machine's. */
function keystreamByte(i: number): number {
  return LITTLE_ENDIAN ? BLOCK_BYTES[i]! : (BLOCK[i >> 2]! >>> ((i & 3) * 8)) & 0xff;
}

/** XORs `data` with the ChaCha20 keystream starting at block `counter`. */
export function chacha20(key: Uint8Array, counter: number, nonce: Uint8Array, data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (key.length !== 32 || nonce.length !== 12) throw new Error("chacha20: bad key or nonce length");
  const out = new Uint8Array(data.length);
  setState(key, counter | 0, nonce);
  xorStream(data, out, 0);
  wipe();
  return out;
}

/** Lets go of the key words, the last block of keystream and the one-time key's r and s, kept in module scratch. */
function wipe(): void {
  STATE.fill(0);
  BLOCK.fill(0);
  R.fill(0);
  PAD.fill(0);
}

// ---------------------------------------------------------------- Poly1305

/** The accumulator h, the clamped r, and the final pad s, as 13-bit limbs (h, r) and 16-bit words (pad). */
const H = new Uint32Array(10);
const R = new Uint32Array(10);
const PAD = new Uint32Array(8);
/** A last block that is not whole, padded. */
const TAIL = new Uint8Array(16);
const G = new Uint16Array(10);

function polyInit(key: Uint8Array, at: number): void {
  const k = (i: number) => key[at + i]! | (key[at + i + 1]! << 8);
  const t0 = k(0), t1 = k(2), t2 = k(4), t3 = k(6), t4 = k(8), t5 = k(10), t6 = k(12), t7 = k(14);
  R[0] = t0 & 0x1fff;
  R[1] = ((t0 >>> 13) | (t1 << 3)) & 0x1fff;
  R[2] = ((t1 >>> 10) | (t2 << 6)) & 0x1f03;
  R[3] = ((t2 >>> 7) | (t3 << 9)) & 0x1fff;
  R[4] = ((t3 >>> 4) | (t4 << 12)) & 0x00ff;
  R[5] = (t4 >>> 1) & 0x1ffe;
  R[6] = ((t4 >>> 14) | (t5 << 2)) & 0x1fff;
  R[7] = ((t5 >>> 11) | (t6 << 5)) & 0x1f81;
  R[8] = ((t6 >>> 8) | (t7 << 8)) & 0x1fff;
  R[9] = (t7 >>> 5) & 0x007f;
  for (let i = 0; i < 8; i++) PAD[i] = k(16 + 2 * i);
  H.fill(0);
}

/**
 * Absorbs the whole 16-byte blocks of `m` from `pos` (`bytes` of them, a multiple of 16). `hibit`: 1 << 11 for a
 * block of 16 message bytes, 0 for a last block already padded with its 0x01.
 */
function polyBlocks(m: Uint8Array, pos: number, bytes: number, hibit: number): void {
  let h0 = H[0]!, h1 = H[1]!, h2 = H[2]!, h3 = H[3]!, h4 = H[4]!, h5 = H[5]!, h6 = H[6]!, h7 = H[7]!, h8 = H[8]!, h9 = H[9]!;
  const r0 = R[0]!, r1 = R[1]!, r2 = R[2]!, r3 = R[3]!, r4 = R[4]!, r5 = R[5]!, r6 = R[6]!, r7 = R[7]!, r8 = R[8]!, r9 = R[9]!;
  const s1 = 5 * r1, s2 = 5 * r2, s3 = 5 * r3, s4 = 5 * r4, s5 = 5 * r5, s6 = 5 * r6, s7 = 5 * r7, s8 = 5 * r8, s9 = 5 * r9;
  let c: number;
  let d0: number, d1: number, d2: number, d3: number, d4: number, d5: number, d6: number, d7: number, d8: number, d9: number;
  while (bytes >= 16) {
    const t0 = m[pos]! | (m[pos + 1]! << 8);
    const t1 = m[pos + 2]! | (m[pos + 3]! << 8);
    const t2 = m[pos + 4]! | (m[pos + 5]! << 8);
    const t3 = m[pos + 6]! | (m[pos + 7]! << 8);
    const t4 = m[pos + 8]! | (m[pos + 9]! << 8);
    const t5 = m[pos + 10]! | (m[pos + 11]! << 8);
    const t6 = m[pos + 12]! | (m[pos + 13]! << 8);
    const t7 = m[pos + 14]! | (m[pos + 15]! << 8);
    h0 += t0 & 0x1fff;
    h1 += ((t0 >>> 13) | (t1 << 3)) & 0x1fff;
    h2 += ((t1 >>> 10) | (t2 << 6)) & 0x1fff;
    h3 += ((t2 >>> 7) | (t3 << 9)) & 0x1fff;
    h4 += ((t3 >>> 4) | (t4 << 12)) & 0x1fff;
    h5 += (t4 >>> 1) & 0x1fff;
    h6 += ((t4 >>> 14) | (t5 << 2)) & 0x1fff;
    h7 += ((t5 >>> 11) | (t6 << 5)) & 0x1fff;
    h8 += ((t6 >>> 8) | (t7 << 8)) & 0x1fff;
    h9 += (t7 >>> 5) | hibit;

    c = 0;
    d0 = c + h0 * r0 + h1 * s9 + h2 * s8 + h3 * s7 + h4 * s6;
    c = d0 >>> 13;
    d0 = (d0 & 0x1fff) + h5 * s5 + h6 * s4 + h7 * s3 + h8 * s2 + h9 * s1;
    c += d0 >>> 13;
    d0 &= 0x1fff;
    d1 = c + h0 * r1 + h1 * r0 + h2 * s9 + h3 * s8 + h4 * s7;
    c = d1 >>> 13;
    d1 = (d1 & 0x1fff) + h5 * s6 + h6 * s5 + h7 * s4 + h8 * s3 + h9 * s2;
    c += d1 >>> 13;
    d1 &= 0x1fff;
    d2 = c + h0 * r2 + h1 * r1 + h2 * r0 + h3 * s9 + h4 * s8;
    c = d2 >>> 13;
    d2 = (d2 & 0x1fff) + h5 * s7 + h6 * s6 + h7 * s5 + h8 * s4 + h9 * s3;
    c += d2 >>> 13;
    d2 &= 0x1fff;
    d3 = c + h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s9;
    c = d3 >>> 13;
    d3 = (d3 & 0x1fff) + h5 * s8 + h6 * s7 + h7 * s6 + h8 * s5 + h9 * s4;
    c += d3 >>> 13;
    d3 &= 0x1fff;
    d4 = c + h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
    c = d4 >>> 13;
    d4 = (d4 & 0x1fff) + h5 * s9 + h6 * s8 + h7 * s7 + h8 * s6 + h9 * s5;
    c += d4 >>> 13;
    d4 &= 0x1fff;
    d5 = c + h0 * r5 + h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1;
    c = d5 >>> 13;
    d5 = (d5 & 0x1fff) + h5 * r0 + h6 * s9 + h7 * s8 + h8 * s7 + h9 * s6;
    c += d5 >>> 13;
    d5 &= 0x1fff;
    d6 = c + h0 * r6 + h1 * r5 + h2 * r4 + h3 * r3 + h4 * r2;
    c = d6 >>> 13;
    d6 = (d6 & 0x1fff) + h5 * r1 + h6 * r0 + h7 * s9 + h8 * s8 + h9 * s7;
    c += d6 >>> 13;
    d6 &= 0x1fff;
    d7 = c + h0 * r7 + h1 * r6 + h2 * r5 + h3 * r4 + h4 * r3;
    c = d7 >>> 13;
    d7 = (d7 & 0x1fff) + h5 * r2 + h6 * r1 + h7 * r0 + h8 * s9 + h9 * s8;
    c += d7 >>> 13;
    d7 &= 0x1fff;
    d8 = c + h0 * r8 + h1 * r7 + h2 * r6 + h3 * r5 + h4 * r4;
    c = d8 >>> 13;
    d8 = (d8 & 0x1fff) + h5 * r3 + h6 * r2 + h7 * r1 + h8 * r0 + h9 * s9;
    c += d8 >>> 13;
    d8 &= 0x1fff;
    d9 = c + h0 * r9 + h1 * r8 + h2 * r7 + h3 * r6 + h4 * r5;
    c = d9 >>> 13;
    d9 = (d9 & 0x1fff) + h5 * r4 + h6 * r3 + h7 * r2 + h8 * r1 + h9 * r0;
    c += d9 >>> 13;
    d9 &= 0x1fff;

    c = ((c << 2) + c) | 0;
    c = (c + d0) | 0;
    d0 = c & 0x1fff;
    c = c >>> 13;
    d1 += c;

    h0 = d0;
    h1 = d1;
    h2 = d2;
    h3 = d3;
    h4 = d4;
    h5 = d5;
    h6 = d6;
    h7 = d7;
    h8 = d8;
    h9 = d9;
    pos += 16;
    bytes -= 16;
  }
  H[0] = h0;
  H[1] = h1;
  H[2] = h2;
  H[3] = h3;
  H[4] = h4;
  H[5] = h5;
  H[6] = h6;
  H[7] = h7;
  H[8] = h8;
  H[9] = h9;
}

/** Absorbs `m` zero-padded to a multiple of 16 bytes (as the AEAD's MAC input lays out aad and ciphertext). */
function polyPadded(m: Uint8Array): void {
  const whole = m.length & ~15;
  polyBlocks(m, 0, whole, 1 << 11);
  const left = m.length - whole;
  if (left > 0) {
    TAIL.fill(0);
    for (let i = 0; i < left; i++) TAIL[i] = m[whole + i]!;
    polyBlocks(TAIL, 0, 16, 1 << 11);
  }
}

/** Absorbs `m` as a message of its own: its last partial block gets the 0x01 and no high bit. */
function polyMessage(m: Uint8Array): void {
  const whole = m.length & ~15;
  polyBlocks(m, 0, whole, 1 << 11);
  const left = m.length - whole;
  if (left > 0) {
    TAIL.fill(0);
    for (let i = 0; i < left; i++) TAIL[i] = m[whole + i]!;
    TAIL[left] = 1;
    polyBlocks(TAIL, 0, 16, 0);
  }
}

/** The tag: h fully reduced mod 2^130 - 5, plus the pad, written to `out` at `at`. */
function polyFinish(out: Uint8Array, at: number): void {
  const h = H;
  let c = h[1]! >>> 13;
  h[1]! &= 0x1fff;
  for (let i = 2; i < 10; i++) {
    h[i]! += c;
    c = h[i]! >>> 13;
    h[i]! &= 0x1fff;
  }
  h[0]! += c * 5;
  c = h[0]! >>> 13;
  h[0]! &= 0x1fff;
  h[1]! += c;
  c = h[1]! >>> 13;
  h[1]! &= 0x1fff;
  h[2]! += c;

  const g = G;
  g[0] = h[0]! + 5;
  c = g[0]! >>> 13;
  g[0]! &= 0x1fff;
  for (let i = 1; i < 10; i++) {
    g[i] = h[i]! + c;
    c = g[i]! >>> 13;
    g[i]! &= 0x1fff;
  }
  g[9]! -= 1 << 13;

  let mask = (c ^ 1) - 1;
  for (let i = 0; i < 10; i++) g[i]! &= mask;
  mask = ~mask;
  for (let i = 0; i < 10; i++) h[i] = (h[i]! & mask) | g[i]!;

  h[0] = (h[0]! | (h[1]! << 13)) & 0xffff;
  h[1] = ((h[1]! >>> 3) | (h[2]! << 10)) & 0xffff;
  h[2] = ((h[2]! >>> 6) | (h[3]! << 7)) & 0xffff;
  h[3] = ((h[3]! >>> 9) | (h[4]! << 4)) & 0xffff;
  h[4] = ((h[4]! >>> 12) | (h[5]! << 1) | (h[6]! << 14)) & 0xffff;
  h[5] = ((h[6]! >>> 2) | (h[7]! << 11)) & 0xffff;
  h[6] = ((h[7]! >>> 5) | (h[8]! << 8)) & 0xffff;
  h[7] = ((h[8]! >>> 8) | (h[9]! << 5)) & 0xffff;

  let f = h[0]! + PAD[0]!;
  h[0] = f & 0xffff;
  for (let i = 1; i < 8; i++) {
    f = (((h[i]! + PAD[i]!) | 0) + (f >>> 16)) | 0;
    h[i] = f & 0xffff;
  }
  for (let i = 0; i < 8; i++) {
    out[at + 2 * i] = h[i]! & 0xff;
    out[at + 2 * i + 1] = (h[i]! >>> 8) & 0xff;
  }
  H.fill(0);
}

/** Poly1305 of `message` under the one-time `key` (32 bytes). */
export function poly1305(message: Uint8Array, key: Uint8Array): Uint8Array<ArrayBuffer> {
  polyInit(key, 0);
  polyMessage(message);
  const out = new Uint8Array(16);
  polyFinish(out, 0);
  wipe();
  return out;
}

const LENGTHS = new Uint8Array(16);
const ONE_TIME_KEY = new Uint8Array(64);

function writeLength(at: number, n: number): void {
  const lo = n >>> 0;
  const hi = Math.floor(n / 2 ** 32) >>> 0;
  for (let i = 0; i < 4; i++) {
    LENGTHS[at + i] = (lo >>> (8 * i)) & 0xff;
    LENGTHS[at + 4 + i] = (hi >>> (8 * i)) & 0xff;
  }
}

/** The AEAD's tag over `aad` and `ciphertext` (RFC 8439 2.8), written to `out` at `at`. Reads STATE's key and nonce. */
function aeadTag(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array, out: Uint8Array, at: number): void {
  // The one-time key: the first 32 bytes of block 0.
  ONE_TIME_KEY.fill(0);
  setState(key, 0, nonce);
  xorStream(ONE_TIME_KEY, ONE_TIME_KEY, 0);
  polyInit(ONE_TIME_KEY, 0);
  ONE_TIME_KEY.fill(0);
  polyPadded(aad);
  polyPadded(ciphertext);
  writeLength(0, aad.length);
  writeLength(8, ciphertext.length);
  polyBlocks(LENGTHS, 0, 16, 1 << 11);
  polyFinish(out, at);
}

/** Refuses a key or nonce of the wrong length before anything is computed with it. */
function checkKeyAndNonce(key: Uint8Array, nonce: Uint8Array): void {
  if (key.length !== 32) throw new Error("chacha20poly1305: the key must be 32 bytes");
  if (nonce.length !== 12) throw new Error("chacha20poly1305: the nonce must be 12 bytes");
}

/** Encrypts and authenticates: ciphertext followed by the 16-byte tag. */
export function seal(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array<ArrayBuffer> {
  checkKeyAndNonce(key, nonce);
  const n = plaintext.length;
  const out = new Uint8Array(n + 16);
  setState(key, 1, nonce);
  xorStream(plaintext, out, 0);
  aeadTag(key, nonce, aad, out.subarray(0, n), out, n);
  wipe();
  return out;
}

const EXPECTED = new Uint8Array(16);

/** Checks the tag and decrypts; `null` when anything was altered. */
export function open(key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array, aad: Uint8Array): Uint8Array<ArrayBuffer> | null {
  checkKeyAndNonce(key, nonce);
  if (sealed.length < 16) return null;
  const n = sealed.length - 16;
  const ciphertext = sealed.subarray(0, n);
  aeadTag(key, nonce, aad, ciphertext, EXPECTED, 0);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= sealed[n + i]! ^ EXPECTED[i]!;
  EXPECTED.fill(0);
  if (diff !== 0) {
    wipe();
    return null;
  }
  const out = new Uint8Array(n);
  setState(key, 1, nonce);
  xorStream(ciphertext, out, 0);
  wipe();
  return out;
}
