// ChaCha20-Poly1305 AEAD (RFC 8439), for browsers: WebCrypto has no
// ChaCha20. Dependency-free; Poly1305 is the constant-time 8-bit-limb
// construction from TweetNaCl, ChaCha20 works on 32-bit words.

const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

function rotl(v: number, n: number): number {
  return (v << n) | (v >>> (32 - n));
}

function readU32(bytes: Uint8Array, at: number): number {
  return (bytes[at]! | (bytes[at + 1]! << 8) | (bytes[at + 2]! << 16) | (bytes[at + 3]! << 24)) >>> 0;
}

/** One 64-byte ChaCha20 block for `key` (32 bytes), `counter` and `nonce` (12 bytes). */
function chachaBlock(key: Uint8Array, counter: number, nonce: Uint8Array, out: Uint8Array): void {
  const state = new Uint32Array(16);
  state[0] = SIGMA[0]!;
  state[1] = SIGMA[1]!;
  state[2] = SIGMA[2]!;
  state[3] = SIGMA[3]!;
  for (let i = 0; i < 8; i++) state[4 + i] = readU32(key, i * 4);
  state[12] = counter >>> 0;
  state[13] = readU32(nonce, 0);
  state[14] = readU32(nonce, 4);
  state[15] = readU32(nonce, 8);
  const x = new Int32Array(16);
  for (let i = 0; i < 16; i++) x[i] = state[i]! | 0;
  const q = (a: number, b: number, c: number, d: number): void => {
    x[a] = (x[a]! + x[b]!) | 0;
    x[d] = rotl(x[d]! ^ x[a]!, 16);
    x[c] = (x[c]! + x[d]!) | 0;
    x[b] = rotl(x[b]! ^ x[c]!, 12);
    x[a] = (x[a]! + x[b]!) | 0;
    x[d] = rotl(x[d]! ^ x[a]!, 8);
    x[c] = (x[c]! + x[d]!) | 0;
    x[b] = rotl(x[b]! ^ x[c]!, 7);
  };
  for (let round = 0; round < 10; round++) {
    q(0, 4, 8, 12);
    q(1, 5, 9, 13);
    q(2, 6, 10, 14);
    q(3, 7, 11, 15);
    q(0, 5, 10, 15);
    q(1, 6, 11, 12);
    q(2, 7, 8, 13);
    q(3, 4, 9, 14);
  }
  for (let i = 0; i < 16; i++) {
    const v = (x[i]! + state[i]!) | 0;
    out[i * 4] = v & 0xff;
    out[i * 4 + 1] = (v >>> 8) & 0xff;
    out[i * 4 + 2] = (v >>> 16) & 0xff;
    out[i * 4 + 3] = (v >>> 24) & 0xff;
  }
}

/** XORs `data` with the ChaCha20 keystream starting at block `counter`. */
export function chacha20(key: Uint8Array, counter: number, nonce: Uint8Array, data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (key.length !== 32 || nonce.length !== 12) throw new Error("chacha20: bad key or nonce length");
  const out = new Uint8Array(data.length);
  const block = new Uint8Array(64);
  for (let at = 0; at < data.length; at += 64) {
    chachaBlock(key, counter++, nonce, block);
    const n = Math.min(64, data.length - at);
    for (let i = 0; i < n; i++) out[at + i] = data[at + i]! ^ block[i]!;
  }
  return out;
}

const MINUS_P = new Uint32Array([5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 252]);

function add1305(h: Uint32Array, c: Uint32Array): void {
  let u = 0;
  for (let j = 0; j < 17; j++) {
    u = (u + ((h[j]! + c[j]!) | 0)) | 0;
    h[j] = u & 255;
    u >>>= 8;
  }
}

/** Poly1305 of `message` under the one-time `key` (32 bytes). */
export function poly1305(message: Uint8Array, key: Uint8Array): Uint8Array<ArrayBuffer> {
  const x = new Uint32Array(17);
  const r = new Uint32Array(17);
  const h = new Uint32Array(17);
  const c = new Uint32Array(17);
  const g = new Uint32Array(17);
  for (let j = 0; j < 16; j++) r[j] = key[j]!;
  r[3]! &= 15;
  r[4]! &= 252;
  r[7]! &= 15;
  r[8]! &= 252;
  r[11]! &= 15;
  r[12]! &= 252;
  r[15]! &= 15;
  let pos = 0;
  let left = message.length;
  while (left > 0) {
    c.fill(0);
    let j = 0;
    for (; j < 16 && j < left; j++) c[j] = message[pos + j]!;
    c[j] = 1;
    pos += j;
    left -= j;
    add1305(h, c);
    for (let i = 0; i < 17; i++) {
      x[i] = 0;
      for (let k = 0; k < 17; k++) {
        x[i] = (x[i]! + ((h[k]! * (k <= i ? r[i - k]! : (320 * r[i + 17 - k]!) | 0)) | 0)) | 0;
      }
    }
    for (let i = 0; i < 17; i++) h[i] = x[i]!;
    let u = 0;
    for (let k = 0; k < 16; k++) {
      u = (u + h[k]!) | 0;
      h[k] = u & 255;
      u >>>= 8;
    }
    u = (u + h[16]!) | 0;
    h[16] = u & 3;
    u = (5 * (u >>> 2)) | 0;
    for (let k = 0; k < 16; k++) {
      u = (u + h[k]!) | 0;
      h[k] = u & 255;
      u >>>= 8;
    }
    u = (u + h[16]!) | 0;
    h[16] = u;
  }
  for (let j = 0; j < 17; j++) g[j] = h[j]!;
  add1305(h, MINUS_P);
  const s = -(h[16]! >>> 7) | 0;
  for (let j = 0; j < 17; j++) h[j]! ^= s & (g[j]! ^ h[j]!);
  for (let j = 0; j < 16; j++) c[j] = key[j + 16]!;
  c[16] = 0;
  add1305(h, c);
  const out = new Uint8Array(16);
  for (let j = 0; j < 16; j++) out[j] = h[j]!;
  return out;
}

function macData(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const pad = (n: number): number => (16 - (n % 16)) % 16;
  const total = aad.length + pad(aad.length) + ciphertext.length + pad(ciphertext.length) + 16;
  const out = new Uint8Array(total);
  let at = 0;
  out.set(aad, at);
  at += aad.length + pad(aad.length);
  out.set(ciphertext, at);
  at += ciphertext.length + pad(ciphertext.length);
  const view = new DataView(out.buffer);
  view.setBigUint64(at, BigInt(aad.length), true);
  view.setBigUint64(at + 8, BigInt(ciphertext.length), true);
  return out;
}

function oneTimeKey(key: Uint8Array, nonce: Uint8Array): Uint8Array {
  const block = new Uint8Array(64);
  chachaBlock(key, 0, nonce, block);
  return block.subarray(0, 32);
}

/** Refuses a key or nonce of the wrong length before anything is computed with it. */
function checkKeyAndNonce(key: Uint8Array, nonce: Uint8Array): void {
  if (key.length !== 32) throw new Error("chacha20poly1305: the key must be 32 bytes");
  if (nonce.length !== 12) throw new Error("chacha20poly1305: the nonce must be 12 bytes");
}

/** Encrypts and authenticates: ciphertext followed by the 16-byte tag. */
export function seal(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array<ArrayBuffer> {
  checkKeyAndNonce(key, nonce);
  const ciphertext = chacha20(key, 1, nonce, plaintext);
  const tag = poly1305(macData(aad, ciphertext), oneTimeKey(key, nonce));
  const out = new Uint8Array(ciphertext.length + 16);
  out.set(ciphertext);
  out.set(tag, ciphertext.length);
  return out;
}

/** Checks the tag and decrypts; `null` when anything was altered. */
export function open(key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array, aad: Uint8Array): Uint8Array<ArrayBuffer> | null {
  checkKeyAndNonce(key, nonce);
  if (sealed.length < 16) return null;
  const ciphertext = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  const expected = poly1305(macData(aad, ciphertext), oneTimeKey(key, nonce));
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= tag[i]! ^ expected[i]!;
  if (diff !== 0) return null;
  return chacha20(key, 1, nonce, ciphertext);
}
