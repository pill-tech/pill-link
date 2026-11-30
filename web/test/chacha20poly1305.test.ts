import assert from "node:assert/strict";
import { test } from "node:test";

import { chacha20, open, poly1305, seal } from "../src/chacha20poly1305.ts";

const hex = (s: string): Uint8Array => Uint8Array.from(s.replace(/[^0-9a-f]/gi, "").match(/../g) ?? [], (b) => parseInt(b, 16));
const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const range = (from: number, n: number): Uint8Array => Uint8Array.from({ length: n }, (_, i) => from + i);

test("chacha20 block (RFC 8439 2.3.2)", () => {
  const out = chacha20(range(0, 32), 1, hex("000000090000004a00000000"), new Uint8Array(64));
  assert.equal(toHex(out.subarray(0, 16)), "10f1e7e4d13b5915500fdd1fa32071c4");
});

test("poly1305 (RFC 8439 2.5.2)", () => {
  const key = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
  const tag = poly1305(new TextEncoder().encode("Cryptographic Forum Research Group"), key);
  assert.equal(toHex(tag), "a8061dc1305136c6c22b8baf0c0127a9");
});

test("aead (RFC 8439 2.8.2)", () => {
  const key = range(0x80, 32);
  const nonce = hex("070000004041424344454647");
  const aad = hex("50515253c0c1c2c3c4c5c6c7");
  const plaintext = new TextEncoder().encode(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
  );
  const sealed = seal(key, nonce, plaintext, aad);
  assert.equal(toHex(sealed.subarray(0, 16)), "d31a8d34648e60db7b86afbc53ef7ec2");
  assert.equal(toHex(sealed.subarray(sealed.length - 16)), "1ae10b594f09e26a7e902ecbd0600691");
  assert.deepEqual(open(key, nonce, sealed, aad), plaintext);
});

test("aead rejects any change", () => {
  const key = range(1, 32);
  const nonce = range(9, 12);
  const sealed = seal(key, nonce, new TextEncoder().encode("hello"), new Uint8Array(0));
  for (let i = 0; i < sealed.length; i++) {
    const bad = sealed.slice();
    bad[i] ^= 1;
    assert.equal(open(key, nonce, bad, new Uint8Array(0)), null, `byte ${i}`);
  }
  assert.equal(open(key, nonce, sealed, new Uint8Array([1])), null, "other aad");
  assert.equal(open(key, range(10, 12), sealed, new Uint8Array(0)), null, "other nonce");
  assert.equal(open(key, nonce, sealed.subarray(0, 15), new Uint8Array(0)), null, "truncated");
});

test("long messages round trip", () => {
  const key = range(3, 32);
  const nonce = range(4, 12);
  for (const n of [0, 1, 15, 16, 17, 63, 64, 65, 1000, 16385]) {
    const data = Uint8Array.from({ length: n }, (_, i) => (i * 7) & 255);
    assert.deepEqual(open(key, nonce, seal(key, nonce, data, range(0, n % 20)), range(0, n % 20)), data);
  }
});
