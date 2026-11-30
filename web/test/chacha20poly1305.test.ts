import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, randomBytes, randomInt } from "node:crypto";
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

test("poly1305 edge cases (RFC 8439 A.3 #5 to #9)", () => {
  const zero = "00".repeat(16);
  const cases: [string, string, string, string][] = [
    // #5: a partially reduced result that is not fully reduced.
    ["02" + "00".repeat(15), zero, "ff".repeat(16), "03000000000000000000000000000000"],
    // #6: adding s overflows 2^128.
    ["02" + "00".repeat(15), "ff".repeat(16), "02" + "00".repeat(15), "03000000000000000000000000000000"],
    // #7: an all-ones limb with a carry from below.
    [
      "01" + "00".repeat(15),
      zero,
      "ff".repeat(16) + "f0" + "ff".repeat(15) + "11" + "00".repeat(15),
      "05000000000000000000000000000000",
    ],
    // #8: the polynomial part is exactly 2^130 - 5.
    ["01" + "00".repeat(15), zero, "ff".repeat(16) + "fb" + "fe".repeat(15) + "01".repeat(16), zero],
    // #9: the polynomial part is exactly 2^130 - 6.
    ["02" + "00".repeat(15), zero, "fd" + "ff".repeat(15), "fa" + "ff".repeat(15)],
  ];
  for (const [r, s, data, tag] of cases) {
    assert.equal(toHex(poly1305(hex(data), hex(r + s))), tag, data);
  }
});

test("bad key or nonce lengths are refused before any work", () => {
  const nonce = new Uint8Array(12);
  for (const key of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(0)]) {
    assert.throws(() => seal(key, nonce, new Uint8Array(1), new Uint8Array(0)), /key/);
    assert.throws(() => open(key, nonce, new Uint8Array(32), new Uint8Array(0)), /key/);
  }
  const key = new Uint8Array(32);
  for (const n of [new Uint8Array(8), new Uint8Array(24)]) {
    assert.throws(() => seal(key, n, new Uint8Array(1), new Uint8Array(0)), /nonce/);
    assert.throws(() => open(key, n, new Uint8Array(32), new Uint8Array(0)), /nonce/);
  }
});

test("matches node:crypto chacha20-poly1305 (differential)", () => {
  const lengths = [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1000, 4096, 16_385, 70_000];
  for (let round = 0; round < 200; round++) {
    const key = new Uint8Array(randomBytes(32));
    const nonce = new Uint8Array(randomBytes(12));
    const n = round < lengths.length ? lengths[round] : randomInt(0, 2048);
    const plaintext = new Uint8Array(randomBytes(n));
    const aad = new Uint8Array(randomBytes(randomInt(0, 64)));

    const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    cipher.setAAD(aad, { plaintextLength: n });
    const theirs = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    const ours = seal(key, nonce, plaintext, aad);
    assert.equal(toHex(ours), theirs.toString("hex"), `seal, ${n} bytes`);

    // Node opens ours, we open Node's.
    const decipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    decipher.setAAD(aad, { plaintextLength: n });
    decipher.setAuthTag(ours.subarray(ours.length - 16));
    const opened = Buffer.concat([decipher.update(ours.subarray(0, ours.length - 16)), decipher.final()]);
    assert.equal(opened.toString("hex"), toHex(plaintext));
    assert.deepEqual(open(key, nonce, new Uint8Array(theirs), aad), plaintext);

    // Both refuse the same tampering.
    const bad = new Uint8Array(theirs);
    bad[randomInt(0, bad.length)] ^= 1 << randomInt(0, 8);
    assert.equal(open(key, nonce, bad, aad), null);
    const d = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    d.setAAD(aad, { plaintextLength: n });
    d.setAuthTag(bad.subarray(bad.length - 16));
    d.update(bad.subarray(0, bad.length - 16));
    assert.throws(() => d.final());
  }
});
