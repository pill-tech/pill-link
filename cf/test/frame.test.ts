// The frame codec against the layout and refusals of crates/protocol/src/frame.rs.

import assert from "node:assert/strict";
import { test } from "node:test";

import { type Frame, FrameError, dataCost, decode, encode, isSendable, sanitizeReason, sendable } from "../src/frame.ts";

const nonce = (n: number) => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
};

test("every kind round-trips", () => {
  const frames: Frame[] = [
    { kind: "open", stream: 1, window: 262_144 },
    { kind: "data", stream: 0xffffffff, payload: new TextEncoder().encode("\x00\x01ciphertext") },
    { kind: "close", stream: 3, code: 4004, reason: "hub offline" },
    { kind: "close", stream: 3, code: 1000, reason: "" },
    { kind: "window", stream: 9, credit: 1 },
    { kind: "ping", nonce: nonce(42) },
    { kind: "pong", nonce: new Uint8Array(8).fill(0xff) },
  ];
  for (const frame of frames) assert.deepEqual(decode(encode(frame)), frame);
});

test("data layout is kind, stream, payload", () => {
  const bytes = encode({ kind: "data", stream: 0x01020304, payload: new Uint8Array([0x78, 0x79]) });
  assert.deepEqual([...bytes], [2, 1, 2, 3, 4, 0x78, 0x79]);
  assert.deepEqual([...encode({ kind: "open", stream: 7, window: 65536 })], [1, 0, 0, 0, 7, 0, 1, 0, 0]);
  assert.deepEqual([...encode({ kind: "close", stream: 1, code: 4012, reason: "x" })], [3, 0, 0, 0, 1, 0x0f, 0xac, 0x78]);
});

test("bad frames are refused with the Rust relay's words", () => {
  const refused = (bytes: number[], message: string) =>
    assert.throws(() => decode(new Uint8Array(bytes)), (err: unknown) => err instanceof FrameError && err.message === message);
  refused([], "frame has the wrong length");
  refused([2, 0, 0, 0], "frame has the wrong length");
  refused([9, 0, 0, 0, 1], "unknown frame kind 9");
  refused([2, 0, 0, 0, 0, 1], "frame names the wrong stream");
  refused([2, 0, 0, 0, 7], "data frame carries nothing");
  refused([5, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1], "frame names the wrong stream");
  refused([1, 0, 0, 0, 1, 0, 0], "frame has the wrong length");
  refused([4, 0, 0, 0, 1, 0, 0, 0, 0], "window frame grants no credit");
  refused([3, 0, 0, 0, 1, 3], "frame has the wrong length");
  refused([3, 0, 0, 0, 1, 3, 232, 0xff], "bad close reason");
  refused([3, 0, 0, 0, 1, 3, 232, ...Array(124).fill(0x61)], "frame has the wrong length");
});

test("data costs a flat overhead too", () => {
  assert.equal(dataCost(1), 129);
  assert.equal(dataCost(16_401), 16_529);
});

test("long reasons are cut when sent, on a character boundary, without control characters", () => {
  const frame = decode(encode({ kind: "close", stream: 1, code: 1000, reason: "x".repeat(500) }));
  assert.equal(frame.kind === "close" && frame.reason.length, 123);
  const cut = sanitizeReason("é".repeat(100));
  assert.ok(new TextEncoder().encode(cut).length <= 123);
  assert.ok([...cut].every((c) => c === "é"));
  assert.equal(sanitizeReason("a\nb\u0000c\u0085d"), "abcd");
});

test("reserved close codes are not sendable", () => {
  for (const code of [0, 999, 1004, 1005, 1006, 1015, 2000, 2999, 5000]) {
    assert.equal(isSendable(code), false, String(code));
    assert.equal(sendable(code), 4000);
  }
  for (const code of [1000, 1001, 1009, 4000, 4004, 4012, 4013, 4029]) assert.equal(isSendable(code), true, String(code));
});

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const utf8 = (text: string) => new TextEncoder().encode(text);

test("CardHead layout: kind 8, stream, status, head JSON (the Rust vector)", () => {
  const head = utf8('{"headers":[]}');
  const bytes = encode({ kind: "card-head", stream: 7, status: 200, head });
  assert.equal(hex(bytes), `0800000007` + `00c8` + hex(head));
  assert.deepEqual(decode(bytes), { kind: "card-head", stream: 7, status: 200, head });
});

test("CardOpen layout: kind 7, stream, window, head_len, head, body (the Rust vector)", () => {
  const head = utf8(
    '{"method":"GET","token":"Q2FyZHNBcmVQdWJsaWNMaW5r","path":"/","query":"","origin":"https://pill.link","headers":[]}',
  );
  const bytes = encode({ kind: "card-open", stream: 1, window: 65536, head, body: new Uint8Array() });
  const len = head.length.toString(16).padStart(8, "0");
  assert.equal(hex(bytes), `0700000001` + `00010000` + len + hex(head));
  assert.deepEqual(decode(bytes), { kind: "card-open", stream: 1, window: 65536, head, body: new Uint8Array() });
  const withBody = encode({ kind: "card-open", stream: 2, window: 1, head, body: utf8("password=x") });
  const back = decode(withBody);
  assert.ok(back.kind === "card-open");
  assert.equal(new TextDecoder().decode(back.body), "password=x");
  assert.deepEqual(back.head, head);
});

test("card frames past their limits, short, or on stream 0 are refused", () => {
  const wrong = (bytes: Uint8Array | number[], message = "frame has the wrong length") =>
    assert.throws(
      () => decode(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)),
      (err: unknown) => err instanceof FrameError && err.message === message,
    );
  wrong([7, 0, 0, 0, 1, 0, 0, 0, 1]);
  wrong([8, 0, 0, 0, 1, 0]);
  // head_len beyond what follows.
  wrong([7, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 5, 0x7b]);
  // A head over 16 KiB, a body over 64 KiB.
  const bigHead = new Uint8Array(5 + 2 + 16_385);
  bigHead.set([8, 0, 0, 0, 1, 0, 200]);
  wrong(bigHead);
  const bigBody = new Uint8Array(5 + 8 + 65_537);
  bigBody.set([7, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0]);
  wrong(bigBody);
  wrong([8, 0, 0, 0, 0, 0, 200], "frame names the wrong stream");
  assert.throws(() => encode({ kind: "card-head", stream: 1, status: 200, head: new Uint8Array(16_385) }), FrameError);
  assert.throws(
    () => encode({ kind: "card-open", stream: 1, window: 1, head: new Uint8Array(1), body: new Uint8Array(65_537) }),
    FrameError,
  );
});
