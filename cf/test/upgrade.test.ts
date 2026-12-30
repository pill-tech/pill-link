// A hello carried in a tunnel's upgrade (src/upgrade.ts): what counts as one.
// How the relay passes it on is in streams.test.ts.

import assert from "node:assert/strict";
import { test } from "node:test";

import { base64urlEncode } from "../src/auth.ts";
import { carriedHello, MAX_CARRIED_HELLO } from "../src/upgrade.ts";

const read = (offer?: string) =>
  carriedHello(new Request("https://pill.link/v1/tunnel/x", offer === undefined ? {} : { headers: { "Sec-WebSocket-Protocol": offer } }));

function hello(magic: string, length: number): Uint8Array {
  const bytes = new Uint8Array(length).fill(0xfb);
  bytes.set(new TextEncoder().encode(magic));
  return bytes;
}
const offer = (version: number, bytes: Uint8Array) => `pill-link, plk${version}.${base64urlEncode(bytes)}`;

test("a hello is read back, in either order", () => {
  for (const [version, length] of [[2, 41], [3, 74], [3, MAX_CARRIED_HELLO]] as const) {
    const bytes = hello(`PLK${version}`, length);
    assert.deepEqual(read(offer(version, bytes)), bytes);
    assert.deepEqual(read(offer(version, bytes).split(", ").reverse().join(",")), bytes);
  }
});

test("others' subprotocols are left alone", () => {
  for (const value of [undefined, "", "chat", "plk2.UExLMg", "graphql-ws, x"]) assert.equal(read(value), null, value);
});

test("what is meant as a hello and is not is malformed", () => {
  const good = offer(2, hello("PLK2", 41));
  for (const value of [
    "pill-link",
    "pill-link, ",
    "pill-link, chat",
    "pill-link, plk2.",
    "pill-link, plk2",
    "pill-link, plk1.UExLMQ",
    "pill-link, plk2.UExLMw",
    "pill-link, plk3.UExLMg",
    "pill-link, plk2.UExLMg==",
    "pill-link, plk2.UExL+/",
    "pill-link, plk2.UExLMh",
    `${good}, chat`,
    offer(3, hello("PLK3", MAX_CARRIED_HELLO + 1)),
  ]) {
    assert.equal(read(value), "malformed", value.slice(0, 60));
  }
});
