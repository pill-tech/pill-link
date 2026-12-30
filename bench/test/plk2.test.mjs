// The harness's PLK2 device against the vectors the Rust implementation made.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { Initiator, Opener, Sealer } from "../lib/plk2.mjs";

const v = JSON.parse(readFileSync(new URL("../../web/test/vectors-v2.json", import.meta.url), "utf8"));
const b = (s) => Buffer.from(s, "base64url");

function initiator() {
  return new Initiator(v.hub_key, { maxFragment: v.max_fragment, secret: b(v.client_ephemeral_secret) });
}

test("the handshake is the spec's", () => {
  const init = initiator();
  assert.equal(init.hello.toString("base64url"), v.hello);
  const session = init.finish(b(v.reply));
  assert.equal(session.fragment, v.fragment);
  assert.equal(session.sealer.key.toString("base64url"), v.c2h_key);
  assert.equal(session.opener.key.toString("base64url"), v.h2c_key);
  assert.equal(session.sessionId.toString("base64url"), v.session_id);
});

test("a reply anyone else signed is refused", () => {
  const reply = b(v.reply);
  reply[10] ^= 1;
  assert.throws(() => initiator().finish(reply), /did not prove its key/);
});

test("frames are sealed and opened as the spec's, in order", () => {
  for (const [key, frames] of [[v.c2h_key, v.client_to_hub], [v.h2c_key, v.hub_to_client]]) {
    const sealer = new Sealer(b(key));
    const opener = new Opener(b(key));
    for (const f of frames) {
      assert.equal(sealer.seal(f.kind, b(f.data)).toString("base64url"), f.sealed);
      const got = opener.open(b(f.sealed));
      assert.equal(got.kind, f.kind);
      assert.deepEqual(got.data, b(f.data));
    }
    assert.throws(() => opener.open(b(frames[0].sealed)));
  }
});
