// The TypeScript client through a real relay to a real Rust hub. Run by
// scripts/interop.sh, which starts both and sets the variables below;
// skipped otherwise.

import assert from "node:assert/strict";
import { test } from "node:test";

import { PillLinkTunnel, TunnelError, hubIdFromKey, parsePairingLink, tunnelUrl } from "../src/tunnel.ts";

const relay = process.env.PILL_LINK_LIVE_RELAY;
const hubKey = process.env.PILL_LINK_LIVE_HUB_KEY;
const live = { skip: !relay || !hubKey ? "set PILL_LINK_LIVE_RELAY and PILL_LINK_LIVE_HUB_KEY (scripts/interop.sh)" : false };
const text = new TextDecoder();

test("echo through the relay, end to end", live, async () => {
  const link = await parsePairingLink(`${relay}/pair/${await hubIdFromKey(hubKey!)}#k=${hubKey}&t=tok`);
  const tunnel = await PillLinkTunnel.connect(link.relay, link.hubKey);
  assert.equal(tunnel.sessionId.length, 16);

  tunnel.send(JSON.stringify({ t: "pair", token: link.token, name: "node" }));
  assert.equal(text.decode((await tunnel.recv())!), `echo:{"t":"pair","token":"tok","name":"node"}`);

  const big = Uint8Array.from({ length: 200_000 }, (_, i) => (i * 13) & 255);
  tunnel.send(big);
  const answer = (await tunnel.recv())!;
  assert.equal(answer.length, big.length + 5);
  assert.deepEqual(answer.subarray(5), big);

  tunnel.send(new Uint8Array(0));
  assert.equal(text.decode((await tunnel.recv())!), "echo:");
  tunnel.close("done");
  assert.equal(await tunnel.recv(), null);
});

test("many tunnels at once", live, async () => {
  const tunnels = await Promise.all(Array.from({ length: 8 }, () => PillLinkTunnel.connect(relay!, hubKey!)));
  await Promise.all(
    tunnels.map(async (tunnel, i) => {
      for (let n = 0; n < 10; n++) {
        tunnel.send(`${i}:${n}`);
        assert.equal(text.decode((await tunnel.recv())!), `echo:${i}:${n}`);
      }
      tunnel.close();
    }),
  );
});

test("a device given another key refuses the hub", live, async () => {
  // The relay routes to the real hub, but the device expects another key.
  const url = tunnelUrl(relay!, await hubIdFromKey(hubKey!));
  const other = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc";
  await assert.rejects(PillLinkTunnel.connectUrl(url, other), /signature/);
});

test("an offline hub is refused with 4004", live, async () => {
  const offline = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc";
  await assert.rejects(PillLinkTunnel.connect(relay!, offline), (err: unknown) => {
    assert.ok(err instanceof TunnelError);
    assert.equal(err.code, 4004);
    return true;
  });
});
