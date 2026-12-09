// The prefixes an address counts under, and which pending hub connection a
// full room gives up (Review 2 N1 on the CF relay: a /48 rotating through its
// /64s could evict a real hub's pending socket within its auth round trip).

import assert from "node:assert/strict";
import { test } from "node:test";

import { type Pending, addressKey, addressTiers, keyTiers, pendingToEvict } from "../src/address.ts";

test("IPv4 is one tier, as is anything that is not an address", () => {
  assert.deepEqual(addressTiers("203.0.113.9"), [{ key: "203.0.113.9", times: 1 }]);
  assert.deepEqual(addressTiers("unknown"), [{ key: "unknown", times: 1 }]);
  for (const junk of ["1::2::3", "2001:db8:zz::1", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "::ffff:1.2.3.256", "1:2:3:4:5:6:7::8"]) {
    assert.deepEqual(addressTiers(junk), [{ key: junk, times: 1 }], junk);
  }
});

test("IPv6 counts by /64, /56 (twice) and /48 (four times), as the Rust relay", () => {
  assert.deepEqual(addressTiers("2001:db8:1:2abc:3:4:5:6"), [
    { key: "2001:db8:1:2abc::/64", times: 1 },
    { key: "2001:db8:1:2a00::/56", times: 2 },
    { key: "2001:db8:1::/48", times: 4 },
  ]);
  // Spelling does not matter: case, leading zeros, `::`, a zone.
  for (const same of ["2001:DB8:0001:2ABC::9", "2001:db8:1:2abc:0:0:0:9", "2001:db8:1:2abc::1%eth0"]) {
    assert.deepEqual(addressTiers(same), addressTiers("2001:db8:1:2abc:3:4:5:6"), same);
  }
  assert.equal(addressKey("2001:db8::1"), "2001:db8:0:0::/64");
  assert.equal(addressKey("::"), "0:0:0:0::/64");
  // An embedded IPv4 tail is two groups; only ::ffff:0:0/96 is IPv4 itself.
  assert.equal(addressKey("64:ff9b::192.0.2.1"), "64:ff9b:0:0::/64");
  assert.deepEqual(addressTiers("::ffff:203.0.113.7"), [{ key: "203.0.113.7", times: 1 }]);
  assert.deepEqual(addressTiers("::FFFF:cb00:7107"), [{ key: "203.0.113.7", times: 1 }]);
});

test("a stored key has the tiers of the address it came from", () => {
  for (const ip of ["203.0.113.9", "2001:db8:1:2abc:3:4:5:6", "::ffff:203.0.113.7", "unknown", "::"]) {
    assert.deepEqual(keyTiers(addressKey(ip)), addressTiers(ip), ip);
  }
});

const PER_ADDRESS = 4;
const ROOM = 16;

type Conn = Pending & { name: string };
let clock = 0;
const conn = (name: string, ip: string): Conn => ({ name, key: addressKey(ip), at: ++clock });
const evict = (pending: Conn[], ip: string) => pendingToEvict(pending, addressTiers(ip), PER_ADDRESS, ROOM)?.name;

test("a room with space and no full share evicts nothing", () => {
  const pending = [conn("a", "203.0.113.1"), conn("b", "2001:db8:1:2::1")];
  assert.equal(evict(pending, "203.0.113.2"), undefined);
  assert.equal(evict([], "203.0.113.2"), undefined);
});

test("a full /64 gives up its own oldest, even with older ones elsewhere", () => {
  const pending = [conn("other", "203.0.113.1"), ...[1, 2, 3, 4].map((n) => conn(`mine${n}`, `2001:db8:1:2::${n}`))];
  assert.equal(evict(pending, "2001:db8:1:2::99"), "mine1");
  // The same for IPv4, as before.
  const v4 = [conn("other", "2001:db8:1:2::1"), ...[1, 2, 3, 4].map((n) => conn(`v4-${n}`, "203.0.113.5"))];
  assert.equal(evict(v4, "203.0.113.5"), "v4-1");
});

test("a full /56 gives up its oldest though no /64 in it is full", () => {
  const other = conn("other", "2001:db8:9::1");
  // Eight in one /56, two per /64.
  const in56 = [0, 1, 2, 3].flatMap((n) => [1, 2].map((m) => conn(`s${n}-${m}`, `2001:db8:1:2a0${n}::${m}`)));
  assert.equal(evict([other, ...in56], "2001:db8:1:2aff::1"), "s0-1");
  // A fresh /56 in the same /48 is under its share.
  assert.equal(evict([other, ...in56], "2001:db8:1:3000::1"), undefined);
});

test("a full /48 gives up its oldest", () => {
  // Sixteen in one /48, two per /64 and per /56: no /64 or /56 is full.
  const in48 = Array.from({ length: 16 }, (_, i) => conn(`s${i}`, `2001:db8:1:${(i >> 1).toString(16)}00:${i & 1}::1`));
  assert.equal(evict(in48, "2001:db8:1:ff00::1"), "s0");
});

test("the /48 share decides in a room bigger than it", () => {
  // At a room of 16 a full /48 is the whole room, so the room rule alone
  // picks the same victim. At 32 only the /48 tier evicts: the room has
  // space, and no /64 or /56 is full.
  const v4 = [1, 2, 3, 4].map((n) => conn(`v4-${n}`, `203.0.113.${n}`));
  const in48 = Array.from({ length: 16 }, (_, i) => conn(`s${i}`, `2001:db8:1:${(i >> 1).toString(16)}00:${i & 1}::1`));
  const pending = [...v4, ...in48];
  assert.equal(pendingToEvict(pending, addressTiers("2001:db8:1:ff00::1"), PER_ADDRESS, 32)?.name, "s0");
  // Under its share, the same room takes it without evicting.
  assert.equal(pendingToEvict(pending.slice(0, -1), addressTiers("2001:db8:1:ff00::1"), PER_ADDRESS, 32), undefined);
});

test("a full room gives up the oldest from the most crowded group, not the oldest of all", () => {
  const hub = conn("hub", "198.51.100.7");
  // Fifteen from one /48, spread so that no /64 or /56 of it is full.
  const flood = Array.from({ length: 15 }, (_, i) => conn(`flood${i}`, `2001:db8:1:${(i >> 1).toString(16)}00:${i}::1`));
  const room = [hub, ...flood];
  // The new connection comes from the same /48.
  assert.equal(evict(room, "2001:db8:1:7700::1"), "flood0");
  // And the real hub, arriving last, still evicts the flood.
  const full = [...flood, conn("flood15", "2001:db8:1:7700::1")];
  assert.equal(evict(full, "198.51.100.7"), "flood0");
});

test("equal groups give up the oldest of all, as before", () => {
  const room = Array.from({ length: 16 }, (_, i) => conn(`v4-${i}`, `203.0.113.${i + 1}`));
  assert.equal(evict(room, "203.0.113.200"), "v4-0");
  // Order of the input does not matter.
  assert.equal(evict([...room].reverse(), "203.0.113.200"), "v4-0");
});

test("a /48 rotating through its /64s never evicts a hub from elsewhere (N1)", () => {
  let pending: Conn[] = [];
  const add = (c: Conn, ip: string): string | undefined => {
    const out = evict(pending, ip);
    pending = pending.filter((p) => p.name !== out);
    pending.push(c);
    return out;
  };
  // The flood fills the room, then the real hub connects mid-flood and
  // stays pending (its one round trip) while 10,000 more arrive, each from a
  // fresh /64 and /56 of the same /48.
  const evicted: string[] = [];
  let n = 0;
  const floodIp = () => {
    n++;
    return `2001:db8:1:${((((n & 0xff) << 8) | ((n >> 8) & 0xff))).toString(16)}::1`;
  };
  for (let i = 0; i < ROOM; i++) {
    const ip = floodIp();
    const out = add(conn(`f${n}`, ip), ip);
    if (out) evicted.push(out);
  }
  const hubIp = "2001:db8:ffff:1::1";
  add(conn("hub", hubIp), hubIp);
  for (let i = 0; i < 10_000; i++) {
    const ip = floodIp();
    const out = add(conn(`f${n}`, ip), ip);
    if (out) evicted.push(out);
  }
  assert.ok(pending.some((p) => p.name === "hub"), "the hub is still pending");
  assert.ok(!evicted.includes("hub"));
  assert.ok(pending.length <= ROOM);
  assert.ok(evicted.length >= 10_000);
});
