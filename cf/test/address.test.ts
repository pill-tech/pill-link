// The prefixes an address counts under, and which pending hub connection a
// full room gives up (Review 2 N1 on the CF relay: a /48 rotating through its
// /64s could evict a real hub's pending socket within its auth round trip).

import assert from "node:assert/strict";
import { test } from "node:test";

import { type OpenStream, type Pending, addressKey, addressTiers, fullTier, keyTiers, pendingToEvict, streamToEvict } from "../src/address.ts";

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

// ------------------------------------------------------------ open tunnels

/** `n` open streams from `ip`, opened from `at` on, a millisecond apart. */
function streams(ip: string, n: number, at = 0): (OpenStream & { id: string })[] {
  return Array.from({ length: n }, (_, i) => ({ key: addressKey(ip), at: at + i, id: `${ip}#${i}` }));
}

test("fullTier: an IPv4 address holds 32, never more than the hub's cap", () => {
  const tiers = addressTiers("203.0.113.9");
  assert.equal(fullTier(streams("203.0.113.9", 31), tiers, 32, 256), undefined);
  assert.deepEqual(fullTier(streams("203.0.113.9", 32), tiers, 32, 256), tiers[0]);
  // Others' streams do not count against it.
  assert.equal(fullTier([...streams("198.51.100.1", 200), ...streams("203.0.113.9", 31)], tiers, 32, 256), undefined);
  // A hub cap below the share is the share.
  assert.deepEqual(fullTier(streams("203.0.113.9", 8), tiers, 32, 8), tiers[0]);
  assert.equal(fullTier(streams("203.0.113.9", 7), tiers, 32, 8), undefined);
});

test("fullTier: IPv6 holds 32 per /64, 64 per /56 and 128 per /48", () => {
  const caller = "2001:db8:1:100::1";
  const tiers = addressTiers(caller);
  // Its own /64 full.
  assert.deepEqual(fullTier(streams(caller, 32), tiers, 32, 4096), tiers[0]);
  // Its /56 full through another /64 of it (2001:db8:1:1ff::/64 is in 2001:db8:1:100::/56).
  const sameSlash56 = [...streams("2001:db8:1:1ff::1", 32), ...streams("2001:db8:1:1fe::1", 32)];
  assert.deepEqual(fullTier(sameSlash56, tiers, 32, 4096), tiers[1]);
  assert.equal(fullTier(sameSlash56.slice(1), tiers, 32, 4096), undefined);
  // Its /48 full through other /56s of it.
  const sameSlash48 = Array.from({ length: 4 }, (_, i) => streams(`2001:db8:1:${(i + 2).toString(16)}00::1`, 32)).flat();
  assert.deepEqual(fullTier(sameSlash48, tiers, 32, 4096), tiers[2]);
  assert.equal(fullTier(sameSlash48.slice(1), tiers, 32, 4096), undefined);
  // Another /48 never counts.
  assert.equal(fullTier(streams("2001:db8:2::1", 500), tiers, 32, 4096), undefined);
});

test("streamToEvict: the oldest of the most crowded group, only when it holds strictly more than the caller's", () => {
  const flood = streams("203.0.113.9", 6, 100);
  const others = streams("198.51.100.1", 2, 50);
  // A newcomer (0 streams) evicts the flood's oldest, not the older streams of a smaller group.
  assert.equal(streamToEvict([...others, ...flood], addressTiers("192.0.2.1"))?.id, "203.0.113.9#0");
  // A caller from the smaller group too.
  assert.equal(streamToEvict([...others, ...flood], addressTiers("198.51.100.1"))?.id, "203.0.113.9#0");
  // The flood itself evicts nobody.
  assert.equal(streamToEvict([...others, ...flood], addressTiers("203.0.113.9")), undefined);
  // Equal groups: the caller is refused.
  assert.equal(streamToEvict([...streams("198.51.100.1", 4), ...streams("203.0.113.9", 4)], addressTiers("203.0.113.9")), undefined);
  // Two groups tied for most: the older stream of the two goes.
  const a = streams("198.51.100.1", 3, 10);
  const b = streams("203.0.113.9", 3, 5);
  assert.equal(streamToEvict([...a, ...b], addressTiers("192.0.2.1"))?.id, "203.0.113.9#0");
  assert.equal(streamToEvict([], addressTiers("192.0.2.1")), undefined);
});

test("streamToEvict: a /48 rotating through its /64s is one group, and its own /64s cannot evict each other", () => {
  const rotating = Array.from({ length: 8 }, (_, i) => streams(`2001:db8:1:${i.toString(16)}::1`, 1, i)).flat();
  // A caller from elsewhere evicts the /48's oldest.
  assert.equal(streamToEvict(rotating, addressTiers("203.0.113.9"))?.id, "2001:db8:1:0::1#0");
  // A fresh /64 of the same /48 does not.
  assert.equal(streamToEvict(rotating, addressTiers("2001:db8:1:ff::1")), undefined);
  // Tunnels opened before addresses were kept count as one "unknown" group.
  const legacy = streams("unknown", 3);
  assert.equal(streamToEvict([...legacy, ...streams("203.0.113.9", 1)], addressTiers("203.0.113.9"))?.id, "unknown#0");
});
