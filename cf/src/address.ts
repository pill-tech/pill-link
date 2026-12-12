// The prefixes a caller's address counts under, and which pending hub
// connection a full room gives up. Pure: no Workers-only imports, so cf/test
// runs it in Node.

/** One prefix an address counts under, and the multiple of the base cap it may hold there. */
export interface AddressTier {
  key: string;
  times: number;
}

/**
 * The prefixes a caller counts under, as the Rust relay's concurrency tiers
 * (`crates/server/src/limit.rs`): an IPv4 address on its own (also when
 * written as IPv4-mapped IPv6), and an IPv6 address by its /64 (the base cap),
 * its /56 (twice) and its /48 (four times), so rotating through the /64s of
 * one allocation buys at most four times the cap. The first tier is the
 * address's own key ({@link addressKey}); the last is its widest group.
 *
 * Anything that does not parse as an address (no header: "unknown") is one
 * key on its own, as before.
 */
export function addressTiers(ip: string): AddressTier[] {
  const groups = ip.includes(":") ? parseIpv6(ip) : null;
  if (!groups) return [{ key: ip, times: 1 }];
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const [hi = 0, lo = 0] = groups.slice(6);
    return [{ key: `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`, times: 1 }];
  }
  const hex = (gs: number[]) => gs.map((g) => g.toString(16)).join(":");
  const [a = 0, b = 0, c = 0, d = 0] = groups;
  return [
    { key: `${hex([a, b, c, d])}::/64`, times: 1 },
    { key: `${hex([a, b, c, d & 0xff00])}::/56`, times: 2 },
    { key: `${hex([a, b, c])}::/48`, times: 4 },
  ];
}

/** The tiers of an address key this module made (a pending hub's stored `ip`). */
export function keyTiers(key: string): AddressTier[] {
  return addressTiers(key.endsWith("::/64") ? key.slice(0, -"/64".length) : key);
}

/** The key a caller is limited by: IPv4, or the /64 of an IPv6 address. */
export function addressKey(ip: string): string {
  return addressTiers(ip)[0]?.key ?? ip;
}

/** An IPv6 address as its eight 16-bit groups, or null. Takes `::`, an embedded IPv4 tail and a zone. */
function parseIpv6(raw: string): number[] | null {
  const ip = raw.split("%")[0] ?? "";
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const part = (s: string | undefined): number[] | null => {
    if (!s) return [];
    const out: number[] = [];
    const pieces = s.split(":");
    for (const [i, piece] of pieces.entries()) {
      if (i === pieces.length - 1 && piece.includes(".")) {
        const octets = piece.split(".");
        if (octets.length !== 4 || !octets.every((o) => /^\d{1,3}$/.test(o) && Number(o) <= 255)) return null;
        const [o0, o1, o2, o3] = octets.map(Number) as [number, number, number, number];
        out.push((o0 << 8) | o1, (o2 << 8) | o3);
      } else if (/^[0-9a-fA-F]{1,4}$/.test(piece)) {
        out.push(Number.parseInt(piece, 16));
      } else {
        return null;
      }
    }
    return out;
  };
  const head = part(halves[0]);
  const tail = part(halves[1]);
  if (!head || !tail) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const zeros = 8 - head.length - tail.length;
  return zeros >= 1 ? [...head, ...Array<number>(zeros).fill(0), ...tail] : null;
}

/** A pending hub connection as the room sees it. */
export interface Pending {
  /** Its address key ({@link addressKey}). */
  key: string;
  /** When it connected. */
  at: number;
}

/**
 * Which pending connection makes room for a new one from `tiers`, if any.
 *
 * - The new connection's narrowest prefix already holding its share
 *   (`perAddress` × the tier's multiple) gives up its oldest.
 * - Else a full room (`room`) gives up the oldest from its most crowded group
 *   (an IPv4 address, or an IPv6 /48), so a flood from one allocation, however
 *   many /64s it rotates through, only ever evicts itself. Equal groups give
 *   up the oldest connection of all, as before.
 */
export function pendingToEvict<P extends Pending>(
  pending: readonly P[],
  tiers: readonly AddressTier[],
  perAddress: number,
  room: number,
): P | undefined {
  const byAge = [...pending].sort((x, y) => x.at - y.at);
  const tiersOf = new Map(byAge.map((p) => [p, keyTiers(p.key)]));
  for (const tier of tiers) {
    const inTier = byAge.filter((p) => tiersOf.get(p)?.some((t) => t.key === tier.key));
    if (inTier.length >= perAddress * tier.times) return inTier[0];
  }
  if (byAge.length < room) return undefined;
  const group = (p: P) => tiersOf.get(p)?.at(-1)?.key ?? p.key;
  const counts = new Map<string, number>();
  for (const p of byAge) counts.set(group(p), (counts.get(group(p)) ?? 0) + 1);
  const most = Math.max(...counts.values());
  return byAge.find((p) => counts.get(group(p)) === most);
}

/** An open device stream as the stream caps see it. */
export interface OpenStream {
  /** The address key it was opened from ({@link addressKey}). */
  key: string;
  /** When it opened. */
  at: number;
}

/**
 * The first of a caller's `tiers` already holding its share of `open`
 * streams (`perAddress` × the tier's multiple, never more than `ceiling`),
 * or undefined while the caller may open another.
 */
export function fullTier(
  open: readonly OpenStream[],
  tiers: readonly AddressTier[],
  perAddress: number,
  ceiling: number,
): AddressTier | undefined {
  const tiersOf = open.map((s) => keyTiers(s.key));
  return tiers.find((tier) => {
    const held = tiersOf.filter((ts) => ts.some((t) => t.key === tier.key)).length;
    return held >= Math.min(perAddress * tier.times, ceiling);
  });
}

/**
 * Which open stream a hub at its stream cap gives up for a new one from
 * `tiers`, if any: the oldest of the most crowded group (an IPv4 address, or
 * an IPv6 /48), and only when that group holds strictly more streams than
 * the caller's own. A caller whose group is already (one of) the most
 * crowded is refused instead, so one address can never take the last stream
 * from anyone with fewer, and rotating /64s inside one /48 buys nothing.
 */
export function streamToEvict<S extends OpenStream>(open: readonly S[], tiers: readonly AddressTier[]): S | undefined {
  const group = (s: S) => keyTiers(s.key).at(-1)?.key ?? s.key;
  const groups = open.map((s) => ({ s, g: group(s) }));
  const counts = new Map<string, number>();
  for (const { g } of groups) counts.set(g, (counts.get(g) ?? 0) + 1);
  const own = tiers.at(-1)?.key;
  const ownCount = own === undefined ? 0 : (counts.get(own) ?? 0);
  let most = 0;
  for (const [g, n] of counts) if (g !== own && n > most) most = n;
  if (most <= ownCount) return undefined;
  let victim: S | undefined;
  for (const { s, g } of groups) {
    if (g === own || counts.get(g) !== most) continue;
    if (victim === undefined || s.at < victim.at) victim = s;
  }
  return victim;
}
