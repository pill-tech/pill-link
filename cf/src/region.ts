// Where a hub's Durable Object lives. Pure: no Workers-only imports, so
// cf/test runs it in Node.
//
// Cloudflare places a Durable Object once, near the first request that names
// it, and never moves it. So a hub's connection lives in an object named for
// the region the hub dials from (`<region>:<hub_id>`, with that region as its
// locationHint), and the object named by the hub id alone is its directory: it
// keeps which region that is (src/hub_relay.ts, "the directory").

/** Cloudflare's `DurableObjectLocationHint` values this relay places hubs in. */
export const REGIONS = ["wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me"] as const;
export type Region = (typeof REGIONS)[number];

/** Where a hub goes when Cloudflare says nothing of where it is (Tor, no `request.cf`). */
export const DEFAULT_REGION: Region = "enam";

/**
 * To a hub or its devices: the region the hub is in, on hub and tunnel upgrades and its status (a coarse, non-secret
 * code; `?r=` takes it back). Never on a card, a download or an MCP answer: whoever is handed a link is told nothing of
 * where the hub is. Inside the relay: the region the Worker picked for a
 * connecting hub, always set by the Worker and never the caller's own.
 */
export const REGION_HEADER = "X-Pill-Relay-Region";
/**
 * Inside the relay only: a hub's object says no hub is connected to it, so nothing of the request reached one and the
 * Worker may ask another region. Never sent to a client.
 */
export const OFFLINE_HEADER = "X-Pill-Relay-Offline";

const KNOWN: ReadonlySet<unknown> = new Set(REGIONS);

/** Whether `r` is exactly one of {@link REGIONS}. */
export function isValidRegion(r: unknown): r is Region {
  return KNOWN.has(r);
}

/** The region a URL asks for with `?r=`, or null: none, or not one. */
export function requestedRegion(url: URL): Region | null {
  const r = url.searchParams.get("r");
  return isValidRegion(r) ? r : null;
}

/** What {@link regionOf} reads of `request.cf`. */
export interface EdgeLocation {
  continent?: unknown;
  country?: unknown;
  longitude?: unknown;
}

/** West of this longitude (the middle of the Great Plains), North America is `wnam`. */
const WNAM_LONGITUDE = -100;

// Countries whose networks are nearer another region than their continent's. By latency, not by politics.
const BY_COUNTRY = new Map<string, Region>();
const place = (region: Region, countries: string) => {
  for (const country of countries.split(" ")) BY_COUNTRY.set(country, region);
};
// Eastern Europe, the Baltics and the Balkans; Türkiye, Cyprus, the Caucasus and Central Asia, which reach the rest of
// the world through it.
place("eeur", "BG BY CZ HU MD PL RO RU SK UA EE LT LV AL BA GR HR ME MK RS SI XK TR CY AM AZ GE KZ KG TJ TM UZ");
// The Middle East, and the neighbours whose cables land in the Gulf.
place("me", "AE BH IL IQ IR JO KW LB OM PS QA SA SY YE AF PK");
// North Africa: its cables cross the Mediterranean.
place("weur", "DZ EG EH LY MA TN");

const BY_CONTINENT = new Map<string, Region>([
  ["SA", "sam"],
  ["EU", "weur"],
  ["AS", "apac"],
  ["OC", "oc"],
  ["AF", "afr"],
  ["AN", "oc"],
]);

/**
 * The region nearest to where Cloudflare says a request comes from. Deterministic: the same place is always the same
 * region. North America is split by longitude, which Cloudflare gives as text (`"-97.74"`); without one it is `enam`.
 */
export function regionOf(cf: EdgeLocation | null | undefined): Region {
  const country = typeof cf?.country === "string" ? BY_COUNTRY.get(cf.country.toUpperCase()) : undefined;
  if (country) return country;
  const continent = typeof cf?.continent === "string" ? cf.continent.toUpperCase() : "";
  if (continent === "NA") {
    const at = cf?.longitude;
    const longitude = typeof at === "number" ? at : typeof at === "string" && at.trim() !== "" ? Number(at) : Number.NaN;
    return longitude < WNAM_LONGITUDE ? "wnam" : "enam";
  }
  return BY_CONTINENT.get(continent) ?? DEFAULT_REGION;
}

/** How long a Worker isolate trusts what the directory said of a hub's region, used or not, and of how many hubs. */
export const REGION_CACHE_TTL_MS = 60_000;
export const REGION_CACHE_MAX = 4096;

/**
 * Hub id → region, in one Worker isolate's memory: least recently used out first. Reading an entry never makes it last
 * longer: it goes `ttlMs` after the time it was set with. Only a shortcut: a wrong entry costs a hop (its object says
 * it has no hub), never an answer.
 */
export class RegionCache {
  private readonly entries = new Map<string, { region: Region; at: number }>();
  private readonly max: number;
  private readonly ttlMs: number;
  constructor(max = REGION_CACHE_MAX, ttlMs = REGION_CACHE_TTL_MS) {
    this.max = max;
    this.ttlMs = ttlMs;
  }

  get size(): number {
    return this.entries.size;
  }

  get(hubId: string, now = Date.now()): Region | null {
    const entry = this.entries.get(hubId);
    if (!entry) return null;
    this.entries.delete(hubId);
    // A clock that went back must not keep an entry past its time.
    if (Math.abs(now - entry.at) >= this.ttlMs) return null;
    this.entries.set(hubId, entry);
    return entry.region;
  }

  /** `at`: when it was learned. What was learned later stays. */
  set(hubId: string, region: Region, at = Date.now()): void {
    const known = this.entries.get(hubId);
    if (known && known.at > at) return;
    this.entries.delete(hubId);
    if (this.entries.size >= this.max) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    this.entries.set(hubId, { region, at });
  }

  /** Forgets that `hubId` is in `region` (it was not there); what was learned since stays. */
  drop(hubId: string, region: Region): void {
    if (this.entries.get(hubId)?.region === region) this.entries.delete(hubId);
  }

  clear(): void {
    this.entries.clear();
  }
}
