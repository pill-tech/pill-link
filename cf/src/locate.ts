// Which Durable Object a request for a hub goes to (src/region.ts). A hub's
// connection is in the object of the region it dialed from; callers find it by,
// in order:
//
//   1. the region they name (`?r=`), and what this isolate remembers: no lookup;
//   2. the hub's directory, the object named by the hub id alone;
//   3. with no region on record, that same object: a hub connected before
//      regions, or through an older Worker during a rollout, is there.
//
// An object without the hub says so (OFFLINE_HEADER) before anything of the
// request reaches a hub, and the next place is asked. Nothing here is logged,
// and the isolate remembers hub ids and region codes only.

import type { Env, HubRelay } from "./hub_relay.ts";
import { isValidRegion, OFFLINE_HEADER, type Region, REGION_CACHE_MAX, REGION_HEADER, RegionCache } from "./region.ts";

/** {@link RegionCache}, and what it held of each hub last, however old: {@link lastSaid}. */
class KnownRegions extends RegionCache {
  private readonly last = new RegionCache(REGION_CACHE_MAX, Number.POSITIVE_INFINITY);

  /** Where the hub was when the directory last said, past its time too: only for when the directory cannot answer. */
  lastSaid(hubId: string): Region | null {
    return this.last.get(hubId);
  }

  override set(hubId: string, region: Region, at = Date.now()): void {
    super.set(hubId, region, at);
    this.last.set(hubId, region, at);
  }

  override drop(hubId: string, region: Region): void {
    super.drop(hubId, region);
    this.last.drop(hubId, region);
  }

  override clear(): void {
    super.clear();
    this.last.clear();
  }
}

/**
 * What this isolate remembers of where hubs are: only what the directory said, where the hub then was. Finding a hub
 * by a caller's `?r=`, or by what is remembered, adds nothing and renews nothing: the directory is asked again within
 * REGION_CACHE_TTL_MS, however busy the hub is.
 */
export const knownRegions = new KnownRegions();

/** The object that holds a hub's connection when it dials from `region`. */
export function regionalStub(env: Env, region: Region, hubId: string): DurableObjectStub<HubRelay> {
  return env.HUB_RELAY.get(env.HUB_RELAY.idFromName(`${region}:${hubId}`), { locationHint: region });
}

/** The name Cloudflare gave that object: a hash, so a hub's id is not kept with it ({@link objectStub} takes it back). */
export function regionalObject(env: Env, region: Region, hubId: string): string {
  return env.HUB_RELAY.idFromName(`${region}:${hubId}`).toString();
}

export function objectStub(env: Env, object: string): DurableObjectStub<HubRelay> {
  return env.HUB_RELAY.get(env.HUB_RELAY.idFromString(object));
}

/** The hub's directory, and the object that held its connection before regions. */
export function canonicalStub(env: Env, hubId: string, hint?: Region): DurableObjectStub<HubRelay> {
  return env.HUB_RELAY.get(env.HUB_RELAY.idFromName(hubId), hint && { locationHint: hint });
}

/** The region on record for a hub; null: none. An object still on code from before regions answers 404: none. */
async function recordedRegion(env: Env, hubId: string): Promise<Region | null> {
  const answer = await canonicalStub(env, hubId).fetch(new Request(`https://do/v1/hub/${hubId}/region`));
  if (answer.status === 404) {
    await answer.body?.cancel();
    return null;
  }
  if (!answer.ok) throw new Error(`status ${answer.status}`);
  const region = ((await answer.json()) as { region?: unknown } | null)?.region;
  return isValidRegion(region) ? region : null;
}

/** Lets go of an answer another one replaces: its socket is closed, its body never read. */
function discard(answer: Response | null): void {
  if (!answer) return;
  const socket = (answer as { webSocket?: WebSocket | null }).webSocket;
  try {
    if (socket) {
      socket.accept();
      socket.close(1000, "");
    } else {
      answer.body?.cancel().catch(() => {});
    }
  } catch {
    // Already closed.
  }
}

/** `answer` as the caller gets it: without the relay's own header, and naming `region` when the hub answered from there. */
function forCaller(answer: Response, region: Region | null): Response {
  const online = !answer.headers.has(OFFLINE_HEADER);
  const out =
    answer.status === 101
      ? new Response(null, { status: 101, webSocket: answer.webSocket, headers: new Headers(answer.headers) })
      : new Response(answer.body, answer);
  out.headers.delete(OFFLINE_HEADER);
  if (online && region) out.headers.set(REGION_HEADER, region);
  return out;
}

/** `answer` with the region its hub was placed in, for a hub that connects. */
export function placedIn(answer: Response, region: Region): Response {
  return forCaller(answer, region);
}

/** What an object answered, as it did, and its region (null: the canonical object). */
interface Found {
  answer: Response;
  region: Region | null;
}

/** Whether the hub is where `found` was asked; if not, that it was there is forgotten. */
function isHere(hubId: string, found: Found): boolean {
  const here = !found.answer.headers.has(OFFLINE_HEADER);
  if (!here && found.region) knownRegions.drop(hubId, found.region);
  return here;
}

/** What {@link askHub} may do for a request. */
export interface AskOptions {
  /** Asking again is harmless (a tunnel, a status): a guessed object that fails to answer is passed over too. */
  repeatable?: boolean;
  /** The caller is told the region of the hub that answered ({@link REGION_HEADER}). */
  named?: boolean;
}

/** {@link askHub}'s search, and where it ended. */
async function find(env: Env, hubId: string, hint: Region | null, make: () => Request, repeatable: boolean): Promise<Found> {
  const asked = new Set<Region | null>();
  const failed = new Map<Region | null, unknown>();
  const last: { offline: Found | null } = { offline: null };

  /** The hub's answer from the object in `region` (null: the canonical one), or null: it is not there. */
  const ask = async (region: Region | null): Promise<Found | null> => {
    asked.add(region);
    let answer: Response;
    try {
      answer = await (region ? regionalStub(env, region, hubId) : canonicalStub(env, hubId)).fetch(make());
    } catch (error) {
      if (!repeatable) throw error;
      failed.set(region, error);
      return null;
    }
    if (last.offline) discard(last.offline.answer);
    last.offline = null;
    const found = { answer, region };
    if (isHere(hubId, found)) return found;
    last.offline = found;
    return null;
  };

  try {
    if (hint) {
      const found = await ask(hint);
      if (found) return found;
    }
    const known = knownRegions.get(hubId);
    if (known && !asked.has(known)) {
      const found = await ask(known);
      if (found) return found;
    }
    // The directory decides: what the object it names said, or failed to say, is the answer.
    const at = Date.now();
    const before = knownRegions.lastSaid(hubId);
    let recorded: Region | null;
    try {
      recorded = await recordedRegion(env, hubId);
    } catch (error) {
      // It cannot say: where it last said the hub was, for this request alone. The next one asks it first again. If the
      // hub is not there, nobody can say where it is, nor that it is offline.
      const found = before && !asked.has(before) ? await ask(before) : null;
      if (found) return found;
      throw error;
    }
    if (before && before !== recorded) knownRegions.drop(hubId, before);
    if (!asked.has(recorded)) {
      const found = await ask(recorded);
      // Known since the directory was asked: the hub's own answer (a card's, say) may have taken long.
      if (found && recorded) knownRegions.set(hubId, recorded, at);
      if (found) return found;
    }
    if (failed.has(recorded)) throw failed.get(recorded);
  } catch (error) {
    if (last.offline) discard(last.offline.answer);
    throw error;
  }
  if (!last.offline) throw new Error("no object answered");
  return last.offline;
}

/**
 * Asks a hub's object, wherever the hub is, and answers what it said: the first object with the hub connected, else
 * the last that had none. `make` builds the request anew for each object asked. Unless it is `repeatable`, an object
 * that fails to answer is the caller's failure at once: what it was asked may have reached the hub already.
 */
export async function askHub(
  env: Env,
  hubId: string,
  hint: Region | null,
  make: () => Request,
  options: AskOptions = {},
): Promise<Response> {
  const { answer, region } = await find(env, hubId, hint, make, options.repeatable === true);
  return forCaller(answer, options.named ? region : null);
}

/** Whether the hub is connected to this relay now, and in which region (null: its canonical object). */
export async function locateHub(env: Env, hubId: string, hint: Region | null): Promise<{ connected: boolean; region: Region | null }> {
  const { answer, region } = await find(env, hubId, hint, () => new Request(`https://do/v1/hub/${hubId}/connected`), true);
  if (!answer.ok) throw new Error(`status ${answer.status}`);
  return { connected: ((await answer.json()) as { connected?: unknown }).connected === true, region };
}

/**
 * Hands `request` to the object {@link locateHub} found, and to no other: its body streams from the caller and can be
 * read once only. A hub that has left since is offline for it.
 */
export async function askOnce(env: Env, hubId: string, region: Region | null, request: Request): Promise<Response> {
  const answer = await (region ? regionalStub(env, region, hubId) : canonicalStub(env, hubId)).fetch(request);
  isHere(hubId, { answer, region });
  return forCaller(answer, null);
}

/** Whether the hub is connected to this relay now, anywhere. Throws when its objects cannot say. */
export async function hubConnected(env: Env, hubId: string, hint: Region | null): Promise<boolean> {
  return (await locateHub(env, hubId, hint)).connected;
}
