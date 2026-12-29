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
import { isValidRegion, OFFLINE_HEADER, type Region, REGION_HEADER, RegionCache } from "./region.ts";

/** What this isolate remembers of where hubs are. Only what a connected hub's object, or the directory, said. */
export const knownRegions = new RegionCache();

/** The object that holds a hub's connection when it dials from `region`. */
export function regionalStub(env: Env, region: Region, hubId: string): DurableObjectStub<HubRelay> {
  return env.HUB_RELAY.get(env.HUB_RELAY.idFromName(`${region}:${hubId}`), { locationHint: region });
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

/** `answer` as the caller gets it: without the relay's own header, and naming the region of the hub that answered. */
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

/**
 * Asks a hub's object, wherever the hub is, and answers what it said: the first object with the hub connected, else
 * the last that had none. `make` builds the request anew for each object asked. `repeatable`: asking again is harmless
 * (a tunnel, a status), so a guessed object that fails to answer is passed over too. Otherwise its failure is the
 * caller's at once: what it was asked may have reached the hub already.
 */
export async function askHub(
  env: Env,
  hubId: string,
  hint: Region | null,
  make: () => Request,
  options: { repeatable?: boolean } = {},
): Promise<Response> {
  const asked = new Set<Region | null>();
  const failed = new Map<Region | null, unknown>();
  const last: { offline: { answer: Response; region: Region | null } | null } = { offline: null };

  /** The hub's answer from the object in `region` (null: the canonical one), or null: it is not there. */
  const ask = async (region: Region | null): Promise<Response | null> => {
    asked.add(region);
    let answer: Response;
    try {
      answer = await (region ? regionalStub(env, region, hubId) : canonicalStub(env, hubId)).fetch(make());
    } catch (error) {
      if (!options.repeatable) throw error;
      failed.set(region, error);
      return null;
    }
    if (last.offline) discard(last.offline.answer);
    last.offline = null;
    if (!answer.headers.has(OFFLINE_HEADER)) {
      if (region) knownRegions.set(hubId, region);
      return forCaller(answer, region);
    }
    if (region) knownRegions.drop(hubId, region);
    last.offline = { answer, region };
    return null;
  };

  try {
    if (hint) {
      const answer = await ask(hint);
      if (answer) return answer;
    }
    const known = knownRegions.get(hubId);
    if (known && !asked.has(known)) {
      const answer = await ask(known);
      if (answer) return answer;
    }
    // The directory decides: what the object it names said, or failed to say, is the answer.
    const recorded = await recordedRegion(env, hubId);
    if (!asked.has(recorded)) {
      const answer = await ask(recorded);
      if (answer) return answer;
    }
    if (failed.has(recorded)) throw failed.get(recorded);
  } catch (error) {
    if (last.offline) discard(last.offline.answer);
    throw error;
  }
  if (!last.offline) throw new Error("no object answered");
  return forCaller(last.offline.answer, last.offline.region);
}

/** Whether the hub is connected to this relay now, anywhere. Throws when its objects cannot say. */
export async function hubConnected(env: Env, hubId: string, hint: Region | null): Promise<boolean> {
  const answer = await askHub(env, hubId, hint, () => new Request(`https://do/v1/hub/${hubId}/connected`), { repeatable: true });
  if (!answer.ok) throw new Error(`status ${answer.status}`);
  return ((await answer.json()) as { connected?: unknown }).connected === true;
}
