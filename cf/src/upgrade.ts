// A device's end-to-end hello carried in its WebSocket upgrade, so that the
// hub has it a round trip sooner (docs/protocol.md, "The hello in the
// upgrade"; parity with crates/protocol/src/upgrade.rs):
//
//   Sec-WebSocket-Protocol: pill-link, plk2.<base64url of the hello>
//
// The relay passes it on unread as the stream's first Data frame. Pure: no
// Workers-only imports, so cf/test runs it in Node.

import { base64urlDecode } from "./auth.ts";

/** The subprotocol answered when the carried hello was passed on. */
export const CARRIED_PROTOCOL = "pill-link";
/** Says, on a hub's status and a tunnel's upgrade, that this relay takes carried hellos. */
export const CARRIES_HEADER = "X-Pill-Relay-Hello";
/** The largest hello carried: a version 3 one with all its early data. */
export const MAX_CARRIED_HELLO = 57 + 4096;

const MOST_TEXT = Math.ceil((MAX_CARRIED_HELLO * 4) / 3);

/**
 * The hello an upgrade's `Sec-WebSocket-Protocol` carries. `null`: none, so it comes as the first message. `"malformed"`:
 * something meant as one that is not; the upgrade is refused, since the device would wait for an answer to a hello
 * nobody got. Only an offer that names {@link CARRIED_PROTOCOL} is looked at.
 */
export function carriedHello(request: Request): Uint8Array | "malformed" | null {
  const offered = (request.headers.get("Sec-WebSocket-Protocol") ?? "").split(",").map((p) => p.trim());
  if (!offered.includes(CARRIED_PROTOCOL)) return null;
  const others = offered.filter((p) => p !== CARRIED_PROTOCOL);
  const found = others.length === 1 ? /^plk([23])\.([A-Za-z0-9_-]+)$/.exec(others[0]!) : null;
  if (!found || found[2]!.length > MOST_TEXT) return "malformed";
  const hello = base64urlDecode(found[2]!);
  const magic = `PLK${found[1]}`;
  if (!hello || hello.length < 4 || [...magic].some((c, i) => hello[i] !== c.charCodeAt(0))) return "malformed";
  return hello;
}
