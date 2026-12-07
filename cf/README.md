# pill.link on Cloudflare Workers + Durable Objects

The pill.link relay (protocol v1, [`docs/protocol.md`](../docs/protocol.md)) as a Cloudflare
Worker and one Durable Object per hub, on the WebSocket Hibernation API. It hosts `pill.link`.
The Rust relay in [`crates/server`](../crates/server) stays the self-hosted one, and the way out
of Cloudflare: both speak the same protocol to the same clients.

```text
             ┌─────────────── Worker (stateless, every edge) ───────────────┐
 browser ──► │ /, /healthz, /pair/{id}: answered here                       │
 hub ──────► │ /v1/hub/connect/{id}, /v1/tunnel/{id}, /v1/hub/{id}/status ──┼──► HubRelay DO
             └───────────────────────────────────────────────────────────────┘   idFromName(hub_id)
```

| File | What |
| --- | --- |
| `src/index.ts` | the Worker: routing, `/healthz`, `/pair`, status, security headers, optional per-address rate limits |
| `src/hub_relay.ts` | `HubRelay`: auth, takeover, frames, flow control, hibernation |
| `src/auth.ts` | hub ids, origins, strict Ed25519 auth (checked against `web/test/vectors.json`) |
| `src/frame.ts` | the binary frame codec, byte for byte as `crates/protocol/src/frame.rs` |
| `src/http.ts` | pure HTTP helpers shared by both |

## Idle cost is zero

An authenticated hub with idle tunnels lets its object hibernate, and nothing wakes it:

- Connection state (hub challenge and auth state, next stream id; each tunnel's id and credit in
  both directions) lives in each socket's `serializeAttachment` (tens of bytes, well under the
  16 KiB limit), so it survives hibernation.
- The hub's heartbeat is an RFC 6455 ping; the edge answers it with a pong without waking the
  object. Browsers can send the text `ping`; `setWebSocketAutoResponse` answers `pong` the same
  way.
- No `setInterval`, no recurring alarm. The only alarm is one-shot: the 10 s auth timeout while a
  hub has not answered its challenge, deleted once none is pending. The only timer runs while device
  data waits for the hub's credit (below).

So the bill is requests and messages actually relayed, not connected time.

## Differences from the Rust relay

The wire protocol, close codes and limits are the Rust relay's defaults. What a Worker cannot do,
or need not:

| | Rust relay | Cloudflare relay |
| --- | --- | --- |
| Hub connect path | `/v1/hub/connect/{hub_id}` and legacy `/v1/hub/connect` | `/v1/hub/connect/{hub_id}` only (legacy: HTTP 400 "upgrade") |
| Relay → hub pings | binary `Ping` every 20 s, drops a silent hub after 60 s (4014) | none; a hub's RFC 6455 pings are answered by the edge |
| Device pings | WebSocket pings every 20 s; answered pings count as activity | none sent; text `ping` → `pong` at the edge; RFC 6455 pings answered by the edge |
| Idle tunnels | closed after 300 s with no traffic (4008) | kept; a dead peer is noticed when the edge closes its socket |
| Device data without credit | held back over TCP | waits in memory: 1 MiB per stream, 4 MiB per hub, else 4029; stall timeout 300 s (4008) |
| Hub → device credit | handed back when the write to the device completes; device not reading 20 s → 4008 | handed back once sent to the device socket (the runtime gives no completion), coalesced per half window |
| Per-address limits | in process | Workers rate limiting bindings (`wrangler.toml`), a minute's allowance each; per hub: takeovers (persisted), stream opens, stream cap, pings in the object |
| Relay-wide caps (hubs, tunnels, connections, buffer budget) | in process | none: each hub is its own object; Cloudflare's limits apply |
| `/healthz` | with hub and tunnel counts | `{"ok":true,"protocol":1,"version":"0.1.0"}` |
| `/metrics` | Prometheus, with a token | none (404); use Cloudflare analytics |
| Text `ping` from a device | 1003 | `pong` (edge auto-response) |

**To check on a staging deploy.** In workerd (`wrangler dev`), when the relay closes a
*hibernatable* socket (a `bye`, a takeover, a stream closed with 4000/4012/4013...), the close frame
reaches the peer at once, but the TCP connection is torn down about 10 s later. A WebSocket API's
`close` event waits for that teardown. The Rust client acts on the close frame and is not affected;
browsers see the code late. Tunnels refused at open (4004, 4029) use a short-lived non-hibernating
socket and close at once. Whether Cloudflare's edge lingers the same way needs a staging check
before `pill.link` moves.

## Develop and test

Everything heavy runs on a Boat box, never on a laptop:

```sh
(cd cf && npm ci && npm run typecheck && npm test)   # frame codec, auth vs vectors, HTTP helpers
(cd cf && npx wrangler deploy --dry-run --outdir dist)  # bundles without deploying
PILL_LINK_LIVE_SLOW=1 ./scripts/interop-cf.sh          # wrangler dev + a Rust echo hub + live tests
```

`scripts/interop-cf.sh` runs `web/test/live.test.ts` (echo, a 200 KB fragmented message, eight
tunnels at once, a device refusing the wrong hub key, an offline hub's 4004) and
`cf/test/live.test.ts` (health, pairing redirect, status, the legacy path, auth failures and the
auth timeout, takeover 4013/4012, flow control both ways, device frame rules, hub protocol errors,
RFC 6455 ping/pong and text `ping`/`pong`, and, with `PILL_LINK_LIVE_SLOW=1`, a Rust hub staying
online on edge pongs alone past three ping intervals).

## Deploying

Not from Step 1 of a change: a deploy waits for its review gate and the owner's go-ahead.
`wrangler.toml` keeps the `pill.link` custom domain commented out. When approved: uncomment the
route, check `PILL_LINK_PUBLIC_URL` is exactly the origin hubs dial (it is what they sign, and two
relays must never share an origin), then `npx wrangler deploy`. Hubs on the old self-hosted
relay keep working there; hubs need a `pill-link-client` that dials `/v1/hub/connect/{hub_id}`
before they move to this one.
