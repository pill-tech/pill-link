# pill.link on Cloudflare Workers + Durable Objects

The pill.link relay (protocol v1, [`docs/protocol.md`](../docs/protocol.md)) as a Cloudflare
Worker and one Durable Object per hub, on the WebSocket Hibernation API. It hosts `pill.link`, and
deploys to your own Cloudflare account in one click (see [Deploying](#deploying)). The Rust relay
in [`crates/server`](../crates/server) runs anywhere else, and is the way out of Cloudflare: both
speak the same protocol to the same clients.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/pill-tech/pill-link/tree/main/cf)

```text
             ┌─────────────── Worker (stateless, every edge) ───────────────┐
 browser ──► │ /, /healthz, /pair/{id}, /secret/{id}, /.well-known/*: here  │
 hub ──────► │ /v1/hub/connect/{id}, /v1/tunnel/{id}, /v1/hub/{id}/status ──┼──► HubRelay DO
             └───────────────────────────────────────────────────────────────┘   <region>:<hub_id>
```

A hub's object is made in the region the hub dials from. The object named by the hub id alone is its
directory: it keeps which region that is, for callers that do not name it (docs/protocol.md,
"Regions"), and after a move the region the hub left, until the object it moved to has stored that.

| File | What |
| --- | --- |
| `src/index.ts` | the Worker: routing, `/healthz`, `/pair`, `/secret` (to `PILL_LINK_SECRETS_URL`, else `PILL_LINK_APP_URL/secret`), status, security headers, optional per-address rate limits |
| `src/hub_relay.ts` | `HubRelay`: auth, takeover, frames, flow control, hibernation |
| `src/region.ts` | the nine region codes, which one a request comes from, `?r=`, and what an isolate remembers of where hubs are (4,096 hubs, each for 60 s from when the directory was asked, however often it is used; past that only for a request the directory cannot answer) |
| `src/upgrade.ts` | a device's hello carried in its tunnel's upgrade (docs/protocol.md, "The hello in the upgrade") |
| `src/locate.ts` | which object a request for a hub goes to: the region the caller names, the one remembered, then the directory's |
| `src/auth.ts` | hub ids, origins, strict Ed25519 auth (checked against `web/test/vectors.json`) |
| `src/frame.ts` | the binary frame codec, byte for byte as `crates/protocol/src/frame.rs` |
| `src/http.ts` | pure HTTP helpers shared by both, `secretRedirect` (where `/secret` sends a browser) among them |
| `src/address.ts` | the prefixes an address counts under (IPv4; IPv6 /64, /56, /48) and which pending hub a full room gives up |
| `src/mcp.ts` | the MCP bridge's rules: paths, headers both ways, the authorization page's CSP, request bodies in pieces (see [MCP](#mcp)) |
| `src/agent_skill.ts` | `/agent/SKILL.md` and `/agent/pill-agent.mjs`, bundled |
| `src/well_known.ts` | the mobile apps' claim on `/pair/*`: `apple-app-site-association` and `assetlinks.json` (see [App links](#app-links)) |
| `src/metrics.ts` | optional zero-knowledge lifecycle metrics to Workers Analytics Engine (see [Metrics](#metrics)) |

## App links

Two association files let the Pill apps open `/pair/{hub_id}` links themselves instead of in a
browser. Both answer GET and HEAD with `200 application/json`, `Cache-Control: public, max-age=3600`,
and never a redirect (Apple's and Google's verifiers follow none):

| Path | What |
| --- | --- |
| `/.well-known/apple-app-site-association` | iOS Universal Links: `/pair/*` (iOS 13+ `components` and the older `paths`) for each id in `APPLE_APP_IDS` (comma-separated `TEAMID.bundle.id`; unset: `3GZZD2DPDP.dev.pill.app`) |
| `/.well-known/assetlinks.json` | Android App Links: `dev.pill.app` with `delegate_permission/common.handle_all_urls`, for each SHA-256 signing fingerprint in `ANDROID_APP_LINK_SHA256_FINGERPRINTS` (comma-separated, `AB:CD:…` or 64 bare hex digits); unset: `[]` |

Malformed entries in either setting are left out, never served. With Play App Signing, the
fingerprint is the app signing key's (Play Console › Test and release › App integrity), plus the
upload key's for builds installed outside Play. A self-hosted relay serves the same files for its
own origin; they matter only to an app whose entitlements name that origin.

## Idle cost is zero

An authenticated hub with idle tunnels lets its object hibernate, and nothing wakes it:

- Connection state (hub challenge and auth state, next stream id; each tunnel's id and credit in
  both directions) lives in each socket's `serializeAttachment` (tens of bytes, well under the
  16 KiB limit), so it survives hibernation. What traffic changes (credit, counts, when the hub was
  last heard) is kept in memory and written within 2 s, never once per frame: the one-shot timer
  that writes it keeps the object awake until then, so nothing is lost to a hibernation. Opens,
  closes and auth are written at once.
- The hub's heartbeat is an RFC 6455 ping; the edge answers it with a pong without waking the
  object. Browsers can send the text `ping`; `setWebSocketAutoResponse` answers `pong` the same
  way.
- No `setInterval`, no recurring alarm. Alarms are one-shot: the 10 s auth timeout while a hub has
  not answered its challenge, a 10 s liveness probe of a quiet hub (only when a tunnel opens or its
  status is asked), the expiry of the hub's takeover bucket about 30 s after it last connected, and,
  only when a call between objects failed, another try at telling the hub's directory where it is
  (every 10 s while the hub is connected) or a region it left that it moved. The latter goes on with
  the hub gone, so its waits double from 10 s to 5 minutes at most (about 12 wakes an hour for a
  region that never answers); a new move or connection of the hub starts them over, and it ends once
  the region answers. The directory sets such an alarm at every move, 10 s ahead, and clears it as
  soon as the object the hub moved to has stored the region it left; if that word is lost (an object
  was reset), the directory tells the region itself, with the same waits.
  The pump runs only while bytes are in flight: unsent in a socket's buffer (`bufferedAmount`), or
  waiting for the hub's credit; credit for what drained at once goes back with the frame itself.
  Its beat backs off to 64 ms at most, so its timer (which keeps the object from hibernating, and
  so billed) outlives the last bytes' drain by at most that. Bytes leaving a socket mid-frame count
  as progress, so it stays at its fastest beat (2 ms) while a large frame drains, and new bytes in
  flight bring a backed-off beat forward.
- **A hub that times out, with no other peer, costs nothing after it.** A `bye` or close queued on
  a black-holed socket keeps the object's WebSocket pump awake (and billed, 60 s a minute) until
  TCP gives up on it, 8 to 15 minutes later (`workerd#8243`; `setHibernatableWebSocketEventTimeout`
  does not bound it). So a hub that timed out (no answer to its challenge, no answer to a liveness
  probe, or not reading its socket for the write timeout) is sent no `bye`. Once no peer is left
  (no hub socket still authenticating or authenticated, no open tunnel), the object sets its alarm
  to what is still due, makes that durable (`storage.sync()`), and resets at once with
  `ctx.abort(reason, { retryAlarm: false })`, which drops the stuck write. A healthy hub or a hub
  still within its auth time keeps the object (and the dead socket is left to the runtime).
  Tunnels of a hub that timed out may see an abnormal close (1006) instead of 4012 when the reset
  beats their close frame; they reconnect as for any lost connection and see 4004 until the hub is
  back.
- **A dead socket among healthy peers costs nothing for long either.** Closes the relay starts
  while peers stay on are watched, each with its own deadline: its peer has 10 s
  (`PILL_LINK_CLOSE_CONFIRM_MS`) to answer it. Watched are the old socket of a hub replaced by its
  own reconnect (4013), a hub that missed its probe or stopped reading while its successor
  authenticates, and the closes of established tunnels (the hub has had a grant back on the
  stream, or has sent it 512 KiB that drained or are in flight) that the hub asked for, that its
  data or credit caused, or that its going took along. A tunnel closed for its own fault (a text,
  empty or oversized frame, a full queue, its rate) or evicted at the stream cap is never watched,
  nor is a tunnel that never carried a real transfer: anyone who knows a hub id can open one, and it
  must not be able to drop the hub. Nor are closes to hubs still authenticating. One one-shot
  timer, armed for the earliest deadline, covers them all, and the last answer clears it, so a
  healthy close leaves nothing behind. A close still unanswered past its deadline, or an
  established device that has stopped reading while its hub is online (4008), marks the socket
  dead. The hub is told (Close), and once no tunnel is open the object resets as above: its alarm
  set to what is still due and made durable, the hub's `hub_offline` point written when metrics are
  on, then `ctx.abort`. Nothing is given up before a last check that no tunnel opened meanwhile; if
  one did, the attempt is abandoned and the reset waits for it to close. A device that stopped
  reading is sent no close (it would queue behind what it never read) and with no other tunnel open
  the reset is immediate; when the reset does not happen, it gets its 4008 after all. An open tunnel
  is never interrupted for it: the reset waits for the last one to close. A connected hub goes with
  the object and reconnects, so the reset happens at most once every 2 minutes, longer than a hub's
  reconnect backoff (`shed` in storage); a dead socket within that time is left to the runtime.

So the bill is requests and messages actually relayed, not connected time.

### Fair use and memory

- **Per-hub byte bucket.** The data a hub's tunnels carry, both ways together, is bounded by a
  lazily refilled token bucket in the object's memory: 2 GiB at once, then 100 MiB/s
  (`PILL_LINK_HUB_BYTES_BURST`, `PILL_LINK_HUB_BYTES_PER_SEC`; 0 or unset keeps these defaults).
  It refills only when bytes are taken, with no timer or alarm, so idle hubs still cost nothing;
  a hibernation starts it full again. A frame past it closes only its own stream, 4029 "hub
  transfer rate limit"; the hub and its other tunnels carry on. Normal transfers never reach it.
- **Memory ceiling.** Bytes written to a socket and not yet sent count toward the object's
  128 MiB isolate (`workerd#8477`), so the three tunnel budgets stay within 48 MiB together: hub
  data not yet drained to devices 28 MiB, device data waiting for the hub 12 MiB, the hub socket's
  unsent bytes 8 MiB (48 MiB). Card bodies waiting for their callers have a budget of their own,
  8 MiB, never the tunnels' (56 MiB in all).
- **Concurrency.** Hub → device: a stream opens with a 4 MiB window and grows to 8 MiB. What streams
  have past 2 MiB each comes out of 12 MiB per hub; once that is spent, a stream opens with what is
  left, never under 2 MiB. So 8 streams downloading at once are in full flight (two grown to 8 MiB
  and six at 2 MiB, or six at their 4 MiB Open window and two at 2 MiB), or 14 at 2 MiB each, before
  the next frame is refused (4029 "relay buffer full"). Device → hub: what the hub has credited goes
  on into its socket (8 MiB unsent at most), and 12 MiB more waits here: 3 lines uploading 512 KiB
  pieces with 6 MiB each unanswered (18 MiB) fit in those 20 MiB, toward a hub that has stopped
  reading. Past it, the stream holding the most is closed (4029).

### Billing alerts (recommended for a hosted relay)

Set these in the Cloudflare dashboard (Notifications → Usage-based billing) on the account that
runs the relay, scaled to its number of hubs:

| Metric | Alert at | Why |
| --- | --- | --- |
| Durable Objects duration (GB-s, daily) | 2× the trailing 7-day daily mean, and an absolute floor of 50,000 GB-s/day | A stuck object (a dead socket's pump, a pump that never stops) bills 60 s a minute; idle hubs bill nothing |
| Durable Objects requests (daily; incoming WebSocket messages count 1 per 20) | 2× the 7-day mean | Traffic surges or a looping client; 512 KiB frames halve messages per byte |
| Workers requests (daily) | 2× the 7-day mean | Connect or tunnel storms past the rate limiting bindings |
| Monthly spend (Billing → Budget alerts) | 50 %, 80 % and 100 % of the month's budget | A backstop for everything above |

Duration is what an idle relay must never accrue: a daily DO duration well above what the day's
transfers explain points at objects kept awake without traffic.

## Cards

`/c/{hub_id}/{token}[/og.png|/unlock|/action|/assets/…]` serves a hub's cards: public pages,
previews and files anyone with the link opens without Pill (docs/protocol.md, "Cards"). **They are
off unless turned on:** with neither `PILL_LINK_CARDS_ORIGIN` set nor
`PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1` (or `true`), `/c/…` is a 404 that spends no limiter call and
wakes no hub's object. Turned on, the Worker limits them per address (`CARD_LIMITER`, 60 a minute, before the hub id is read), moves
them to `PILL_LINK_CARDS_ORIGIN` when it is set (308; that host answers only cards and
`/healthz`), and refuses what the protocol does not allow (404, 405, 413, 414, 431) without
waking the hub. The hub's object asks the hub over its connection (`CardOpen`, answered by
`CardHead` and `Data`) and streams the answer back; nothing is stored but the unlock guard's
counts. Only hubs that dialed with `?cards=1` are asked; any other, or none, gets a static 503
("This Pill Hub is offline — try again shortly", `Retry-After: 30`).

Every card answer carries a sandboxed CSP (`sandbox allow-scripts allow-forms`, framed only by the
relay and `PILL_LINK_APP_URL`'s origin, no `X-Frame-Options`), `Referrer-Policy: no-referrer` and
`X-Robots-Tag: noindex, nofollow`; unlocks, POSTs, requests with cookies, answers the hub marks
(`x-pill-card-auth`, `x-pill-card-private`) and errors are `no-store`. Of the hub's own headers
only an allowlist passes (`content-type`, `content-length`, `content-range`, `accept-ranges`,
`content-language`, `content-disposition`, `cache-control`, `etag`,
`last-modified`, `expires`, `vary`, and `location` and `set-cookie` as rewritten): every
hub's cards share one origin, so `NEL`, `Report-To`, `Clear-Site-Data` and the like never pass. A
card redirects only within itself, and its forms reach only itself (`form-action`).

`POST …/unlock` passes a brute-force guard first: per card and address tier (IPv4, or IPv6 /64,
/56 ×2, /48 ×4), 5 failures lock 60 s, 10 lock 15 min, 15 lock 1 h, 20 and on lock 24 h; 30
failures from anywhere in 15 min cool the whole card down for 15 min. A held-back unlock is a 429
with `Retry-After` at the edge, never passed to the hub. The hub says how a password went with
`x-pill-card-auth: ok|fail`; an attempt counts as a failure while it is in flight, so parallel
guesses cannot slip past a lock.

Card bodies wait in the object only for their callers, within a budget of their own (8 MiB per
hub, never the tunnels': a caller that stops reading can never shed a tunnel), each within its
256 KiB CardOpen window. A card is cut off (4008) when its caller leaves a waiting body unread for
30 s, also after the hub finished it, and when it has been open 300 s in all, however steadily the
hub trickles; it counts against the hub's card cap (64, and never more than a quarter of
`PILL_LINK_MAX_STREAMS`, at least 1) until its caller has read the last byte. A HEAD, 204, 205 or
304 ends its stream as soon as the head is passed on. The hub's `set-cookie` is rewritten for the
card alone (no `Domain`, a `Path` at or below `/c/<hub_id>/<token>` of at most 1,024 bytes, parts
trimmed of spaces and tabs only, at most 4 cookies of 4 KiB; callers send back at most 4 KiB of
`cookie`, so a hub keeps a card's cookies under that in all), as docs/protocol.md "Cookies" says.

Guard records are swept a page (128) at a time, at most 16 pages an alarm: a pass that has more
to read keeps its cursor and the earliest expiry so far in storage (`cg-pass`), and the next alarm,
5 s on, resumes there; a finished pass recounts the records (`cg-count`) and arms the alarm for the
earliest expiry it saw. Only records the sweep changed are written back. One hub's object stores
at most 1,000 records; past that a new card's unlocks are still guarded, in memory only (lost to
a hibernation), never refused: only `fail` verdicts on the hub's own real protected cards make
records that last, so only the hub itself can fill its own.

**Production needs a cards origin.** Without `PILL_LINK_CARDS_ORIGIN`, any hub's pages and forms
appear at `https://<relay>/c/…`, the domain every pairing link uses. A subdomain of the relay
(`cards.pill.link`) is still same-site with it and the app; prefer an origin on a separate
registrable domain. With it unset (and no opt-in) the code answers 404 to every card, so a deploy of
`main` never turns cards on at pill.link by accident: the owner turns them on by setting a cards
origin at deploy. A self-hosted relay that wants cards on its own origin sets
`PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1`. A cards origin that is the configured public URL's or the
app's counts as unset; it is never compared with the origin a request came in on.

Cards are not end to end encrypted: the relay reads them, as any HTTPS proxy would.

## Downloads

`/d/{hub_id}/{token}[/{filename}]` (`GET` and `HEAD`) is a one-shot download link a hub hands out
(docs/protocol.md, "Downloads"), always on whatever the cards settings. Where it is served:

| Host | with no `PILL_LINK_DOWNLOADS_ORIGIN` | with one |
| --- | --- | --- |
| the downloads origin's | | served; every other path but `/healthz` is a 404 |
| the relay's own | served | 404, or a 307 to the downloads origin with `PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN=1` (or `true`) |
| `PILL_LINK_CARDS_ORIGIN`'s | 404 | 404 |

**A hosted relay should set a downloads origin**, on a separate registrable domain and with a custom
domain route of its own beside the relay's: a file any hub shares can be flagged as malware, and
served from the relay's domain it can put that domain, and with it every pairing link, on a
blocklist. The redirect is for links handed out before the origin was set. It is sent before the
hub's object is asked, so a one-shot link is not spent on it, and its target is only ever the
configured origin and the link's checked path (no query). A downloads origin that is malformed (a
trailing dot included), or on the hostname of the configured public URL, the app, the cards origin or
the secret form, whatever the port, **fails closed**: `/d/…` is a 404 everywhere, never a file from
the relay's own origin. Cloudflare delivers a hostname's other HTTPS ports (`:8443`, `:2053`) to the
Worker too: a downloads or cards origin with no port of its own is held to its routes on all of them.

pill.link's is `https://dl.pillusercontent.com`, on the same Worker and objects, with the redirect off:
`https://pill.link/d/…` is a 404 ([below](#pilllink)).

The Worker limits downloads per address with cards (`CARD_LIMITER`, before the hub id is read; no
binding of its own; a redirect and the download it leads to count one each), refuses anything else
(405 with `Allow: GET, HEAD`, 404 for any other path shape, 414 past 2,048 bytes of query, which
is otherwise dropped) without waking the hub, and hands the hub's object a `/d` head with only
`range` and `if-range`. Only hubs that dialed with `?downloads=1` are asked (apart from
`?cards=1`); any other, or none, gets a plain-text 503 with `Retry-After: 5`.

The file streams over a card stream within a 2 MiB window (`DOWNLOAD_WINDOW`; less while the hub has others open; cards get 256 KiB),
so a download moves about `window / RTT` (2 MiB at 100 ms: ~20 MiB/s), from the same 8 MiB budget
and per-hub card cap, for at most `PILL_LINK_DOWNLOAD_LIFETIME_SECS` (60 to 14,400; 1,800 by
default), up to `PILL_LINK_MAX_DOWNLOAD_BYTES` (1 MiB to 16 GiB, 2 GiB by default); both are
`[vars]` settings, unset in `wrangler.toml`. A larger declared `content-length` is a 502 before any
byte; a larger stream is cut off (4029). Every answer carries
`Content-Security-Policy: sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
`nosniff`, `Cache-Control: private, no-store`, `X-Robots-Tag: noindex, nofollow` and none of the
hub's cookies, redirects or links; an active or malformed `Content-Type` (HTML, XML, SVG, scripts,
`multipart/*`, several types) goes out as `application/octet-stream`, and anything but an
`attachment` disposition as `attachment` (with the link's filename). Nothing is stored.

## MCP

`/mcp/{hub_id}`, the OAuth endpoints below it and its two discovery documents under `/.well-known/`
are a hub's MCP server, for agents that can only be given a URL (docs/protocol.md, "MCP"), always on,
on the relay's own host alone. The Worker limits them per address (`MCP_ADDRESS_LIMITER`, 3,000 a
minute, before the hub id is read), then per address and hub (`MCP_LIMITER`, 300 a minute;
`CARD_LIMITER` while it is unbound), since a hosted agent's many users share its addresses. It answers
preflights and refuses what the protocol does not allow without waking the hub. Only hubs that dialed
with `?mcp=1` are asked.

**The OAuth authorization page needs an origin of its own.** `/mcp/{hub_id}/oauth/authorize` is a
page a hub writes, and anyone can register a hub, so it is a 404 that wakes no hub until
`PILL_LINK_MCP_AUTHORIZE_ORIGIN` is set: an origin on a separate registrable domain, with a custom
domain route of its own beside the relay's. That host answers only those pages and `/healthz`, and the
relay's own answers 404 to them, never a redirect. A malformed one, or one on the hostname of the
public URL, the app, the secret form, the cards or the downloads origin, **fails closed**: a 404
everywhere. A self-hosted relay whose hubs are all its owner's may set
`PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN=1` instead. Until one is set, agents that sign in with OAuth
cannot connect; those given a key can. pill.link's is to be `https://auth.pillusercontent.com`: the
steps are in `wrangler.toml`, in the order they must be deployed.

A body's first 64 KiB goes in `CardOpen`; the rest is streamed through the Worker and the object, a
64 KiB piece at a time and only as the hub's socket drains, so a 4 MiB upload never waits in memory
whole. The first part has 30 s to arrive and the rest 60 s more. A hub takes 8 such uploads at once, 2
from one address, so that nobody who knows its id can hold them all. Answers wait in the cards' 8 MiB budget. The caller's `Authorization` is in the request head
the object passes on, and nowhere else.

`/agent/SKILL.md` and `/agent/pill-agent.mjs` are static files bundled in
`src/agent_skill_assets.ts`. After changing them in `crates/server/agent-skill/`, or to take new ones
from Pill's `pill/agent-skill`, run `node scripts/sync-agent-skill.mjs [<dir>]`.

## Differences from the Rust relay

The wire protocol and close codes are the Rust relay's. Its limits are larger (protocol v1 lets a relay announce
its own): `max_frame` 512 KiB + 64 (17 KiB on the Rust relay), so hubs that read it may agree 512 KiB fragments
with their devices (`PLK2`, docs/protocol.md; hubs and devices that top out at 256 KiB agree 256 KiB, and `PLK1`
peers keep 16 KiB), and an 8 MiB `window`, so one stream can keep a long leg full. What a Worker cannot do, or need
not:

| | Rust relay | Cloudflare relay |
| --- | --- | --- |
| Hub connect path | `/v1/hub/connect/{hub_id}` and legacy `/v1/hub/connect` | `/v1/hub/connect/{hub_id}` only (legacy: HTTP 400 "upgrade") |
| Relay → hub pings | binary `Ping` every 20 s, drops a silent hub after 60 s (4014) | none while idle; a hub's RFC 6455 pings are answered by the edge. A hub quiet for a ping interval gets one `Ping` frame when a tunnel opens or its status is asked, and 10 s to answer (else 4014, tunnels 4012) |
| Device pings | WebSocket pings every 20 s; answered pings count as activity | none sent; text `ping` → `pong` at the edge; RFC 6455 pings answered by the edge |
| Idle tunnels | closed after 300 s with no traffic (4008) | kept; a dead peer is noticed when the edge closes its socket |
| Window toward devices | the `window` of `welcome`, fixed | the Open frame's 4 MiB (less once the hub's growth is spent, never under 2 MiB: two 512 KiB frames, as a hub agrees a fragment only when two of its sealed frames fit), grown to 8 MiB at the first grant, while what every stream has past 2 MiB together stays within 12 MiB per hub. A stream that sends its device nothing for 10 s gives its growth back, and one that has yet to carry a real transfer does when another needs it (a hub adds any Window credit it gets to its own; only data past the grown window ends a stream, 4000) |
| Device data without credit | held back over TCP | waits in memory: 8 MiB per stream and 12 MiB per hub, else 4029 "relay buffer full". A full hub budget closes the stream holding the most (the sender itself when no other holds strictly more than it would), so one flooding device cannot keep others from queueing. Nothing of it sent on for 300 s → 4008 "the hub is not reading" |
| Hub data not yet drained to devices | held back over TCP | its own budget of 28 MiB per hub (8 streams in full flight: 8 × 2 MiB and the 12 MiB of growth they share; each stream's window already bounds it), else that stream 4029 "relay buffer full". Device data never counts against it, so devices flooding the hub cannot end the hub's streams to anyone else |
| Hub → device credit | handed back when the write to the device completes; device not reading 45 s → 4008 | handed back as the bytes drain from the device socket (`bufferedAmount`), checked as each hub frame is forwarded and by the pump only while some have not drained, coalesced per quarter window; nothing drained for 45 s → 4008 "the device is not reading". A `bufferedAmount` the relay cannot read (not a finite number ≥ 0, or a throwing getter) counts as nothing drained: 4008 "the relay cannot read the device socket's buffer" |
| Hub not reading | write timeout 45 s → 4014 | device data waits while the hub socket has 8 MiB unsent; nothing drained for 45 s → 4014 "the hub is not reading", with no `bye` (it would only queue behind what the hub never took). A `bufferedAmount` the relay cannot read counts as full, and a count becoming readable again is not progress: 4014 "the relay cannot read the hub socket's buffer" |
| Device message larger than `max_frame` | refused at its frame header (1009) | the runtime reads the whole message first (up to 32 MiB), then 1009 |
| Per-address limits | in process | Workers rate limiting bindings (`wrangler.toml`), a minute's allowance each, keyed like the Rust relay's rates (IPv4 address or IPv6 /64): hub connects (`HUB_CONNECT_LIMITER`, 30), tunnel opens (`TUNNEL_LIMITER`, 120), status (`STATUS_LIMITER`, 60) and pairing links (`PAIR_LIMITER`, 60; 429 "too many pairing requests", checked before the id, the metrics point and the redirect) and secret links (`SECRET_LIMITER`, 60, a namespace of its own so neither link spends the other's allowance; `/secret/{hub_id}`, 429 "too many requests", checked before the id, and no metrics point). Pushes have two of their own (`PUSH_LIMITER`, `PUSH_UNCONNECTED_LIMITER`; docs/push-protocol.md, "Limits"), which **fail closed**: 503 `limiter_unavailable`. The others **fail open** on purpose: with a binding unset, or a call to it throwing (Rate Limiting unavailable), the request goes through. They are a first line against floods, not a security boundary: every path behind them is bounded on its own, and a Rate Limiting outage must not take pairing, secret links, status and tunnels down with it. Per hub, in the object: takeovers (persisted), stream opens, the stream caps, pings |
| Open tunnels per hub | 256 streams per hub (`max_streams_per_hub`). Per address the cap is **relay-wide**, across every hub: `max_tunnels_per_ip` 128 per IPv4 address or IPv6 /64 (256 per /56, 512 per /48), refused at the upgrade with HTTP 429 "too many open tunnels from this address" (`crates/server/src/tunnel.rs`). It never evicts an open tunnel | Per hub (each hub is its own object; nothing is relay-wide): 256 streams per hub (`maxStreams`), and per address 32 per IPv4 address or IPv6 /64, 64 per /56 and 128 per /48 (never above `maxStreams`; IPv4-mapped IPv6 counts as its IPv4 address). Refusals are 4029 on an accepted socket, not HTTP 429. Below the hub's cap, a caller past its share gets 4029 "too many streams to this hub from this address". **At** the hub's cap a caller past its share gets 4029 "too many streams to this hub" and evicts nothing. Otherwise, at the cap, the hub **evicts**: the oldest tunnel of the most crowded group (an IPv4 address or IPv6 /48) is closed with 4029 "evicted: hub at stream limit" (the hub gets `Close`) to admit a caller from a group holding strictly fewer; when no group holds more than the caller's, the caller gets 4029 "too many streams to this hub". The eviction is decided before any rate is spent and done only once the caller's address and hub open rates let it in |
| Hubs still authenticating | 256 relay-wide; concurrency caps per address count each IPv6 /56 (2×) and /48 (4×) too | 16 per hub id, 4 per address, 8 per IPv6 /56 and 16 per /48. A full share gives up its own oldest; a full room gives up the oldest from its most crowded group (an IPv4 address or IPv6 /48), so one allocation rotating through its /64s only evicts itself. Either way 4029 "too many hubs authenticating" |
| Relay-wide caps (hubs, tunnels, connections, buffer budget) | in process | none: each hub is its own object; Cloudflare's limits apply |
| `/healthz` | with hub and tunnel counts | `{"ok":true,"protocol":1,"version":"0.1.0"}` |
| `/metrics` | Prometheus, with a token | none (404); use Cloudflare analytics, and the optional lifecycle points of [Metrics](#metrics) |
| Text `ping` from a device | 1003 | `pong` (edge auto-response) |
| Text `ping` from a hub after `welcome` | 4000 (unexpected text) | `pong` (the same auto-response covers every socket of the object) |
| Card bodies (`/c/…`) | streamed as the hub sends them, within the CardOpen window; 2 MiB per hub and 16 MiB relay-wide of their own | wait in the object until the caller reads them, at most CardOpen's 256 KiB window per card and within an 8 MiB card budget of their own, never the tunnels' (else cut off, 4029 "card buffer full"); cut off after 30 s unread or 300 s in all; at most 64 cards at once per hub (never more than a quarter of the stream cap), counted until the caller has read the last byte, sharing the hub's stream cap with tunnels (503 busy past it); off (404) without a cards origin or `PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN` |
| Card unlock guard | in memory, gone on restart | one record per card in the hub's object storage, under a SHA-256 of `<hub_id>/<token>` (never the token), deleted by a one-shot alarm once nothing in it matters (24 h after the last failure or lock end) |
| Logs and storage | short id prefixes in its own log; nothing on disk | no logs of its own, Workers Logs off; per hub id, a takeover bucket in DO storage until full again (~30 s), the time of the last dead-socket reset (`shed`, until a later alarm finds it over 2 minutes old; never given an alarm of its own), pending one-shot alarms, card unlock guard records (above), and where the hub is: its directory object keeps the region code, how many times the hub moved and when it last connected, and the object it moved to keeps, until they have answered, the regions it left (the directory too, until that object has them: region code, Cloudflare's hash of the object's name, the move's number and time, when to try next and how many tries there were). Cloudflare sees every request. The zone's Network Error Logging (NEL) must be off: with it on, browsers report failed requests to `a.nel.cloudflare.com` with their full URLs, hub ids included |

**Checked on staging (Cloudflare's edge, 2026-12-09).** When the relay closed a device's
*hibernatable* socket (4012 when the hub left, 4000 from a stream the hub closed), the close frame
reached the peer within milliseconds, but a raw TLS client's TCP connection was torn down 4.8 to
14.9 s later (awake or after 15 s of quiet), as in workerd (`wrangler dev`, about 10 s). Node's
WebSocket (undici) fires `close` only at that teardown, so it saw those codes as late. Other
relay-closed device sockets (4008...) are expected to behave alike but were not timed apart.
Browsers were not measured: Chromium drops the connection itself 2 s after a server-started close
(`kUnderlyingConnectionCloseTimeoutSeconds`), so Chrome should see the code within about 2 s;
Safari and Firefox are unmeasured. The Rust client acts on the close frame and is not affected. A
hub closed with `bye` (a takeover's 4013) was torn down at once. Tunnels refused at open (4004,
4029) use a short-lived non-hibernating socket and close at once (about 0.3 s, connect included).

`bufferedAmount` reads on hibernated sockets. An unreadable count fails closed, so the close
reason is what tells: a slow device on a tunnel idle for over 60 s (past an eviction) ending 4008
"the device is not reading" proves the count is readable there, and "the relay cannot read the
device socket's buffer" would prove it gone. On staging, after 75 s and 150 s of quiet, it ended
4008 "the device is not reading", and the positive side held too: a device that reads gets its
Window back with no 4008, and device data reaches the hub with no 4014 (`cf/test/live.test.ts`'s
quiet-tunnel test). The edge buffers a few MB toward a device that stops reading (about 5 MB on
staging) before the object's `bufferedAmount` stops draining, so grants stop later than under
workerd; the hub still never has more than a window unacknowledged. A hub that stops reading
ends 4014 "the hub is not reading", its tunnels 4012.

An idle hub costs no duration there either: a hub with ten idle tunnels for 30 min left the
object with no active time between connecting and the next message (Cloudflare's
`durableObjectsPeriodicGroups`, `activeTime`).

Tuning (all optional; defaults are the Rust relay's): `PILL_LINK_PING_INTERVAL_MS` (20000),
`PILL_LINK_IDLE_TIMEOUT_MS` (300000), `PILL_LINK_WRITE_TIMEOUT_MS` (45000), `PILL_LINK_MAX_STREAMS`
(256). `wrangler.toml` sets none of them, and `test/config.test.ts` checks that it doesn't.
`wrangler.test.toml` sets short ones for the live tests. Fair use: `PILL_LINK_HUB_BYTES_BURST`
(2 GiB) and `PILL_LINK_HUB_BYTES_PER_SEC` (100 MiB/s), set in no wrangler file. Close
confirmation: `PILL_LINK_CLOSE_CONFIRM_MS` (10000, from 100 to 60000), set in no wrangler file.

## Metrics

Optional, off by default, and zero-knowledge. `src/metrics.ts` writes a few lifecycle points per
hub to the Workers Analytics Engine dataset `pill_relay_analytics`, for weekly active hubs, cohort
retention (D1/D7/D30/D90) and the pairing funnel. It runs only when **both** are set:

- the `RELAY_ANALYTICS` binding (`[[env.production.analytics_engine_datasets]]` in
  `wrangler.toml`; a self-hosted relay has none unless you add the same block at the top level),
  and
- the `RELAY_METRICS_PEPPER` secret (`npx wrangler secret put RELAY_METRICS_PEPPER --env
  production`): random, at least 32 characters once surrounding whitespace is trimmed (for example
  `openssl rand -hex 32`).

With either missing, or a pepper shorter than 32 characters or only whitespace (self-hosted,
`wrangler dev`, the unit tests), nothing is written and nothing changes. There is no fallback to a raw
or weakly peppered hub id. The pepper is trimmed before use, so setting the same secret again with or
without a trailing newline keeps every hash. Writes never throw into the relay, and Workers Logs stay
off.

**Keep a copy of the pepper offline** (a password manager or the Keychain) as well as in Cloudflare
Secrets, which cannot be read back. Every cohort hash comes from it: rotating it, or losing it and
setting a new one, changes every hub's hash, and retention history starts again from zero.

**Columns** (fixed order: downstream SQL reads them by position):

| Column | Field | Value |
| --- | --- | --- |
| `index1`, `blob1` | `event` | `hub_online`, `hub_heartbeat`, `hub_offline`, `tunnel_open`, `tunnel_close`, `pair_redirect`, `push_wake` (written by the push relay, `POST /v1/push/send`, once a provider took the push) |
| `blob2` | `hub_cohort_hash` | the first 64 bits, 16 lowercase hex characters, of HMAC-SHA256(pepper, hub_id): stable across days, not reversible without the pepper |
| `blob3` | `intensity_bucket` | `idle` (no frames, no bytes), `light` (under 64 KiB and under 50 frames), `moderate` (64 KiB to under 4 MiB, or 50+ frames), `heavy` (4 MiB+); `""` on `pair_redirect`, `push_wake`, `hub_online` and `tunnel_open` |
| `blob4` | `country` | `request.cf.country` on `pair_redirect`, `push_wake` (the hub's send request), `hub_online` (its connect request) and `tunnel_open`; `""` on the others |
| `blob5` | `channel` | the hub's release channel, read off its `User-Agent`: `redpill` for `pill-hub/<version>` with `-redpill.` in the version, `stable` for any other release version; `""` when unknown (no `User-Agent`, a plain `pill-hub` or no valid version, hubs that connected before this column existed) and always on `pair_redirect`, which no hub sends |
| `double1` | `duration_ms` | the session (`hub_offline`), the tunnel (`tunnel_close`) or the window since the last heartbeat (`hub_heartbeat`); 0 otherwise |
| `double2` | `active_clients` | open tunnels on the hub when written (after a close, without it); 0 on `pair_redirect` and `push_wake` |
| `double3` | `frames_bucket` | data frames forwarded, floored to 0, 1, 10, 100, 1000, 10000 |
| `double4` | `bytes_bucket` | ciphertext bytes forwarded, floored to 0, 1 KiB, 16 KiB, 64 KiB, 512 KiB, 4 MiB, 32 MiB |

**When.** `pair_redirect` on a valid `GET /pair/{hub_id}` that someone opened: not `HEAD`, not a bad
id, not a link preview (`Slackbot`, `Discordbot`, `WhatsApp`, `TelegramBot`, `facebookexternalhit`,
`Twitterbot`, `LinkedInBot`, `Applebot`), not a prefetch or prerender (`Purpose`, `Sec-Purpose`), and,
when the client sends `Sec-Fetch-Mode`, only a `navigate`. `push_wake` once per push a provider
(APNs or FCM) accepted; a refused push or a provider failure writes nothing. `hub_online`
when a hub is welcomed; `hub_offline` when an authenticated hub goes (its unreported traffic).
`tunnel_open` / `tunnel_close` per device tunnel (a closed tunnel's whole traffic). `hub_heartbeat`
at most every 15 minutes, and only when something already woke the hub's object (a message, a
tunnel, a status check, an alarm): there is no alarm of its own, so an idle hub stays hibernated and
costs nothing; its next point or its `hub_offline` carries what it saw. Counters live in the
sockets' attachments, so hibernation loses neither durations nor counts. Never one point per frame.
Tunnel points are capped per hub at 200 at once, then one per 100 ms, because anyone who knows a hub
id can open tunnels; hub points are never held back by that cap (they are bounded by the takeover
limit and the 15-minute throttle), so a hub's heartbeats and its `hub_offline` survive tunnel churn.
One invocation writes at most 202 points (WAE takes 250). A heartbeat that cannot be written is
retried a minute later with its whole window, never marked reported. A code
deploy drops sockets without a close, so a hub may have no `hub_offline`; retention reads
`hub_online` and `hub_heartbeat`.

**Pill's own hubs are never counted.** A hub's `User-Agent` is classified as releases.pill.dev
classifies it (`classifyHubUserAgent` in `src/metrics.ts`): a development build (`pill-hub/0.1.0`, any
`+build` part, as `cargo build` and QA sandbox hubs report) and Pill's CI, sandbox, test, benchmark and
node clients (`pill-ci`, `pill-sandbox`, `pill-test`, `pill-bench`, `pill-node`, any version or none)
are excluded before anything is written: no `hub_online`, `hub_heartbeat`, `hub_offline`,
`tunnel_open`, `tunnel_close` or `push_wake` point at all. They are relayed and pushed as any other hub.
The class is kept on the hub socket's attachment, so it survives hibernation, and each point carries
the class of the hub it is about: a hub taken over keeps its own channel on its `hub_offline` and on
the `tunnel_close` of each tunnel it takes along.

**Never written:** hub ids, raw `User-Agent` strings, version numbers or commit hashes (only the
coarse release channel is kept), client addresses (points carry only the edge's country: the Worker
writes `pair_redirect` and `push_wake` straight from `request.cf.country`, and passes the Durable
Object the country in an `X-Pill-Country` header it sets itself after dropping any a client sent; the
object still gets `CF-Connecting-IP` for its per-address limits, as before, and that never reaches a
point), device tokens, the push provider, keys, challenges, nonces, payloads, or pairing fragments
(`#k=…&t=…` never leaves the browser). Frames are counted by length; their contents are never read.

## Develop and test

From the repository root:

```sh
(cd cf && npm ci && npm run typecheck && npm test)   # src and test types; frame codec, auth vs vectors, HTTP helpers,
                                                     # the relay pump failing closed on an unreadable bufferedAmount,
                                                     # the production limits, a probe whose alarm cannot be armed,
                                                     # address tiers and the pending room under a rotating /48,
                                                     # per-address tunnel caps and fair eviction, the split
                                                     # buffer budgets, the /pair limiter (fail-open),
                                                     # metrics: no-op without binding or pepper, cohort hash,
                                                     # buckets, every lifecycle point, a spoofed country,
                                                     # the app-link association files
(cd cf && npx wrangler deploy --dry-run --outdir dist)  # bundles the self-hosted relay without deploying
(cd cf && npm run build:production)                     # the same for pill.link (--env production)
PILL_LINK_LIVE_SLOW=1 ./scripts/interop-cf.sh          # wrangler dev + a Rust echo hub + live tests
```

`scripts/interop-cf.sh` runs the relay with `wrangler.test.toml` (3 s ping interval, 4 s idle and
write timeouts, 8 streams, no edge rate limits) and runs `web/test/live.test.ts` (echo, a 200 KB
fragmented message, eight tunnels at once, a device refusing the wrong hub key, an offline hub's
4004) and `cf/test/live.test.ts`: health, pairing redirect, status, the legacy path, auth failures
and the auth timeout, takeover 4013/4012, flow control both ways, device frame rules, hub protocol
errors, RFC 6455 ping/pong and text `ping`/`pong`, a device that stops reading (grants stop, 4008),
a hub overrunning its window (4000), a vanished hub probed out (4014, 4012, then 4004) and a live
one probed and kept, pending-connect eviction, the queue cap (4029), the credit stall (4008), the
stream cap, ping floods, oversized hub frames and the takeover limit. With `PILL_LINK_LIVE_SLOW=1`
also: a Rust hub staying online on edge pongs alone, and an open tunnel carrying data and credit
both ways after 15 s of quiet.

## Deploying

`wrangler.toml` holds two deployments. `test/deploy.test.ts` keeps them apart and in step.

### Your own relay

The top level of `wrangler.toml` is a self-hosted relay: the Worker `pill-link-relay` with its
`HubRelay` Durable Object and the edge rate limits, on your account's `workers.dev` subdomain, with
no custom domain and no metrics. It is what the Deploy to Cloudflare button above and a bare
`npx wrangler deploy` deploy:

```sh
npm ci && npx wrangler login
npx wrangler deploy        # https://pill-link-relay.<your subdomain>.workers.dev
```

`PILL_LINK_PUBLIC_URL` is left unset, so the relay's origin is the address it is reached at, its
`workers.dev` one. To serve it on a domain of yours instead, add
`routes = [{ pattern = "relay.example.com", custom_domain = true }]` at the top level, set
`PILL_LINK_PUBLIC_URL = "https://relay.example.com"` under `[vars]` and `workers_dev = false` (one
origin per relay), and deploy again. Check the zone has Network Error Logging off (below). Then
point your hub at the relay and pair through it: [docs/self-hosting.md](../docs/self-hosting.md#connect-pill-to-your-relay).

### pill.link

For the maintainers of `pill.link` only. `[env.production]` is `pill.link`: the Worker keeps its name
`pill-link` (and so its Durable Objects), the `pill.link` and `dl.pillusercontent.com` (downloads
only) custom domains, `PILL_LINK_PUBLIC_URL = "https://pill.link"` (exactly the origin hubs dial: it
is what they sign, and two relays must never share an origin) and the metrics dataset. To deploy it:

```sh
npm run build:production   # npx wrangler deploy --dry-run --env production --outdir dist-production
npm run deploy:production  # npx wrangler deploy --env production
```

Never deploy production without `--env production`: a bare deploy is the self-hosted relay, a
separate Worker named `pill-link-relay`. Hubs on the old self-hosted relay keep working there; hubs
need a `pill-link-client` built from `81f7b3e` on (it dials `/v1/hub/connect/{hub_id}`) before they
move to this one: re-vendor pill-link in Pill and roll the hub out first.

Before cutover, also check the `pill.link` zone has Network Error Logging off (zero telemetry: with
it on, browsers report failed URLs, hub ids included, to Cloudflare, and keep the policy for up to
7 days even after it is turned off): `curl -sI https://pill.link/healthz` (and the staging origin)
must show neither a `nel` nor a `report-to` header. `test/config.test.ts` cannot see zone settings.

Downloads are served at `dl.pillusercontent.com`: `[env.production.vars]` sets
`PILL_LINK_DOWNLOADS_ORIGIN = "https://dl.pillusercontent.com"`, and never
`PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN`. That host answers `/d/…` and `/healthz` only, and
`https://pill.link/d/…` is a 404 that wakes no hub. After a deploy, or a change to the
`pillusercontent.com` zone, check:

- `curl -sSI https://dl.pillusercontent.com/healthz` is a 200 over a valid certificate;
- the zone has **Network Error Logging off** (a download link's secret is its path, which a report
  would carry): that answer has neither a `nel` nor a `report-to` header;
- the zone has **Always Use HTTPS on**: `curl -sSI http://dl.pillusercontent.com/healthz` is a 301 to
  `https://`;
- `curl -sSI https://dl.pillusercontent.com/` is a 404;
- `curl -sSI https://pill.link/d/<hub_id>/<token>`, with a well-formed hub id and token, is a 404 with
  no `location` header.

To move a relay to a new downloads domain, use two deploys, so that `/d/…` never leads to a host that
does not answer yet (a new custom domain takes a while to get its certificate): first add only its
route, deploy and make the first three checks above on it, then set `PILL_LINK_DOWNLOADS_ORIGIN` and
deploy again. Do not leave long between the two: until the second, the new host answers every route
the relay's own does.
