# pill.link protocol, version 1

pill.link is a relay between a self-hosted Pill hub and the screens (devices)
and nodes paired to it. Nobody has to open a port or join a tailnet: the hub
dials out to the relay, devices dial in to it, and the relay joins them.

The relay is **zero-knowledge**. Everything a device and a hub say to each
other is encrypted end to end with keys the relay never sees, and the device
checks the hub's identity itself. A relay that is compromised, or run by
someone hostile, can refuse service, but it cannot read, change, reorder,
replay or forge a byte, and it cannot pose as the hub.

This document is the full specification. `web/test/vectors.json` pins every
byte of version 1: the Rust crates and the TypeScript client are both tested
against it. `web/test/vectors-v2.json` pins version 2's handshake and frames
the same way, for the Rust crates and a client that speaks version 2, and
`web/test/vectors-v3.json` version 3's.

- [Identity](#identity)
- [Hub connection](#hub-connection-v1hubconnecthub_id)
- [Device tunnel](#device-tunnel-v1tunnelhub_id)
- [Regions](#regions)
- [End-to-end encryption](#end-to-end-encryption)
- [Cards](#cards-chub_idtoken)
- [MCP](#mcp-mcphub_id)
- [Pairing links](#pairing-links)
- [HTTP endpoints](#http-endpoints)
- [Close codes](#close-codes)
- [Limits](#limits)
- [Threat model](#threat-model)
- [Relays on Cloudflare Durable Objects](#relays-on-cloudflare-durable-objects)
- [Moving Pill to relay hub keys](#moving-pill-to-relay-hub-keys)

All byte strings in JSON are **unpadded base64url**. Integers on the wire
are big-endian unless stated otherwise.

## Identity

A hub is its **Ed25519 key pair**. The private half never leaves the hub.

| Name | What it is | Form |
| --- | --- | --- |
| `hub_key` | The hub's Ed25519 public key | 32 bytes, as 43 characters of unpadded base64url |
| `hub_id` | What the relay routes by | `base32(SHA-256("pill-link/v1/hub-id" ‖ hub_key)[0..20])`: lower case, unpadded, 32 characters of `a-z2-7` |

`hub_key` must decode canonically to a valid Ed25519 point that is not of
small order. `hub_id` is public: knowing it lets someone ask the relay to
open a stream to the hub, never to read one.

## Hub connection (`/v1/hub/connect/{hub_id}`)

The hub opens one WebSocket to `wss://<relay>/v1/hub/connect/<hub_id>` and
keeps it open. All streams to the hub share it.

The `hub_id` in the path only **routes** the connection: a relay can hand
it to the one place that holds that hub's state (a Durable Object, see
[below](#relays-on-cloudflare-durable-objects)) before reading a byte. It
proves nothing. The hub still proves its key, and the relay refuses the
proof (`bye` 4001, "the key is not the hub id in the path") when the key's
id is not the one in the path. A `hub_id` that is not 32 characters of
`a-z2-7` is refused before the upgrade (HTTP 400).

The legacy path, `/v1/hub/connect` with no id, is still accepted by the
self-hosted Rust relay, so hubs from before this change keep working
against it; there, the id is taken from the proof alone. A relay that
routes by id before it reads anything (the Cloudflare relay in `cf/`)
refuses the legacy path with HTTP 400 and a message saying to upgrade.
Clients built from commit `81f7b3e` of this repository on always dial
the path with the id (the crate version did not change with it). They
have no fallback to the legacy path, so they cannot reach a self-hosted
relay built before that commit (404).

### Authentication

Text messages, JSON, tagged by `t`:

```text
relay → hub   {"t":"challenge","v":1,"challenge":"<32 random bytes>","ts":<relay ms>}
hub → relay   {"t":"auth","v":1,"origin":"https://pill.link","hub_key":"…","challenge":"<echoed>",
               "nonce":"<16 random bytes>","ts":<hub ms>,"sig":"<64 bytes>"}
relay → hub   {"t":"welcome","v":1,"hub_id":"…","replaced":false,
               "limits":{"max_frame":17408,"window":65536,"max_streams":256,"ping_interval_ms":20000,"idle_timeout_ms":300000}}
```

A relay that places hubs in [regions](#regions) adds the one this hub is
in to `welcome`, as `"region":"weur"`. A relay without regions (the Rust
relay) leaves the field out. A hub must take a `welcome` with or without
it, and never refuse a relay over its value.

`origin` is the **canonical origin of the relay the hub dialed**, never one
the relay names: `scheme://host[:port]`, with the scheme `https` (for
`https` and `wss` addresses) or `http` (for `http` and `ws`), the host lower
case (IPv6 in brackets), the port left out when it is 443 or 80
respectively, and no user info, path, query or fragment. A hub that dials
`wss://Pill.Link:443/v1/hub/connect/<hub_id>` signs `https://pill.link`. It
is at most 255 bytes. The path, `hub_id` included, is never signed.

`sig` is Ed25519 (strict verification) over:

```text
"pill-link/v1/hub-auth\0" ‖ len(origin) (u16) ‖ origin ‖ challenge (32) ‖ nonce (16) ‖ ts (u64) ‖ hub_key (32)
```

`web/test/vectors.json` (`auth`) pins one such message byte for byte.

The relay accepts the answer when all of these hold, and otherwise sends
`{"t":"bye","code":4001,"reason":…}` and closes:

- `v` is 1.
- `origin` is the relay's own origin: the canonical form of
  `PILL_LINK_PUBLIC_URL`, or `http://<listen address>` for a relay on
  loopback with no public URL. A relay listening beyond loopback refuses to
  start without `PILL_LINK_PUBLIC_URL`.
- It is the first answer to this challenge. A challenge is spent by its
  first answer, right or wrong.
- It arrived within 30 s of the challenge (and within the relay's auth
  timeout, 10 s by default).
- `challenge` is the challenge the relay sent on this connection.
- `ts` is within 120 s of the relay's clock.
- `sig` verifies under `hub_key`.
- When the hub dialed `/v1/hub/connect/<hub_id>`: `hub_key`'s id is that
  `hub_id`.

Because the challenge is fresh for every connection and covered by the
signature, an answer recorded on one connection is useless on any other.
Because the origin is covered too, a hostile relay that passes another
relay's challenge on to a hub that dialed it gets an answer signed for
itself, which the other relay refuses: it cannot register as the hub
elsewhere.

**Each relay needs an origin of its own.** The proof binds the scheme, host
and port, never a path. Two relays sharing one origin under different
paths (`https://example.com/a` and `https://example.com/b`) would accept
each other's proofs, so `PILL_LINK_PUBLIC_URL` refuses a path, and two
relays must never be served under one origin.

### Takeover

There is at most one connection per `hub_id`. When a second one
authenticates, it **replaces** the first. The old connection gets
`{"t":"bye","code":4013}`, its streams are closed with 4012, and `welcome`
tells the new one `"replaced":true`. Only the holder of the private key can
take over. A hub that is taken over again and again should stop
reconnecting, because another process holds its key. The Rust client's
`serve()` waits 15 s after a takeover and connects again, and returns
`ServeEnd::Replaced` after three takeovers in a row
(`HubOptions::stop_after_replaced`; 1 stops at the first; a connection that
stayed up 5 minutes, `HubOptions::replaced_reset_after`, starts the count
again), so a rolling
upgrade where the old process reconnects for a moment does not take the new
one down for good. A relay limits takeovers per `hub_id` (12 a minute by
default), so two processes with one key cannot thrash.

### Frames

After `welcome`, every message is a binary frame:

```text
kind (u8) ‖ stream (u32) ‖ body
```

| kind | name | stream | body | sent by |
| --- | --- | --- | --- | --- |
| 1 | `Open` | ≠ 0 | `window` (u32): bytes the hub may send on the stream before more are granted | relay |
| 2 | `Data` | ≠ 0 | opaque payload: the end-to-end ciphertext, unread by the relay | both |
| 3 | `Close` | ≠ 0 | `code` (u16) ‖ UTF-8 reason (at most 123 bytes) | both |
| 4 | `Window` | ≠ 0 | `credit` (u32, > 0): more bytes the receiver may now send | both |
| 5 | `Ping` | 0 | `nonce` (u64) | both |
| 6 | `Pong` | 0 | `nonce` (u64), echoed | both |

The relay picks stream ids. A frame with the wrong length, an unknown kind,
stream 0 on a stream frame, any other stream on a ping, or a `Data` frame
with an empty payload is a protocol error (4000), and the relay drops the
hub.

**Flow control.** Credit is counted per stream and per direction and
starts at `limits.window`. A `Data` frame costs its payload **plus a flat
128 bytes**: `cost = len(payload) + 128`. The 128 bytes cover what holding a
frame really costs the relay (its 5-byte header, its allocation and its
queue entry), so a side can never send unbounded numbers of tiny frames for
free, the relay charges its buffers exactly the credit a frame costs (a
stream of one-byte frames holds no more memory than its window), and every
`Window` grant hands back exactly what the frames it covers cost. A window
is therefore at least `max_frame + 128`, so the largest frame always fits.

- *Device → hub*: the relay forwards a device's frame only once it holds
  that much credit, and the hub grants more (`Window`) as it consumes
  frames. While the hub grants nothing, the relay stops reading the
  device's socket, which pushes back to the device over TCP. If the hub
  grants nothing for a whole idle timeout, the stream is closed (4008).
- *Hub → device*: the hub sends only within its credit (`Open.window`, then
  `Window`s). The relay grants it more as each frame is written to the
  device. A hub that sends beyond its credit, or grants beyond the window,
  loses that stream (4000).

Both sides may coalesce grants: one `Window` can cover many frames.

**What the relay buffers.** Every frame the relay holds for a peer is
charged its flow-control cost twice over: to its hub's share
(`PILL_LINK_MAX_BUFFER_PER_HUB`, 4 MiB by default, both directions of all
the hub's streams together) and to one budget for the whole relay
(`PILL_LINK_BUFFER_BUDGET`, 160 MiB by default). The hub's share is taken
first, so a hub over it never touches the budget the others share:

- *Toward a hub*, a stream holds at most one window of credit. A device's
  frame is charged as soon as it is read, then waits (the relay stops
  reading the device's socket) until there is credit and one of the hub's
  1,024 queue slots free. The charge goes back when the frame is written to
  the hub, or when the stream ends.
  Control frames toward a hub are bounded by count: at most an `Open`, a
  `Close` and one coalesced `Window` per stream, and one coalesced `Pong`. A
  hub that lets its queue fill anyway is dropped (4029).
- *Toward a device*, a stream holds at most one window of credit. If taking
  a frame would spend more than the hub's share or the relay's budget, the
  stream is closed (4029) instead.
- Every write to a hub or a device must finish within the write timeout
  (45 s): a hub that stops reading is dropped (4014); a device that stops
  reading loses its stream (4008).

So the relay holds at most one window per stream and direction (and one
frame read from a device and waiting for credit), never more than a hub's
share for one hub, and never more than its budget in all. A device message
larger than `max_frame`, whole or in fragments, is refused at its frame
header with 1009, so no socket buffers more than one frame. (The Rust
relay. On the Durable Objects relay the runtime takes a whole message, up
to its own 32 MiB limit, before the object can refuse it: see
[below](#relays-on-cloudflare-durable-objects).)

**Heartbeat.** A hub sends an **RFC 6455 WebSocket ping** (opcode 0x9)
carrying an 8-byte random nonce every `ping_interval_ms`, never a binary
`Ping` frame, and reconnects when it has heard nothing from the relay for
three intervals. The relay's WebSocket layer answers each with a pong
(opcode 0xA) echoing the nonce, on its own: tokio-tungstenite on the Rust
relay, Cloudflare's edge on the Durable Objects relay. That pong counts as
hearing from the relay, so a relay that never sends a hub anything while it
is idle (the Durable Objects relay) still keeps it connected, and is never
woken to do so.

The Rust relay also pings each hub with a binary `Ping` frame every
`ping_interval_ms` (hubs answer with `Pong`), and drops a hub it has heard
nothing from for three intervals (4014). Any message counts as hearing from
the other side, a WebSocket ping included: a hub's heartbeat alone keeps
it online. The relay answers protocol pings with at most one `Pong`
waiting at a time (the latest nonce), and takes at most 10 pings at once
from a hub and one a second after that, protocol and WebSocket pings
together; a hub that pings faster is dropped (4029). `Ping` and `Pong`
frames stay part of the protocol in both directions: every relay and hub
answers a `Ping` frame with a `Pong`.

Hubs from before this change send binary `Ping` frames as their
heartbeat, and dial the legacy path. They keep working against the Rust
relay. They cannot reach the Durable Objects relay at all, which answers
the legacy path with HTTP 400; upgrade them first.

## Device tunnel (`/v1/tunnel/{hub_id}`)

A device (a screen or a node) opens `wss://<relay>/v1/tunnel/<hub_id>`. When
the hub is connected and under its limits, the relay opens a stream to it
(`Open`) and from then on:

- each **binary** message from the device becomes one `Data` frame to the
  hub, and each `Data` frame from the hub becomes one binary message to the
  device;
- the device closing its socket becomes `Close` to the hub, and the hub's
  `Close` becomes the device's WebSocket close code and reason;
- a text message from the device closes the tunnel with 1003, and an empty
  binary message with 4000.

### The hello in the upgrade

A device can send its [end-to-end hello](#end-to-end-encryption) with the
WebSocket upgrade, so that the hub has it a round trip sooner:

```text
device → relay   Sec-WebSocket-Protocol: pill-link, plk2.<base64url of the hello>
relay → device   Sec-WebSocket-Protocol: pill-link
```

The relay sends the hub `Open` and then the hello as the stream's first `Data`
frame, charged as any other, and the hub cannot tell it from a hello that came
as a message: no hub needs to know of this. The hub's reply is the device's
first message, and the device must not send its hello again.

- The name before the dot is `plk2` or `plk3`, the hello's own first four
  bytes in lower case. A version 1 hello is never carried. A hello is at most
  4,153 bytes.
- `pill-link` in the answer means the hello was passed on, or that the tunnel
  is being refused and closed, as with 4004. With no subprotocol in the
  answer it was not: the device sends it as its first message.
- An offer that names `pill-link` and is not exactly this is refused with HTTP
  400. One that does not name it is ignored.

**Only offer it to a relay that takes it.** Some browsers (Chromium) fail a
WebSocket whose offered subprotocols go unanswered, so a relay from before this
would be out of reach. A relay that takes hellos says `X-Pill-Relay-Hello: 1`
on the upgrade's answer and on `GET /v1/hub/<hub_id>/status`, where a browser
can read it. A device should give up on it again when dials that offer it keep
failing, as the relay may have been rolled back.

The relay learns nothing more this way: the hello is the same bytes it would
have carried a moment later. It is in a header, never in the URL, because
URLs end up in logs.

**Hubs must time out unauthenticated tunnels.** Anyone who knows a
`hub_id` can open streams to it, within the per-address and per-hub limits.
A hub should close a stream whose device has not finished the end-to-end
handshake, and then the hub's own pairing or device-token check, within a
short timeout (the Rust client's `HubOptions::handshake_timeout`, 15 s,
covers the handshake), so strangers cannot sit on its stream slots.

When the hub is not connected, the WebSocket is accepted and closed at once
with 4004, so browsers can read the reason. Requests refused before the
upgrade (rate limits, a full relay) answer HTTP 429 or 503. The relay pings
devices every `ping_interval_ms` to keep NATs and proxies from dropping idle
sockets.

**Idle streams.** A stream that carries nothing for `idle_timeout_ms` is
closed (4008). A device answering the relay's WebSocket pings counts as
activity, as does a device ping (at most 10 at once and one a second after
that; faster closes the stream with 4029). So a healthy device whose Pill
feed is quiet keeps its stream for as long as it likes; only a device that
has gone silent altogether, or a hub that grants no credit for a whole
idle timeout, loses it.

## Regions

The Cloudflare relay keeps each hub's connection in a place near the hub,
its **region**: one of `wnam`, `enam`, `sam`, `weur`, `eeur`, `apac`, `oc`,
`afr` and `me` (Cloudflare's location hints). Everything here is optional
for a peer: one that knows nothing of regions reaches every hub, and the
Rust relay, which has none, ignores `?r=` and names no region.

**Where a hub is placed.** In the region it dials from, or the one it names
with `?r=<region>` on `/v1/hub/connect/<hub_id>`. It is told in `welcome`
(`region`) and in the `X-Pill-Relay-Region` header of the upgrade's answer.
Devices are sent there only once the hub has proved its key: dialing a
`hub_id` moves nothing. A hub that connects from another region moves, and
its older connection is replaced as in any [takeover](#takeover) (4013, its
streams 4012), so a hub is served from one region.

**How a caller learns it.** The relay names the hub's region in
`X-Pill-Relay-Region`, only when the hub is connected and has a region, on:

- the 101 answer to `/v1/tunnel/<hub_id>`;
- the answer to `GET /v1/hub/<hub_id>/status`, with
  `Access-Control-Expose-Headers: X-Pill-Relay-Region`. A browser cannot
  read the headers of a WebSocket upgrade, so a web client learns it here.

The header is the relay's to send: one in a request counts for nothing.

**The fast path: `?r=<region>`.** A caller that knows the region names it
(`/v1/tunnel/<hub_id>?r=weur`), and the relay goes straight there with no
lookup. The status, cards, downloads, MCP and push requests take it too.
Without it the relay goes where the hub's directory last said it was. Each
Worker isolate remembers that for 60 s from when it asked, and then asks
again: no request makes the memory last longer, with `?r=` or without, and
finding the hub by `?r=` adds nothing to it. Only when the directory cannot
answer does the relay go by what the directory last said, however old, for
that request alone: the next one asks the directory again.

**A stale region still works.** `?r=` is a hint, never an instruction. When
the hub is not in that region, the relay looks where it remembers the hub,
then asks the hub's directory, and answers from where the hub is: a wrong
hint costs extra hops, not the connection. The answer names the right
region, which the caller then uses. A tunnel or status whose hinted region
fails to answer is passed on the same way; a card, download or MCP request
is not, as the hub may have acted on it already. A value that is not
exactly one of the nine codes is treated as absent, never an error. A hub
that is connected nowhere is offline as ever (4004, `{"online":false}`),
and no region is named.

A caller should replace the region it keeps when an answer names another.
Leaving `?r=` out has the region looked up again within 60 s, under steady
traffic too: an isolate goes by what the directory told it for no longer than
that, except for a request the directory cannot answer (above). A caller that
keeps naming a region is sent there for as long as a connection of the hub is
found there.

**What it tells, and to whom.** A region is a coarse, non-secret code for a
part of the world, not an address or a city, and no key, token or content
goes with it. Anyone who knows a `hub_id` can ask for its status, and so
learn its region. That includes anyone handed a card, download or MCP link,
which contains the id. Those answers do not carry the header themselves. A
region weakens nothing the relay cannot see: the relay knows where a hub
dials from anyway, the region is not part of any signature or key, and a
relay that lies about it can at most delay or refuse a connection. What the
relay stores of it is in the [threat model](#threat-model).

## End-to-end encryption

Every stream runs its own handshake inside its first two data messages. The
device is the initiator and knows `hub_key` from its pairing link.

```text
device → hub   HELLO = "PLK1" ‖ 0x01 ‖ e_c                (37 bytes)
hub → device   REPLY = "PLK1" ‖ 0x02 ‖ e_h ‖ sig           (101 bytes)
```

- `e_c` and `e_h` are fresh X25519 public keys, one pair per stream.
- `th = SHA-256("pill-link/v1/e2e-transcript" ‖ hub_key ‖ e_c ‖ e_h)`
- `sig = Ed25519(hub's private key, "pill-link/v1/e2e-signature" ‖ th)`. The
  device verifies it strictly against the `hub_key` *it was given*, not one
  the relay supplies.
- `dh = X25519(e_c, e_h)`. An all-zero result (a small-order point) is
  refused.
- With HKDF-SHA256, `salt = th` and `ikm = dh`:
  - `c2h = HKDF(info = "pill-link/v1 c2h", 32 bytes)` seals device → hub.
  - `h2c = HKDF(info = "pill-link/v1 h2c", 32 bytes)` seals hub → device.
  - `session_id = HKDF(info = "pill-link/v1 sid", 16 bytes)` is known to
    both ends and not to the relay. A hub can use it to bind credentials
    shown inside the stream to this stream.

### Frames

Every later message in either direction is one sealed frame:

```text
sealed = ChaCha20-Poly1305(key, nonce, aad = "PLK1", kind ‖ data)
nonce  = 0x00000000 ‖ counter (u64)
```

The counter starts at 0 in each direction and goes up by one per frame. It
is **not sent**: the transport is reliable and ordered, so a frame that is
dropped, repeated, reordered or altered fails to open. The first failure
kills that direction for good.

| kind | meaning |
| --- | --- |
| 0 `FINAL` | the last (or only) fragment of a message |
| 1 `MORE` | a fragment; more of the same message follow |
| 2 `CLOSE` | the sender is done; `data` is a UTF-8 reason (at most 123 bytes) |

`data` is at most 16 KiB (`MAX_FRAGMENT`), so a sealed frame is at most
16,401 bytes, well under any relay's `max_frame`. Longer messages are split
into `MORE` fragments and a `FINAL`; receivers cap reassembly (16 MiB by
default). A `MORE` always has data: an empty one would add nothing towards
that cap, so a sender never makes one, and a hub fails the stream over it, as
does the Rust client. A `FINAL` may be empty. A stream whose transport ends without a `CLOSE` was **cut**, and
the receiver reports it as an error, never as a clean end. A sender stops at
2^64 − 1 frames.

### Version 2 (`PLK2`): AES-256-GCM and larger fragments

A device may offer version 2 in its hello instead:

```text
device → hub   HELLO = "PLK2" ‖ 0x01 ‖ e_c ‖ max_fragment (u32)              (41 bytes)
hub → device   REPLY = "PLK2" ‖ 0x02 ‖ e_h ‖ fragment (u32) ‖ sig           (105 bytes)
```

- `max_fragment` is the most `data` per frame the device takes (16 KiB to
  512 KiB; older version 2 devices and hubs offer at most 256 KiB). The
  hub answers `fragment`: at most that, at most what its way to the device
  carries (through a relay, the largest power of two from 16 KiB to 512 KiB
  whose sealed frame fits `max_frame` and two of which fit the stream's
  window; straight to the hub, up to 512 KiB: a hub may agree less there,
  as Pill's hub caps lines straight to it at 256 KiB, where larger frames
  gain nothing), at least 16 KiB. A relay announcing
  256 KiB + 64 frames or a 1 MiB Open window therefore gets 256 KiB
  fragments, and one announcing version 1's limits 16 KiB.
- `th = SHA-256("pill-link/v2/e2e-transcript" ‖ hub_key ‖ HELLO ‖ e_h ‖ fragment)`:
  the whole hello (the offer with it) and the hub's choice are signed, so a
  relay changing either is a bad signature.
- `sig`, `dh` and the keys as version 1, with `pill-link/v2/…` in every
  label.
- Frames: `AES-256-GCM(key, nonce, aad = "PLK2", kind ‖ data)`, the nonce and
  kinds as version 1, `data` at most `fragment` bytes either way.

A hub that knows only version 1 refuses a `PLK2` hello as malformed (4000,
"handshake failed", before any reply); the device opens another stream
with a `PLK1` hello. A hub may also answer a `PLK2` hello with a `PLK1`
reply, signed for version 1, which the device takes as a version 1
handshake. A relay can therefore force version 1 without closing anything:
it rewrites the `PLK2` hello to a `PLK1` one with the same `e_c`, and the
hub's signed version 1 reply is taken (or it closes the stream as a
version 1 hub would). It can never force anything weaker than version 1. Through a relay, a `fragment` past 16 KiB also tells the device the
relay announced frames that large: pill.link's, which holds 8 MiB a stream.

### Version 3 (`PLK3`): early data

Version 3 is version 2 with the device's first messages inside its hello, so
that the hub's answer to them comes with its reply. They are sealed to a
short-lived key the hub handed the device on an earlier stream:

```text
device → hub   HELLO = HEAD ‖ early
               HEAD  = "PLK3" ‖ 0x01 ‖ e_c ‖ max_fragment (u32) ‖ ts (u64) ‖ id    (57 bytes)
hub → device   REPLY = "PLK3" ‖ 0x02 ‖ e_h ‖ fragment (u32) ‖ taken (u8) ‖ sig     (106 bytes)
```

- `K` is the hub's **early key**, an X25519 public key, and `id` its name, 8
  random bytes (["Early keys"](#early-keys), below).
- `es = X25519(e_c, K)`, and `ee = X25519(e_c, e_h)`. An all-zero result of
  either is refused.
- `k = HKDF(salt = SHA-256("pill-link/v3/e2e-early" ‖ hub_key ‖ K ‖ HEAD),
  ikm = es, info = "pill-link/v3 early", 32 bytes)`.
- `early = AES-256-GCM(k, nonce = 0, aad = HEAD, messages)`, at most 4,096
  bytes, where `messages` is 1 to 16 of `len (u32) ‖ message`. The zero nonce
  is safe because `HEAD` holds a fresh `e_c`: a device never seals two hellos
  with one ephemeral key.
- `ts` is the device's clock, in milliseconds since 1970.
- `taken` is 1 when the hub read the early messages, else 0. The device then
  sends the same messages again, first, as ordinary frames.
- `th = SHA-256("pill-link/v3/e2e-transcript" ‖ hub_key ‖ SHA-256(HELLO) ‖ e_h ‖ fragment ‖ taken)`
  and `sig` as before, with `pill-link/v3/e2e-signature`: the hub proves its
  long-term key as in every version.
- `c2h`, `h2c` and `session_id` come from `salt = th` and `ikm = ee ‖ es` when
  `taken` is 1, or `ikm = ee` when it is 0, with `pill-link/v3 …` labels. Frames
  are version 2's, their associated data (`"PLK2"`) included.

**A hub never refuses a device over its early data's key.** When it does not
have the key `id` names, it cannot open `early`, answers `taken = 0`, and the
handshake is done without it. When it does have the key, `early` must open:
one that does not was changed on its way, and is refused as malformed.

To a version 3 hello only a version 3 reply is an answer. A hub that does not
know it refuses it as malformed (4000, "handshake failed"), and the device
opens another stream with a `PLK2` hello. A device that has no key of the hub's
says `PLK2` to begin with.

#### Early keys

A hub that takes early data makes a key as its process starts and a new one
every 12 hours. It keeps the one before for 12 hours more, so it reads what was
sealed to a key for 24 hours from when it made it, and then wipes the secret. By
either of the machine's clocks: one that is set back, or that stands still while
the machine sleeps, keeps no key longer.

- **The secrets are only ever in the memory of that process.** They are written
  nowhere and handed to nobody. A hub that starts again has new ones.
- **The public half goes to a device inside a stream**, with its `id` and how
  much longer the hub will read what is sealed to it. How is the hub's and the
  device's own affair: Pill's hub says it in its `welcome` (`relay_early_key`).
  A device must take it only from a stream on which this hub proved its
  long-term key, and use it only for that hub. It should let it go when its time
  is up by the device's own clock.
- **A key that turns ends no stream.** No open stream depends on one, and none
  is told of the next. A device whose key is gone spends one more round trip on
  its next dial and learns the new one there.

#### What early data is good for

It is weaker than what follows the handshake, in two ways.

- *It can be played again*, by the relay or anyone who recorded it, while the
  key lives. So a hub reads early data only when `ts` is within 60 s of its
  clock, which for this never goes back, and it has not read a hello with this
  `e_c` and `ts` before. It remembers each one it read until `ts` is more than
  60 s old, and reads none rather than forget one while its memory is full.
  Otherwise it answers `taken = 0`.

  Each hello is read once at most, by the one process that made its key. A hub
  that started again does not have the key, whatever its clock says now, and nor
  do two processes that hold one hub key for a moment (an upgrade) have each
  other's. Only a copy of a running hub's memory (a snapshot of its machine,
  started twice) could read one again. **A hub must still act on nothing in early
  data that may not happen twice**: Pill's hub takes a hello and reads there,
  never a command, and closes the stream on anything else. Whoever plays a hello
  again learns nothing from the answer, which is sealed to a key only the device
  holds.
- *Its forward secrecy comes a day late.* Until the hub wipes `K`'s secret,
  someone who takes it out of the running hub's memory can read early data
  sealed to it, a device's token included. After that nobody can. **The hub's
  long-term key opens none of it**, then or later, and neither key opens what
  follows the handshake, which also needs `ee`.

A device whose early data is refused again and again under one key should stop
sending any until the hub hands it another: its clock is most likely wrong.

### What the relay sees

The two ephemeral public keys, the signature, the `hub_id`, the fragment
size a version 2 or 3 stream agreed, in a version 3 hello the device's clock and
the `id` of the early key it was given (one for all of a hub's devices at a
time), whether early data was read, and the sizes and timing of frames. Nothing
else.

## Cards (`/c/{hub_id}/{token}`)

A hub can publish a **card**: a page, preview or file someone opens with a
plain link, `https://<relay>/c/<hub_id>/<token>`, without Pill and without
pairing. The relay answers the HTTP request by asking the hub over its one
outbound connection (two more frame kinds, below) and streaming the answer
back. Nothing about a card is stored at the relay; the hub needs no inbound
port.

**Cards are not end to end encrypted.** They are meant to be read by whoever
holds the link (a browser, a chat app's link preview), so the relay sees the
request and the answer in the clear, as any HTTPS reverse proxy would. Never
send through a card what the relay must not read; private data stays on
tunnels.

### Who gets card requests

A hub opts in by dialing its connection with `?cards=1`
(`/v1/hub/connect/<hub_id>?cards=1`). A relay sends card frames only to a
hub that did: older hubs never see a frame kind they do not know. A relay
that predates cards ignores the query. A hub that opted in must answer
every `CardOpen`, if only with a `Close`.

### Requests

| | |
| --- | --- |
| Path | `/c/<hub_id>/<token>` and a subpath: `` (none) or `/`, `/og.png`, `/unlock`, `/action`, `/assets/<file>` |
| `token` | 16 to 128 characters of `A-Z a-z 0-9 - _` (Pill makes 128-bit random ones: 22 characters) |
| `<file>` | 1 to 16 segments joined by `/`, each 1 to 128 characters (a `%XX` counts 3) of `A-Z a-z 0-9 . _ ~ - @ + , =` or `%XX`, never `.` or `..`, plain or percent-encoded (`%2e`), and never an encoded separator or NUL (`%2f`, `%5c`, `%00`, any case) |
| Methods | `GET` and `HEAD` on every subpath; `POST` only on `/unlock` and `/action`; anything else is 405 with `Allow` |
| Query | passed on (without the `?`), at most 2,048 bytes (else 414) |
| Body | `POST` only, at most 65,536 bytes (else 413); a `GET`'s or `HEAD`'s is never passed on |
| Head | the request head JSON (below) at most 16,384 bytes (else 431) |
| Headers | only `accept`, `accept-language`, `content-type`, `cookie`, `if-modified-since`, `if-none-match`, `if-range`, `range` and `user-agent` are passed on, names lowercased, values at most 4,096 bytes each (longer ones are dropped); repeated `cookie` headers are joined into one with `; ` |

Anything else under `/c/` is 404, without waking the hub. The caller's
address is never passed on. Path and query are passed on as the relay's
HTTP stack hands them over: a Worker's URL parser may normalize some
characters (WHATWG URL), and a relay may drop header values that are not
visible ASCII. Hubs must not rely on either byte for byte.

**Hubs serving assets** must decode the subpath segment by segment (never
the whole path at once), and check that the file resolved stays inside
the card's assets folder: the relay's segment rules are a first line, not
the only one.

### Frames

Two kinds join the [frame table](#frames):

| kind | name | stream | body | sent by |
| --- | --- | --- | --- | --- |
| 7 | `CardOpen` | ≠ 0 | `window` (u32) ‖ `head_len` (u32) ‖ `head` (UTF-8 JSON, `head_len` bytes, at most 16,384) ‖ request body (the rest, at most 65,536 bytes) | relay |
| 8 | `CardHead` | ≠ 0 | `status` (u16) ‖ `head` (UTF-8 JSON, the rest, at most 16,384 bytes) | hub |

A `CardOpen` or `CardHead` with the wrong length, an oversized head or
body, or stream 0 is a protocol error (4000), as for any frame.
`CardOpen` is the one relay → hub frame that may exceed `max_frame`: up to
5 + 8 + 16,384 + 65,536 = 81,933 bytes. A hub that opts in to cards must
take WebSocket messages that large, and a relay must be able to write
them. The
request head:

```json
{"method":"GET","token":"Q2FyZHNBcmVQdWJsaWNMaW5r","path":"/og.png","query":"v=3","origin":"https://pill.link","headers":[["range","bytes=0-1023"]]}
```

`path` is the subpath (`/` for the card itself); `origin` is where the
card is served (the cards origin, below, or the relay's own), so the hub
can write absolute URLs (`og:image`). The response head:

```json
{"headers":[["content-type","text/html; charset=utf-8"],["x-pill-card-auth","fail"]]}
```

A card stream shares the stream id space and the per-hub stream cap with
tunnels, and its life is short:

1. The relay sends `CardOpen` with the hub's credit toward it (`window`).
2. The hub answers one `CardHead` (status 200 to 599), then the response
   body as `Data` frames: plain bytes, each at most `max_frame`, within its
   credit (`window`, then `Window` grants as the relay writes the body to
   the caller). Then `Close` 1000: the body is complete.
3. Any other `Close` from the hub aborts the response: a 502 if no head
   was sent yet, else the body is cut off. A `Data` frame before the
   `CardHead`, a second `CardHead`, a head that is not the JSON above, or a
   status outside 200 to 599 ends that stream (4000, and a 502), not the
   hub's connection.
4. The relay sends `Close` when the caller goes away (1001), when the hub
   sends no head within 30 s (4008, and a 504), when the body carries
   nothing for 30 s (4008), when the caller reads nothing of a waiting
   body for 30 s (4008), when the card has been open 300 s in all (4008,
   however steadily it trickles), or when the body passes 64 MiB or the
   card budget below (4029). The body is cut off then.

**What the relay holds for cards** is its own budget, never the tunnels':
a card body waiting for its caller can never shed a tunnel (4029). On the
Rust relay at most 64 cards are open per hub, their bodies hold at most
2 MiB per hub and 16 MiB relay-wide; on Cloudflare at most 64 cards per
hub (counted until the caller has read the last byte, not only until the
hub's `Close`), holding at most 8 MiB. Either way a hub never holds more
cards than a quarter of its stream cap (at least 1), so cards can never
take every tunnel's slot. A card whose body would pass its
budget is cut off (4029, "card buffer full"); past the card cap the
answer is 503 "busy".

A hub answers `HEAD` (and any 204, 205 or 304) with a head and `Close`
1000; whatever body it sends is dropped, and the relay ends the stream
itself once the head is passed on. A response head with both `x-pill-card-auth: ok` and `fail`
counts as `fail`.

### Answers

The relay passes on the hub's status and only these headers (any case):
`content-type`, `content-length` (the first that is a plain number), `content-range`,
`accept-ranges`, `content-language`, `content-disposition`, `cache-control`, `etag`, `last-modified`,
`expires`, `vary`, and `location` and `set-cookie` as rewritten
below. Everything else is dropped, `x-pill-card-auth` and
`x-pill-card-private` included once read. An allowlist, not a denylist:
every hub's cards share one origin, and headers such as `NEL`,
`Report-To`, `Reporting-Endpoints`, `Clear-Site-Data`, `Set-Login`,
`Service-Worker-Allowed`, `Origin-Agent-Cluster`, `Accept-CH` or
`Critical-CH` would reach every other card on it. `link` is not passed: a
preload or preconnect in it is fetched outside what the card's own CSP
allows its scripts. `content-encoding` is
not passed either: callers' `accept-encoding` never reaches the hub, so a
hub sends bodies unencoded and the relay (or Cloudflare's edge) encodes
them for the caller. Every card answer, the relay's own included, carries:

```text
Content-Security-Policy: sandbox allow-scripts allow-forms; default-src 'self' 'unsafe-inline' data: blob:; connect-src <scope> data: blob:; form-action <card> <scope>; frame-ancestors 'self' https://app.pill.link; base-uri 'none'
Referrer-Policy: no-referrer
X-Robots-Tag: noindex, nofollow
X-Content-Type-Options: nosniff
```

`<scope>` is the card's own URL, `<origin>/c/<hub_id>/<token>/`: the
origin the relay serves the card at and the card's path, with a trailing
`/`. The origin is the one the hub is sent in the request head (`origin`,
above): the cards origin, else the relay's own (`PILL_LINK_PUBLIC_URL`,
canonical; only with neither set, the origin the relay answers on). For
example, on `https://cards.pill.link`:

```text
connect-src https://cards.pill.link/c/<hub_id>/<token>/ data: blob:
```

A sandboxed card runs in an opaque origin (`window.origin` is `"null"`),
and WebKit (Safari) never matches `'self'` against it for `fetch`: without
its own URL named, a card's `fetch('<base>/action', …)` would be refused
there. WebKit does match `'self'` for a card's scripts, stylesheets and
images under `default-src`, so `assets/…` need nothing more. `data:` and
`blob:` are in `connect-src` as they are in `default-src`, so a card may
still `fetch` what it made itself.

The trailing `/` keeps a card's direct fetches to this card (`/action`,
`/action?…`, `/unlock`, `/assets/…`): a card's scripts cannot `fetch`
another card's URLs on a shared cards origin. It constrains direct
fetches only. CSP ignores a source's path once a request has been
redirected, but a card can only redirect within itself (below).

`form-action` bounds a card's forms the same way: `<card>` is `<scope>`
without its trailing `/`, as a card may be opened at either, and a form
with no `action` goes back to the page's own URL. A card's form reaches
this card (`POST <scope>unlock`), never another card, the relay or another
site. It is not `'self'`, which would allow every other card on a shared
cards origin. A hub's forms must therefore name the origin the hub was
sent (`origin`, above) or be relative. A card's links and scripts may still
navigate it anywhere by `GET`: the path is defence in depth, not a boundary
between cards.

The origin is never read from the request's headers (`Host`, `Forwarded`,
`X-Forwarded-*`, `Origin`). Both the origin (`http(s)://host[:port]`:
lowercase, no path, no whitespace, `;`, `'`, `*` or control characters)
and the path are checked against their grammar before they reach the
header. The relay's own card pages (404, 405, the offline, busy and
too-many-attempts pages; they carry no scripts), and any answer without a
well-formed origin and path, carry `connect-src 'none'` and `form-action
'none'` instead.
`scripts/card-csp-browser.sh` checks this in real Chromium and WebKit.

`frame-ancestors` names the origin of the relay's Pill app URL
(`PILL_LINK_APP_URL`), or only `'self'` when none is set, and no
`X-Frame-Options` is sent, so the app can frame a card and nothing else
can. `sandbox` without `allow-same-origin` runs a card's scripts in an
opaque origin: they can never read the relay's or the app's storage
(`localStorage['pill.hub']`) or cookies, wherever the card is served.

`Cache-Control: no-store` replaces the hub's when the request is a `POST`,
is for `/unlock`, or carries a cookie; when the hub's head had
`x-pill-card-auth` or `x-pill-card-private` (a hub marks a password
protected, expired or revoked card's answers with the latter); and on any
status of 400 or more. Otherwise the hub's `Cache-Control`, if any, passes
on.

**Redirects.** A card may only redirect within itself. With `base` =
`/c/<hub_id>/<token>` (as in the request path), a hub's `location` is
trimmed of spaces and tabs, and passes when it is `base`, or one of the
card's subpaths above, with any query or fragment. It may be written as an
absolute path, or as a full URL on exactly the origin the card is served at
(the request head's `origin`); either way the caller gets the path alone, so
`https://cards.pill.link/c/<hub_id>/<token>/` becomes
`/c/<hub_id>/<token>/`. Anything else is dropped and the rest of the answer
passes: another card, hub, route or site, a path relative to the page
(`assets/x`, `./`), a dot segment, a backslash, anything but visible ASCII.
Of several, the first that passes is the only one kept.

**Body length.** An answer to a card, download or MCP request that declares
a `content-length` carries exactly that many bytes, or fails:

- past it, the frame that crosses it is not passed on, the caller's body is
  cut off, and the hub gets `Close` 4000 ("card body exceeded
  content-length"; `download` or `mcp` for those);
- short of it when the hub sends `Close` 1000, the caller's body is cut off
  rather than ended, so a truncated answer never reads as whole. The hub is
  sent nothing: its stream is over.

A frame that comes once the caller has the whole declared length changes
nothing for the caller. Without a `content-length` the body is whole at
`Close` 1000, whatever its length; `HEAD`, `204`, `205` and `304` carry no
body to count.

**Cookies.** Every hub's cards share one origin, so a hub may only set
cookies for its own card. With `base` = `/c/<hub_id>/<token>` (as in the
request path), each `set-cookie`, in order:

1. Split on `;`; each part is trimmed of spaces and tabs (only those) and
   empty parts are dropped. The first is `name=value` (no `=`, or an
   empty name: the cookie is dropped). A name starting with `__Host-` (any
   case) is dropped.
2. Every `Domain` attribute (any case) is dropped: cookies stay host-only.
3. `Path` (any case): none → `Path=<base>` is appended last; exactly one,
   whose value is `base` or starts with `base/` and has no `.` or `..`
   segment and is at most 1,024 bytes → kept as written; anything else (a
   wider or other path, a longer one browsers would ignore, or two
   `Path`s) → the cookie is dropped.
4. The parts are joined again with `; `. A cookie longer than 4,096 bytes
   is dropped, and only the first 4 that survive pass on.

So `sid=1; Domain=pill.link; HttpOnly; SameSite=Lax` becomes
`sid=1; HttpOnly; SameSite=Lax; Path=/c/<hub_id>/<token>`,
`sid=1;Path=/c/<hub_id>/<token>/assets ; Secure` becomes
`sid=1; Path=/c/<hub_id>/<token>/assets; Secure`, and `sid=1; Path=/` is
dropped. Callers send back at most 4,096 bytes of `cookie` (above): a
hub must keep a card's cookies under 4 KiB in all, or lose them.

**Hub offline.** When no hub with that id is connected, or it did not dial
with `?cards=1`, the answer is a static 503 page ("This Pill Hub is
offline — try again shortly") with `Retry-After: 30` and `no-store`. When
the hub is at its stream cap, the same with 503 "busy".

### Cards origin

With `PILL_LINK_CARDS_ORIGIN` set (`https://cards.pill.link`), cards are
only served there: a `/c/…` request on any other host gets a 308 to the
same path and query on the cards origin, without waking the hub, and the
cards origin answers nothing but `/c/…` and `/healthz` (404); it may not
be the relay's own origin or the app's. Card pages then never share an
origin or storage with the relay or the app.

**Unset, cards are off,** on both relays: `/c/…` answers 404, without
spending a rate or asking any hub, unless the relay opts in to serving them
on its own origin, still sandboxed, with
`PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1` (or `true`).

**A hosted relay should not serve cards without a cards origin.** On its
own origin, any hub's pages and forms appear at `https://<relay>/c/…`, the domain
every pairing link uses. A subdomain (`cards.pill.link`) is still
same-site with the relay and the app, so prefer an origin on a separate
registrable domain. pill.link turns cards on only once one is set (an
owner decision at deploy).

The cards origin is compared only against the configured
`PILL_LINK_PUBLIC_URL` and `PILL_LINK_APP_URL`, never the request's own
origin. One that is either's is a configuration error: the Cloudflare relay
takes it for unset, and the Rust relay refuses to start.

### Brute-force protection

Pill cards may have a password, sent to `POST /c/<hub_id>/<token>/unlock`.
The hub says how a password went in its answer's head:
`x-pill-card-auth: fail` or `ok` (the relay strips it). The relay keeps
count, in memory on the Rust relay and in the hub's Durable Object storage
on Cloudflare, keyed by the card (on Cloudflare by a SHA-256 of
`<hub_id>/<token>`, never the token), and answers **429 Too Many Requests**
with `Retry-After` (whole seconds) and `no-store` to an unlock it holds
back, without passing it to the hub:

- **Per card and address.** The address counts under each of its tiers
  as the relay's other caps do: an IPv4 address alone, an IPv6 address
  by its /64 (×1), /56 (×2) and /48 (×4). With `step` = 5 × the tier's
  multiple, the n-th failure locks that tier when n is a multiple of
  `step` or at least 4 × `step`: for 1 × `step` failures 60 s, 2 × 15 min,
  3 × 1 h, 4 × and beyond 24 h. An unlock from a locked tier is held back.
  `ok` clears the caller's tiers. A tier is forgotten 24 h after its last
  failure or the end of its last lock, whichever is later.
- **Per card, from everywhere.** 30 failures within 15 min, from any
  addresses, put the whole card in a 15 min cooldown: every unlock is
  held back until it ends.

An unlock counts as a failure from the moment it is passed to the hub
until the hub's answer says `ok` (cleared) or says nothing (not counted,
and a tier lock that attempt alone set is lifted again), so parallel
guesses cannot slip past a lock while their answers are on the way. A
refund that leaves a tier at no failures and no lock forgets the tier at
once, and a card with nothing left is forgotten too, so answers without a
verdict (a random token's 404) leave nothing behind. The Rust relay
tracks at most 1,000 cards per hub, 2,048 tiers per card and 250,000
tiers and cards relay-wide, and sweeps a few records on every unlock.
Only a card with no lock and no failure inside the 15 min burst window
may be forgotten to make room, the one touched longest ago: a hub at its
own cap forgets only its own, and at the relay-wide cap the hub holding
the most gives one up, whichever hub the request named (looking at only
the 16 hubs holding the most, with half of the 4,096 cards one eviction
may look at), else the next forgettable card of a scan that goes round
every card of every hub and carries on where the last eviction stopped,
so hubs full of locked cards never shield filler on smaller ones. When
nothing may be forgotten within that, the unlock is held back (429,
`Retry-After: 60`) rather than a lock lifted: the guard fails closed. A
card already held back is answered so before any of this. Cloudflare keeps
a record per card in the hub's own object (at most 1,000 stored; past
that, new cards are still guarded, in the object's memory only), and
sweeps them a page at a time, resuming where the last pass stopped,
writing back only what changed. An unlock's charge waits in the object's
memory (the request in flight keeps it awake) and is written only with a
verdict that stands (`fail`, or `ok`): an answer without one writes
nothing, except that the last unlock in flight rewrites the record if
another unlock wrote it meanwhile (taking back the charges that record
still held). Only `fail` answers from the hub's own cards make lasting
records, so only a hub can fill its own object.

**Per address.** Every request under `/c/` is limited to 60 a minute per
address (`CARD_LIMITER` on Cloudflare, `PILL_LINK_RATE_CARD` on the Rust
relay), before its hub id is even read: 429.

## Downloads (`/d/{hub_id}/{token}[/{filename}]`)

A hub can hand out a **one-shot download link** for a file it holds, so a
program or a browser with no cookies and no Pill (`curl -fLO`, `wget`, a
cloud simulator fetching an `.ipa`) can fetch it:

```text
https://<relay>/d/<hub_id>/<token>
https://<relay>/d/<hub_id>/<token>/<filename>
```

`<relay>` is the relay's [downloads origin](#downloads-origin) when it has
one, else its own. Follow redirects (`curl -fLO`): a link made before the
relay had a downloads origin may answer with one.

The optional last segment only names the file (so `curl -fLO` and browsers
save `app.ipa`, `build.zip`, `clip.mp4`); the token alone is the
capability, and the hub decides what it serves, when the link expires and
whether it is spent. Like cards, **downloads are not end to end
encrypted**: the relay streams the bytes in the clear, as any HTTPS proxy
would.

### Who gets download requests

A hub opts in by dialing with `?downloads=1`, apart from cards
(`?cards=1&downloads=1` for both; `pill-link-client`: `HubOptions {
downloads: true, .. }`). A relay sends a hub a download only if it opted
in to downloads, and a card only if it opted in to cards; a hub that is
not connected, or did not opt in, gets `503` (`text/plain`,
`Retry-After: 5`: a hub whose connection dropped is back in a second or two).

### Requests

| | |
| --- | --- |
| Methods | `GET`, `HEAD`. Any other method on any path under `/d` → `405` with `Allow: GET, HEAD` |
| Path | exactly `/d/<hub_id>/<token>` or `/d/<hub_id>/<token>/<filename>`: `hub_id` a hub id, `token` 16 to 128 of `A-Z a-z 0-9 - _`, `filename` one segment as an asset segment under cards (1 to 128 of `A-Z a-z 0-9 . _ ~ @ + , = -` or `%XX`, never `%2f`, `%5c`, `%00`, `.` or `..`, also percent-encoded). A trailing `/`, another segment, or anything else → `404`, and the hub is never asked |
| Query | at most 2,048 bytes (else `414`), then ignored: never passed on (`query` is `""`), so a link's secret never rides in a query and a cache-buster never changes what is served |
| Headers passed on | `range` and `if-range` only (each at most 4,096 bytes; repeated lines joined with `, `), in that order. Never `cookie`, `authorization`, `referer`, `origin` or any other |
| Body | none |
| Origin | the [downloads origin](#downloads-origin) when one is set, else the relay's own; whatever the cards settings. The cards origin's host answers `404` to `/d` and `/d/…`, with the download headers below |
| Rate | the card allowance (`CARD_LIMITER` on Cloudflare, `PILL_LINK_RATE_CARD` on the Rust relay), counted before the hub id is read: `429`, `Retry-After: 60` |

The order: the rate first, then the method, the path, the query, the
origin, the hub.

### Downloads origin

A download is any file a hub cares to share. Served from the relay's own
domain, one flagged file can put that domain, which every pairing link
uses, on a malware or Safe Browsing blocklist. So a relay can serve them on
an origin of their own, best on a separate registrable domain (pill.link
uses `https://dl.pillusercontent.com`).

With `PILL_LINK_DOWNLOADS_ORIGIN` set:

- that host answers nothing but `/d/…` and `/healthz` (`404` otherwise,
  waking no hub), on every port unless the origin names one. The request head's `origin` is the downloads origin;
- **no other host serves a byte of a download.** `/d/…` on the relay's own
  host is checked as above (`429`, `405`, `404`, `414`), and is then a
  `404`. With `PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN=1` (or `true`) it
  is a `307` instead, for links handed out before the downloads origin was
  set: `Location` is the configured origin and the request's raw path
  (percent-encoding kept, query dropped), never anything from its `Host` or
  other headers, with the download headers below and no body. Neither asks
  the hub, so a one-shot link is not spent on the way;
- it must be a plain `http(s)` origin with no trailing dot, on another
  hostname (whatever the scheme or port) than `PILL_LINK_PUBLIC_URL`,
  `PILL_LINK_APP_URL`, `PILL_LINK_CARDS_ORIGIN` and `PILL_LINK_SECRETS_URL`.
  The Rust relay refuses to start otherwise. The Cloudflare relay fails
  closed: every `/d/…` is a `404` until it is fixed.

Unset, downloads are served on the relay's own origin, on both relays, and
the redirect setting does nothing.

### On the wire

A download is a card stream: the same `CardOpen`, `CardHead`, `Data`,
`Window` and `Close` frames, budget and per-hub cap, with a larger window:
`DOWNLOAD_WINDOW`, 2 MiB, at most (cards: `CARD_WINDOW`, 256 KiB on
Cloudflare, the relay's `window` on the Rust relay). A download opens with
a quarter of the hub's card memory that its other open downloads' windows
leave, never below a card's window. On Cloudflare (8 MiB) one alone gets
2 MiB, the next 1.5 MiB, then 1.125 MiB, down to 256 KiB; on the Rust relay
512 KiB, 384 KiB, 288 KiB, down to 64 KiB at the default 2 MiB per-hub
share (2 MiB for the first from an 8 MiB share). So the first 11 fit a
hub's card memory in full, however slowly they are read: slow callers do
not cut each other off. A window is set as the download opens and does not change. A stream moves at most a
window per round trip between the relay and the hub, so a download's
throughput is about `window / RTT`: 2 MiB at 100 ms is about 20 MiB/s, at
20 ms about 100 MiB/s. The request head's `path` is `/d` (no filename) or `/d/<filename>`
(the raw segment), disjoint from every card subpath (`/`, `/og.png`,
`/unlock`, `/action`, `/assets/…`), so a hub tells them apart by the path
(`CardRequestHead::is_download`, `download_filename` in
`pill-link-protocol`):

```json
{"method":"GET","token":"RG93bmxvYWRMaW5rVG9rZW4","path":"/d/app.ipa","query":"","origin":"https://pill.link","headers":[["range","bytes=0-"]]}
```

The hub answers a `CardHead` and streams the file as `Data` frames within
its credit, then `Close` 1000: exactly its `content-length`, when it declares
one ("Body length" above). A file of gigabytes holds no more than one
window at the relay at a time: the relay grants credit back only as the
caller reads.

### Limits

| | |
| --- | --- |
| Largest body | `PILL_LINK_MAX_DOWNLOAD_BYTES`: 2 GiB (2,147,483,648 bytes) by default, 1 MiB to 16 GiB, on both relays. A `content-length` past it is refused before any byte (`502`, and `Close` 4029 to the hub); a body that streams past it is cut off (4029, "download body too large") |
| Lifetime | `PILL_LINK_DOWNLOAD_LIFETIME_SECS`: 30 minutes in all by default (cards: 5), 60 s to 14,400 s (4 h), on both relays; then cut off (4008, "download lifetime") |
| Window | credit in flight per download (throughput about `window / RTT`): a quarter of the card memory the hub's other open downloads' windows leave, at most 2 MiB (`DOWNLOAD_WINDOW`), at least a card's. Alone: 2 MiB on Cloudflare, 512 KiB on Rust at the default 2 MiB share |
| Head | within 30 s (`504`, 4008) |
| Idle | 30 s with nothing from the hub while nothing waits for the caller (4008): a slow caller, whose unread window keeps the hub from sending, never counts against the hub |
| Unread | 30 s with a waiting body the caller does not read (4008) |
| Per hub | downloads count as cards: at most 64 open, never more than a quarter of the hub's stream cap; past it `503` busy |
| Memory | the card budgets (Rust: 2 MiB per hub, 16 MiB relay-wide; Cloudflare: 8 MiB), never the tunnels'; 11 slow downloads' full windows fit a hub's share on either relay |

On Cloudflare a full 2 GiB download fits the hub's fair-use burst
(`PILL_LINK_HUB_BYTES_BURST`, 2 GiB, refilled at 100 MiB/s), which still
counts its bytes.

### Answers

Every answer under `/d`, the hub's and the relay's own, carries:

```text
Content-Security-Policy: sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-Robots-Tag: noindex, nofollow
Cache-Control: private, no-store, no-transform
X-Frame-Options: DENY
```

and HSTS over HTTPS, as every route. `no-transform` keeps whatever stands
between the relay and the caller (Cloudflare's edge, a proxy) from
compressing a file, which would cost it its `content-length`. Of the hub's head only these pass,
the first of each, values of visible ASCII, spaces and tabs only:

- `content-length`: plain digits, at most the download cap (past it: the
  `502` above);
- `content-range`, `accept-ranges`, `etag`: as written;
- `content-type`: only one well-formed media type
  (`type/subtype *(OWS ";" OWS token "=" (token / quoted-string))`, no `,`
  anywhere) that is not active: anything whose essence names `html`,
  `xml`, `xsl`, `svg` or `script`, or is `multipart/*`, goes out as
  `application/octet-stream`, as does a missing or malformed type;
- `content-disposition`: only one whose type is exactly `attachment`
  (any case), followed only by spaces or tabs and then `;` or the end
  (`^attachment[ \t]*(?:;|$)`): `attachment inline` is not one. Anything else, or none, goes
  out as `attachment`, with the link's filename when it has one:
  `attachment; filename="app.ipa"`, or, for a percent-encoded name,
  `attachment; filename*=UTF-8''Pill%20Build%402x.ipa` (`@`, `,`, `=`
  encoded too).

Nothing else passes: no `set-cookie`, `location`, `link`,
`cache-control`, `content-encoding`, `x-pill-*`, `nel`, `report-to` or
any other. The relay's own answers (`404`, `405`, `414`, `429`, `431`,
`502`, `503`, `504`) are `text/plain; charset=utf-8`. `HEAD`, `204`, `205`
and `304` end the stream once the head is passed on; a `GET` answered
`204`, `205` or `304` goes out without the hub's `content-length` (a
`HEAD` keeps it: the file's length). Downloads write
nothing to storage (there is no `/unlock`), and the relay logs neither
tokens nor filenames.

## MCP (`/mcp/{hub_id}`)

A hub can offer its **MCP server** to agents that can only be given a URL
(a "custom connector"): the Streamable HTTP endpoint, the OAuth endpoints
below it, and the two discovery documents OAuth clients look for.

```text
https://<relay>/mcp/<hub_id>
https://<relay>/mcp/<hub_id>/oauth/{register,token}
https://<authorize origin>/mcp/<hub_id>/oauth/authorize
https://<relay>/.well-known/oauth-authorization-server/mcp/<hub_id>
https://<relay>/.well-known/oauth-protected-resource/mcp/<hub_id>
```

**MCP requests are not end-to-end encrypted.** The relay reads them, the
caller's `Authorization` included, as any HTTPS proxy would; it holds them
only while it passes them on, and never checks, stores, counts or logs
them. An agent with a shell of its own should dial a
[device tunnel](#device-tunnel-v1tunnelhub_id) instead.

### Who gets MCP requests

A hub opts in by dialing with `?mcp=1`, apart from `cards=1` and
`downloads=1` (`pill-link-client`: `HubOptions { mcp: true, .. }`). One that
is not connected, or did not opt in, gets `503` with `Retry-After: 30`. The
relay authenticates nobody: **the hub must check every request.**

### Requests

| | |
| --- | --- |
| Paths | `/mcp/<hub_id>` (one trailing `/` allowed), up to 16 segments below it (each as an asset segment under cards), and the two discovery paths. Anything else under them → `404`. The hub is sent the path **without its id**, as it serves it directly: `/mcp`, `/mcp/oauth/token`, `/.well-known/oauth-protected-resource/mcp` |
| Methods | `GET`, `POST`, `DELETE`; on `oauth/authorize` `GET` and `POST`; on discovery `GET` and `HEAD`. Otherwise `405` with `Allow` |
| Preflights | `OPTIONS` is answered by the relay (`204`), never by the hub; `405` on `oauth/authorize`, where that is served |
| Query | at most 8,192 bytes (`414`), passed on |
| Headers passed on | `accept`, `accept-language`, `authorization`, `content-type`, `last-event-id`, `mcp-method`, `mcp-name`, `mcp-protocol-version`, `mcp-session-id`, `origin`, `user-agent`, in that order. One over 4,096 bytes is a `431`, and an `authorization` that is not plain ASCII a `400`: neither is dropped. Never a cookie, a referrer or the caller's address |
| Body | `POST` only, at most 4 MiB (`413`), with no `Content-Encoding` but `identity` (`415`). One over 64 KiB must have a `Content-Length` (`411`). Cut short: `400`. The first 64 KiB must arrive within 30 s and the rest within 60 s more, each further piece within 30 s: `408` |
| Rate | 3,000 a minute per address, before the hub id is read (`MCP_ADDRESS_LIMITER` on Cloudflare; `PILL_LINK_RATE_MCP_ADDRESS` on the Rust relay, ten times the next by default), then 300 a minute per address and hub (`MCP_LIMITER`, `CARD_LIMITER` while it is unbound; `PILL_LINK_RATE_MCP`), since a hosted agent's many users share its addresses: `429`, `Retry-After: 60` |
| Hosts | the relay's own only, but for `oauth/authorize` ([below](#authorize-origin)): `404` on the cards, downloads and authorize origins |

### Authorize origin

`oauth/authorize` is the one route a person sees: a page a hub writes, with a
form. Anyone can register a hub, so on the relay's own domain, which every
pairing link uses, it would be anyone's page. A relay therefore serves it on
an origin of its own, best on a separate registrable domain (pill.link's is to
be `https://auth.pillusercontent.com`), or not at all.

| `PILL_LINK_MCP_AUTHORIZE_ORIGIN` | `/mcp/<hub_id>/oauth/authorize` |
| --- | --- |
| unset | `404` everywhere, waking no hub. With `PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN=1` (or `true`), served on the relay's own origin: only for a relay whose hubs are all yours |
| set | served on that host, which answers nothing else but `/healthz` (`404` otherwise, waking no hub), on every port unless the origin names one. Any other host answers `404`, never a redirect |

The request head's `origin` is where the page is served. A hub names that
origin in its discovery document (`authorization_endpoint`); every other
endpoint stays on the relay's own.

It must be a plain `http(s)` origin with no trailing dot, on another hostname
(whatever the scheme or port) than `PILL_LINK_PUBLIC_URL`,
`PILL_LINK_APP_URL`, `PILL_LINK_SECRETS_URL`, `PILL_LINK_CARDS_ORIGIN` and
`PILL_LINK_DOWNLOADS_ORIGIN`. The Rust relay refuses to start otherwise. The
Cloudflare relay fails closed: the page is a `404` everywhere until it is
fixed.

### On the wire

A request is a card stream, with an empty `token` and a path disjoint from
every card and download subpath (`CardRequestHead::is_mcp`). On a `POST` the
head's last header is `content-length`, the whole body's length as the relay
counted it. `CardOpen` carries the body's first 64 KiB; **the rest follows
as `Data` frames, relay → hub**, on the same stream, within the `window` of
`welcome` and the hub's `Window` grants. The hub has the request once it has
that many bytes. (`pill-link-client` hands on whole requests only, and ends
a stream that carries more.) No other card stream has `Data` in this
direction.

```json
{"method":"POST","token":"","path":"/mcp","query":"","origin":"https://pill.link","headers":[["authorization","Bearer …"],["content-length","70000"]]}
```

### Answers

The hub's `allow`, `content-language`, `content-length`,
`mcp-protocol-version`, `mcp-session-id`, `retry-after` and every
`www-authenticate` pass, with `content-type`; nothing else does (so an answer
must not be compressed). A body is held to its `content-length` as a card's
is ("Body length" above). Every answer, the relay's own included, carries:

```text
Cache-Control: no-store
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
X-Robots-Tag: noindex, nofollow
Content-Security-Policy: sandbox; default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
Access-Control-Allow-Origin: *
Access-Control-Expose-Headers: Mcp-Protocol-Version, Mcp-Session-Id, Retry-After, WWW-Authenticate
```

A type a browser may render or run goes out as `application/octet-stream`.
The relay's own refusals are `{"error":"…"}`.

**The authorization page** (`oauth/authorize`) is the exception. It may be
`text/html`, has no CORS headers, and alone may send a `location`: to the
client (`https:`, `http:` on `localhost`, `127.0.0.1` or `[::1]`, or an app's
own scheme, never one of the browser's or the system's such as `javascript:`,
`data:`, `intent:` or `smb:`), or, on its own origin however that is written,
back to itself. Its CSP lets it be styled, show `data:` images and post forms
to itself; **no script runs in it**. To wait
for an approval, answer the form with a `303` back to the page and poll with
`<meta http-equiv="refresh">`; redirect to the client from that `GET`, never
from the form's `POST` (browsers hold a form's redirects to `form-action`
too). `scripts/card-csp-browser.sh` checks this in Chromium and WebKit.

### Limits

| | |
| --- | --- |
| Answer | at most 16 MiB: declared longer, `502`; streamed longer, cut off (4029) |
| Head | within 60 s of the whole request (`504`, 4008) |
| Idle | 30 s with nothing from the hub (4008): an event stream needs a comment more often than that |
| Lifetime | 5 minutes in all (4008); an event stream's client then reconnects |
| Per hub | MCP requests count as cards (64 at most); of them, 8 may have a body past 64 KiB on its way at once. Past either, `503` busy. Of those 8, one address has 2 at most (an IPv6 one per /64, with twice that per /56 and four times per /48): `429`, `Retry-After: 30` |

## Pairing links

```text
https://<relay>/pair/<hub_id>#k=<hub_key>&t=<token>
```

- The fragment (`k`, `t`) never reaches the relay: browsers do not send it,
  and they keep it across redirects.
- Clients read links the same way (the Rust `PairingLink::parse` and the
  TypeScript `parsePairingLink`): a plain ASCII `http(s)` link with no user
  info, whose path ends in the segments `pair` and `<hub_id>` (one trailing
  `/` allowed; `/repair/<hub_id>` is not a pairing link). Segments before
  them (letters, digits, `-._~`) are the relay's base path; the query is
  ignored. In the fragment `k` and `t` may each appear once, and their values
  are percent-decoded (`%XX` only; `+` stays `+`).
- A client checks `hub_id(k) == <hub_id>` before using the link, and refuses
  a link whose key belongs to another hub before its token is spent.
- `t` is Pill's own one-time pairing token. It travels only inside the
  encrypted stream (Pill's `{"t":"pair","token":…}` message), so the relay
  never sees it.
- `GET /pair/{hub_id}` on the relay redirects (303) to
  `PILL_LINK_APP_URL?relay=<relay origin>&hub=<hub_id>`, and the browser
  carries the fragment along. Without an app URL it shows a short page.
- `GET /secret/{hub_id}` (a secret-intake link, `#k=<hub_key>&t=<token>`
  the same way) redirects (303) to `PILL_LINK_SECRETS_URL/<hub_id>?relay=<relay origin>`,
  else `PILL_LINK_APP_URL/secret?relay=<relay origin>&hub=<hub_id>`, with
  `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and a CSP that
  allows nothing; without either URL it shows a script-free page. It is
  limited per address before the id is read, and the mobile apps never
  claim it, so an unpaired phone opens the web form in its browser.

## HTTP endpoints

| Endpoint | Answer |
| --- | --- |
| `WS /v1/hub/connect/{hub_id}[?r=<region>]` | the hub's connection (legacy `/v1/hub/connect` on the Rust relay only); `X-Pill-Relay-Region` on relays with [regions](#regions) |
| `WS /v1/tunnel/{hub_id}[?r=<region>]` | a device's tunnel, its hello [in the upgrade](#the-hello-in-the-upgrade) or not; `X-Pill-Relay-Region` as above, and `X-Pill-Relay-Hello: 1` |
| `GET /healthz` | `{"hubs":N,"ok":true,"protocol":1,"tunnels":M,"version":"0.1.0"}`: counts only, never an id |
| `GET /v1/hub/{hub_id}/status[?r=<region>]` | `{"online":true\|false}`, rate-limited per address, `Access-Control-Allow-Origin: *`, `no-store`; `X-Pill-Relay-Region` and `X-Pill-Relay-Hello` as above, exposed to browsers |
| `GET /pair/{hub_id}` | redirect or page, as above |
| `GET /secret/{hub_id}` | redirect or script-free page, as above; `no-store`, `Content-Security-Policy: default-src 'none'; …`, rate-limited per address |
| `GET`/`HEAD`/`POST /c/{hub_id}/{token}[/…]` | a card, answered by the hub ([above](#cards-chub_idtoken)); rate-limited per address |
| `GET`/`HEAD /d/{hub_id}/{token}[/{filename}]` | a one-shot download, streamed from the hub as a non-executable attachment ([above](#downloads-dhub_idtokenfilename)); on the downloads origin when one is set, else the relay's own; rate-limited per address with cards |
| `GET`/`POST`/`DELETE /mcp/{hub_id}[/…]`, `GET /.well-known/oauth-{authorization-server,protected-resource}/mcp/{hub_id}` | the hub's MCP server ([above](#mcp-mcphub_id)); rate-limited per address, and per address and hub |
| `GET`/`POST /mcp/{hub_id}/oauth/authorize` | the hub's OAuth authorization page, on the [authorize origin](#authorize-origin) alone; off (`404`) by default |
| `GET /agent/SKILL.md`, `GET /agent/pill-agent.mjs` | the skill for external agents: static files, `Access-Control-Allow-Origin: *`, `public, max-age=300` |
| `GET /metrics` | Prometheus text, only with `Authorization: Bearer $PILL_LINK_METRICS_TOKEN`; 404 when no token is configured |

Every answer carries `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer` and `X-Frame-Options: DENY` (but cards,
whose `frame-ancestors` decides who may frame them). Answers over
HTTPS (an `https://` public URL, or `X-Forwarded-Proto: https` from the
proxy in front) also carry
`Strict-Transport-Security: max-age=31536000; includeSubDomains`.

A client must send a request's headers within 10 s, and the relay accepts
at most `PILL_LINK_MAX_CONNECTIONS` TCP connections at once (10,500 by
default), so slow or idle sockets cannot pile up.

## Close codes

| Code | Meaning |
| --- | --- |
| 1000 | closed on purpose |
| 1001 | the relay is shutting down |
| 1003 | text frame where only binary is taken |
| 1009 | frame larger than `max_frame` |
| 4000 | protocol error (bad frame, window exceeded, handshake failed) |
| 4001 | the hub could not prove its key |
| 4004 | no hub with that id is connected |
| 4008 | the stream was idle too long (or the hub or device stopped reading) |
| 4012 | the hub's connection ended, taking its streams with it |
| 4013 | a newer connection of the same hub took over |
| 4014 | the hub missed its heartbeats, or stopped reading what the relay sends |
| 4029 | a limit was reached (streams, connections, attempts, pings, the relay's buffer) |

## Limits

All configurable (see the README). The defaults:

| Limit | Default |
| --- | --- |
| `max_frame` | 17 KiB (17,408 bytes; at least that, at most 1 MiB) |
| `window` | 64 KiB of credit per stream and direction (at least `max_frame` + 128) |
| buffered, relay-wide | 160 MiB |
| buffered, per hub | 4 MiB |
| streams per hub | 256 |
| hubs | 1,000 in all, 8 per address |
| hubs still authenticating | 256 |
| tunnels | 4,000 in all, 128 per address |
| TCP connections | 5,500 in all; 256 per address, counted before any request (off behind a proxy that names the client) |
| stream idle timeout | 300 s (answered pings count as activity) |
| ping interval | 20 s (hubs dropped after 60 s of silence) |
| write timeout | 45 s |
| request headers | 10 s |
| tunnel opens | 120 a minute per address, bursts of 60 |
| hub connections | 30 a minute per address, bursts of 10 |
| hub takeovers | 12 a minute per hub, bursts of 6 |
| status lookups | 60 a minute per address, bursts of 20 |
| card requests | 60 a minute per address, bursts of 60 |
| MCP requests | 3,000 a minute per address, and 300 per address and hub, each in bursts of as many |
| card unlocks | per card and address: locked 60 s at 5 failures, 15 min at 10, 1 h at 15, 24 h from 20; per card: a 15 min cooldown after 30 failures in 15 min |
| card answers | head within 30 s, body idle at most 30 s, at most 64 MiB |
| downloads | as card answers, but a larger window (2 MiB at most, shared among a hub's open downloads), at most `PILL_LINK_MAX_DOWNLOAD_BYTES` (2 GiB; 1 MiB to 16 GiB) and open at most `PILL_LINK_DOWNLOAD_LIFETIME_SECS` (30 min; 1 min to 4 h) |
| new streams | 600 a minute per address per hub, bursts of 120; ten times that per hub from every address |
| pings | 10 at once per connection, then one a second |

"Per address" means per IPv4 address, or per IPv6 /64. Concurrency caps on
IPv6 also count each /56 (twice the limit) and /48 (four times), so rotating
through the /64s of one allocation buys little. The defaults fit a relay on
a machine with 1 GB of memory; the README explains how to scale
them. A relay is **one machine**: its routing table lives in memory, so two
instances behind one name would each see only their own hubs.

## Relays on Cloudflare Durable Objects

`cf/` is the same protocol on Cloudflare Workers: a stateless Worker
answers plain HTTP and hands each hub connection, tunnel and status lookup
to one Durable Object, which holds the hub's WebSocket and every tunnel to
it on the **WebSocket Hibernation API**. The object is the hub's own in its
[region](#regions) (named `<region>:<hub_id>`); the one named by the
`hub_id` alone keeps which region that is. What it changes for peers:

- **The hub must dial `/v1/hub/connect/<hub_id>`**: the object is picked
  by the path. The legacy path answers HTTP 400.
- **The relay never pings an idle hub, and never arms a recurring
  timer.** An idle hub with idle tunnels lets its object hibernate: no
  wakes, no duration billed. The hub's RFC 6455 pings are answered by the
  edge without waking it (above). Alarms are one-shot: a hub's 10 s auth
  timeout, a liveness probe, the expiry of the hub's takeover bucket, and
  another try at news of a hub's move that did not arrive.
- **A quiet hub is probed when someone needs it.** The edge answering
  the heartbeat means the object cannot tell a live quiet hub from one
  that vanished without closing. When a tunnel opens or the hub's status
  is asked and the hub has sent nothing for `ping_interval_ms`, the relay
  sends it a `Ping` frame; a hub that sends nothing within 10 s gets
  `bye` 4014 ("no heartbeat") and its tunnels 4012. The status answer that
  triggered the probe still says online. If the probe's alarm cannot be
  armed (a storage error), the tunnel or status is still answered as
  usual and the probe is unmarked, so the next one probes again.
- **Browsers may keep a tunnel warm with the text message `ping`**: the
  edge answers `pong` without waking the object
  (`setWebSocketAutoResponse`). Any other text closes the tunnel (1003), as
  on the Rust relay. The Rust relay does not answer `ping` text (1003), so
  only send it to a relay known to be the Cloudflare one.
- **Flow control is the same on the wire, and so is backpressure.**
  Credit for hub → device data comes back only as the bytes leave the
  device socket's send buffer (`bufferedAmount`), coalesced into one
  `Window` per quarter window, so a device that stops reading holds at most
  one window, and loses its stream (4008, "the device is not reading")
  when nothing drains for the write timeout (45 s). Device frames that
  arrive without credit, or while the hub socket has 8 MiB unsent, wait
  in the object's memory instead of being held back over TCP, which a
  Worker cannot do: at most 8 MiB per stream and 12 MiB per hub, and
  apart from those 28 MiB per hub of what has yet to drain to devices
  (past any of them, 4029). `welcome` announces an 8 MiB `window` (device →
  hub); `Open` gives the hub 4 MiB toward the device, or down to 2 MiB when
  its other streams hold the rest, and later grants raise it to 8 MiB. A
  hub that grants nothing for the idle timeout loses the stream (4008, "the hub
  is not reading"); a hub socket that drains nothing for the write
  timeout is dropped (4014, "the hub is not reading") and its tunnels
  get 4012. A `bufferedAmount` the relay cannot read (not a finite
  number of zero or more, or a getter that throws) counts as full, so
  it stalls into the same codes: an unreadable device socket buffer
  ends that stream (4008, "the relay cannot read the device socket's
  buffer"), and an unreadable hub socket buffer drops the hub (4014,
  "the relay cannot read the hub socket's buffer") and its tunnels get
  4012.
  While anything is in flight a short timer watches it, which also keeps
  the object from hibernating with data in memory.
- **Messages are taken whole first.** The runtime receives a WebSocket
  message (up to its own limit, 32 MiB) before the object sees it, so a
  device message over `max_frame` is refused with 1009 after it has been
  read, not at its header. The object holds it only while it decides.
- **What it cannot see:** RFC 6455 pings and pongs (the edge answers
  them), and a device that vanishes without closing its TCP connection,
  until the edge notices (a hub is probed, above). It keeps no idle
  timeout for quiet tunnels.
- `/healthz` answers `{"ok":true,"protocol":1,"version":"0.1.0"}` (no
  counts: no single place holds them), and there is no `/metrics`.

All other behaviour (auth, takeover, frames, close codes, limits) is the
Rust relay's. `cf/README.md` lists the differences in full.

## Threat model

**Protected against a malicious or compromised relay (or anyone on the
network):**

- *Confidentiality*: every message between device and hub is ChaCha20-Poly1305
  encrypted under keys from an X25519 exchange the relay is not party to.
- *Integrity and order*: frames are authenticated with implicit counters,
  so tampering, truncation without `CLOSE`, replay, reordering and
  reflection all fail. A version 3 hello played again is answered, and what it
  says early is not read again.
- *Hub authenticity*: the device verifies the hub's Ed25519 signature over
  the transcript against the key from its pairing link. A relay that swaps
  either ephemeral key, or routes the device to a different hub, fails the
  handshake.
- *Forward secrecy*: ephemeral keys per stream. Stealing the hub's long-term
  key later does not open recorded streams, what a
  [version 3](#version-3-plk3-early-data) hello says early included. That part
  alone is open, for the day its [early key](#early-keys) lives, to someone who
  takes that key out of the running hub's memory. It does let the thief pose as
  the hub from then on, so keep it like any server key.
- *Hub registration*: only the holder of a hub's private key can register
  as that `hub_id`; challenges are single-use and time-bounded, and the
  answer is bound to the relay's origin, so one relay cannot replay a hub's
  proof at another.

**Not protected (by design or out of scope):**

- *Availability*: the relay can refuse, delay or drop traffic. Pill keeps
  Tailscale and direct addresses as other ways in.
- *Metadata*: the relay sees which `hub_id`s are online, when devices
  connect to them, from which addresses, and how much they send. The Rust
  relay logs only short id prefixes and stores nothing on disk. The
  Cloudflare relay writes no logs of its own and has Workers Logs turned
  off, but it does keep, per `hub_id`, Durable Objects (named by the id,
  or by a region and the id). The one with the connection stores the hub's
  takeover rate-limit bucket (a count and a time) until it is full again,
  about 30 s after the hub's last connection, plus pending one-shot alarms
  and, after a move, the regions the hub left until they have been told.
  The one named by the id alone keeps the hub's last
  [region](#regions), how many times it moved and when it last connected,
  and, after a move, the regions it left until the object it moved to has
  them (or they have been told).
  Cloudflare itself sees every
  request (full hub ids in URLs) and may keep platform logs and analytics
  outside the relay's control.
- *What is not a tunnel*: [cards](#cards-chub_idtoken),
  [downloads](#downloads-dhub_idtokenfilename) and [MCP requests](#mcp-mcphub_id)
  are plain HTTPS to the relay, which could read or change them. A hostile
  relay could keep an MCP caller's credential and act with it until the hub
  revokes it.
- *Device authentication*: the handshake authenticates the hub only. The hub
  authenticates devices inside the stream with Pill's own pairing and device
  tokens (bound to `session_id` if it wishes), exactly as it does on any
  other connection.
- *A leaked pairing link*: anyone holding an unspent link can try to pair.
  Pill's member approval step still applies.

## Moving Pill to relay hub keys

Pill's current pairing links carry `k=hpk_<20 hex>`: a short digest of the
hub's local secret, used only to tell hubs apart. That cannot be verified
cryptographically, so relay links carry the hub's Ed25519 public key instead:

1. The hub makes an Ed25519 key once (`HubIdentity::generate()`), keeps
   its 32-byte seed in its data folder (mode 600) and never moves it with a
   snapshot unless the hub itself moves.
2. `device.pair_link` with `via: "relay"` answers
   `https://pill.link/pair/<hub_id>#k=<hub_key>&t=<token>`, with `hub_key`
   the Ed25519 key above.
3. Clients treat a 43-character `k` as a relay hub key (verified end to
   end) and `hpk_…` as the old form (direct connections only).
4. Inside the tunnel the feed is unchanged: `pair`, `hello`, `get`, and the
   rest, one JSON message per tunnel message.
