# pill.link relay benchmark

Measures what the relay costs a device and a hub: connecting, small messages while bulk moves, bulk itself, and the
relay's own hop. It runs both relays, the Cloudflare one (`cf/`, in workerd) and the self-hosted one
(`crates/server`), with the production hub client (`crates/client`) behind them. Everything stays on this machine.

```bash
bench/run.sh                                  # build everything, then the full run (about an hour and a half)
bench/run.sh --quick                          # the same paths with few samples: does it work, not how fast
node bench/relay-bench.mjs --relays=cf --rtts=80 --only=interactive
node bench/relay-bench.mjs --compare <before>.json,<before-again>.json <after>.json,<after-again>.json
```

It needs Linux or macOS with Rust, Node 24 and npm. A run writes `results/<date>-<commit>.json` (`bench@1`) and the
same as Markdown. Compare runs from the same kind of machine with nothing else on it: `--compare` says so when they are
not.

A full run goes over everything in five rounds. Each percentile is the middle one of the rounds' own, so a moment when
the machine was busy with something else moves one round and not the result. The ranges are the lowest and highest
round, and `--compare` calls a change real only when the two runs' ranges do not overlap. With one round on a side it
calls none real. It names what only one side measured, and says so when the two had a different `--rate-mbps`.

Two boxes of the same kind can differ by more than the rounds on one do. So run each side twice, on two boxes, and give
`--compare` both with a comma between them: a change is then real only when it is outside every round of both. The
baseline was taken that way, and its two runs agreed throughout; those of `pill`'s end-to-end benchmark did not. For a
small change, run the old code and the new one after the other on one box.

## What is measured

RTT is device to hub and back, half on each leg, as `lib/proxy.mjs` adds it. At 0 there is no proxy.

| Metric | What it is |
| --- | --- |
| `connect.*.ws_open` | From dialing to the relay's 101. With distance it holds two round trips of the device's leg for TCP and TLS 1.3, which loopback does not take, and one for the upgrade |
| `connect.*.plk2_handshake` | From the device's `PLK2` hello to the hub's reply, checked |
| `connect.*.first_app_byte` | From dialing to the first answer to a message inside the stream |
| `connect.cold.*` | A hub that nothing dialed for 25 s: past the relay's 20 s ping interval, so it probes the hub, and past the ~10 s after which its Durable Object hibernates. Each sample is another hub |
| `connect.warm.*` | A hub dialed a moment ago. In the Wave 0 baseline the first of each round's 20 was not: that hub had been quiet as long as the cold ones. It now gets one untimed dial first, so a warm p99 below the baseline's is partly that; p50 is not affected |
| `interactive.idle` | A 256-byte message there and back, one every 10 ms whether or not the last came back |
| `interactive.under_*` | The same while another device of the hub moves 10 MiB files without a pause, `download` hub to device, `upload` device to hub |
| `bulk.*` | 10 MiB, from asking to the last byte (`download`), or to the hub's word that it has them all (`upload`). One transfer goes first, unmeasured (`first_transfer_MBps`). `sustained_MBps` leaves out the wait for the first message |
| `hop.*_tunnels.overhead` | The round trip through the relay less the round trip with no relay, percentile by percentile, with that many tunnels open on one hub and taking turns |
| `hop.*_tunnels.frames_per_s` | Frames the relay passes on with 64 messages under way at once over those tunnels. `hop.direct.frames_per_s` is what the harness reaches with no relay: near it, the harness is the limit |

An upload keeps at most what Pill's client does unanswered: 6 MiB at 512 KiB fragments, 768 KiB at 16 KiB.

## What is not

- **Cloudflare's network.** workerd here runs the Worker and the Durable Object as they ship, on one machine. Where an
  object is placed, how it is woken there, and its CPU are not in these numbers. `--rtts` stands for the distance.
- **A real link.** No loss, no TCP slow start and no bottleneck. `--rate-mbps` gives each leg a rate, but the proxy takes
  up to 64 MiB before it pushes back, so what a sender puts first on a slow link hardly shows.
- **Limits per address and per minute.** Every device here dials from one machine, so each says an address of its own
  (`x-bench-ip`, read by `cf/entry.ts` and `PILL_LINK_CLIENT_IP_HEADER`), and the byte allowance of fair use is lifted.
  Windows, frame sizes and buffers are what ships.

## Parts

| File | What it does |
| --- | --- |
| `relay-bench.mjs` | The scenarios and the command line |
| `hub/` | The hub: `pill-link-client` answering pings, downloads and uploads. A Cargo workspace of its own |
| `cf/entry.ts` | The Worker as it ships, with a device's address taken from its header |
| `lib/plk2.mjs`, `lib/device.mjs` | A device: the `PLK2` handshake and frames on `node:crypto`, over `WebSocket` |
| `lib/load.mjs` | Bulk transfers in a thread of their own, so sealing them never delays a timed ping |
| `lib/stack.mjs`, `lib/workerd-host.mjs`, `lib/proxy.mjs` | One relay, its hubs and the distance, as processes |
| `lib/open-loop.mjs` | Sends small messages by the clock |
| `lib/stats.mjs`, `lib/report.mjs` | Percentiles, the report, `--compare` |

Pill's own end-to-end benchmark (its hub, its app and app.pill.link's start) is `pill/bench/pill-link` in
[`pill-tech/pill`](https://github.com/pill-tech/pill).
