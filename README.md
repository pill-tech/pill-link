# pill-link

A relay that lets a self-hosted [pill.dev](https://pill.dev) hub reach its screens and nodes from
anywhere, with no open ports and no VPN, while the relay itself can never read a byte.

`https://pill.link` is the hosted relay. This repository is that relay, the Rust client library
hubs and devices use, and a small TypeScript client for browsers. Run your own instance in one
command (see [Self-hosting](#self-hosting)).

```
  screen / node ──wss──►┐                       ┌◄──wss── pill-hub (your machine)
  screen / node ──wss──►│  pill.link relay       │         dials out, proves its key
                        │  joins streams,        │
                        │  forwards ciphertext   │
                        └────────────────────────┘
        ◄════════ end-to-end encrypted: X25519 + ChaCha20-Poly1305 ════════►
```

## How it works

1. **The hub dials out.** `pill-hub` opens one WebSocket to `wss://pill.link/v1/hub/connect` and
   proves it holds its Ed25519 key by signing a fresh challenge together with the relay origin it
   dialed (`https://pill.link`), so the proof is no good at any other relay. The relay routes it by
   `hub_id`, a short digest of that key.
2. **A screen opens a tunnel.** A paired screen (or a node) opens
   `wss://pill.link/v1/tunnel/<hub_id>`. The relay opens a stream to the hub over the hub's
   connection and passes frames both ways, with per-stream flow control.
3. **The two ends encrypt end to end.** Inside the stream, the screen and the hub run an X25519
   handshake. The hub signs it with its Ed25519 key, and the screen checks that signature against
   the key in its pairing link (`#k=<hub_key>`). Every message after that is sealed with
   ChaCha20-Poly1305 under keys the relay never sees.
4. **Pill's feed runs inside.** `pair`, `hello`, `get` and the rest travel as messages in the
   tunnel, the same as on a direct or Tailscale connection. The pairing token stays in the link's
   fragment and inside the encrypted stream, so it never reaches the relay.

The full specification, with every byte, is [`docs/protocol.md`](docs/protocol.md).

## Threat model

The relay is treated as **hostile**. Even if it is compromised, it cannot:

- read anything a hub and a screen say to each other;
- change, drop, replay or reorder a message without detection;
- pose as your hub, register as your `hub_id`, or route a screen to another hub unnoticed;
- open old recorded traffic later, because every stream has its own ephemeral keys.

What it can do: refuse or delay service, and see metadata. That means which hub ids are online,
when screens connect, from which addresses, and how much data moves. It stores nothing on disk and
logs only short id prefixes, never payloads or tokens.

Screens are authenticated by the hub inside the tunnel, with Pill's own pairing and device
tokens, exactly as on any other connection. See [docs/protocol.md](docs/protocol.md#threat-model)
for the full analysis.

## Repository

| Path | What |
| --- | --- |
| `crates/protocol` (`pill-link-protocol`) | Hub identity (`HubKey`, `HubId`), the hub challenge-response, control messages and multiplexed frames |
| `crates/crypto` (`pill-link-crypto`) | The end-to-end handshake and framing: X25519, HKDF-SHA256, ChaCha20-Poly1305, Ed25519 hub authentication |
| `crates/client` (`pill-link-client`) | Both tunnel ends for Rust: `HubConnection` / `serve()` for hubs, `connect_device()` for screens and nodes, `PairingLink` |
| `crates/server` (`pill-link-server`) | The relay: the `pill-link` binary, built on axum and tokio, with no database |
| `web/src/tunnel.ts` | Browser client (WebCrypto with a bundled ChaCha20-Poly1305), with no dependencies |
| `web/test/vectors.json` | Test vectors the Rust and TypeScript sides both check against |

### Using the Rust client

```rust
use std::sync::Arc;
use pill_link_client::{HubIdentity, HubOptions, serve, connect_device};

// Hub: keep the identity's 32-byte seed in a file only the hub's user can read.
let identity = Arc::new(HubIdentity::generate());
let (_stop, stopped) = tokio::sync::watch::channel(false);
tokio::spawn(serve("https://pill.link", identity.clone(), HubOptions::default(), stopped,
    |mut stream| async move {
        while let Ok(Some(message)) = stream.recv().await {
            let _ = stream.send(&message).await;
        }
    }));

// Device: the hub key comes from the pairing link.
let mut tunnel = connect_device("https://pill.link", &identity.hub_key()).await?;
tunnel.send(br#"{"t":"hello"}"#).await?;
let answer = tunnel.recv().await?;
```

### Using the browser client

```ts
import { PillLinkTunnel, parsePairingLink } from "./tunnel.ts";

const link = await parsePairingLink(location.href); // https://pill.link/pair/<id>#k=…&t=…
const tunnel = await PillLinkTunnel.connect(link.relay, link.hubKey);
tunnel.send(JSON.stringify({ t: "pair", token: link.token, name: "Pixel 9" }));
for (let m = await tunnel.recv(); m !== null; m = await tunnel.recv()) {
  console.log(new TextDecoder().decode(m));
}
```

It needs WebCrypto X25519 and Ed25519 (current Chrome, Edge, Firefox and Safari; Node 22+).

## Self-hosting

```sh
PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose up -d   # builds and runs the relay on :8080
curl localhost:8080/healthz # {"hubs":0,"ok":true,"protocol":1,"tunnels":0,"version":"0.1.0"}
```

Put TLS in front of it (Caddy, nginx, a cloud load balancer, or Fly.io with the included
`fly.toml`) and point hubs and screens at `https://<your host>`. WebSockets must pass through,
with idle timeouts above the relay's 20 s ping.

`PILL_LINK_PUBLIC_URL` must be the origin hubs dial (`https://<your host>`, no path): hubs sign it
into their proof of key, and the relay refuses proofs signed for any other origin. It is required
whenever the relay listens beyond loopback. On loopback it defaults to `http://<listen address>`,
which is enough to try the relay locally without Docker:

```sh
cargo build --release -p pill-link-server
PILL_LINK_LISTEN=127.0.0.1:8080 ./target/release/pill-link
```

The relay keeps all state in memory. Restarting it drops connections, and hubs reconnect by
themselves (`serve()` backs off from 250 ms up to 30 s). When another process with the same hub key
takes over, `serve()` waits (`HubOptions::replaced_backoff`, 15 s) and tries again, and stops with
`ServeEnd::Replaced` only after `HubOptions::stop_after_replaced` (3) takeovers in a row, so a
rolling upgrade where the old process reconnects for a moment cannot take the new one down for
good. Set it to 1 to stop at the first takeover.

### One machine per relay

The relay keeps its routing table in memory: a hub is reachable only through the machine it is
connected to. Run **exactly one** instance behind a hostname. Two instances behind one name are
split-brain: a device that lands on the wrong one is told 4004 (hub offline) while the hub is
online on the other. On Fly.io the included `fly.toml` disables auto-start; deploy with
`fly deploy --ha=false` and keep `fly scale count 1`.

Scaling past one machine needs routing by hub id first, for example a `fly-replay` answer that
sends `/v1/tunnel/{hub_id}` to the machine holding that hub's connection. Until then, scale up
(a bigger machine and the limits below), not out.

### Memory

Every byte the relay queues for a peer is charged to one budget, `PILL_LINK_BUFFER_BUDGET`
(256 MiB by default). Flow control keeps each stream to one window (64 KiB by default) in each
direction; the budget keeps the sum of all of them in bounds, so many streams buffering at once
cannot exhaust memory. The defaults fit a 1 GB machine: 256 MiB of queued data, plus at most
10,500 connections (2,000 hubs, 8,000 tunnels, 256 hubs still authenticating, the rest plain
HTTP) at a few tens of KiB of socket buffers each. Scale the connection limits and the budget
together with the machine's memory.

### Settings

All settings come from environment variables; `pill-link --help` lists them.

| Variable | Default | |
| --- | --- | --- |
| `PILL_LINK_LISTEN` | `0.0.0.0:8080` (or `0.0.0.0:$PORT`) | listen address |
| `PILL_LINK_PUBLIC_URL` | required beyond loopback | this relay's origin: signed by hubs, and used for links it hands out |
| `PILL_LINK_APP_URL` | unset (shows a short page) | where `/pair/{hub_id}` sends browsers (no `#` fragment) |
| `PILL_LINK_CLIENT_IP_HEADER` | unset (peer address) | client address header from a trusted proxy, such as `fly-client-ip` |
| `PILL_LINK_METRICS_TOKEN` | unset (`/metrics` off) | bearer token for Prometheus `/metrics` (16+ characters) |
| `PILL_LINK_MAX_FRAME` | `32768` | largest frame payload, in bytes |
| `PILL_LINK_WINDOW` | `65536` | per-stream flow-control credit, in bytes (at least max frame + 5) |
| `PILL_LINK_BUFFER_BUDGET` | `268435456` | bytes queued for all peers at once |
| `PILL_LINK_MAX_STREAMS_PER_HUB` | `256` | |
| `PILL_LINK_MAX_HUBS` / `_MAX_HUBS_PER_IP` | `2000` / `8` | addresses count by IPv4 address or IPv6 /64 |
| `PILL_LINK_MAX_TUNNELS` / `_MAX_TUNNELS_PER_IP` | `8000` / `128` | |
| `PILL_LINK_MAX_PENDING_AUTH` | `256` | hub sockets that have not proved their key yet |
| `PILL_LINK_MAX_CONNECTIONS` | `10500` | TCP connections of every kind; the relay stops accepting at the cap |
| `PILL_LINK_WRITE_TIMEOUT_SECS` | `20` | a peer that takes longer to take one write is dropped |
| `PILL_LINK_HEADER_TIMEOUT_SECS` | `10` | time a client has to send a request's headers |
| `PILL_LINK_IDLE_TIMEOUT_SECS` | `300` | close streams whose device neither sends nor answers pings |
| `PILL_LINK_PING_INTERVAL_SECS` | `20` | hubs are dropped after 3 silent intervals |
| `PILL_LINK_RATE_TUNNEL` | `120/60` | tunnel opens per minute per address, `/burst` |
| `PILL_LINK_RATE_HUB_CONNECT` | `30/10` | hub connections per minute per address |
| `PILL_LINK_RATE_HUB_TAKEOVER` | `12/6` | reconnects per minute per hub |
| `PILL_LINK_RATE_STATUS` | `60/20` | status lookups per minute per address |
| `PILL_LINK_RATE_STREAM_OPEN` | `600/120` | new streams per minute per hub |
| `PILL_LINK_SHUTDOWN_GRACE_SECS` | `10` | time connections get to close on SIGTERM |
| `PILL_LINK_LOG_FORMAT` / `RUST_LOG` | `text` / `info` | `json` for structured logs |

### Endpoints

| | |
| --- | --- |
| `GET /healthz` | health and counts, no identifiers |
| `GET /v1/hub/{hub_id}/status` | `{"online":bool}`, rate-limited |
| `GET /pair/{hub_id}` | where pairing links land (the `#k=…&t=…` fragment never reaches the relay) |
| `GET /metrics` | Prometheus text, with the bearer token only |
| `WS /v1/hub/connect` | hubs |
| `WS /v1/tunnel/{hub_id}` | screens and nodes |

## Development

```sh
cargo test --workspace                   # unit and end-to-end tests over loopback
cargo clippy --workspace --all-targets -- -D warnings
(cd web && npm ci && npm run typecheck && npm test)
./scripts/interop.sh                     # the TypeScript client through a real relay to a Rust hub
```

The end-to-end tests run the real relay with real hubs and devices. They include one that records
every byte on the wire through a TCP proxy, unmasks each WebSocket frame, and checks that no
plaintext appears.

To change the wire format, update `docs/protocol.md`, regenerate the vectors with
`PILL_LINK_WRITE_VECTORS=1 cargo test -p pill-link-crypto vectors`, and make both clients pass.

## License

MIT, the same as Pill. See [LICENSE](LICENSE).
