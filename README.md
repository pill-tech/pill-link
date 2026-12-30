# pill-link

A relay that lets a self-hosted [pill.dev](https://pill.dev) hub reach its screens and nodes from
anywhere, with no open ports and no VPN, while the relay itself can never read a byte.

`https://pill.link` is the hosted relay. This repository is that relay, the Rust client library
hubs and devices use, and a small TypeScript client for browsers. Run your own instance in one
command (see [Self-hosting](#self-hosting)):

```sh
PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose --profile tls up -d
```

```
  screen / node ──wss──►┐                       ┌◄──wss── pill-hub (your machine)
  screen / node ──wss──►│  pill.link relay       │         dials out, proves its key
                        │  joins streams,        │
                        │  forwards ciphertext   │
                        └────────────────────────┘
        ◄════════ end-to-end encrypted: X25519 + ChaCha20-Poly1305 ════════►
```

## How it works

1. **The hub dials out.** `pill-hub` opens one WebSocket to
   `wss://pill.link/v1/hub/connect/<hub_id>` and proves it holds its Ed25519 key by signing a fresh challenge together with the relay origin it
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
- open old recorded traffic later, because every stream has its own ephemeral keys. The first
  message of a reconnect may go out sealed to a key the hub keeps in memory alone and wipes within a
  day ([early data](docs/protocol.md#version-3-plk3-early-data)): the relay cannot open that either, and
  the hub's long-term key never does.

What it can do: refuse or delay service, and see metadata. That means which hub ids are online,
when screens connect, from which addresses, and how much data moves. The self-hosted relay stores
nothing on disk and logs only short id prefixes, never payloads or tokens. The Cloudflare relay that
hosts `pill.link` (`cf/`) writes no logs and has Workers Logs off, but keeps a small per-hub rate
limit record for about 30 s after a hub connects, and Cloudflare itself sees every request: see
the [threat model](docs/protocol.md#threat-model).

Screens are authenticated by the hub inside the tunnel, with Pill's own pairing and device
tokens, exactly as on any other connection. See [docs/protocol.md](docs/protocol.md#threat-model)
for the full analysis.

## Repository

| Path | What |
| --- | --- |
| `crates/protocol` (`pill-link-protocol`) | Hub identity (`HubKey`, `HubId`), the hub challenge-response, control messages and multiplexed frames |
| `crates/crypto` (`pill-link-crypto`) | The end-to-end handshake and framing: X25519, HKDF-SHA256, ChaCha20-Poly1305, Ed25519 hub authentication |
| `crates/client` (`pill-link-client`) | Both tunnel ends for Rust: `HubConnection` / `serve()` for hubs, `connect_device()` for screens and nodes, `PairingLink` |
| `crates/server` (`pill-link-server`) | The relay: the `pill-link` binary, built on axum and tokio, with no database, and `pill-link service` (launchd / systemd) |
| `web/src/tunnel.ts` | Browser client (WebCrypto with a bundled ChaCha20-Poly1305, and bundled X25519 / Ed25519 where WebCrypto lacks them), with no dependencies |
| `web/test/vectors.json`, `web/test/vectors-v2.json`, `web/test/vectors-v3.json` | Test vectors (protocol versions 1, 2 and 3) the Rust and TypeScript sides both check against |
| `cf/` | The same relay on Cloudflare Workers + Durable Objects: it serves `pill.link`, and deploys to your account in one click |
| `docker-compose.yml`, `docker/`, `Dockerfile` | The container image and the compose setup, with optional Caddy auto-TLS ([docs/containers.md](docs/containers.md)) |
| `install.sh`, `fly.toml`, `render.yaml`, `railway.toml` | Native installs and one-click deploy templates ([docs/self-hosting.md](docs/self-hosting.md)) |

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

It uses WebCrypto's X25519 and Ed25519 where it has them (current Chrome, Edge, Firefox and Safari; Node 22+), and
`web/src/curve25519.ts` where it does not (Chromium before 133 or 137, as many Android WebViews, Safari before 17,
Firefox before 130). SHA-256, SHA-512 and HKDF always come from WebCrypto.

## Self-hosting

Pick whichever fits; [docs/self-hosting.md](docs/self-hosting.md) walks through each one.

| Way | One command |
| --- | --- |
| Docker Compose with automatic HTTPS (Caddy + Let's Encrypt) | `PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose --profile tls up -d` |
| Docker Compose behind your own proxy (relay on `127.0.0.1:8080`) | `PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose up -d` |
| [Apple Containers](docs/containers.md#apple-containers-macos-26) (macOS 26) | `container run -d --name pill-link -p 8080:8080 -e PILL_LINK_PUBLIC_URL=https://relay.example.com ghcr.io/pill-tech/pill-link:latest` |
| Cloudflare Workers + Durable Objects, no server | [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/pill-tech/pill-link/tree/main/cf) |
| Fly.io | `fly launch --copy-config --no-deploy`, then [three more lines](docs/self-hosting.md#flyio) |
| Render / Railway | [![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/pill-tech/pill-link) / [`railway.toml`](railway.toml) |
| Homebrew (macOS, Linux) | `brew install pill-tech/tap/pill-link`, set `PILL_LINK_PUBLIC_URL` in `$(brew --prefix)/etc/pill-link/pill-link.env`, then `brew services start pill-link` |
| `install.sh`, then a launchd / systemd service | `curl -fsSL https://raw.githubusercontent.com/pill-tech/pill-link/main/install.sh \| sh` then `pill-link service install --public-url https://relay.example.com` |

Every way runs **one instance** with **its own origin** (see below), behind TLS that passes
WebSockets with idle timeouts above the relay's 20 s ping. Release archives and images carry
SHA-256 sums and GitHub build provenance.

### Connect Pill to it

1. **Point `pill-hub` at your relay.** In the hub's connection settings, turn the relay on and set
   its address to `https://relay.example.com` (the hub's `relay_url`). The hub dials out to it and
   proves its key for exactly that origin.
2. **Pair through it.** Open a pairing link made through the relay on the new screen:
   `https://relay.example.com/pair/<hub_id>#k=…&t=…` sends the browser to `app.pill.link`, which
   shows your relay's origin and asks you to confirm it before pairing. The `#k=…&t=…` fragment
   never reaches the relay.

`PILL_LINK_PUBLIC_URL` must be the origin hubs dial (`https://<your host>`, no path and no trailing slash, which the Caddy in `docker-compose.yml` would read as a path): hubs sign it
into their proof of key, and the relay refuses proofs signed for any other origin. It is required
whenever the relay listens beyond loopback. On loopback it defaults to `http://<listen address>`,
which is enough to try the relay locally without containers:

```sh
cargo build --release -p pill-link-server
PILL_LINK_LISTEN=127.0.0.1:8080 ./target/release/pill-link
```

The relay keeps all state in memory. Restarting it drops connections, and hubs reconnect by
themselves (`serve()` backs off from 250 ms up to 30 s). When another process with the same hub key
takes over, `serve()` waits (`HubOptions::replaced_backoff`, 15 s) and tries again, and stops with
`ServeEnd::Replaced` only after `HubOptions::stop_after_replaced` (3) takeovers in a row, so a
rolling upgrade where the old process reconnects for a moment cannot take the new one down for
good. Set it to 1 to stop at the first takeover. A connection that stayed up for
`HubOptions::replaced_reset_after` (5 minutes) starts the count again.

### One machine per relay

The relay keeps its routing table in memory: a hub is reachable only through the machine it is
connected to. Run **exactly one** instance behind a hostname. Two instances behind one name are
split-brain: a device that lands on the wrong one is told 4004 (hub offline) while the hub is
online on the other. On Fly.io the included `fly.toml` disables auto-start; deploy with
`fly deploy --ha=false` and keep `fly scale count 1`. `render.yaml` and `railway.toml` pin one
instance too. (The Cloudflare relay in `cf/` has no such limit: each hub lives in one Durable
Object.)

Scaling past one machine needs routing by hub id first, for example a `fly-replay` answer that
sends `/v1/tunnel/{hub_id}` to the machine holding that hub's connection. Until then, scale up
(a bigger machine and the limits below), not out.

### One origin per relay

Hubs sign the relay's origin (scheme, host and port) into their proof of key, never a path. Give
every relay instance an origin of its own, and never serve two relays under one origin at different
paths (`https://example.com/a` and `https://example.com/b`): each would accept the other's hub
proofs. `PILL_LINK_PUBLIC_URL` refuses a path for this reason.

### Memory

Every frame the relay queues for a peer is charged to one budget, `PILL_LINK_BUFFER_BUDGET`
(160 MiB by default), and to its hub's own share of it, `PILL_LINK_MAX_BUFFER_PER_HUB` (4 MiB). A
frame is charged exactly its flow-control cost, its payload plus 128 bytes for its header,
allocation and queue entry, so a stream of one-byte frames holds no more than its window (64 KiB)
in each direction, and all of one hub's streams no more than its share. When a hub's share or the
budget is spent, the stream that would go over is closed (4029) rather than the relay growing.

Outside the budget, each WebSocket holds at most (defaults, `max_frame` 17,408 bytes):

| | bytes |
| --- | ---: |
| read buffer | 8,192 |
| one message being assembled (whole or in fragments, at most `max_frame` + 5) | 17,413 |
| write buffer cap, 2 × (`max_frame` + 5) + 4,096 | 38,922 |
| one frame read from a device, waiting for room | 17,408 |
| **per WebSocket** | **81,935 (80 KiB)** |

The worst case, with every limit reached at once, on a 1 GB machine with no swap:

| | |
| --- | ---: |
| 4,000 tunnels + 1,000 hubs + 256 hubs authenticating: 5,256 WebSockets × 80 KiB | 411 MiB |
| 244 other connections × 16 KiB request buffer | 4 MiB |
| queued data (the buffer budget) | 160 MiB |
| runtime: binary, tasks, routing and rate-limit tables | ~60 MiB |
| **relay process** | **~635 MiB (62%)** |
| kernel socket buffers, capped system-wide by `net.ipv4.tcp_mem` (about 9% of RAM by default) | ~90 MiB |

So the machine stays within about 70% of 1 GiB however hard the limits are pushed. Scale
`PILL_LINK_MAX_TUNNELS`, `PILL_LINK_MAX_HUBS`, `PILL_LINK_MAX_CONNECTIONS` and the budget together
with the machine's memory: each tunnel or hub costs about 80 KiB plus what it queues, and raising
`PILL_LINK_MAX_FRAME` grows every WebSocket's buffers by about four times as much.

### Settings

All settings come from environment variables; `pill-link --help` lists them, and
[`pill-link.env.example`](pill-link.env.example) is a starting file for `pill-link service` and
`docker run --env-file`.

| Variable | Default | |
| --- | --- | --- |
| `PILL_LINK_LISTEN` | `0.0.0.0:8080` (or `0.0.0.0:$PORT`) | listen address |
| `PILL_LINK_PUBLIC_URL` | required beyond loopback | this relay's origin: signed by hubs, and used for links it hands out |
| `PILL_LINK_APP_URL` | unset (shows a short page) | where `/pair/{hub_id}` sends browsers, and `/secret/{hub_id}` to its `/secret` (no `#` fragment) |
| `PILL_LINK_SECRETS_URL` | unset (`PILL_LINK_APP_URL/secret`) | where `/secret/{hub_id}` sends browsers first, as `<url>/{hub_id}?relay=…` (no `#` fragment) |
| `PILL_LINK_CARDS_ORIGIN` | unset (cards off: 404) | the origin cards (`/c/{hub_id}/{token}`) are served on, such as `https://cards.pill.link`: other hosts 308 there, and it answers nothing but cards and `/healthz`; never the relay's own origin or the app's |
| `PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN` | `0` | `1`: with no cards origin set, serve cards on the relay's own origin, sandboxed. Any hub's pages then appear on the domain your pairing links use: for a relay whose hubs are all yours. **Before this setting existed, that was the default:** a relay that serves cards with no cards origin must now set one of the two |
| `PILL_LINK_DOWNLOADS_ORIGIN` | unset (downloads on the relay's own origin) | the origin downloads (`/d/{hub_id}/{token}`) are served on, such as `https://dl.example.com`, best on a separate registrable domain; never on the hostname of the relay, the app, the cards origin or the secret form. It answers nothing but downloads and `/healthz`, and the relay's own origin then serves none: `/d/…` there is a 404 |
| `PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN` | `0` | `1`: with a downloads origin set, `/d/…` on the relay's own origin is a 307 there instead of a 404, for links handed out before |
| `PILL_LINK_MCP_AUTHORIZE_ORIGIN` | unset (off: 404) | the origin hubs' OAuth authorization pages (`/mcp/{hub_id}/oauth/authorize`) are served on, such as `https://auth.example.com`, best on a separate registrable domain; never on the hostname of the relay, the app, the secret form, the cards or the downloads origin. It answers only those and `/healthz` |
| `PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN` | `0` | `1`: with no such origin, serve them on the relay's own. Any hub's page then appears on the domain your pairing links use: only for a relay whose hubs are all yours |
| `PILL_LINK_CLIENT_IP_HEADER` | unset (peer address) | client address header from a trusted proxy, such as `fly-client-ip` |
| `PILL_LINK_METRICS_TOKEN` | unset (`/metrics` off) | bearer token for Prometheus `/metrics` (16+ characters) |
| `PILL_LINK_MAX_FRAME` | `17408` | largest frame payload, in bytes (17408 to 1048576). A card's `CardOpen` (up to 81,933 bytes) is the one frame that may exceed it: hubs that take cards accept it |
| `PILL_LINK_WINDOW` | `65536` | per-stream flow-control credit, in bytes (at least max frame + 128) |
| `PILL_LINK_BUFFER_BUDGET` | `167772160` | bytes queued for all peers at once |
| `PILL_LINK_MAX_BUFFER_PER_HUB` | `4194304` | bytes one hub's streams may queue at once (at most the budget, at least two max frames + 256) |
| `PILL_LINK_MAX_STREAMS_PER_HUB` | `256` | |
| `PILL_LINK_MAX_HUBS` / `_MAX_HUBS_PER_IP` | `1000` / `8` | addresses count by IPv4 address or IPv6 /64, with twice the limit per /56 and four times per /48 |
| `PILL_LINK_MAX_TUNNELS` / `_MAX_TUNNELS_PER_IP` | `4000` / `128` | |
| `PILL_LINK_MAX_PENDING_AUTH` | `256` | hub sockets that have not proved their key yet |
| `PILL_LINK_MAX_CONNECTIONS` | `5500` | TCP connections of every kind; the relay stops accepting at the cap |
| `PILL_LINK_MAX_CONNECTIONS_PER_IP` | `256` | TCP connections per address, counted at accept before any request; `0` turns it off. Not applied with `PILL_LINK_CLIENT_IP_HEADER` set (every peer is the proxy; the tunnel and hub caps apply) |
| `PILL_LINK_WRITE_TIMEOUT_SECS` | `45` | a peer that takes longer to take one write is dropped |
| `PILL_LINK_HEADER_TIMEOUT_SECS` | `10` | time a client has to send a request's headers |
| `PILL_LINK_IDLE_TIMEOUT_SECS` | `300` | close streams whose device neither sends nor answers pings |
| `PILL_LINK_PING_INTERVAL_SECS` | `20` | hubs are dropped after 3 silent intervals |
| `PILL_LINK_RATE_TUNNEL` | `120/60` | tunnel opens per minute per address, `/burst` |
| `PILL_LINK_RATE_HUB_CONNECT` | `30/10` | hub connections per minute per address |
| `PILL_LINK_RATE_HUB_TAKEOVER` | `12/6` | reconnects per minute per hub |
| `PILL_LINK_RATE_STATUS` | `60/20` | status lookups per minute per address |
| `PILL_LINK_RATE_PAIR` | `60/20` | pairing links opened per minute per address |
| `PILL_LINK_RATE_SECRET` | `60/20` | secret links opened per minute per address |
| `PILL_LINK_RATE_CARD` | `60/60` | card and download requests (`/c/…`, `/d/…`) per minute per address, counted before the hub id is read |
| `PILL_LINK_RATE_MCP` | `300/300` | MCP requests (`/mcp/…` and its `/.well-known/` documents) per minute per address and hub |
| `PILL_LINK_RATE_MCP_ADDRESS` | ten times `PILL_LINK_RATE_MCP` | the same over every hub, counted before the hub id is read |
| `PILL_LINK_MAX_DOWNLOAD_BYTES` | `2147483648` | the largest download body (`/d/{hub_id}/{token}`), in bytes (1 MiB to 16 GiB): a longer declared length is a 502, a longer stream is cut off. Streamed through a window of at most `min(2 MiB, card share / 4)`, less while others are open (512 KiB at the default 2 MiB per-hub card share), never held whole: about `window / RTT` of throughput per download |
| `PILL_LINK_DOWNLOAD_LIFETIME_SECS` | `1800` | the longest a download may be open, in whole seconds (60 to 14400), however steadily it moves |
| `PILL_LINK_RATE_STREAM_OPEN` | `600/120` | new streams per minute per address per hub; a hub takes ten times that from all addresses |
| `PILL_LINK_HSTS_INCLUDE_SUBDOMAINS` | `0` | `1` adds `includeSubDomains` to `Strict-Transport-Security` |
| `PILL_LINK_SHUTDOWN_GRACE_SECS` | `10` | time connections get to close on SIGTERM |
| `PILL_LINK_LOG_FORMAT` / `RUST_LOG` | `text` / `info` | `json` for structured logs |

### Endpoints

| | |
| --- | --- |
| `GET /healthz` | health and counts, no identifiers |
| `GET /v1/hub/{hub_id}/status` | `{"online":bool}`, rate-limited |
| `GET /pair/{hub_id}` | where pairing links land, rate-limited (the `#k=…&t=…` fragment never reaches the relay) |
| `GET /secret/{hub_id}` | where secret-intake links land: 303 to the secret form, no-store, strict CSP, rate-limited (the fragment never reaches the relay; never claimed by the mobile apps) |
| `GET`/`HEAD`/`POST /c/{hub_id}/{token}[/…]` | cards (off until a cards origin is set, or `PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1`): plain HTTP a hub that opted in answers through its connection (not end-to-end encrypted: cards are public links), sandboxed CSP, brute-force protection on `/unlock`, a static 503 when the hub is offline ([`docs/protocol.md`](docs/protocol.md#cards-chub_idtoken)) |
| `GET`/`HEAD /d/{hub_id}/{token}[/{filename}]` | one-shot downloads: a hub that dialed `?downloads=1` streams a file through its connection, always as an attachment nothing can run (sandboxed CSP, `nosniff`, `private, no-store`), on `PILL_LINK_DOWNLOADS_ORIGIN` when it is set, else the relay's own origin, up to `PILL_LINK_MAX_DOWNLOAD_BYTES` ([`docs/protocol.md`](docs/protocol.md#downloads-dhub_idtokenfilename)) |
| `GET`/`POST`/`DELETE /mcp/{hub_id}[/…]`, `GET /.well-known/oauth-*/mcp/{hub_id}` | the MCP server of a hub that dialed `?mcp=1`, for agents that can only be given a URL: plain HTTPS passed on, not end-to-end encrypted, never stored or logged ([`docs/protocol.md`](docs/protocol.md#mcp-mcphub_id)) |
| `GET`/`POST /mcp/{hub_id}/oauth/authorize` | that hub's OAuth authorization page (off until `PILL_LINK_MCP_AUTHORIZE_ORIGIN` is set, and then on that origin alone, or `PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN=1`): sandboxed, no script runs in it ([`docs/protocol.md`](docs/protocol.md#authorize-origin)) |
| `GET /agent/SKILL.md`, `/agent/pill-agent.mjs` | the skill for external agents, static |
| `GET /metrics` | Prometheus text, with the bearer token only |
| `WS /v1/hub/connect/{hub_id}` | hubs (the legacy `/v1/hub/connect` still works here, for older hubs) |
| `WS /v1/tunnel/{hub_id}` | screens and nodes |

## Development

```sh
cargo test --workspace                   # unit and end-to-end tests over loopback
cargo clippy --workspace --all-targets -- -D warnings
(cd web && npm ci && npm run typecheck && npm test)
./scripts/interop.sh                     # the TypeScript client through a real relay to a Rust hub
./scripts/interop-cf.sh                  # the same, and more, through the Cloudflare relay in workerd
./scripts/test-packaging.sh              # install.sh, the Homebrew formula, the service CLI
./scripts/test-docker.sh                 # the image and both compose modes
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the full list and the commit rules;
[SECURITY.md](SECURITY.md) how to report a vulnerability.

`cf/` is the same relay on Cloudflare Workers + Durable Objects (WebSocket Hibernation), which
hosts `pill.link` and deploys to your own Cloudflare account in one click; this Rust relay is the
one to run anywhere else. See [`cf/README.md`](cf/README.md).

The end-to-end tests run the real relay with real hubs and devices. They include one that records
every byte on the wire through a TCP proxy, unmasks each WebSocket frame, and checks that no
plaintext appears.

To change the wire format, update `docs/protocol.md`, regenerate the vectors with
`PILL_LINK_WRITE_VECTORS=1 cargo test -p pill-link-crypto vectors`, and make both clients pass.

## License

MIT, the same as Pill. See [LICENSE](LICENSE); the release binaries' dependencies are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
