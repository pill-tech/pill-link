# Security Policy

## Reporting a vulnerability

Email **security@pill.dev**. Please do not open a public GitHub issue or pull request for a
security vulnerability.

Include the version or commit, the component (the Rust relay `crates/server`, the Cloudflare relay
`cf/`, the Rust client `crates/client`, the browser client `web/`, the protocol in
`docs/protocol.md`, or the packaging: images, `install.sh`, the Homebrew formula), steps to
reproduce, and the impact. We acknowledge reports within three business days and coordinate
disclosure once a fix is ready.

## Supported versions

`pill-link` is pre-1.0. Security fixes ship on `main`, in the latest release, and in the
`ghcr.io/pill-tech/pill-link:latest` image.

## Threat model in brief

The relay is treated as **hostile**. A compromised relay, or whoever runs one, cannot:

- read anything a hub and a screen say to each other (X25519 handshake signed by the hub's Ed25519
  key, then ChaCha20-Poly1305 with keys the relay never sees);
- change, drop, replay or reorder a message without detection;
- pose as a hub, register as its `hub_id`, or route a screen to another hub unnoticed (screens
  check the hub's key from their pairing link);
- open recorded traffic later (every stream has its own ephemeral keys). What a device says early, in
  its hello, is sealed to a short-lived key instead, which the hub holds in memory alone, hands out for
  12 hours and wipes 12 hours later. Stealing the hub's long-term key opens none of it; reading the
  memory of the running hub does, for that long
  ([early keys](docs/protocol.md#early-keys)).

It can refuse or delay service, and it sees metadata: which hub ids are online, when screens
connect and from which addresses, and how much data moves. The full analysis is in
[`docs/protocol.md`](docs/protocol.md#threat-model).

A report that the relay can do any of the first list is a vulnerability in scope. So is anything
that lets one hub or client starve or take over another's connections, a crash or unbounded memory
growth from a remote peer, a way around an origin binding below, or packaging that installs or runs
something other than what was released (checksums, signatures, image contents).

## Invariants the code keeps

- **Zero telemetry.** The relay and the clients send nothing anywhere on their own: no analytics,
  crash reports or update checks. The Cloudflare relay runs with Workers Logs and invocation logs
  off (`cf/wrangler.toml`, checked by `cf/test/metrics.test.ts` and `cf/test/deploy.test.ts`), and
  its optional metrics (`cf/README.md`, "Metrics") are off unless both a binding and a pepper are
  set, and key points by a peppered cohort hash, never a hub id or an address.
- **Zero logs of content.** The relay stores nothing on disk. It logs short hub id prefixes and
  counts, never payloads, keys, tokens, full hub ids or pairing fragments (`#k=…&t=…` never leaves
  the browser). `/healthz` carries counts only; `/metrics` is off unless a bearer token is set. The
  compose file's Caddy logs no request URLs (they carry hub ids): no access log, and its error
  logs, which would record a failed request while the relay is down, are off
  (`docker/Caddyfile`, checked by `scripts/test-docker.sh`).
- **MCP requests pass through, and stay nowhere.** `/mcp/{hub_id}` is the one route that carries a
  caller's credential (`Authorization`) in the clear, for agents that cannot dial an encrypted
  tunnel. Both relays hold it only while they pass it on: never stored, counted or logged. The hub
  checks it ([`docs/protocol.md`](docs/protocol.md#mcp-mcphub_id)).
- **Hubs' pages off the relay's domain.** Anyone can register a hub, so nothing a hub writes for a
  person to read is shown on the domain pairing links use unless whoever runs the relay opts in. Its
  OAuth authorization page, `/mcp/{hub_id}/oauth/authorize`, is served on
  `PILL_LINK_MCP_AUTHORIZE_ORIGIN` alone, a host that answers only that and `/healthz`, and is a 404
  everywhere with none set. No script runs in it, and its forms post only to itself. An origin that is
  malformed, or on the hostname of the relay, the app, the secret form, the cards or the downloads
  origin, stops the Rust relay from starting and turns the page off on the Cloudflare relay
  ([`docs/protocol.md`](docs/protocol.md#authorize-origin)).
- **Origin binding.** Hubs sign the relay's origin (scheme, host and port, never a path) into their
  proof of key, and the relay refuses a proof signed for any other origin, so a proof captured at
  one relay is useless at another. `PILL_LINK_PUBLIC_URL` must be exactly the origin hubs dial; it
  refuses a path. Give every relay an origin of its own, and never serve two relays under one origin
  at different paths: each would accept the other's proofs.
- **Shared files off the relay's domain.** With `PILL_LINK_DOWNLOADS_ORIGIN` set, no other host serves
  a byte of a download (`/d/…`), and that host answers nothing but downloads and `/healthz`. The
  relay's own `/d/…` is a 404, or with `PILL_LINK_DOWNLOADS_REDIRECT_RELAY_ORIGIN` a 307 whose target
  is only ever the configured origin and a checked download path. A downloads origin that is
  malformed, or on the hostname of the relay, the app, the cards origin or the secret form, stops the
  Rust relay from starting and turns downloads off on the Cloudflare relay. Unset, downloads come from the relay's
  own origin, always as attachments nothing can run ([`docs/protocol.md`](docs/protocol.md#downloads-origin)).
- **One machine per relay.** Routing lives in memory. Two instances behind one name are
  split-brain (devices told the hub is offline), not a security hole, but every deploy template
  here pins one instance.
- **Least privilege when packaged.** The images run as uid 10001 with no login shell, and the compose
  file adds a read-only root, no capabilities and `no-new-privileges`. `install.sh` verifies every
  archive against the release's `SHA256SUMS.txt` before running it, and releases carry GitHub
  build provenance (`gh attestation verify <archive or oci://image> --repo pill-tech/pill-link`).
- **Client addresses from proxies only when told.** The relay reads a client address header only
  when `PILL_LINK_CLIENT_IP_HEADER` names one, and then takes the last entry of its last line, the
  one the trusted proxy added; an unreadable last line means the peer address, never an earlier
  line. Only set it while the relay is reachable through that proxy alone (empty for a TCP proxy).
