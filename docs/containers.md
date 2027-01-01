# Containers

Every release publishes a multi-arch image, `linux/amd64` and `linux/arm64`:

| Tag | Moves |
| --- | --- |
| `ghcr.io/pill-tech/pill-link:latest` | with each stable release |
| `ghcr.io/pill-tech/pill-link:v0.1` (and `:0.1`) | with each patch release of 0.1, while 0.1 is the latest release line |
| `ghcr.io/pill-tech/pill-link:v0.1.0` (and `:0.1.0`) | never |

The image is `debian:bookworm-slim` with `ca-certificates` and the one `pill-link` binary. It runs
as uid/gid `10001` (no login shell), listens on `0.0.0.0:8080`, logs JSON to stdout, stops cleanly
on `SIGTERM`, and has a `HEALTHCHECK` (`pill-link healthcheck`, no curl needed). It writes nothing,
so it runs with a read-only root filesystem and no capabilities.

Whatever runs it, the relay needs `PILL_LINK_PUBLIC_URL`, the `https://` origin hubs dial, and a TLS
proxy in front that passes WebSockets. Settings are environment variables: `pill-link --help` and
[`pill-link.env.example`](../pill-link.env.example) list them.

## Docker Compose

[`docker-compose.yml`](../docker-compose.yml) at the repository root does both common setups. Put
the variables in a `.env` file next to it, or on the command line.

**Automatic HTTPS** (Caddy and Let's Encrypt), on a machine whose DNS name points at it and whose
ports 80 and 443 are open:

```sh
PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose --profile tls up -d
```

Caddy serves `PILL_LINK_PUBLIC_URL` (scheme and host, no path and no trailing slash: with one,
Caddy would proxy only `/`), gets and renews its certificate, passes WebSockets through, and sets
`X-Forwarded-For` to the client's address (it never forwards one a client sent). It logs no request
URLs (they carry hub ids): no access log, and its error logs, which would record a failed request
while the relay is down, are off. Certificates live in the `caddy_data` volume.

**Behind your own proxy** (nginx, Caddy, Traefik, a load balancer) on the same machine:

```sh
PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose up -d
curl localhost:8080/healthz   # {"hubs":0,"ok":true,"protocol":1,"tunnels":0,"version":"…"}
```

The relay is published on `127.0.0.1:8080` only, and reads the client's address from the
`X-Forwarded-For` your proxy sets (the last entry of its last line). A TCP (layer 4) proxy sets no
header: set `PILL_LINK_CLIENT_IP_HEADER=` (empty) and the relay counts peers by their own address.
The proxy needs WebSockets on and idle timeouts above the relay's 20 s ping; see
[self-hosting.md](self-hosting.md#your-own-tls-proxy).

| Variable | Default | |
| --- | --- | --- |
| `PILL_LINK_PUBLIC_URL` | required | the origin hubs dial: scheme and host, no path, no trailing slash |
| `PILL_LINK_APP_URL` | `https://app.pill.link` | where pairing links send browsers; secret-intake links too (`/secret`) when `PILL_LINK_SECRETS_URL` is unset |
| `PILL_LINK_SECRETS_URL` | unset | where secret-intake links send browsers, as `<url>/{hub_id}?relay=…`: a plain http(s) URL with a host and no fragment |
| `PILL_LINK_CARDS_ORIGIN` | unset (cards off: `404`) | the origin cards (`/c/{hub_id}/{token}`) are served on, such as `https://cards.example.com`. It must reach this relay too: the bundled Caddy serves `PILL_LINK_PUBLIC_URL` alone, so give it a proxy of your own |
| `PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN` | unset (off) | `1`: with no cards origin, serve cards on the relay's own origin, sandboxed. Any hub's pages then appear on the domain your pairing links use: only for a relay whose hubs are all yours |
| `PILL_LINK_MCP_AUTHORIZE_ORIGIN` / `PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN` | unset (off: `404`) | the same two for hubs' OAuth authorization pages (`/mcp/{hub_id}/oauth/authorize`), which agents that sign in over MCP need |
| `PILL_LINK_CLIENT_IP_HEADER` | `x-forwarded-for` | empty for a TCP proxy, to count peers by their own address |
| `PILL_LINK_METRICS_TOKEN` | unset | enables `/metrics` |
| `PILL_LINK_BIND` / `PILL_LINK_PORT` | `127.0.0.1` / `8080` | where the relay is published on the host; `0.0.0.0` only for a proxy on another machine, and then trust its header only if nothing else can reach the port |
| `PILL_LINK_IMAGE` | `ghcr.io/pill-tech/pill-link:latest` | pin a version, e.g. `ghcr.io/pill-tech/pill-link:v0.1.0` |
| `CADDY_HTTP_PORT` / `CADDY_HTTPS_PORT` | `80` / `443` | `--profile tls` only |
| `CADDY_IMAGE` | `caddy:2-alpine` | `--profile tls` only; pin a version, e.g. `caddy:2.10-alpine` |

Upgrade with `docker compose pull && docker compose up -d` (add `--profile tls` if you use it).
Hubs reconnect by themselves. `docker compose up -d --build` builds the image from source instead.

> **If your hubs share cards,** set `PILL_LINK_CARDS_ORIGIN` or
> `PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1` as you upgrade. `/c/…` links answer `404` unless one of them
> is set; earlier versions served cards on the relay's own origin with neither. Update
> `docker-compose.yml` too: older copies do not pass these settings on.

## Docker or Podman

```sh
docker run -d --name pill-link --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -e PILL_LINK_PUBLIC_URL=https://relay.example.com \
  -e PILL_LINK_APP_URL=https://app.pill.link \
  -e PILL_LINK_CLIENT_IP_HEADER=x-forwarded-for \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true --init \
  ghcr.io/pill-tech/pill-link:latest
docker logs -f pill-link
```

`podman run` takes the same arguments, and runs rootless as well.

## Apple Containers (macOS 26)

Apple's [`container`](https://github.com/apple/container) runs Linux containers on Apple silicon,
each in its own lightweight VM. It pulls the image's `linux/arm64` variant:

```sh
container system start        # once, after installing container
container run -d --name pill-link -p 8080:8080 \
  -e PILL_LINK_PUBLIC_URL=https://relay.example.com \
  -e PILL_LINK_APP_URL=https://app.pill.link \
  ghcr.io/pill-tech/pill-link:latest

curl localhost:8080/healthz
container exec pill-link pill-link healthcheck && echo healthy
container logs pill-link      # add -f to follow
container stop pill-link
container rm pill-link
```

TLS goes in front on the Mac, for example Caddy from Homebrew:

```sh
brew install caddy
caddy reverse-proxy --from relay.example.com --to 127.0.0.1:8080
```

Caddy sets `X-Forwarded-For` to the client's address; add
`-e PILL_LINK_CLIENT_IP_HEADER=x-forwarded-for` to the `container run` above so the relay's
per-address limits count clients rather than the proxy, and publish the port on loopback only
(`-p 127.0.0.1:8080:8080`) so nothing reaches the relay around Caddy. A relay on a Mac needs the
Mac awake and reachable; for a relay that must always be up, a small Linux VPS or one of the hosted
options in [self-hosting.md](self-hosting.md) is a better home.

## Verifying an image

Release images carry GitHub build provenance, signed by the release workflow's identity:

```sh
gh attestation verify oci://ghcr.io/pill-tech/pill-link:v0.1.0 --repo pill-tech/pill-link
```

## Building it yourself

```sh
docker build -t pill-link .            # from source: ./Dockerfile
docker run --rm pill-link version
./scripts/test-docker.sh pill-link     # the checks CI runs on the image and the compose file
```

`docker/Dockerfile.release` builds the same runtime image around binaries the release workflow
already built and tested, for both architectures at once.
