# Self-hosting pill-link

`https://pill.link` is the hosted relay, and Pill uses it unless you name another. Running your own
takes a few minutes. The relay cannot read your traffic either way (see the
[threat model](protocol.md#threat-model)), so your own relay buys control over availability and
metadata, not secrecy.

## Pick a way to run it

| Way | Good for | TLS | One command |
| --- | --- | --- | --- |
| [Docker Compose with auto-TLS](#docker-compose) | a VPS with a DNS name | Caddy + Let's Encrypt, built in | `PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose --profile tls up -d` |
| [Docker Compose behind your proxy](#docker-compose) | a server that already runs nginx/Caddy/Traefik | yours | `PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose up -d` |
| [Apple Containers](containers.md#apple-containers-macos-26) | a Mac on macOS 26 | Caddy on the Mac | `container run -d --name pill-link -p 8080:8080 -e PILL_LINK_PUBLIC_URL=… ghcr.io/pill-tech/pill-link:latest` |
| [Cloudflare Workers](#cloudflare-workers--durable-objects) | no server at all; free tier covers a household | Cloudflare | [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/pill-tech/pill-link/tree/main/cf) |
| [Fly.io](#flyio) | a managed machine near you | Fly | `fly launch --copy-config --no-deploy` |
| [Render](#render) / [Railway](#railway) | a managed container from your fork | theirs | [![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/pill-tech/pill-link) |
| [Homebrew](#homebrew) | macOS or Linux, as a background service | yours | `brew install pill-tech/tap/pill-link`, set `PILL_LINK_PUBLIC_URL` in `$(brew --prefix)/etc/pill-link/pill-link.env`, then `brew services start pill-link` |
| [`install.sh`](#installsh-and-pill-link-service) + `pill-link service install` | any Linux or macOS host, no containers | yours | `curl -fsSL https://raw.githubusercontent.com/pill-tech/pill-link/main/install.sh \| sh` |
| From source | hacking on it | yours | `cargo build --release -p pill-link-server` |

Three rules hold for every one of them:

- **One machine per relay.** Routing lives in memory: two instances behind one name are
  split-brain, with devices told the hub is offline while it is online on the other. Every template
  here pins one instance; keep it that way (README, "One machine per relay").
- **One origin per relay.** `PILL_LINK_PUBLIC_URL` is the exact origin hubs dial (`https://` + host
  + optional port, no path and no trailing slash): hubs sign it into their proof of key, and the
  relay refuses proofs signed for any other origin. Never serve two relays under one origin.
- **WebSockets through TLS.** Hubs and screens hold WebSockets open; the proxy in front must pass
  them and keep idle connections longer than the relay's 20 s ping.

## Connect Pill to your relay

Two steps, once the relay answers `https://relay.example.com/healthz`:

1. **Point your hub at it.** In Pill, open the hub's connection settings, turn the relay on and set
   its address to `https://relay.example.com` (the hub's `relay_url`; empty goes back to
   `https://pill.link`). The hub dials `wss://relay.example.com/v1/hub/connect/<hub_id>` and proves
   its key for that origin; its relay status turns to connected.
2. **Pair through it.** Make a pairing link through the relay and open it on the new screen. It is
   `https://relay.example.com/pair/<hub_id>#k=<hub key>&t=<token>`: the relay sends the browser on
   to `https://app.pill.link/?relay=https%3A%2F%2Frelay.example.com&hub=<hub_id>` (the `#k=…&t=…`
   fragment stays in the browser and never reaches the relay). `app.pill.link` shows which relay the
   link uses and asks you to confirm it before it pairs, then checks the hub's key end to end.

Screens paired this way keep using your relay. Hubs and screens on `pill.link` are unaffected.

## Docker Compose

From a clone of this repository (or just [`docker-compose.yml`](../docker-compose.yml) and
[`docker/Caddyfile`](../docker/Caddyfile)):

```sh
# DNS for relay.example.com points here; ports 80 and 443 are open.
PILL_LINK_PUBLIC_URL=https://relay.example.com docker compose --profile tls up -d
curl https://relay.example.com/healthz
```

Without `--profile tls` only the relay runs, on `127.0.0.1:8080`, for your own proxy. Every
variable, upgrades and hardening are in [containers.md](containers.md#docker-compose).

## Your own TLS proxy

The relay reads the client's address from the header your proxy sets, so per-address limits count
clients, not the proxy: set `PILL_LINK_CLIENT_IP_HEADER=x-forwarded-for` (the compose default) and
make sure only the proxy can reach the relay's port. The relay takes the last entry of the header's
last line, the one your proxy added (HAProxy's `option forwardfor` adds a line of its own after any
the client sent). A TCP (layer 4) proxy or load balancer sets no header: set
`PILL_LINK_CLIENT_IP_HEADER=` (empty), and the relay counts peers by their own address.

nginx:

```nginx
server {
    listen 443 ssl;
    server_name relay.example.com;
    # ssl_certificate …; ssl_certificate_key …;
    access_log off;   # request URLs carry hub ids

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
    }
}
```

Caddy (`Caddyfile`). Caddy already sets `X-Forwarded-For` to the address it saw, dropping one a
client sent. The global `log` keeps failed requests' URLs (which carry hub ids) out of its error
logs while the relay is down:

```caddy
{
	log default {
		exclude http.log.error http.handlers.reverse_proxy
	}
}

relay.example.com {
	reverse_proxy 127.0.0.1:8080 {
		flush_interval -1
	}
}
```

## Cloudflare Workers + Durable Objects

The same relay, rewritten for Workers ([`cf/`](../cf), which also serves `pill.link`). There is no
server to run, and an idle hub costs nothing: see [`cf/README.md`](../cf/README.md).

**One click:** the Deploy to Cloudflare button above forks `cf/` into a repository of yours, creates
the Worker `pill-link-relay` and its Durable Object on your account, and deploys it to
`https://pill-link-relay.<your subdomain>.workers.dev`. That address is the relay's origin as it is.

**By hand:**

```sh
git clone https://github.com/pill-tech/pill-link && cd pill-link/cf
npm ci
npx wrangler login
npx wrangler deploy           # the top level of wrangler.toml: your workers.dev relay
```

**Your own domain:** in `cf/wrangler.toml`, at the top level, add
`routes = [{ pattern = "relay.example.com", custom_domain = true }]`, set
`PILL_LINK_PUBLIC_URL = "https://relay.example.com"` under `[vars]` and `workers_dev = false`, then
deploy again. Leave `[env.production]` alone: it is `pill.link`'s own configuration, and only
`--env production` deploys it.

Workers Logs and invocation logs stay off in both configurations (zero logs: request URLs carry hub
ids). Before you rely on a custom domain, check its zone has Network Error Logging off:
`curl -sI https://relay.example.com/healthz` must show neither `nel` nor `report-to`.

## Fly.io

[`fly.toml`](../fly.toml) runs the release image on one 1 GB machine:

```sh
fly launch --copy-config --no-deploy --name my-relay
fly secrets set PILL_LINK_PUBLIC_URL=https://my-relay.fly.dev
fly deploy --ha=false
fly scale count 1
```

With your own domain, `fly certs add relay.example.com` and set `PILL_LINK_PUBLIC_URL` to it.

## Render

[`render.yaml`](../render.yaml) is a one-instance Blueprint (a paid instance: the free plan sleeps,
which would drop every hub). Use the Deploy to Render button above, or New > Blueprint on your fork,
and fill in `PILL_LINK_PUBLIC_URL` (`https://<service>.onrender.com` or your domain) when asked.
Per-address limits read `CF-Connecting-IP` (`PILL_LINK_CLIENT_IP_HEADER=cf-connecting-ip`), the one
address Render's Cloudflare edge saw, which a client cannot set; `X-Forwarded-For` there keeps
whatever chain the client sent.

## Railway

[`railway.toml`](../railway.toml) builds the `Dockerfile` with one replica and a `/healthz` check.
Deploy your fork from GitHub, generate a domain, and set the variables listed at the top of
`railway.toml` (`PILL_LINK_PUBLIC_URL` is required; `PILL_LINK_CLIENT_IP_HEADER=x-real-ip`, which
Railway's edge sets).

## Homebrew

```sh
brew install pill-tech/tap/pill-link
"$EDITOR" "$(brew --prefix)/etc/pill-link/pill-link.env"   # set PILL_LINK_PUBLIC_URL
brew services start pill-link
```

The service loads `etc/pill-link/pill-link.env` (kept across upgrades) and logs to
`$(brew --prefix)/var/log/pill-link.log`. It listens on `127.0.0.1:8080`: put your TLS proxy in
front.

## install.sh and `pill-link service`

```sh
curl -fsSL https://raw.githubusercontent.com/pill-tech/pill-link/main/install.sh | sh
# or a given version and directory:
curl -fsSL https://raw.githubusercontent.com/pill-tech/pill-link/main/install.sh | sh -s -- --version v0.1.0 --dir /usr/local/bin
```

The installer picks the archive for your OS and CPU (macOS or Linux with glibc 2.35+, arm64 or
x86_64), checks it against the release's `SHA256SUMS.txt`, runs it once before replacing anything,
installs `pill-link` into `~/.local/bin`, and puts `pill-link.env.example` in `~/.config/pill-link/`.
It never edits your shell profile and never overwrites `pill-link.env`.

Then run it as a background service of your user (launchd on macOS, `systemd --user` on Linux):

```sh
pill-link service install --public-url https://relay.example.com   # listens on 127.0.0.1:8080
pill-link service status        # unit file, service manager state, /healthz
pill-link service print         # the unit it would write, without writing it
pill-link service uninstall     # stop and remove the unit (pill-link.env is kept)
```

`service install` writes `~/.config/pill-link/pill-link.env` (mode 0600) and the unit
(`~/Library/LaunchAgents/com.pill.pill-link.plist` or `~/.config/systemd/user/pill-link.service`),
checks the settings the way the relay will, refusing ones it would refuse, and starts it. Keep the
file to plain `KEY=value` lines (quote a value with spaces or special characters, comments on lines
of their own): `install` and `status` refuse, naming the line, anything systemd and a shell would
read differently, such as `export KEY=…` or a comment after a value. Run it
again with `--listen`, `--public-url` or `--app-url` to change one setting (the rest of the file,
hand edits included, stays), or edit the file and restart. On a Linux server, run
`sudo loginctl enable-linger "$(id -un)"` once so the service keeps running after you log out.

Verify a download yourself:

```sh
gh attestation verify pill-link-v0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo pill-tech/pill-link
```

## Watching it

`GET /healthz` returns counts only, and is what every health check here uses. With
`PILL_LINK_METRICS_TOKEN` set (16+ characters), `GET /metrics` serves Prometheus text to
`Authorization: Bearer <token>`. The relay logs to stdout (`PILL_LINK_LOG_FORMAT=json` for
structured logs), never payloads, tokens or full hub ids.
