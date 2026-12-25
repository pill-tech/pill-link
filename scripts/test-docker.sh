#!/usr/bin/env bash
# End-to-end smoke test of the pill-link container image and docker-compose.yml:
#
#   scripts/test-docker.sh [IMAGE]    (default: pill-link:test, built from ./Dockerfile when missing)
#
# Checks the image (version, uid 10001, OCI labels, license notices, refusing
# to start without PILL_LINK_PUBLIC_URL, a hardened run answering /healthz and
# `pill-link healthcheck`, listening on $PORT, a clean SIGTERM stop), the
# release image built from a prebuilt binary (docker/Dockerfile.release), and
# both compose modes: plain (relay on loopback only) and `--profile tls` (Caddy
# in front: HTTP, WebSocket upgrades, an X-Forwarded-For a client cannot plant,
# and no request URL in Caddy's logs even while the relay is down). Set
# SKIP_TLS=1 to skip the Caddy part (it pulls caddy:2-alpine).
#
# Needs docker with compose v2, and curl. Creates and removes its own
# containers, images, volumes and compose projects.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${1:-pill-link:test}"
ID="pl-smoke-$$"
RELEASE_IMAGE="pill-link:release-smoke-$$"
WORK="$(mktemp -d)"
HUB_ID="$(printf 'a%.0s' $(seq 1 32))" # 32 base32 characters: a well-formed hub id
CUR=""                                  # container whose logs a failure prints
PROJECTS=()

cleanup() {
	docker rm -f "$ID" "$ID-ro" "$ID-nopub" "$ID-rel" "$ID-port" >/dev/null 2>&1 || true
	local p
	for p in ${PROJECTS[@]+"${PROJECTS[@]}"}; do
		docker compose -p "$p" -f "$ROOT/docker-compose.yml" --profile tls down -v --remove-orphans >/dev/null 2>&1 || true
	done
	docker image rm -f "$RELEASE_IMAGE" >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

PASS=0
pass() {
	PASS=$((PASS + 1))
	printf 'ok   %s\n' "$1"
}
fail() {
	printf 'FAIL %s\n' "$1" >&2
	if [[ -n "$CUR" ]]; then
		docker logs "$CUR" 2>&1 | tail -n 40 | sed 's/^/     | /' >&2 || true
	fi
	if [[ -n "${2:-}" && -f "$2" ]]; then
		sed 's/^/     | /' "$2" >&2
	fi
	exit 1
}

# wait_healthz URL [HOST]: polls until /healthz answers ok:true.
wait_healthz() {
	local url="$1" host="${2:-}" args=(-fsS --max-time 2)
	[[ -n "$host" ]] && args+=(-H "Host: $host")
	for _ in $(seq 1 60); do
		if curl "${args[@]}" "$url" 2>/dev/null | grep -q '"ok":true'; then
			return 0
		fi
		sleep 0.5
	done
	return 1
}

# ws_status URL [HOST]: the status code of a WebSocket upgrade request.
ws_status() {
	local url="$1" host="${2:-}" args=()
	[[ -n "$host" ]] && args+=(-H "Host: $host")
	curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http1.1 \
		-H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
		-H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' ${args[@]+"${args[@]}"} "$url" || true
}

# status_codes URL COUNT [HOST]: COUNT status lookups, each claiming a
# different X-Forwarded-For; prints the distinct response codes.
status_codes() {
	local url="$1" count="$2" host="${3:-}" args=() i
	[[ -n "$host" ]] && args+=(-H "Host: $host")
	for i in $(seq 1 "$count"); do
		curl -s -o /dev/null -w '%{http_code}\n' --max-time 2 \
			-H "X-Forwarded-For: 198.51.100.$i" ${args[@]+"${args[@]}"} "$url" || true
	done | sort -u | tr '\n' ' '
}

compose() { # compose PROJECT [args...]
	local p="$1"
	shift
	docker compose -p "$p" -f "$ROOT/docker-compose.yml" "$@"
}

# --- image ----------------------------------------------------------------
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
	printf 'building %s from %s/Dockerfile\n' "$IMAGE" "$ROOT"
	docker build -q -t "$IMAGE" "$ROOT" >/dev/null
fi

OUT="$(docker run --rm "$IMAGE" version)"
[[ "$OUT" =~ ^pill-link\ [0-9]+\.[0-9]+\.[0-9]+ ]] || fail "version: got '$OUT'"
[[ "$(docker run --rm "$IMAGE" --version)" == "$OUT" ]] || fail "--version matches version"
[[ "$(docker run --rm --entrypoint id "$IMAGE" -u)" == 10001 ]] || fail "runs as uid 10001"
[[ "$(docker run --rm --entrypoint id "$IMAGE" -g)" == 10001 ]] || fail "runs as gid 10001"
for label in title=pill-link source=https://github.com/pill-tech/pill-link licenses=MIT; do
	key="org.opencontainers.image.${label%%=*}"
	got="$(docker image inspect -f "{{ index .Config.Labels \"$key\" }}" "$IMAGE")"
	[[ "$got" == "${label#*=}" ]] || fail "label $key: got '$got'"
done
[[ "$(docker image inspect -f '{{ .Config.StopSignal }}' "$IMAGE")" == SIGTERM ]] || fail "STOPSIGNAL SIGTERM"
[[ "$(docker image inspect -f '{{ json .Config.Healthcheck.Test }}' "$IMAGE")" == '["CMD","pill-link","healthcheck"]' ]] ||
	fail "HEALTHCHECK runs pill-link healthcheck"
[[ "$(docker image inspect -f '{{ json .Config.Entrypoint }}' "$IMAGE")" == '["pill-link"]' ]] || fail "ENTRYPOINT pill-link"
if docker image inspect -f '{{ json .Config.Env }}' "$IMAGE" | grep -q PILL_LINK_LISTEN; then
	fail "the image sets no PILL_LINK_LISTEN (it would hide a platform's PORT)"
fi
# notices IMAGE: LICENSE and THIRD_PARTY_NOTICES.md ship in the image, 0644,
# the same as in the repository.
notices() {
	local f
	for f in LICENSE THIRD_PARTY_NOTICES.md; do
		docker run --rm --entrypoint cat "$1" "/usr/share/doc/pill-link/$f" >"$WORK/$f" ||
			fail "$1 has /usr/share/doc/pill-link/$f"
		cmp -s "$WORK/$f" "$ROOT/$f" || fail "$1: /usr/share/doc/pill-link/$f matches the repository's"
		[[ "$(docker run --rm --entrypoint stat "$1" -c '%a' "/usr/share/doc/pill-link/$f")" == 644 ]] ||
			fail "$1: /usr/share/doc/pill-link/$f is 0644"
	done
}
notices "$IMAGE"
pass "image: $OUT, uid/gid 10001, OCI labels, SIGTERM, HEALTHCHECK, ENTRYPOINT, no PILL_LINK_LISTEN, license notices"

# Beyond loopback the relay needs its public origin, which hubs sign.
code=0
CUR="$ID-nopub"
timeout 30 docker run --name "$ID-nopub" "$IMAGE" >/dev/null 2>&1 || code=$?
[[ "$code" == 2 ]] || fail "refuses to start without PILL_LINK_PUBLIC_URL (want exit 2, got $code)"
docker logs "$ID-nopub" 2>&1 | grep -q 'PILL_LINK_PUBLIC_URL is required' || fail "says why it refused"
docker rm -f "$ID-nopub" >/dev/null
CUR=""
pass "refuses to start without PILL_LINK_PUBLIC_URL (exit 2) and says why"

# Hardened, as docker-compose.yml runs it: read-only root, no capabilities.
CUR="$ID-ro"
docker run -d --name "$ID-ro" -p 127.0.0.1::8080 \
	--read-only --cap-drop ALL --security-opt no-new-privileges:true --init \
	--health-interval 1s --health-start-period 1s \
	-e PILL_LINK_PUBLIC_URL=https://relay.example.com -e PILL_LINK_APP_URL=https://app.pill.link "$IMAGE" >/dev/null
PORT="$(docker port "$ID-ro" 8080/tcp | head -n 1 | sed 's/.*://')"
wait_healthz "http://127.0.0.1:$PORT/healthz" || fail "hardened container answers /healthz"
curl -fsS "http://127.0.0.1:$PORT/healthz" >"$WORK/healthz"
grep -q '"protocol":1' "$WORK/healthz" || fail "/healthz shape" "$WORK/healthz"
docker exec "$ID-ro" pill-link healthcheck || fail "pill-link healthcheck inside the container"
for _ in $(seq 1 30); do
	[[ "$(docker inspect -f '{{ .State.Health.Status }}' "$ID-ro")" == healthy ]] && break
	sleep 0.5
done
[[ "$(docker inspect -f '{{ .State.Health.Status }}' "$ID-ro")" == healthy ]] || fail "Docker reports the container healthy"
[[ "$(ws_status "http://127.0.0.1:$PORT/v1/tunnel/$HUB_ID")" == 101 ]] || fail "WebSocket upgrade on /v1/tunnel"
code="$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "http://127.0.0.1:$PORT/pair/$HUB_ID")"
[[ "$code" == "303 https://app.pill.link"* ]] || fail "/pair redirects to the app (got $code)"
start=$SECONDS
docker stop -t 15 "$ID-ro" >/dev/null
[[ "$((SECONDS - start))" -lt 12 ]] || fail "stops promptly on SIGTERM"
[[ "$(docker inspect -f '{{ .State.ExitCode }}' "$ID-ro")" == 0 ]] || fail "exits 0 on SIGTERM"
docker rm -f "$ID-ro" >/dev/null
CUR=""
pass "hardened run: /healthz, healthcheck, Docker health, WebSocket 101, /pair 303, clean SIGTERM exit"

# Platforms that set PORT (Render, Railway, Cloud Run): the relay listens on
# it, and the healthcheck finds it there.
CUR="$ID-port"
docker run -d --name "$ID-port" -p 127.0.0.1::18094 --read-only --cap-drop ALL \
	-e PORT=18094 -e PILL_LINK_PUBLIC_URL=https://relay.example.com "$IMAGE" >/dev/null
PORT="$(docker port "$ID-port" 18094/tcp | head -n 1 | sed 's/.*://')"
wait_healthz "http://127.0.0.1:$PORT/healthz" || fail "listens on \$PORT (18094)"
docker exec "$ID-port" pill-link healthcheck || fail "pill-link healthcheck finds the relay on \$PORT"
if docker exec "$ID-port" bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080' 2>/dev/null; then
	fail "with PORT set, nothing listens on 8080"
fi
docker rm -f "$ID-port" >/dev/null
CUR=""
pass "with PORT=18094 the relay listens there and pill-link healthcheck finds it"

# --- release image: docker/Dockerfile.release around a prebuilt binary ------
ARCH="$(docker version -f '{{ .Server.Arch }}')"
mkdir -p "$WORK/ctx/linux/$ARCH" "$WORK/ctx/docker"
cid="$(docker create "$IMAGE")"
docker cp "$cid:/usr/local/bin/pill-link" "$WORK/ctx/linux/$ARCH/pill-link" >/dev/null
docker rm "$cid" >/dev/null
cp "$ROOT/docker/Dockerfile.release" "$WORK/ctx/docker/"
cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$WORK/ctx/"
docker build -q --build-arg "TARGETARCH=$ARCH" -f "$WORK/ctx/docker/Dockerfile.release" \
	-t "$RELEASE_IMAGE" "$WORK/ctx" >/dev/null || fail "build docker/Dockerfile.release"
[[ "$(docker run --rm "$RELEASE_IMAGE" version)" == "$OUT" ]] || fail "release image version"
[[ "$(docker run --rm --entrypoint id "$RELEASE_IMAGE" -u)" == 10001 ]] || fail "release image uid 10001"
notices "$RELEASE_IMAGE"
for f in Labels StopSignal Healthcheck Entrypoint Env ExposedPorts User; do
	a="$(docker image inspect -f "{{ json .Config.$f }}" "$IMAGE")"
	b="$(docker image inspect -f "{{ json .Config.$f }}" "$RELEASE_IMAGE")"
	[[ "$a" == "$b" ]] || fail "release image $f matches the source image ($b vs $a)"
done
CUR="$ID-rel"
docker run -d --name "$ID-rel" -p 127.0.0.1::8080 --read-only --cap-drop ALL \
	-e PILL_LINK_PUBLIC_URL=https://relay.example.com "$RELEASE_IMAGE" >/dev/null
PORT="$(docker port "$ID-rel" 8080/tcp | head -n 1 | sed 's/.*://')"
wait_healthz "http://127.0.0.1:$PORT/healthz" || fail "release image answers /healthz"
docker exec "$ID-rel" pill-link healthcheck || fail "release image healthcheck"
docker rm -f "$ID-rel" >/dev/null
CUR=""
pass "release image (docker/Dockerfile.release, $ARCH): same config and notices as the source image, healthy"

# --- compose: plain mode ----------------------------------------------------
export PILL_LINK_IMAGE="$IMAGE"
P="$ID-plain"
PROJECTS+=("$P")
if env -u PILL_LINK_PUBLIC_URL docker compose -p "$P" -f "$ROOT/docker-compose.yml" config >"$WORK/cfg" 2>&1; then
	fail "compose must refuse to run without PILL_LINK_PUBLIC_URL" "$WORK/cfg"
fi
grep -q 'set PILL_LINK_PUBLIC_URL' "$WORK/cfg" || fail "compose says PILL_LINK_PUBLIC_URL is missing" "$WORK/cfg"
export PILL_LINK_PUBLIC_URL=https://relay.example.com PILL_LINK_PORT=18091
compose "$P" config >"$WORK/cfg" 2>&1 || fail "compose config" "$WORK/cfg"
grep -q 'PILL_LINK_APP_URL: https://app.pill.link' "$WORK/cfg" || fail "compose defaults PILL_LINK_APP_URL" "$WORK/cfg"
grep -q 'PILL_LINK_CLIENT_IP_HEADER: x-forwarded-for' "$WORK/cfg" || fail "compose trusts the proxy's X-Forwarded-For" "$WORK/cfg"
compose "$P" config --format json >"$WORK/cfg" 2>&1 || fail "compose config --format json" "$WORK/cfg"
for var in PILL_LINK_CARDS_ORIGIN PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN \
	PILL_LINK_MCP_AUTHORIZE_ORIGIN PILL_LINK_MCP_AUTHORIZE_ALLOW_RELAY_ORIGIN; do
	grep -q "\"$var\": \"\"" "$WORK/cfg" || fail "compose leaves $var empty by default" "$WORK/cfg"
done
PILL_LINK_CARDS_ORIGIN=https://cards.example.com PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1 \
	compose "$P" config --format json >"$WORK/cfg" 2>&1 || fail "compose config with cards settings" "$WORK/cfg"
grep -q '"PILL_LINK_CARDS_ORIGIN": "https://cards.example.com"' "$WORK/cfg" || fail "compose passes PILL_LINK_CARDS_ORIGIN on" "$WORK/cfg"
grep -q '"PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN": "1"' "$WORK/cfg" ||
	fail "compose passes PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN on" "$WORK/cfg"
compose "$P" config --services >"$WORK/services" 2>&1 || fail "compose config --services" "$WORK/services"
[[ "$(cat "$WORK/services")" == pill-link ]] || fail "only pill-link runs without --profile tls" "$WORK/services"
compose "$P" --profile tls config --services | sort >"$WORK/services"
[[ "$(tr '\n' ' ' <"$WORK/services")" == "caddy pill-link " ]] || fail "--profile tls adds caddy" "$WORK/services"
compose "$P" up -d --no-build --wait >"$WORK/up" 2>&1 || fail "compose up (plain)" "$WORK/up"
CUR="$(compose "$P" ps -q pill-link)"
wait_healthz "http://127.0.0.1:18091/healthz" || fail "compose (plain) answers on 127.0.0.1:18091"
binding="$(docker port "$CUR" 8080/tcp)"
[[ "$binding" == "127.0.0.1:18091" ]] || fail "plain mode publishes on loopback only (got $binding)"
[[ "$(docker inspect -f '{{ .HostConfig.ReadonlyRootfs }} {{ .HostConfig.Init }} {{ json .HostConfig.CapDrop }}' "$CUR")" == 'true true ["ALL"]' ]] ||
	fail "compose runs read-only, with init, no capabilities"
# The relay reads X-Forwarded-For here (each claimed address is counted on its
# own, so 30 lookups never hit the 20-lookup burst): it trusts what reaches
# the loopback port, which only the proxy on this machine can.
codes="$(status_codes "http://127.0.0.1:18091/v1/hub/$HUB_ID/status" 30)"
[[ "$codes" == "200 " ]] || fail "direct status lookups by distinct X-Forwarded-For all pass (got $codes)"
# Cards: off (404) by default; opted in, the relay looks for the hub (503, none is connected).
CARD="http://127.0.0.1:18091/c/$HUB_ID/Q2FyZHNBcmVQdWJsaWNMaW5r"
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$CARD")"
[[ "$code" == 404 ]] || fail "cards are off by default (got $code)"
PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1 compose "$P" up -d --no-build --wait >"$WORK/up" 2>&1 ||
	fail "compose up with cards on the relay's own origin" "$WORK/up"
CUR="$(compose "$P" ps -q pill-link)"
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$CARD")"
[[ "$code" == 503 ]] || fail "PILL_LINK_CARDS_ALLOW_RELAY_ORIGIN=1 turns cards on (got $code)"
compose "$P" down -v >/dev/null 2>&1
CUR=""
pass "compose cards settings: passed on when set; /c/ is a 404 by default, on with the opt-in"
pass "compose plain: needs PILL_LINK_PUBLIC_URL, app.pill.link default, loopback-only port, hardened, healthy"

# --- compose: --profile tls (Caddy) ----------------------------------------
if [[ "${SKIP_TLS:-0}" == 1 ]]; then
	printf 'skip compose --profile tls (SKIP_TLS=1)\n'
else
	P="$ID-tls"
	PROJECTS+=("$P")
	# An http:// site address makes Caddy serve plain HTTP on :80, so the
	# proxying is testable without a public DNS name; with https:// it gets
	# a certificate for the host instead.
	export PILL_LINK_PUBLIC_URL=http://localhost PILL_LINK_PORT=18093 CADDY_HTTP_PORT=18092 CADDY_HTTPS_PORT=18443
	compose "$P" --profile tls up -d --no-build --wait >"$WORK/up" 2>&1 || fail "compose --profile tls up" "$WORK/up"
	CUR="$(compose "$P" --profile tls ps -q caddy)"
	wait_healthz "http://127.0.0.1:18092/healthz" localhost || fail "Caddy proxies /healthz"
	[[ "$(ws_status "http://127.0.0.1:18092/v1/tunnel/$HUB_ID" localhost)" == 101 ]] ||
		fail "Caddy passes the WebSocket upgrade through (101)"
	# Caddy sets X-Forwarded-For to the address it saw: lookups claiming 30
	# different addresses all count as this one client, so the burst of 20
	# runs out.
	codes="$(status_codes "http://127.0.0.1:18092/v1/hub/$HUB_ID/status" 30 localhost)"
	[[ "$codes" == "200 429 " ]] || fail "a client cannot plant X-Forwarded-For through Caddy (got $codes)"
	# The relay down (a crash, or `compose up -d` recreating it) while Caddy
	# stays up: requests fail with 502, and Caddy's error logs, which carry
	# the request URL and so the hub id, stay off.
	compose "$P" --profile tls stop pill-link >/dev/null 2>&1 || fail "stop pill-link behind Caddy"
	for path in "/v1/hub/$HUB_ID/status" "/v1/hub/connect/$HUB_ID" "/v1/tunnel/$HUB_ID" "/pair/$HUB_ID"; do
		code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: localhost' "http://127.0.0.1:18092$path")"
		[[ "$code" == 502 ]] || fail "with the relay down, Caddy answers 502 for $path (got $code)"
	done
	[[ "$(ws_status "http://127.0.0.1:18092/v1/tunnel/$HUB_ID" localhost)" == 502 ]] ||
		fail "with the relay down, a WebSocket upgrade through Caddy gets 502"
	docker logs "$CUR" >"$WORK/caddy.log" 2>&1
	if grep -q "$HUB_ID" "$WORK/caddy.log"; then fail "Caddy logged a request URL (hub id)" "$WORK/caddy.log"; fi
	if grep -qi 'unnecessary header_up' "$WORK/caddy.log"; then fail "Caddy warns about the Caddyfile" "$WORK/caddy.log"; fi
	compose "$P" --profile tls down -v >/dev/null 2>&1
	CUR=""
	pass "compose --profile tls: Caddy proxies HTTP and WebSockets, overwrites X-Forwarded-For, logs no URLs (relay up or down)"
fi

printf '\n%d docker checks passed\n' "$PASS"
