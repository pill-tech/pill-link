#!/usr/bin/env bash
# The card CSP in real Chromium and WebKit: builds the relay and the
# card_page_hub example, starts the relay twice (cards on its own origin;
# cards on a separate cards origin, http://localhost:<port>), and runs
# scripts/card-csp-browser.mjs (Playwright) against both. Needs Node 22+;
# installs Playwright and its browsers into a scratch directory (with
# --with-deps when run as root), never into the repository.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$PWD"

port="${PILL_LINK_BROWSER_PORT:-18491}"
cards_port="${PILL_LINK_BROWSER_CARDS_PORT:-18492}"
token="CardCspBrowserCheckToken01"
work="$(mktemp -d)"
pw="${PILL_LINK_PLAYWRIGHT_DIR:-$work/pw}"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

cargo build --quiet -p pill-link-server --bin pill-link -p pill-link-client --example card_page_hub

mkdir -p "$pw"
(
  cd "$pw"
  [ -f package.json ] || npm init -y >/dev/null
  npm install --no-audit --no-fund --silent "playwright@${PLAYWRIGHT_VERSION:-latest}"
  npx playwright install chromium webkit
  # The browsers' system libraries (WebKit needs several): as root, or with
  # passwordless sudo; otherwise they must already be there.
  if [ "$(id -u)" = 0 ]; then
    npx playwright install-deps chromium webkit
  elif sudo -n true 2>/dev/null; then
    sudo -n env "PATH=$PATH" npx playwright install-deps chromium webkit
  fi
)
cp scripts/card-csp-browser.mjs "$pw/"

# start <name> <listen port> [env…]: a relay, and a card_page_hub dialed into it; sets hub_id.
start() {
  local name="$1" listen="$2"
  shift 2
  # Generous limits: one run asks for a few dozen card URLs from one address within seconds.
  env PILL_LINK_LISTEN="127.0.0.1:${listen}" PILL_LINK_RATE_CARD=60000/6000 PILL_LINK_RATE_STREAM_OPEN=60000/6000 \
    "$@" RUST_LOG=warn "$repo/target/debug/pill-link" &
  pids+=($!)
  for _ in $(seq 1 100); do
    curl -sf "http://127.0.0.1:${listen}/healthz" >/dev/null && break
    sleep 0.1
  done
  "$repo/target/debug/examples/card_page_hub" "http://127.0.0.1:${listen}" >"$work/$name.out" &
  pids+=($!)
  for _ in $(seq 1 100); do
    grep -q '^hub_id=' "$work/$name.out" 2>/dev/null && break
    sleep 0.1
  done
  hub_id="$(sed -n 's/^hub_id=//p' "$work/$name.out")"
  [ -n "$hub_id" ] || { echo "card_page_hub did not start ($name)" >&2; exit 1; }
  for _ in $(seq 1 100); do
    curl -sf "http://127.0.0.1:${listen}/v1/hub/${hub_id}/status" | grep -q '"online":true' && break
    sleep 0.1
  done
}

start relay "$port" PILL_LINK_APP_URL=https://app.pill.link
relay_hub="$hub_id"
start cards "$cards_port" PILL_LINK_APP_URL=https://app.pill.link \
  "PILL_LINK_PUBLIC_URL=http://127.0.0.1:${cards_port}" "PILL_LINK_CARDS_ORIGIN=http://localhost:${cards_port}"
cards_hub="$hub_id"

relay_card="http://127.0.0.1:${port}/c/${relay_hub}/${token}/"
cards_card="http://localhost:${cards_port}/c/${cards_hub}/${token}/"
# Both hubs count actions; the relay-origin hub's stats cover the probe too.
stats="http://127.0.0.1:${port}/c/${relay_hub}/${token}/assets/stats.json"

# The cards-origin hub has its own stats: one run per relay.
cd "$pw"
CARD_URLS="relay-origin=${relay_card}" STATS_URL="$stats" PROBE_RELAY="http://127.0.0.1:${port}" \
  node card-csp-browser.mjs
CARD_URLS="cards-origin=${cards_card}" STATS_URL="http://localhost:${cards_port}/c/${cards_hub}/${token}/assets/stats.json" \
  node card-csp-browser.mjs
