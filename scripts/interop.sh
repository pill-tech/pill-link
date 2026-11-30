#!/usr/bin/env bash
# Runs the TypeScript client against a real relay and a real Rust hub on
# loopback: builds both, starts them, runs web/test/live.test.ts, stops them.
set -euo pipefail
cd "$(dirname "$0")/.."

port="${PILL_LINK_INTEROP_PORT:-18471}"
relay="http://127.0.0.1:${port}"
work="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

cargo build --quiet -p pill-link-server -p pill-link-client --example echo_hub --bin pill-link

export PILL_LINK_LISTEN="127.0.0.1:${port}"
RUST_LOG=warn target/debug/pill-link &
pids+=($!)
for _ in $(seq 1 100); do
  target/debug/pill-link healthcheck && break
  sleep 0.1
done

target/debug/examples/echo_hub "$relay" >"$work/hub.out" &
pids+=($!)
for _ in $(seq 1 100); do
  grep -q '^hub_key=' "$work/hub.out" 2>/dev/null && break
  sleep 0.1
done
hub_key="$(sed -n 's/^hub_key=//p' "$work/hub.out")"
[ -n "$hub_key" ] || { echo "echo hub did not start" >&2; exit 1; }

PILL_LINK_LIVE_RELAY="$relay" PILL_LINK_LIVE_HUB_KEY="$hub_key" \
  node --experimental-strip-types --no-warnings --test web/test/live.test.ts
