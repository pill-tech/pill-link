#!/usr/bin/env bash
# The Cloudflare relay (cf/) end to end, locally in workerd: starts
# `wrangler dev`, connects a real Rust echo hub, then runs the TypeScript
# client's live tests (web/test/live.test.ts) and the relay's own
# (cf/test/live.test.ts) against it, then the downloads' own
# (cf/test/download_e2e.test.ts: curl, and a `wrangler dev` it starts itself).
# Needs curl, and `npm ci` in cf/ and web/ first.
# PILL_LINK_LIVE_SLOW=1 adds the slower tests (idle hub, hibernation round trip).
set -euo pipefail
cd "$(dirname "$0")/.."

# Zero telemetry from wrangler, everywhere in this script.
export WRANGLER_SEND_METRICS=false
port="${PILL_LINK_CF_PORT:-18787}"
relay="http://127.0.0.1:${port}"
work="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 143' INT TERM

cargo build --quiet -p pill-link-client --example echo_hub

# The test config: short timeouts and a small stream cap (cf/wrangler.test.toml).
# Hubs sign the origin they dial: here, the local address.
(
  cd cf
  export CI=1
  exec timeout 1800 npx wrangler dev --config wrangler.test.toml --ip 127.0.0.1 --port "$port" \
    --var "PILL_LINK_PUBLIC_URL:${relay}" --show-interactive-dev-session=false
) >"$work/wrangler.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 300); do
  curl -sf "${relay}/healthz" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -sf "${relay}/healthz" || { echo "wrangler dev did not start" >&2; cat "$work/wrangler.log" >&2; exit 1; }
echo

RUST_LOG=pill_link_client=debug target/debug/examples/echo_hub "$relay" >"$work/hub.out" 2>"$work/hub.err" &
pids+=($!)
for _ in $(seq 1 100); do
  grep -q '^hub_key=' "$work/hub.out" 2>/dev/null && break
  sleep 0.1
done
hub_key="$(sed -n 's/^hub_key=//p' "$work/hub.out")"
[ -n "$hub_key" ] || { echo "echo hub did not start" >&2; cat "$work/hub.err" "$work/wrangler.log" >&2; exit 1; }
# echo_hub prints its key after a first test connection, before serve()
# reconnects: wait until the relay has it online.
hub_id="$(node --experimental-strip-types --no-warnings -e "import('./cf/src/auth.ts').then(async (a) => console.log(await a.hubIdFromKeyBytes(a.decodeHubKey(process.argv[1]))))" "$hub_key")"
for _ in $(seq 1 100); do
  curl -sf "${relay}/v1/hub/${hub_id}/status" | grep -q '"online":true' && break
  sleep 0.1
done
curl -sf "${relay}/v1/hub/${hub_id}/status" | grep -q '"online":true' || { echo "echo hub never came online" >&2; cat "$work/hub.err" >&2; exit 1; }
echo "echo hub up: ${hub_key} (${hub_id})"

export PILL_LINK_LIVE_RELAY="$relay" PILL_LINK_LIVE_HUB_KEY="$hub_key" PILL_LINK_LIVE_CF=1
# What cf/wrangler.test.toml sets, for the tests to expect.
export PILL_LINK_LIVE_PING_MS=3000 PILL_LINK_LIVE_IDLE_MS=4000 PILL_LINK_LIVE_WRITE_MS=4000 PILL_LINK_LIVE_MAX_STREAMS=8
status=0
echo "== web/test/live.test.ts against the Cloudflare relay"
node --experimental-strip-types --no-warnings --test web/test/live.test.ts || status=$?
echo "== cf/test/live.test.ts"
node --experimental-strip-types --no-warnings --test --test-force-exit cf/test/live.test.ts || status=$?
echo "== cf/test/download_e2e.test.ts"
PILL_LINK_DOWNLOAD_E2E=1 node --experimental-strip-types --no-warnings --test --test-force-exit cf/test/download_e2e.test.ts || status=$?

if [ "$status" != 0 ]; then
  echo "--- wrangler log (tail)" >&2
  tail -60 "$work/wrangler.log" >&2
  echo "--- echo hub stderr (tail)" >&2
  tail -30 "$work/hub.err" >&2
fi
exit "$status"
