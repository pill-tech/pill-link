#!/usr/bin/env bash
# Every check CI runs, in one go: formatting, clippy and tests with warnings
# as errors, the TypeScript typecheck and tests, the live interop test, and
# (with --docker) the container image.
set -euo pipefail
cd "$(dirname "$0")/.."
export RUSTFLAGS="-D warnings"
# Zero telemetry: wrangler's usage metrics are on unless turned off.
export WRANGLER_SEND_METRICS=false

step() { printf '\n== %s\n' "$*"; }

step "cargo fmt"
cargo fmt --all --check

step "cargo clippy"
cargo clippy --workspace --all-targets -- -D warnings

step "cargo test"
cargo test --workspace

step "web: typecheck and tests"
(cd web && npm ci --no-audit --no-fund && npm run typecheck && npm test)

step "interop: TypeScript client through a real relay to a Rust hub"
./scripts/interop.sh

step "cf: typecheck, tests, bundle"
(cd cf && npm ci --no-audit --no-fund && npm run typecheck && npm test && npx wrangler deploy --dry-run --outdir dist)

step "interop: through the Cloudflare relay in workerd"
./scripts/interop-cf.sh

if [ "${1:-}" = "--docker" ]; then
  step "docker image"
  docker build -q -t pill-link:check .
  docker run --rm pill-link:check --version
  # Beyond loopback the relay needs its public origin, which hubs sign.
  code=0
  timeout 30 docker run --rm pill-link:check 2>/dev/null || code=$?
  if [ "$code" != 2 ]; then
    echo "expected the relay to refuse to start without PILL_LINK_PUBLIC_URL (exit 2), got $code" >&2
    exit 1
  fi
  echo "refuses to start without PILL_LINK_PUBLIC_URL: ok"
  cid="$(docker run -d -p 127.0.0.1:18090:8080 -e PILL_LINK_PUBLIC_URL=http://127.0.0.1:18090 pill-link:check)"
  trap 'docker rm -f "$cid" >/dev/null' EXIT
  for _ in $(seq 1 50); do
    curl -sf localhost:18090/healthz && break
    sleep 0.2
  done
  echo
  docker exec "$cid" pill-link healthcheck
  echo "container healthcheck ok, user $(docker exec "$cid" id -u)"
  docker image ls pill-link:check
fi

step "all checks passed"
