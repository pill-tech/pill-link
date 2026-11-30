#!/usr/bin/env bash
# Every check CI runs, in one go: formatting, clippy and tests with warnings
# as errors, the TypeScript typecheck and tests, the live interop test, and
# (with --docker) the container image.
set -euo pipefail
cd "$(dirname "$0")/.."
export RUSTFLAGS="-D warnings"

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

if [ "${1:-}" = "--docker" ]; then
  step "docker image"
  docker build -q -t pill-link:check .
  docker run --rm pill-link:check --version
  cid="$(docker run -d -p 127.0.0.1:18090:8080 pill-link:check)"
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
