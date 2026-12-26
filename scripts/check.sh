#!/usr/bin/env bash
# Every check CI runs, in one go: formatting, clippy and tests with warnings
# as errors, the TypeScript typecheck and tests, the live interop tests, the
# commit identity guard, the workflow security check, install.sh, the
# Homebrew formula and the service CLI, and (with --docker) the container
# image and both compose modes.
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

step "rust-version: builds on the oldest Rust declared"
./scripts/check-msrv.sh

step "web: typecheck and tests"
(cd web && npm ci --ignore-scripts --no-audit --no-fund && npm run typecheck && npm test)

step "interop: TypeScript client through a real relay to a Rust hub"
./scripts/interop.sh

step "cf: typecheck, tests, bundle"
(cd cf && npm ci --ignore-scripts --no-audit --no-fund && npm run typecheck && npm test && npx wrangler deploy --dry-run --outdir dist \
  && npm run build:production)

step "interop: through the Cloudflare relay in workerd"
./scripts/interop-cf.sh

step "commit identity guard"
./scripts/test-commit-identity.sh

step "workflow security check"
./scripts/test-check-workflows.sh
./scripts/check-workflows.sh

step "packaging: install.sh, Homebrew formula, service CLI"
cargo build --locked -p pill-link-server --bin pill-link
PILL_LINK_BIN="$PWD/target/debug/pill-link" ./scripts/test-packaging.sh

if [ "${1:-}" = "--docker" ]; then
  step "docker: image, release image, compose plain and --profile tls"
  docker build -q -t pill-link:check .
  ./scripts/test-docker.sh pill-link:check
fi

step "all checks passed"
