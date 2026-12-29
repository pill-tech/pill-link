#!/usr/bin/env bash
# Builds what bench/relay-bench.mjs measures, runs the harness's own tests, then the benchmark with the arguments
# given. One command for a fresh Linux box (Rust, Node 24 and npm); see README.md.
set -euo pipefail
cd "$(dirname "$0")/.."
# Zero telemetry from wrangler.
export WRANGLER_SEND_METRICS=false
# A checkout sent somewhere without its .git (a Pill sandbox job) says its commit here.
export BENCH_COMMIT="${BENCH_COMMIT:-${PILL_JOB_GIT_HEAD:-}}"

cargo build --release --locked -p pill-link-server --bin pill-link
cargo build --release --locked --manifest-path bench/hub/Cargo.toml
(cd cf && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error)
# npm's scripts stay off; workerd's own install script only checks its binary, and esbuild's only speeds its start up.
node --test bench/test/*.test.mjs
exec node bench/relay-bench.mjs "$@"
