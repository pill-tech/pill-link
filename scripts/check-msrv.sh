#!/usr/bin/env bash
# Checks that the workspace builds on the oldest Rust it declares
# (`rust-version` in Cargo.toml). Installs that toolchain with rustup.
set -euo pipefail
cd "$(dirname "$0")/.."

msrv=$(sed -n 's/^rust-version = "\([0-9.]*\)"$/\1/p' Cargo.toml)
[[ -n "$msrv" ]] || { echo "error: no rust-version in Cargo.toml" >&2; exit 1; }
rustup toolchain install "$msrv" --profile minimal --no-self-update
# `+` goes before rust-toolchain.toml, which asks for stable.
cargo "+$msrv" check --workspace --all-targets --locked
