#!/usr/bin/env bash
# Checks that the workspace builds on the oldest Rust it declares
# (`rust-version` in Cargo.toml). Installs that toolchain with rustup when it
# is missing; once it is there, needs no network for it.
set -euo pipefail
cd "$(dirname "$0")/.."

msrv=$(sed -n 's/^rust-version = "\([0-9.]*\)"$/\1/p' Cargo.toml)
[[ -n "$msrv" ]] || { echo "error: no rust-version in Cargo.toml" >&2; exit 1; }
# Listed as `1.88-x86_64-unknown-linux-gnu`; `1.88.0-...` is another toolchain.
if [[ $'\n'"$(rustup toolchain list)" != *$'\n'"$msrv-"* ]]; then
  rustup toolchain install "$msrv" --profile minimal --no-self-update
fi
# `+` goes before rust-toolchain.toml, which asks for stable.
cargo "+$msrv" check --workspace --all-targets --locked
