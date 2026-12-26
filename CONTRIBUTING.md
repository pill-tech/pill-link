# Contributing to pill-link

Bug reports, fixes and improvements are welcome. For a larger change, especially anything that
touches the wire format, open an issue first to agree on the design. Security issues go to
`security@pill.dev`, not the issue tracker (see [`SECURITY.md`](SECURITY.md)).

## Layout

| Path | What |
| --- | --- |
| `crates/protocol` | the wire format: frames, control messages, ids, origins, close codes |
| `crates/crypto` | the end-to-end handshake and channel (X25519, HKDF-SHA256, ChaCha20-Poly1305, Ed25519) |
| `crates/client` | the Rust client hubs and devices use |
| `crates/server` | the relay (`pill-link`), including `pill-link service` (launchd / systemd) |
| `web/` | the TypeScript client for browsers |
| `cf/` | the same relay on Cloudflare Workers + Durable Objects (hosts `pill.link`) |
| `docs/` | the protocol, self-hosting and container guides |
| `docker/`, `Dockerfile`, `docker-compose.yml` | images and the compose setup (with optional Caddy auto-TLS) |
| `install.sh`, `scripts/render-homebrew-formula.sh` | native installs |
| `fly.toml`, `render.yaml`, `railway.toml`, `cf/wrangler.toml` | one-click deploy templates |

## Checks

Requirements: Rust stable (`rust-toolchain.toml`), Node.js 22.18+, and Docker for the image tests.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
./scripts/check-msrv.sh              # the oldest Rust the workspace declares (needs rustup)
(cd web && npm ci && npm run typecheck && npm test)
(cd cf && npm ci && npm run typecheck && npm test)
./scripts/interop.sh                 # the TypeScript client through a real relay to a Rust hub
./scripts/interop-cf.sh              # the same through the Cloudflare relay in workerd
./scripts/test-packaging.sh          # install.sh, the Homebrew formula (PILL_LINK_BIN=target/debug/pill-link
                                     # adds the service CLI)
./scripts/test-docker.sh             # the image, the release image, compose plain and --profile tls
./scripts/test-commit-identity.sh    # the commit identity guard
./scripts/check-workflows.sh         # the workflow security check (its tests: test-check-workflows.sh)
```

`scripts/check.sh` runs the Rust, web and Cloudflare checks in one go; CI
(`.github/workflows/ci.yml`) runs all of them.

No test here can show that keys are wiped from the stack. Pill's
[`pill-link-stack-scan`](https://github.com/pill-tech/pill/tree/main/pill/scripts/pill-link-stack-scan)
can, and its README says how to run it on a checkout of this repository. Run it whenever the Rust
toolchain updates (`rust-toolchain.toml` follows `stable`, so no commit here marks it), and before
merging a change to `channel.rs`, `handshake.rs` or the version of a crate that handles keys.

To change the wire format, update `docs/protocol.md`, regenerate the vectors with
`PILL_LINK_WRITE_VECTORS=1 cargo test -p pill-link-crypto vectors`, and make both clients (Rust and
TypeScript) and both relays (Rust and Cloudflare) pass.

## Commits

- [Conventional Commits](https://www.conventionalcommits.org/): `feat(server): …`, `fix(cf): …`,
  `docs: …`, `ci: …`.
- On `main`, every commit's author and committer email must be the maintainer's GitHub noreply
  address (`scripts/check-commit-identity.sh`, run in CI). External contributions land through a
  maintainer, so open a pull request as usual.
- Every GitHub Action in `.github/workflows` is pinned to a full commit SHA, with its version in a
  comment. `scripts/check-workflows.sh` (run in CI) checks this and the other workflow rules it
  lists.

## Releases

Bump `[workspace.package] version` in `Cargo.toml`, tag `vX.Y.Z` on `main` and push the tag.
`.github/workflows/release.yml` builds the four archives (macOS and Linux, arm64 and x86_64), the
multi-arch image `ghcr.io/pill-tech/pill-link`, `SHA256SUMS.txt`, build provenance, and the
Homebrew formula (pushed to `pill-tech/homebrew-tap` when `HOMEBREW_TAP_TOKEN` is set). Run it
from the Actions tab with `dry_run` to build and smoke test everything without publishing.

## License

By contributing you agree that your contribution is licensed under the MIT license
([LICENSE](LICENSE)).
