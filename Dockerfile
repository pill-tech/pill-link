# syntax=docker/dockerfile:1
# Builds the relay from source. Releases publish a prebuilt multi-arch image
# instead (ghcr.io/pill-tech/pill-link, from docker/Dockerfile.release); the
# runtime stage below matches it.

# --- build ---------------------------------------------------------------
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p pill-link-server --bin pill-link \
 && cp target/release/pill-link /pill-link

# --- run -----------------------------------------------------------------
FROM debian:bookworm-slim AS runtime
ARG PILL_LINK_UID=10001
LABEL org.opencontainers.image.title="pill-link" \
      org.opencontainers.image.description="Zero-knowledge relay for self-hosted Pill hubs" \
      org.opencontainers.image.source="https://github.com/pill-tech/pill-link" \
      org.opencontainers.image.url="https://pill.link" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid "${PILL_LINK_UID}" pill-link \
    && useradd --system --uid "${PILL_LINK_UID}" --gid "${PILL_LINK_UID}" \
        --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin pill-link \
    && install -d -m 0755 /usr/share/doc/pill-link
COPY --from=build /pill-link /usr/local/bin/pill-link
# License notices travel with the binary (BSD-3-Clause and Apache-2.0 ask for it).
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/pill-link/
RUN chmod 0644 /usr/share/doc/pill-link/LICENSE /usr/share/doc/pill-link/THIRD_PARTY_NOTICES.md
RUN /usr/local/bin/pill-link version
USER 10001:10001
# No PILL_LINK_LISTEN: the relay listens on 0.0.0.0:$PORT when a platform
# sets PORT (Render, Railway, Cloud Run), else on 0.0.0.0:8080.
ENV PILL_LINK_LOG_FORMAT=json \
    RUST_LOG=info
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["pill-link", "healthcheck"]
ENTRYPOINT ["pill-link"]
