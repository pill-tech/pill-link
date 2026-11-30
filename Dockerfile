# syntax=docker/dockerfile:1

# --- build ---------------------------------------------------------------
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p pill-link-server --bin pill-link \
 && cp target/release/pill-link /pill-link

# --- run -----------------------------------------------------------------
FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin pill-link
COPY --from=build /pill-link /usr/local/bin/pill-link
USER pill-link
ENV PILL_LINK_LISTEN=0.0.0.0:8080 \
    PILL_LINK_LOG_FORMAT=json \
    RUST_LOG=info
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["pill-link", "healthcheck"]
ENTRYPOINT ["pill-link"]
