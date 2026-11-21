# Build context must be the parent workspace directory containing
# `xiangqix-server/`, `xiangqix/`, and `xiangqix-admin-pages/` (e.g. via deploy/prod/build-image.sh).

FROM node:22-bookworm AS admin_builder
WORKDIR /src/xiangqix-admin-pages
COPY xiangqix-admin-pages/package.json xiangqix-admin-pages/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY xiangqix-admin-pages/ ./
RUN npm run build

FROM rust:1-bookworm AS builder
WORKDIR /src

# Copy shared open-source protocol crate (with xiangqix workspace manifest)
COPY xiangqix/Cargo.toml ./xiangqix/Cargo.toml
COPY xiangqix/crates ./xiangqix/crates

# Copy xiangqix-server sources and migrations
COPY xiangqix-server/Cargo.toml xiangqix-server/Cargo.lock xiangqix-server/rust-toolchain.toml ./xiangqix-server/
COPY xiangqix-server/crates ./xiangqix-server/crates
COPY xiangqix-server/migrations ./xiangqix-server/migrations

WORKDIR /src/xiangqix-server
RUN cargo build --release --locked -p xqs_api --bin xiangqix-server

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home xqs

COPY --from=builder /src/xiangqix-server/target/release/xiangqix-server /usr/local/bin/xiangqix-server
COPY --from=admin_builder /src/xiangqix-admin-pages/dist /usr/local/share/xiangqix-admin

ENV XQS_ADMIN_DIST=/usr/local/share/xiangqix-admin

USER xqs
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/xiangqix-server"]