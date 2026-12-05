# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        pkg-config \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Cache dependency compilation
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src web && \
    echo "fn main() {}" > src/main.rs && \
    echo "<!doctype html><html></html>" > web/index.html && \
    cargo build --release && \
    rm -rf src web

# Copy full source, migrations, and embedded web UI
COPY migrations ./migrations
COPY web ./web
COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        restic \
        ca-certificates \
        libssl3 \
        openssh-client \
        rclone \
        tzdata \
        curl \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /data /data/restic-cache /backups /sources /restore

COPY --from=builder /app/target/release/restic-backup-manager /usr/local/bin/restic-backup-manager

ENV BIND_ADDR=0.0.0.0:8080 \
    DATA_DIR=/data \
    RESTIC_CACHE_DIR=/data/restic-cache \
    BACKUP_ROOTS=/sources \
    RUST_LOG=restic_backup_manager=info,tower_http=info

VOLUME ["/data", "/backups", "/sources", "/restore"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1

ENTRYPOINT ["/usr/local/bin/restic-backup-manager"]
