# Stage 1: Build
FROM rust:1-bookworm AS builder

WORKDIR /app

# Install build dependencies for rusqlite (bundled SQLite)
RUN apt-get update && apt-get install -y \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency manifests first for layer caching.
# A dummy main.rs lets the dependency build succeed without the real source,
# and any dependency failure fails the build instead of being hidden.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release --locked

# Copy the real source and rebuild only the crate itself. Touch the sources
# first: Docker COPY preserves their mtimes, which are older than the dummy
# build above, and cargo would otherwise consider the dummy artifact fresh.
COPY src ./src
RUN find src -type f -exec touch {} + && cargo build --release --locked

# Stage 2: Runtime
FROM debian:bookworm-slim

WORKDIR /app

# Install ca-certificates for TLS (Notion API over HTTPS)
RUN apt-get update && apt-get install -y \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy the built binary (the crate's binary is named api-manager)
COPY --from=builder /app/target/release/api-manager /usr/local/bin/api-manager

# Create a non-root user, the default data directory, and give ownership of /app
RUN useradd -m -s /bin/bash appuser && mkdir -p /app/data && chown -R appuser:appuser /app
USER appuser

# Default environment variables (override at runtime).
# QUANTUMDATA_MASTER_KEY is REQUIRED at runtime (not defaulted here): containers
# have no macOS Keychain, so the app cannot create or load the encryption key
# without it. Generate one with `openssl rand -base64 32` and pass it with
# `docker run -e QUANTUMDATA_MASTER_KEY=...` (see docker-compose.yml).
ENV NOTION_DATA_SOURCE_ID=""
ENV DB_PATH="/app/data/credentials.db"

# The app needs a TTY for the TUI — run with `docker run -it`
ENTRYPOINT ["api-manager"]
