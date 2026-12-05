# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Stage 1: Build the smsg release binary
# ---------------------------------------------------------------------------
FROM rust:1.100-slim-bookworm AS builder

WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace manifests, protobuf definitions, and crate sources
COPY Cargo.toml Cargo.lock ./
COPY proto ./proto
COPY crates ./crates

RUN cargo build --release --locked --bin smsg --bin smsgctl

# ---------------------------------------------------------------------------
# Stage 2: Minimal runtime image
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="smsg-rs" \
      org.opencontainers.image.description="High-throughput, carrier-grade SMS gateway in Rust (Jasmin drop-in, active-active HA, gRPC v2)" \
      org.opencontainers.image.source="https://github.com/rozakbuhari/smsg-rs" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 smsg \
    && useradd --system --uid 10001 --gid smsg --home-dir /var/lib/smsg --shell /usr/sbin/nologin smsg \
    && mkdir -p /etc/smsg /var/lib/smsg \
    && chown -R smsg:smsg /etc/smsg /var/lib/smsg

COPY --from=builder /src/target/release/smsg /usr/local/bin/smsg
COPY --from=builder /src/target/release/smsgctl /usr/local/bin/smsgctl

USER smsg:smsg
WORKDIR /var/lib/smsg

# Legacy HTTP (1401), REST HTTP (1402), SMPP Server (2775), Admin API (8991), gRPC (50051)
EXPOSE 1401 1402 2775 8991 50051

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:1401/ping"]

ENTRYPOINT ["/usr/local/bin/smsg"]
CMD ["run", "--config", "/etc/smsg/smsg.toml"]
