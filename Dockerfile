# syntax=docker/dockerfile:1

FROM rust:slim-bookworm AS builder
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends pkg-config && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock* ./
COPY crates crates
COPY assets assets

RUN cargo build --release -p loom-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/loom-server /usr/local/bin/loom-server

RUN mkdir -p /data
ENV LOOM_DATA_DIR=/data
ENV LOOM_AUTH_MODE=public
EXPOSE 10000

ENTRYPOINT ["loom-server"]
