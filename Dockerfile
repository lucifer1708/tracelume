# ---- UI ----
FROM node:24-alpine AS ui
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

# ---- server (UI is embedded into the binary) ----
FROM rust:1-bookworm AS server
WORKDIR /src
COPY core/ core/
COPY --from=ui /src/ui/dist ui/dist
RUN cd core && cargo build --release --locked

# ---- runtime ----
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 tracelume && mkdir -p /data && chown tracelume /data
COPY --from=server /src/core/target/release/tracelume-server /usr/local/bin/tracelume-server
USER tracelume
ENV TRACELUME_DATA_DIR=/data
EXPOSE 5080 4317
HEALTHCHECK --interval=15s --timeout=3s CMD curl -fs http://localhost:5080/api/health || exit 1
ENTRYPOINT ["tracelume-server"]
