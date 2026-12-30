# Stage 1: Fetch official Apache guacamole-common-js 1.6.0 from upstream source
FROM alpine:3.21 AS guac-js
RUN apk add --no-cache curl tar
WORKDIR /tmp
RUN curl -fsSL https://github.com/apache/guacamole-client/archive/refs/tags/1.6.0.tar.gz -o guac.tar.gz \
    && tar -xzf guac.tar.gz \
    && MOD_DIR="guacamole-client-1.6.0/guacamole-common-js/src/main/webapp/modules" \
    && test -f "$MOD_DIR/Namespace.js" \
    && cat "$MOD_DIR/Namespace.js" > /guacamole-common.js \
    && for f in $(ls "$MOD_DIR"/*.js | sort); do \
         if [ "$(basename "$f")" != "Namespace.js" ]; then \
           printf '\n' >> /guacamole-common.js; \
           cat "$f" >> /guacamole-common.js; \
         fi; \
       done \
    && test -s /guacamole-common.js \
    && rm -rf /tmp/guac.tar.gz /tmp/guacamole-client-1.6.0

# Stage 2: Build Rust release binary (with dependency caching)
FROM rust:1-slim-bookworm AS builder
WORKDIR /app

COPY Cargo.toml ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
COPY migrations ./migrations
RUN touch src/main.rs && cargo build --release

# Stage 3: Minimal runtime image
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN mkdir -p /data /app/static

COPY --from=builder /app/target/release/guacd-rust /usr/local/bin/guacd-rust
COPY static/ /app/static/
COPY --from=guac-js /guacamole-common.js /app/static/guacamole-common.js

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1

CMD ["/usr/local/bin/guacd-rust"]
