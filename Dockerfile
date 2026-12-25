# syntax=docker/dockerfile:1
FROM rust:1-trixie AS build
WORKDIR /app

# Cache dependencies: build a stub first so source edits don't invalidate the crate download/compile.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/deps/persona_guard* target/release/persona-guard* \
              target/release/.fingerprint/persona-guard-*

COPY migrations ./migrations
COPY src ./src
# The analyst screen is embedded into the binary (include_str!).
COPY static ./static
# Copied files can be older than the stub build output; force cargo to rebuild the real crate.
RUN touch src/main.rs src/lib.rs && cargo build --release --locked

# No shell, package manager or curl: only the C library, the CA certificates and this binary. Less to
# patch, and less for an intruder to use. Debug with `docker debug` or a sidecar container.
# Same Debian release as the build stage: the binary links against its glibc.
FROM gcr.io/distroless/cc-debian13:nonroot
LABEL org.opencontainers.image.source="https://github.com/leesean2/persona-guard" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /app/target/release/persona-guard /usr/local/bin/persona-guard
# A number, not a name: Kubernetes' `runAsNonRoot` cannot verify a named user.
USER 10001
ENV BIND_ADDR=0.0.0.0:8080 RUST_LOG=info
EXPOSE 8080
# Asks /ready, which checks the database, on the port in BIND_ADDR. /health only says the process is
# up (use it for a liveness probe).
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
    CMD ["persona-guard", "healthcheck"]
CMD ["persona-guard"]
