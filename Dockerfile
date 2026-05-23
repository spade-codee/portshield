# syntax=docker/dockerfile:1.7
#
# Portshield server image.
#
# Two stages:
#   1. `builder` — full Rust toolchain, compiles a release `portshield-server`
#      binary. Uses BuildKit cache mounts for the cargo registry and the
#      workspace `target` dir so successive image builds reuse cached
#      dependencies instead of recompiling boringtun/tokio/axum from scratch.
#   2. `runtime` — slim Debian base with `ca-certificates`, a non-root
#      `portshield` user, and the binary granted `CAP_NET_BIND_SERVICE` so
#      the public HTTP/HTTPS proxy can bind ports 80/443 without root.
#
# The image is configuration-driven: `/etc/portshield/server.toml` must be
# mounted at runtime (the `install.sh` + compose file do this for you), and
# the persisted server keypair lives in the same directory.
#
# Default `EXPOSE`s match the default `server.toml.example`. Override the
# config to change them.

# ----- Stage 1: build -----
FROM rust:1.81-bookworm AS builder

WORKDIR /work

# Copy workspace manifests + source. The cache mounts below mean the cost
# of recompiling deps only kicks in when `Cargo.toml`/`Cargo.lock` change,
# so the COPY of `crates/` is the usual incremental step.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

# Build only the server binary. `--locked` enforces a reproducible build
# against the committed `Cargo.lock`.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/work/target \
    cargo build --release --locked -p portshield-server \
 && cp /work/target/release/portshield-server /portshield-server

# ----- Stage 2: runtime -----
FROM debian:bookworm-slim AS runtime

# `ca-certificates` is here for any future outbound HTTPS the server might
# make (e.g. ACME). `libcap2-bin` provides `setcap` for the binary
# capability grant. `tini` keeps the container's PID 1 well-behaved
# (forwards signals, reaps zombies).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libcap2-bin tini \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 portshield \
 && useradd  --system --uid 10001 --gid portshield \
             --home /var/lib/portshield --shell /usr/sbin/nologin portshield \
 && mkdir -p /etc/portshield /var/lib/portshield \
 && chown -R portshield:portshield /etc/portshield /var/lib/portshield

COPY --from=builder /portshield-server /usr/local/bin/portshield-server

# Grant the binary the one capability it needs to bind low ports. The
# alternative is running as root, which we'd rather not do.
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/portshield-server

USER portshield
WORKDIR /var/lib/portshield

# Defaults from `deploy/server.toml.example`:
#   control plane HTTP : 8080/tcp
#   WireGuard         : 51820/udp
#   public HTTP proxy : 80/tcp
#   public HTTPS proxy: 443/tcp
#   TCP tunnel range  : 10000-10999/tcp
# Override the config to remap.
EXPOSE 8080/tcp 51820/udp 80/tcp 443/tcp 10000-10999/tcp

ENV RUST_LOG=portshield_server=info,tower_http=info

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/portshield-server"]
