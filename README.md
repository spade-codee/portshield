# Portshield

Self-hosted secure tunnels. Expose a local TCP port — an HTTP service,
an SSH daemon, a database — to a public URL on a server you control,
over a real WireGuard tunnel.

Portshield is what you reach for when ngrok feels too cloud, Cloudflare
Tunnel feels too Cloudflare, and a hand-rolled `ssh -R` feels too
fragile. One static binary on the server, one static binary on the
client, one bearer token between them.

```
$ portshield start 3000
  registered   tunnel  4f8c0e2a   subdomain  fluent-otter
  url          https://fluent-otter.portshield.dev
  forwarding   public  →  127.0.0.1:3000
  handshake    ok  (12ms)
  status       up
```

---

## Status

**Alpha.** The protocol, wire format, and on-disk schemas may still
change before `0.2.0`. The code is covered by 200+ unit and
integration tests including real WireGuard end-to-end packet flow, and
both `cargo test --workspace` and `cargo clippy --workspace
--all-targets -- -D warnings` are green on every commit. It is not yet
a turnkey production service.

## What's in the box

| | |
|--|--|
| **Transport** | WireGuard (boringtun userspace impl) over UDP |
| **Server data plane** | smoltcp userspace TCP/IP stack — no TUN device, no root, no kernel module |
| **HTTP proxy** | `Host`-header demux on `*.<apex>` to the matching tunnel |
| **TCP proxy** | per-tunnel public port out of a configured range |
| **Control plane** | axum REST API, bearer-token auth |
| **Client** | single Rust binary, no `wireguard-go`/`wg-quick` dependency |
| **Deployment** | one Docker container, one config file, one install script |

## What it isn't

- **Not a managed service.** You run the server. There is no central
  Portshield account, no signup, no quota dashboard.
- **Not a mesh VPN.** Clients talk to the server, the server proxies
  inbound traffic. Clients do not see each other. Use Tailscale /
  Headscale if you want peer-to-peer mesh.
- **Not a layer-4 load balancer.** Each subdomain or public TCP port
  resolves to exactly one tunnel; first-registered wins on conflict.

## Quickstart

### Server (one command on a Linux VPS)

```sh
git clone https://github.com/spade-codee/portshield
cd portshield
sudo ./install.sh
```

What `install.sh` does:

1. Installs Docker + the `compose` v2 plugin if either is missing.
2. Generates `config/server.toml` from `deploy/server.toml.example`
   with a fresh 43-char URL-safe bearer token and your server's
   detected public IPv4.
3. Builds the `portshield-server` image and `docker compose up -d`.
4. Prints the auth token and a ready-to-paste client setup snippet.

It is idempotent: re-running it on an already-configured host will
not overwrite the config, the token, or the persisted WireGuard key.

You'll need a DNS wildcard pointing at the server before the HTTP
proxy can route requests:

```
*.example.com   A   203.0.113.42
```

### Client (three commands on your laptop)

```sh
cargo install --path crates/portshield-client     # or `cargo build --release` and copy the binary
portshield config set-server http://203.0.113.42:8080
portshield config set-token <token from install.sh>
portshield start 3000
```

The client persists the server URL and token to
`~/.portshield/config.toml` (mode `0600`). Subsequent invocations only
need the port:

```sh
portshield start 3000
portshield start --subdomain api 8080
portshield start --tcp 22                  # raw TCP — server allocates a public port
```

`Ctrl-C` cleanly DELETEs the tunnel; if the client is killed, the
server evicts the tunnel after the configured heartbeat timeout
(default 90s).

## Architecture

```
                    Internet
                       |
            *.example.com :80 / :443
                       |
                       v
   +---------------------------------------+
   |          portshield-server            |
   |                                       |
   |  axum control plane    public proxy   |
   |  (/api/v1/tunnels)     (Host demux)   |
   |          \              /             |
   |           v            v              |
   |        +--------------------+         |
   |        |  smoltcp userspace |         |
   |        |  TCP/IP @ 10.0.0.1 |         |
   |        +---------+----------+         |
   |                  | inner IPv4         |
   |                  v                    |
   |     +-------------------------+       |
   |     |   boringtun WG listener |       |
   |     +-------------------------+       |
   +-----------------|---------------------+
                     | WireGuard UDP :51820
                     |
   +-----------------|---------------------+
   |     +-------------------------+       |
   |     |   boringtun WG client   |       |
   |     +-------------------------+       |
   |                  | inner IPv4         |
   |                  v                    |
   |        +--------------------+         |
   |        |  smoltcp listener  |         |
   |        |  @ 10.0.0.X        |         |
   |        +---------+----------+         |
   |                  | accepted TCP       |
   |                  v                    |
   |       127.0.0.1:<your local port>     |
   |                                       |
   |          portshield (CLI)             |
   +---------------------------------------+
```

The interesting part: there is no TUN device on either end. Both the
server and the client speak WireGuard's wire format directly via
[boringtun](https://github.com/cloudflare/boringtun), and route the
decrypted inner IPv4 packets into a userspace [smoltcp](https://github.com/smoltcp-rs/smoltcp)
TCP/IP stack. The public proxy `connect()`s against an in-process
smoltcp socket, which emits IPv4 packets that boringtun encapsulates
and sends back over the same UDP socket. No root, no `CAP_NET_ADMIN`,
no kernel modules, no `wg-quick` shell-outs.

## Configuration

The server reads `/etc/portshield/server.toml` (override with
`PORTSHIELD_CONFIG=...`). See [`deploy/server.toml.example`](deploy/server.toml.example)
for the annotated template. The hot keys:

| Key | Default | Notes |
|--|--|--|
| `domain` | `example.com` | Apex domain; subdomains routed as `{sub}.{domain}` |
| `public_ip` | `0.0.0.0` | Advertised as the WG `endpoint` to clients |
| `control_plane_port` | `8080` | REST API |
| `wg_port` | `51820` | WireGuard UDP listener |
| `http_proxy_port` | `80` | Public HTTP demux |
| `https_proxy_port` | `443` | Public HTTPS demux (requires `tls_cert_path`) |
| `tcp_port_range_start..end` | `10000..10999` | Pool for raw-TCP tunnels |
| `tunnel_timeout_secs` | `60` | Eviction window for missed heartbeats |
| `max_tunnels_per_token` | `3` | Per-token concurrent cap |
| `auth_tokens` | `[]` | Bearer tokens (empty = closed) |

The client reads `~/.portshield/config.toml` (override path with
`PORTSHIELD_CONFIG=...`). The CLI's `portshield config` subcommands
edit it for you.

## Operating it

```sh
docker compose logs -f portshield-server    # follow logs
docker compose restart portshield-server    # pick up config changes
docker compose down                         # stop
```

Inside the container the server binary runs as UID/GID `10001`
(`portshield`), not root. It has `CAP_NET_BIND_SERVICE` set on the
binary itself via `setcap`, which is the minimum capability needed to
bind 80/443.

The persisted WireGuard private key lives in
`config/server.key` (mode `0600`). It is generated on first boot and
reused across restarts — if you lose it, every existing client config
becomes invalid.

The container uses `network_mode: host` so the WG endpoint that
clients see is the host's public IP (not docker-proxy's translated
address). This is Linux-only. macOS / Windows operators must remap
ports manually and accept that clients will need to be configured
against the docker-proxy address.

## Building from source

Requirements: stable Rust (MSRV 1.77), a C toolchain (for `boringtun`'s
dependencies on `ring`).

```sh
cargo build --workspace --release
./target/release/portshield-server --help     # not yet; reads config from /etc/portshield
./target/release/portshield --help
```

Test suite (202 unit + 5 integration + 2 end-to-end real-WG tests):

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Project layout

```
crates/
  portshield-common/   shared types, errors, on-disk config, wire protocol
  portshield-core/     keys, IP pool, tunnel registry
  portshield-proxy/    smoltcp bridge, HTTP demux, TCP forwarder, TunnelTransport
  portshield-server/   control plane, WG listener, outbound router, eviction
  portshield-client/   `portshield` CLI: datapath, forwarder, API client

deploy/
  server.toml.example  annotated config template

Dockerfile             multi-stage build: rust:1.81 → debian:bookworm-slim
docker-compose.yml     single-service compose, host networking
install.sh             idempotent VPS installer
```

## Roadmap

- ACME / Let's Encrypt for the HTTPS proxy (currently bring-your-own
  cert).
- A web UI for the control plane (read-only at first: registered
  tunnels, token usage, recent connects).
- Prebuilt container images on `ghcr.io/spade-codee/portshield-server`
  so the install script can pull rather than build.
- Multi-region: a single control plane fronting multiple regional
  edge servers, with the proxy node selected by latency.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
