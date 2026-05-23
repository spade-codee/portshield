//! `portshield-server` binary entry point.
//!
//! The boot sequence:
//!
//! 1. Initialize structured logging (`tracing-subscriber`).
//! 2. Load and validate config from `PORTSHIELD_CONFIG` (or the
//!    default path).
//! 3. Load or generate the persistent server WireGuard keypair.
//! 4. Spawn the shared smoltcp bridge that represents the server's
//!    VPN address (`10.0.0.1`) and the outbound router that
//!    encapsulates its packets onto the WG socket.
//! 5. Build the shared [`ServerState`] (control plane + data plane
//!    glue point).
//! 6. Spawn the WireGuard UDP listener, the eviction loop, and the
//!    public HTTP proxy.
//! 7. Serve the control plane on `config.control_plane_port` forever.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use portshield_proxy::{
    http::{router as proxy_router, HttpProxyConfig, HttpProxyState},
    spawn_bridge,
};
use portshield_server::api;
use portshield_server::config_loader::{
    load_config, load_or_create_server_keys, resolve_config_path, DEFAULT_KEY_PATH,
};
use portshield_server::{eviction, outbound_router, ServerState, WireGuardListener};

/// Server-side VPN address inside `10.0.0.0/24`.
///
/// Hard-coded for the same reason `portshield_common::SERVER_VPN_IP`
/// is: the address pool layout is part of the protocol. The bridge
/// presents this address to smoltcp as its own.
const SERVER_VPN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// Bracket for `TunnelTransport::connect` in the public proxy. Tight
/// because the bridge is in-process — a successful TCP handshake
/// completes in tens of milliseconds.
const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Bracket for the upstream's time-to-first-byte. Anything longer
/// than this and the tunneled app is effectively unresponsive; the
/// gateway-timeout response is the right user signal.
const PROXY_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();

    // Step 2: configuration.
    let config_path = resolve_config_path();
    tracing::info!(path = %config_path.display(), "Loading config");
    let config = load_config(&config_path)
        .with_context(|| format!("loading config from {}", config_path.display()))?;

    // Step 3: server keypair (load or generate).
    let key_path = std::env::var("PORTSHIELD_KEY_PATH")
        .unwrap_or_else(|_| DEFAULT_KEY_PATH.to_string());
    tracing::info!(path = %key_path, "Loading server keypair");
    let keys = load_or_create_server_keys(&key_path)
        .with_context(|| format!("loading server key from {key_path}"))?;
    tracing::info!(
        server_public_key = %keys.public_base64(),
        "Server keypair ready"
    );

    let control_port = config.control_plane_port;
    let wg_port = config.wg_port;
    let http_proxy_port = config.http_proxy_port;
    let apex_domain = config.domain.clone();

    // Step 4a: WG UDP socket. Bind eagerly so a bind failure surfaces
    // before any state is set up. Wrap in `Arc` so the listener and
    // the outbound router can share it (recv on one side, send on the
    // other — `UdpSocket::recv_from` / `send_to` only need `&self`).
    let wg_addr = SocketAddr::from(([0, 0, 0, 0], wg_port));
    let wg_socket = Arc::new(
        tokio::net::UdpSocket::bind(wg_addr)
            .await
            .with_context(|| format!("binding wg listener to {wg_addr}"))?,
    );
    tracing::info!(%wg_addr, "WireGuard listener bound");

    // Step 4b: smoltcp bridge for the server's VPN address. One bridge
    // serves every peer — clients live in `10.0.0.2..=254`, the server
    // is `10.0.0.1`, and all decapsulated peer traffic gets pushed into
    // this single stack. The outbound channel feeds the encap router.
    let (bridge, outbound_rx) = spawn_bridge(SERVER_VPN_IP);
    tracing::info!(vpn_ip = %SERVER_VPN_IP, "Bridge spawned");

    // Step 5: shared state. Hand the bridge in so the control plane
    // can register each new tunnel's VPN IP with the proxy transport
    // at registration time.
    let state = Arc::new(ServerState::new(config, keys, Some(bridge.clone())));

    // Step 6a: outbound router. Drains the bridge's outbound packet
    // channel, looks up the destination tunnel by IPv4 dst, encaps
    // through boringtun, and sends the WG datagram on the shared
    // socket.
    outbound_router::spawn(
        outbound_rx,
        Arc::clone(&state.tunnels),
        Arc::clone(&wg_socket),
    );

    // Step 6b: WG listener. Consumes the inbound side of the same
    // socket. Decapsulated inner IPv4 packets are pushed into the
    // bridge (the same one above), where smoltcp routes them to
    // whichever accept/connect socket is waiting.
    let wg_listener = WireGuardListener::new(
        Arc::clone(&wg_socket),
        Arc::clone(&state.tunnels),
        Arc::clone(&state.server_keys),
        Some(bridge.clone()),
    );
    tokio::spawn(async move {
        if let Err(e) = wg_listener.run().await {
            tracing::error!(error = ?e, "WireGuard listener exited");
        }
    });

    // Step 6c: stale-tunnel reaper.
    eviction::spawn(Arc::clone(&state));

    // Step 6d: public HTTP proxy. Reuses the same transport the
    // control plane populates on `register` — every `Host`-matched
    // request becomes a `WireGuardTransport::connect` against the
    // bridge for that VPN IP, which becomes a real smoltcp TCP
    // handshake over the live WG tunnel.
    let proxy_state = Arc::new(HttpProxyState {
        registry: Arc::clone(&state.tunnels),
        transport: Arc::clone(&state.transport) as Arc<dyn portshield_proxy::TunnelTransport>,
        config: HttpProxyConfig {
            apex_domain,
            connect_timeout: PROXY_CONNECT_TIMEOUT,
            request_timeout: PROXY_REQUEST_TIMEOUT,
        },
    });
    let proxy_addr = SocketAddr::from(([0, 0, 0, 0], http_proxy_port));
    tracing::info!(%proxy_addr, "HTTP proxy listening");
    let proxy_listener = tokio::net::TcpListener::bind(proxy_addr)
        .await
        .with_context(|| format!("binding http proxy to {proxy_addr}"))?;
    let proxy_app = proxy_router(proxy_state).layer(TraceLayer::new_for_http());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(proxy_listener, proxy_app).await {
            tracing::error!(error = ?e, "HTTP proxy exited");
        }
    });

    // Step 7: control plane on the foreground task. This is the
    // last future, so the runtime stays alive as long as the
    // listener accepts.
    let app = api::router(Arc::clone(&state)).layer(TraceLayer::new_for_http());
    let addr = SocketAddr::from(([0, 0, 0, 0], control_port));
    tracing::info!(%addr, "Control plane listening");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding control plane to {addr}"))?;
    axum::serve(listener, app)
        .await
        .context("control plane crashed")?;

    Ok(())
}

/// Initialize `tracing-subscriber` honoring `RUST_LOG`. Defaults to
/// `portshield_server=info` so the binary is usable without env vars.
fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("portshield_server=info,tower_http=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .compact()
        .init();
}
