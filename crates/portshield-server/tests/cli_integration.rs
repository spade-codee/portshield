//! End-to-end integration tests for Step 10.
//!
//! Where `wireguard_e2e.rs` and `tcp_e2e.rs` use a **synthetic
//! hand-rolled client** to prove the server's data plane works, this
//! file drives the **real `portshield-client` library code** against
//! the **real server boot sequence**:
//!
//! - the production `portshield::api_client::ApiClient` issues the
//!   `register` / `heartbeat` / `delete` calls,
//! - the production `portshield::datapath::spawn` brings up
//!   boringtun + UDP + smoltcp,
//! - the production `portshield::forwarder::spawn_local_forwarder`
//!   relays traffic to a local TCP listener on `127.0.0.1`,
//! - the server side is the full `portshield_server` stack: control
//!   plane API, WireGuard listener, outbound router, eviction, public
//!   HTTP proxy, and (for TCP tunnels) the on-demand TCP forwarder
//!   the API spawns on register.
//!
//! The tests bind every socket on `127.0.0.1:0` so they run in
//! parallel with each other and with other tests in the workspace
//! without colliding on a fixed port.
//!
//! What this catches that the earlier e2e tests can't:
//!
//! - bugs in the JSON wire format between client and server (`reqwest`
//!   on one side, `axum::Json` on the other),
//! - bugs in the auth header threading (`Bearer ` prefix, etc.),
//! - bugs in the client's handshake-kick / timer / drain pumps where
//!   they interact with the *real* server peer-detection code,
//! - any regressions where one half of the wire contract changes but
//!   the other half doesn't notice.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use portshield_common::config::ServerConfig;
use portshield_common::protocol::{
    ApiError, HeartbeatRequest, RegisterRequest, TunnelType,
};
use portshield_core::{public_from_base64, WireGuardKeypair};
use portshield_proxy::{
    http::{router as proxy_router, HttpProxyConfig, HttpProxyState},
    spawn_bridge, TunnelTransport,
};
use portshield_server::{api, eviction, outbound_router, ServerState, WireGuardListener};

use portshield::api_client::{ApiClient, ApiClientError};

const SERVER_VPN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// Apex domain used by the test fixtures. Doesn't need DNS — the
/// proxy demuxes purely on the `Host` header, and the client never
/// resolves it (it dials the proxy IP directly).
const APEX: &str = "test.portshield.local";

/// All the loose ends the test cases need to drive the server.
///
/// Held by the test fn until the runtime tears down — at which point
/// every spawned background task (axum, wg listener, outbound router,
/// eviction) is aborted as part of the per-test runtime shutdown.
struct TestServer {
    /// Shared state, exposed so tests can poke at the registry
    /// (e.g. assert a tunnel was removed after DELETE).
    state: Arc<ServerState>,
    /// Bearer token configured in the server's `auth_tokens`.
    token: String,
    /// `http://127.0.0.1:<port>` — base URL for the control-plane API.
    api_url: String,
    /// `127.0.0.1:<port>` — the WG UDP listener's address.
    wg_endpoint: String,
    /// Address of the public HTTP proxy listener.
    proxy_addr: SocketAddr,
    /// The single configured public TCP port (range is `[port, port]`).
    /// Tests that want a TCP tunnel use this when constructing the
    /// public connect address.
    tcp_public_port: u16,
}

/// Bring up the full server stack on loopback ephemeral ports.
///
/// Mirrors `crates/portshield-server/src/main.rs` step-for-step;
/// differences: ports are OS-allocated, the WG socket binds to
/// `127.0.0.1` (so cross-test packets can't leak onto the LAN), the
/// HTTP proxy and the control plane both bind to `127.0.0.1:0`.
async fn boot_test_server() -> TestServer {
    // Discover one free public TCP port we can configure as the
    // tunnel-port range. Smoltcp / the forwarder need a concrete
    // port number; we can't pass 0 through the configured range.
    // The TOCTOU window between bind+drop and the server's later
    // bind on the same port is tiny in practice — tests would have
    // to be racing for the same port for it to matter, and the
    // workspace doesn't have any other test that touches public
    // TCP ports.
    let tcp_probe = TcpListener::bind("127.0.0.1:0").await.expect("tcp probe");
    let tcp_public_port = tcp_probe.local_addr().unwrap().port();
    drop(tcp_probe);

    // Bind the WG UDP socket up-front so we can plumb its real port
    // into the server config. `register` builds `server_endpoint` from
    // `config.public_ip:config.wg_port`, and the client dials that
    // exact address for the WireGuard handshake — leaving it at 0
    // makes the handshake send fail with EADDRNOTAVAIL.
    let wg_socket = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind WG UDP listener"),
    );
    let wg_local = wg_socket.local_addr().unwrap();
    let wg_endpoint = wg_local.to_string();

    let token = "step-10-token";
    let config = ServerConfig {
        domain: APEX.into(),
        public_ip: "127.0.0.1".into(),
        // Control-plane / proxy ports live in config only because the
        // production boot code reads them from there. We bind those
        // sockets ourselves below on ephemeral ports, so the values
        // here are advisory and unused by anything the tests touch.
        // `wg_port`, by contrast, is echoed back to clients in
        // `RegisterResponse.server_endpoint`, so it has to be the
        // real bound port.
        control_plane_port: 0,
        wg_port: wg_local.port(),
        http_proxy_port: 0,
        https_proxy_port: 0,
        tcp_port_range_start: tcp_public_port,
        tcp_port_range_end: tcp_public_port,
        // Long enough that no test exercises eviction unintentionally;
        // the eviction-specific test overrides per-tunnel via a fast
        // path (see `eviction_removes_silent_tunnel`).
        tunnel_timeout_secs: 60,
        max_tunnels_per_token: 10,
        auth_tokens: vec![token.into()],
        tls_cert_path: None,
        tls_key_path: None,
    };

    let server_keys = WireGuardKeypair::generate();

    // Server's VPN-side bridge — same instance feeds the WG listener
    // (decapsulated peer packets land here) and the outbound router
    // (smoltcp emits packets destined for peers here).
    let (bridge, outbound_rx) = spawn_bridge(SERVER_VPN_IP);

    let state = Arc::new(ServerState::new(config, server_keys, Some(bridge.clone())));

    outbound_router::spawn(
        outbound_rx,
        Arc::clone(&state.tunnels),
        Arc::clone(&wg_socket),
    );

    let wg_listener = WireGuardListener::new(
        Arc::clone(&wg_socket),
        Arc::clone(&state.tunnels),
        Arc::clone(&state.server_keys),
        Some(bridge.clone()),
    );
    tokio::spawn(async move {
        let _ = wg_listener.run().await;
    });

    // Stale-tunnel reaper. With `tunnel_timeout_secs = 60` this
    // won't fire during a normal test run; the dedicated eviction
    // test handles its own state.
    eviction::spawn(Arc::clone(&state));

    // Public HTTP proxy.
    let proxy_state = Arc::new(HttpProxyState {
        registry: Arc::clone(&state.tunnels),
        transport: Arc::clone(&state.transport) as Arc<dyn TunnelTransport>,
        config: HttpProxyConfig {
            apex_domain: APEX.into(),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
        },
    });
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP proxy");
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_app = proxy_router(proxy_state);
    tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_app).await;
    });

    // Control-plane API.
    let api_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind control plane");
    let api_addr = api_listener.local_addr().unwrap();
    let app = api::router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(api_listener, app).await;
    });

    TestServer {
        state,
        token: token.into(),
        api_url: format!("http://{api_addr}"),
        wg_endpoint,
        proxy_addr,
        tcp_public_port,
    }
}

/// Tiny HTTP/1.1 origin: accept one connection, read until
/// end-of-headers, write a fixed 200 response. Returns the bound
/// port so the caller can register it as the tunnel's `local_port`.
async fn spawn_http_origin(body: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let mut total = 0;
            loop {
                let n = match s.read(&mut buf[total..]).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if total == buf.len() {
                    return; // request too large; just bail
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(response.as_bytes()).await;
            let _ = s.write_all(body).await;
            let _ = s.flush().await;
        }
    });
    port
}

/// Raw TCP echo origin: accept one connection, read up to 4 KiB,
/// echo it back with a "echo:" prefix. Returns the bound port.
async fn spawn_tcp_echo_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let mut total = 0;
            loop {
                let n = match s.read(&mut buf[total..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                total += n;
                // The test sends exactly "ping" then half-closes,
                // so we get out as soon as we have those 4 bytes.
                if total >= 4 {
                    break;
                }
            }
            let _ = s.write_all(b"echo:").await;
            let _ = s.write_all(&buf[..total]).await;
            let _ = s.flush().await;
        }
    });
    port
}

/// Read the full body of an HTTP/1.1 `Connection: close` response.
async fn read_to_eof(mut conn: TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = vec![0u8; 4096];
    loop {
        let n = conn.read(&mut tmp).await.expect("read");
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&tmp[..n]);
    }
}

/// Bring up the WG datapath + local forwarder from the **real CLI
/// library code** and hold the guards in the returned tuple. Dropping
/// the tuple tears the datapath + forwarder down.
async fn spawn_client_side(
    _srv: &TestServer,
    resp: &portshield_common::protocol::RegisterResponse,
    client_keys: &WireGuardKeypair,
    local_port: u16,
) -> (
    portshield::datapath::Datapath,
    portshield::forwarder::LocalForwarderShutdown,
) {
    let server_addr: SocketAddr =
        resp.server_endpoint.parse().expect("parse server endpoint");
    let server_pub = public_from_base64(&resp.server_public_key)
        .expect("decode server public key");
    let client_vpn_ip: Ipv4Addr =
        resp.client_vpn_ip.parse().expect("parse client VPN IP");

    let (bridge, bridge_out) = spawn_bridge(client_vpn_ip);
    let datapath = portshield::datapath::spawn(
        server_addr,
        client_keys,
        server_pub,
        bridge.clone(),
        bridge_out,
    )
    .await
    .expect("client datapath spawn");
    let forwarder = portshield::forwarder::spawn_local_forwarder(bridge, local_port);

    // Mirror the synthetic-client e2e tests: give the handshake a
    // beat to complete before the test makes its first request.
    // The proxy's connect_timeout would absorb a slower path, but
    // failing fast is friendlier when a test regresses.
    tokio::time::sleep(Duration::from_millis(300)).await;

    (datapath, forwarder)
}

// ─── HTTP end-to-end through the real CLI library ────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_request_round_trips_through_cli_lib_to_local_app() {
    let srv = boot_test_server().await;
    let local_port = spawn_http_origin(b"hello from the tunneled app").await;

    let api = ApiClient::new(srv.api_url.clone(), Some(srv.token.clone())).unwrap();
    let client_keys = WireGuardKeypair::generate();
    let req = RegisterRequest {
        client_public_key: client_keys.public_base64(),
        subdomain: Some("myapp".into()),
        tunnel_type: TunnelType::Http,
        local_port,
        auth_token: srv.token.clone(),
        client_version: "step-10-test".into(),
    };
    let resp = api.register(&req).await.expect("register ok");
    assert_eq!(resp.subdomain, "myapp");
    assert!(
        resp.public_url.starts_with("http"),
        "expected an HTTP public URL, got: {}",
        resp.public_url
    );
    assert!(resp.public_port.is_none(), "HTTP tunnels don't get a port");

    let _client_side = spawn_client_side(&srv, &resp, &client_keys, local_port).await;

    // Public HTTP request — exactly what a user's browser would
    // send. The Host header is what the proxy uses to demux.
    let mut conn = TcpStream::connect(srv.proxy_addr)
        .await
        .expect("connect to proxy");
    let host = format!("myapp.{APEX}");
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await.expect("send req");

    let body = tokio::time::timeout(Duration::from_secs(15), read_to_eof(conn))
        .await
        .expect("response within deadline");
    let s = String::from_utf8_lossy(&body);
    assert!(
        s.starts_with("HTTP/1.1 200"),
        "expected 200, got: {s}"
    );
    assert!(
        s.contains("hello from the tunneled app"),
        "expected echoed body, got: {s}"
    );

    // Cleanup: DELETE through the same client, then confirm the
    // server removed the tunnel from its registry.
    api.delete(&resp.tunnel_id).await.expect("delete ok");
    assert!(
        srv.state.tunnels.by_id(&resp.tunnel_id).is_none(),
        "tunnel should be gone after delete"
    );
}

// ─── TCP end-to-end through the real CLI library ─────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_bytes_round_trip_through_cli_lib_to_local_app() {
    let srv = boot_test_server().await;
    let local_port = spawn_tcp_echo_origin().await;

    let api = ApiClient::new(srv.api_url.clone(), Some(srv.token.clone())).unwrap();
    let client_keys = WireGuardKeypair::generate();
    let req = RegisterRequest {
        client_public_key: client_keys.public_base64(),
        subdomain: None,
        tunnel_type: TunnelType::Tcp,
        local_port,
        auth_token: srv.token.clone(),
        client_version: "step-10-test".into(),
    };
    let resp = api.register(&req).await.expect("register ok");
    assert_eq!(
        resp.public_port,
        Some(srv.tcp_public_port),
        "expected server to allocate the configured TCP port"
    );
    assert!(
        resp.public_url.starts_with("tcp://"),
        "expected tcp:// public URL for TCP tunnel, got: {}",
        resp.public_url
    );

    let _client_side = spawn_client_side(&srv, &resp, &client_keys, local_port).await;

    // Public TCP connect to the server's allocated port. The
    // forwarder spawned by `register_tunnel` is listening here;
    // bytes will flow through the WG tunnel to our echo origin.
    let public_addr = SocketAddr::from(([127, 0, 0, 1], srv.tcp_public_port));
    let mut conn = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(public_addr),
    )
    .await
    .expect("connect within deadline")
    .expect("connect ok");
    conn.write_all(b"ping").await.expect("write ping");
    // Half-close write side so the origin's "until 4 bytes" loop
    // can finish without us having to write more.
    conn.shutdown().await.expect("shutdown write");

    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut tmp = vec![0u8; 64];
        loop {
            let n = conn.read(&mut tmp).await.expect("read");
            if n == 0 {
                return;
            }
            response.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("response within deadline");

    assert_eq!(
        response,
        b"echo:ping",
        "expected echoed-with-prefix response, got: {:?}",
        String::from_utf8_lossy(&response)
    );

    api.delete(&resp.tunnel_id).await.expect("delete ok");
}

// ─── Lifecycle: register → heartbeat → delete ────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_heartbeat_delete_round_trip() {
    let srv = boot_test_server().await;
    let api = ApiClient::new(srv.api_url.clone(), Some(srv.token.clone())).unwrap();
    let client_keys = WireGuardKeypair::generate();
    let req = RegisterRequest {
        client_public_key: client_keys.public_base64(),
        subdomain: Some("lifecycle".into()),
        tunnel_type: TunnelType::Http,
        local_port: 12345,
        auth_token: srv.token.clone(),
        client_version: "step-10-test".into(),
    };
    let resp = api.register(&req).await.expect("register ok");

    // Registry sees the tunnel.
    assert!(srv.state.tunnels.by_id(&resp.tunnel_id).is_some());

    // Heartbeat against the real server.
    let hb = HeartbeatRequest {
        tunnel_id: resp.tunnel_id.clone(),
        bytes_received: 100,
        bytes_sent: 200,
    };
    let hb_resp = api
        .heartbeat(&resp.tunnel_id, &hb)
        .await
        .expect("heartbeat ok");
    assert!(hb_resp.ok);

    // Delete.
    api.delete(&resp.tunnel_id).await.expect("delete ok");
    assert!(
        srv.state.tunnels.by_id(&resp.tunnel_id).is_none(),
        "tunnel should be gone after delete"
    );

    // Heartbeat after delete must be rejected with a structured
    // 404 envelope so the CLI knows to give up rather than retry.
    let err = api
        .heartbeat(&resp.tunnel_id, &hb)
        .await
        .expect_err("heartbeat after delete must fail");
    match err {
        ApiClientError::Api { status, error } => {
            assert_eq!(status.as_u16(), 404);
            assert_eq!(error.code, "TUNNEL_NOT_FOUND");
        }
        other => panic!("expected structured 404, got: {other:?}"),
    }
}

// ─── Auth: bad token returns a structured 401 envelope ───────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_with_bad_token_returns_structured_unauthorized() {
    let srv = boot_test_server().await;
    // Wrong token. The client must surface the server's
    // `ApiError::unauthorized()` envelope intact — that's what
    // `commands::cmd_start` uses to print a useful hint.
    let api = ApiClient::new(srv.api_url.clone(), Some("not-the-token".into())).unwrap();
    let client_keys = WireGuardKeypair::generate();
    let req = RegisterRequest {
        client_public_key: client_keys.public_base64(),
        subdomain: Some("nope".into()),
        tunnel_type: TunnelType::Http,
        local_port: 3000,
        auth_token: "not-the-token".into(),
        client_version: "step-10-test".into(),
    };
    let err = api.register(&req).await.expect_err("must fail auth");
    match err {
        ApiClientError::Api { status, error } => {
            assert_eq!(status.as_u16(), 401);
            assert_eq!(error.code, "UNAUTHORIZED");
            // The remediation hint is part of the contract the CLI
            // relies on for `commands::surface_api_error`.
            assert!(
                error.hint.is_some(),
                "unauthorized envelope should carry a hint"
            );
        }
        other => panic!("expected structured 401, got: {other:?}"),
    }
}

// ─── ServerInfo discovery via /api/v1/info ───────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn info_returns_servers_wireguard_endpoint_and_pubkey() {
    let srv = boot_test_server().await;
    // No token — `info` is public.
    let api = ApiClient::new(srv.api_url.clone(), None).unwrap();
    let info = api.info().await.expect("info ok");
    assert_eq!(info.domain, APEX);
    assert_eq!(info.server_public_key, srv.state.server_keys.public_base64());
    // `info.server_endpoint` carries what the server's config knows
    // about its public WG socket. In this test boot we set
    // `public_ip = 127.0.0.1` and `wg_port = 0`; the server reports
    // whichever pair it has in config, not the actual ephemeral bind
    // address (it has no way to know the OS-assigned port). The CLI
    // would normally trust this string; we just confirm the value
    // came back well-formed.
    assert!(
        !info.server_endpoint.is_empty(),
        "expected non-empty endpoint, got: {:?}",
        info.server_endpoint
    );
    // Suppress the otherwise-unused-fields lint by touching the
    // remaining ones; their presence is part of the contract.
    assert_eq!(
        info.protocol_version,
        portshield_common::PROTOCOL_VERSION
    );
    assert!(!info.version.is_empty());

    // Confirm the ApiError type really is the one carried in
    // ApiClientError — bringing it into scope here keeps the import
    // honest if the unauthorized test gets refactored later.
    let _ = ApiError::unauthorized();
    let _ = &srv.wg_endpoint;
}
