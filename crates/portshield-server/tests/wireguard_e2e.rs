//! End-to-end test for Step 7b.2.
//!
//! Wires the server's full data plane (WG UDP listener, shared smoltcp
//! bridge, outbound encap router, and HTTP proxy) against a synthetic
//! client that mirrors the protocol on its own side (a `boringtun::Tunn`
//! plus an in-process smoltcp bridge representing the client's VPN IP).
//!
//! The test proves the round-trip the production stack will perform:
//!
//! 1. Public HTTP request lands on the proxy listening on a real TCP
//!    socket.
//! 2. The proxy resolves the subdomain to a `client_vpn_ip`, calls
//!    `WireGuardTransport::connect`, which dials through the server's
//!    shared bridge.
//! 3. The bridge emits IPv4 packets on its outbound channel.
//! 4. The outbound router consumes them, encapsulates with boringtun,
//!    and sends real WG datagrams on the WG UDP socket.
//! 5. The synthetic client receives those datagrams, decapsulates with
//!    its own `Tunn`, and pushes the inner packets into its local
//!    bridge.
//! 6. The client's bridge accepts the TCP connection on `local_port`,
//!    a tiny HTTP handler reads the request line and replies with a
//!    fixed body.
//! 7. The reply flows back the same path: client bridge outbound →
//!    client `Tunn::encapsulate` → UDP → server WG listener → decap →
//!    server bridge inbound → smoltcp delivers to the `connect` stream
//!    → proxy streams the response back to the public TCP socket.
//!
//! Anything weaker than this (mocked transport, in-process channels)
//! was already covered by the unit tests in Steps 7a and 7b.1; the
//! point here is to prove that nothing breaks when **every layer is
//! real**: real UDP, real WG crypto, real smoltcp on both sides, real
//! HTTP/1.1.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tower_http::trace::TraceLayer;

use portshield_common::protocol::TunnelType;
use portshield_core::{TunnelRegistry, TunnelSpec, WireGuardKeypair};
use portshield_proxy::{
    http::{router as proxy_router, HttpProxyConfig, HttpProxyState},
    spawn_bridge, BridgeHandle, TunnelTransport, WireGuardTransport,
};
use portshield_server::{outbound_router, WireGuardListener};

const SERVER_VPN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const CLIENT_VPN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
const APEX: &str = "test.portshield.dev";
const SUBDOMAIN: &str = "app";
/// The "local port" the synthetic client's bridge accepts on. Matches
/// the `local_port` we register in the `TunnelSpec`.
const APP_PORT: u16 = 3000;
/// Maximum WG datagram. Sized to match the server listener's buffer.
const WG_BUF: usize = 65535;
/// boringtun output buffer for encap / decap. 2 KiB comfortably holds
/// any single-packet WG message at standard MTU.
const TUNN_BUF: usize = 2048;

async fn bind_loopback_udp() -> Arc<UdpSocket> {
    Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("udp bind"))
}

async fn bind_loopback_tcp() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.expect("tcp bind")
}

/// Spawn a trivial HTTP/1.1 handler on the client's bridge: accept on
/// `APP_PORT`, read until end-of-headers, write a fixed 200 response.
///
/// Raw (no hyper) so the bytes-on-the-wire stay inspectable when
/// something breaks. One connection is all the test needs.
fn spawn_client_app(bridge: BridgeHandle) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut stream = bridge
            .accept(APP_PORT)
            .await
            .unwrap_or_else(|e| panic!("client app accept failed: {e:?}"));

        let mut buf = vec![0u8; 4096];
        let mut total = 0;
        loop {
            let n = stream
                .read(&mut buf[total..])
                .await
                .expect("client app read");
            if n == 0 {
                panic!("peer closed before sending full request");
            }
            total += n;
            if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            assert!(total < buf.len(), "request too large for test buffer");
        }

        let body = b"hello from the tunneled app";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("client app write headers");
        stream.write_all(body).await.expect("client app write body");
        stream.flush().await.expect("client app flush");
        // Half-close so the proxy's hyper connection observes EOF.
        drop(stream);
    })
}

/// Wire the client's WG datapath: UDP recv → decap → push into the
/// client bridge (or send a wire reply); bridge outbound → encap →
/// UDP send. `tunn` is shared so the timer task can call `update_timers`
/// against the same instance.
fn spawn_client_datapath(
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    tunn: Arc<Mutex<Tunn>>,
    bridge: BridgeHandle,
    mut bridge_out: tokio::sync::mpsc::Receiver<Vec<u8>>,
) {
    // RX: UDP → decap → bridge.
    {
        let socket = Arc::clone(&socket);
        let tunn = Arc::clone(&tunn);
        let bridge = bridge.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; WG_BUF];
            loop {
                let (n, src) = match socket.recv_from(&mut buf).await {
                    Ok(r) => r,
                    Err(_) => return,
                };
                // Hold the lock for the whole decap + drain. boringtun
                // is single-threaded per-tunn, and serializing rx vs
                // tx through one mutex is acceptable for a single-conn
                // test.
                let mut tunn = tunn.lock().await;
                let mut out = vec![0u8; TUNN_BUF];
                match tunn.decapsulate(Some(src.ip()), &buf[..n], &mut out) {
                    TunnResult::Done => {}
                    TunnResult::WriteToNetwork(reply) => {
                        let _ = socket.send_to(reply, src).await;
                        // Drain any state-machine output staged behind
                        // the handshake transition (mirrors what the
                        // server's listener does in wg.rs).
                        loop {
                            let mut drain = vec![0u8; TUNN_BUF];
                            match tunn.decapsulate(None, &[], &mut drain) {
                                TunnResult::WriteToNetwork(b) => {
                                    let _ = socket.send_to(b, src).await;
                                }
                                _ => break,
                            }
                        }
                    }
                    TunnResult::WriteToTunnelV4(inner, _src) => {
                        let _ = bridge.try_push_packet(inner.to_vec());
                    }
                    TunnResult::WriteToTunnelV6(..) => {}
                    TunnResult::Err(_) => {}
                }
            }
        });
    }

    // TX: bridge.outbound → encap → UDP.
    tokio::spawn(async move {
        while let Some(pkt) = bridge_out.recv().await {
            let mut tunn = tunn.lock().await;
            let mut out = vec![0u8; TUNN_BUF];
            if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&pkt, &mut out) {
                let _ = socket.send_to(b, server_addr).await;
            }
        }
        drop(bridge);
    });
}

/// Drive `update_timers` on the client `Tunn` so deferred WG packets
/// (rekey, keepalive) actually get flushed.
fn spawn_client_timer(
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    tunn: Arc<Mutex<Tunn>>,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tick.tick().await;
            let mut tunn = tunn.lock().await;
            let mut buf = vec![0u8; TUNN_BUF];
            if let TunnResult::WriteToNetwork(b) = tunn.update_timers(&mut buf) {
                let _ = socket.send_to(b, server_addr).await;
            }
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_request_flows_through_real_wireguard_to_a_client_app() {
    // ─── server side ────────────────────────────────────────────────
    let server_keys = Arc::new(WireGuardKeypair::generate());
    let registry = TunnelRegistry::shared();

    // The client's WG identity (in production the CLI generates this
    // and registers its public key via the control plane; here we
    // bypass the API and register directly).
    let client_keys = Arc::new(WireGuardKeypair::generate());
    let spec = TunnelSpec {
        id: "e2e-tunnel".into(),
        subdomain: SUBDOMAIN.into(),
        tunnel_type: TunnelType::Http,
        client_public_b64: client_keys.public_base64(),
        client_vpn_ip: CLIENT_VPN_IP,
        local_port: APP_PORT,
    };
    let _active = registry
        .register(&server_keys, spec)
        .expect("registry accepts the spec");

    let wg_socket = bind_loopback_udp().await;
    let wg_addr = wg_socket.local_addr().unwrap();

    // Server's shared bridge for its VPN address.
    let (server_bridge, outbound_rx) = spawn_bridge(SERVER_VPN_IP);

    outbound_router::spawn(
        outbound_rx,
        Arc::clone(&registry),
        Arc::clone(&wg_socket),
    );

    let listener = WireGuardListener::new(
        Arc::clone(&wg_socket),
        Arc::clone(&registry),
        Arc::clone(&server_keys),
        Some(server_bridge.clone()),
    );
    tokio::spawn(async move {
        let _ = listener.run().await;
    });

    // Transport mapping: in production this is populated by the
    // control plane on `POST /api/v1/tunnels`; here we write straight
    // to it because the test sidesteps the HTTP API.
    let transport = Arc::new(WireGuardTransport::new());
    transport.register_bridge(CLIENT_VPN_IP, server_bridge.clone());

    let proxy_state = Arc::new(HttpProxyState {
        registry: Arc::clone(&registry),
        transport: Arc::clone(&transport) as Arc<dyn TunnelTransport>,
        config: HttpProxyConfig {
            apex_domain: APEX.into(),
            // Generous brackets so a slow CI machine doesn't time out
            // mid-handshake.
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(10),
        },
    });
    let proxy_listener = bind_loopback_tcp().await;
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_app = proxy_router(proxy_state).layer(TraceLayer::new_for_http());
    tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_app).await;
    });

    // ─── client side ────────────────────────────────────────────────

    let client_socket = bind_loopback_udp().await;

    // Mirror-image Tunn for the client. The boringtun `index` here is
    // the client's LOCAL sender index; it doesn't have to match
    // anything on the server side.
    let client_tunn = Arc::new(Mutex::new(Tunn::new(
        client_keys.private().clone(),
        server_keys.public,
        None,
        Some(portshield_common::DEFAULT_KEEPALIVE_SECS),
        7,
        None,
    )));

    let (client_bridge, client_bridge_out) = spawn_bridge(CLIENT_VPN_IP);

    spawn_client_datapath(
        Arc::clone(&client_socket),
        wg_addr,
        Arc::clone(&client_tunn),
        client_bridge.clone(),
        client_bridge_out,
    );
    spawn_client_timer(
        Arc::clone(&client_socket),
        wg_addr,
        Arc::clone(&client_tunn),
    );

    // Spawn the app BEFORE we kick the handshake, so the accept is in
    // LISTEN by the time the proxy's eventual SYN arrives.
    let app_handle = spawn_client_app(client_bridge.clone());

    // ─── kick off the handshake eagerly ─────────────────────────────

    {
        let mut tunn = client_tunn.lock().await;
        let mut buf = vec![0u8; TUNN_BUF];
        match tunn.encapsulate(&[], &mut buf) {
            TunnResult::WriteToNetwork(init) => {
                assert_eq!(init.len(), 148, "WG handshake init is 148 bytes");
                client_socket
                    .send_to(init, wg_addr)
                    .await
                    .expect("client send handshake init");
            }
            other => panic!("expected handshake init, got {other:?}"),
        }
    }

    // Give the handshake a moment to finish before the proxy dials.
    // (The proxy's `connect_timeout` would absorb a delay here, but
    // failing fast is friendlier when the test breaks.)
    tokio::time::sleep(Duration::from_millis(300)).await;

    // ─── make the public HTTP request ───────────────────────────────

    let mut conn = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let host = format!("{SUBDOMAIN}.{APEX}");
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
    );
    conn.write_all(req.as_bytes())
        .await
        .expect("send http request");

    // EOF marks end-of-body because the app sent Connection: close.
    let mut resp = Vec::new();
    let read_fut = async {
        let mut tmp = vec![0u8; 4096];
        loop {
            let n = conn.read(&mut tmp).await.expect("read response");
            if n == 0 {
                break;
            }
            resp.extend_from_slice(&tmp[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(15), read_fut)
        .await
        .expect("response within deadline");

    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 200"),
        "expected 200 response, got: {resp_str}"
    );
    assert!(
        resp_str.contains("hello from the tunneled app"),
        "expected body to round-trip, got: {resp_str}"
    );

    // Clean up: the app future should already have completed after
    // sending its response and dropping the stream.
    let _ = tokio::time::timeout(Duration::from_secs(2), app_handle).await;
}
