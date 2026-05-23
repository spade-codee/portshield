//! End-to-end test for Step 8.
//!
//! Stands up the server's data plane (WG UDP listener, shared smoltcp
//! bridge, outbound encap router) plus a TCP forwarder bound to a real
//! public port. Pairs it with a synthetic client that runs its own
//! `boringtun::Tunn` and bridge, and verifies that raw TCP bytes
//! round-trip through *real WireGuard*: public TCP → forwarder →
//! transport.connect → server bridge → encap → UDP → client decap →
//! client bridge → echoed back → ...
//!
//! The HTTP e2e test (`wireguard_e2e.rs`) exercises the same WG /
//! bridge / outbound machinery; what's new here is the
//! `portshield_proxy::tcp` forwarder and its lifecycle: accept on a
//! public port, dial through `WireGuardTransport`, byte-shovel with
//! `copy_bidirectional`, and stop on shutdown.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

use portshield_common::protocol::TunnelType;
use portshield_core::{TunnelRegistry, TunnelSpec, WireGuardKeypair};
use portshield_proxy::{
    spawn_bridge, spawn_tcp_forwarder, BridgeHandle, TunnelTransport, WireGuardTransport,
};
use portshield_server::{outbound_router, WireGuardListener};

const SERVER_VPN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const CLIENT_VPN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
/// "Local port" the synthetic client's bridge accepts on. Matches the
/// `local_port` we register in the `TunnelSpec` and pass to the
/// forwarder as `peer_port`.
const APP_PORT: u16 = 4242;
const WG_BUF: usize = 65535;
const TUNN_BUF: usize = 2048;

async fn bind_loopback_udp() -> Arc<UdpSocket> {
    Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("udp bind"))
}

async fn bind_loopback_tcp() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.expect("tcp bind")
}

/// Spawn a trivial echo server on the client's bridge: accept on
/// `APP_PORT`, read until the client half-closes (or until the buffer
/// is full), then write the bytes back. Raw bytes — no protocol.
fn spawn_client_echo(bridge: BridgeHandle) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut stream = bridge
            .accept(APP_PORT)
            .await
            .unwrap_or_else(|e| panic!("client echo accept failed: {e:?}"));

        // Read everything the client sends; loop until EOF or the
        // buffer fills. The forwarder test only sends one short
        // message so the upper bound is generous.
        let mut buf = vec![0u8; 4096];
        let mut total = 0;
        loop {
            let n = stream
                .read(&mut buf[total..])
                .await
                .expect("client echo read");
            if n == 0 {
                break;
            }
            total += n;
            // The test sends exactly "ping" then half-closes; break
            // here so we don't wait for the write half to also close.
            if total >= 4 {
                break;
            }
        }
        // Echo with a prefix so the public side can prove the bytes
        // came from US and weren't somehow reflected by an intermediate.
        let prefix = b"echo:";
        stream
            .write_all(prefix)
            .await
            .expect("client echo write prefix");
        stream
            .write_all(&buf[..total])
            .await
            .expect("client echo write payload");
        stream.flush().await.expect("client echo flush");
        // Drop closes the smoltcp socket, which propagates as FIN
        // through the WG tunnel and ultimately to the public side as
        // EOF — the forwarder's `copy_bidirectional` uses that to
        // exit cleanly.
        drop(stream);
    })
}

/// Identical to the client-side datapath helper in `wireguard_e2e.rs`.
/// Duplicated rather than shared because Rust integration tests live in
/// independent compilation units and `mod` imports between them are
/// awkward; the cost of one duplicated ~50-line helper is lower than
/// the cost of a `tests/common` plumbing detour for two callers.
fn spawn_client_datapath(
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    tunn: Arc<Mutex<Tunn>>,
    bridge: BridgeHandle,
    mut bridge_out: tokio::sync::mpsc::Receiver<Vec<u8>>,
) {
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
                let mut tunn = tunn.lock().await;
                let mut out = vec![0u8; TUNN_BUF];
                match tunn.decapsulate(Some(src.ip()), &buf[..n], &mut out) {
                    TunnResult::Done => {}
                    TunnResult::WriteToNetwork(reply) => {
                        let _ = socket.send_to(reply, src).await;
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
async fn raw_tcp_flows_through_real_wireguard_to_a_client_echo() {
    // ─── server side ────────────────────────────────────────────────
    let server_keys = Arc::new(WireGuardKeypair::generate());
    let registry = TunnelRegistry::shared();

    let client_keys = Arc::new(WireGuardKeypair::generate());
    let spec = TunnelSpec {
        id: "tcp-e2e".into(),
        subdomain: "raw".into(),
        tunnel_type: TunnelType::Tcp,
        client_public_b64: client_keys.public_base64(),
        client_vpn_ip: CLIENT_VPN_IP,
        local_port: APP_PORT,
    };
    let _active = registry
        .register(&server_keys, spec)
        .expect("registry accepts the spec");

    let wg_socket = bind_loopback_udp().await;
    let wg_addr = wg_socket.local_addr().unwrap();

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

    let transport = Arc::new(WireGuardTransport::new());
    transport.register_bridge(CLIENT_VPN_IP, server_bridge.clone());

    // The public TCP forwarder — the new Step 8 surface. Bind on
    // 127.0.0.1:0 so the OS picks a free port; production uses
    // `0.0.0.0:{tcp_port_pool.allocate()}`.
    let public_listener = bind_loopback_tcp().await;
    let public_addr = public_listener.local_addr().unwrap();
    let _forwarder = spawn_tcp_forwarder(
        public_listener,
        Arc::clone(&transport) as Arc<dyn TunnelTransport>,
        CLIENT_VPN_IP,
        APP_PORT,
    );

    // ─── client side ────────────────────────────────────────────────
    let client_socket = bind_loopback_udp().await;

    let client_tunn = Arc::new(Mutex::new(Tunn::new(
        client_keys.private().clone(),
        server_keys.public,
        None,
        Some(portshield_common::DEFAULT_KEEPALIVE_SECS),
        9,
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

    // Echo handler must be in LISTEN before the forwarder's connect
    // arrives.
    let echo_handle = spawn_client_echo(client_bridge.clone());

    // Eagerly kick the handshake so the client's `Tunn` is in
    // post-handshake state by the time the public TCP connect lands.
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
    tokio::time::sleep(Duration::from_millis(300)).await;

    // ─── make the public TCP call ────────────────────────────────────
    let mut conn = TcpStream::connect(public_addr)
        .await
        .expect("public tcp connect");
    conn.write_all(b"ping").await.expect("public tcp write");
    // Half-close the write side so the echo server sees EOF on its
    // read side. The echo server then writes back and drops, which
    // propagates FIN back to us — that's what unblocks the read loop
    // below.
    conn.shutdown().await.expect("public tcp shutdown wr");

    let mut got = Vec::new();
    let read_fut = async {
        let mut tmp = vec![0u8; 1024];
        loop {
            let n = conn.read(&mut tmp).await.expect("public tcp read");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&tmp[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(15), read_fut)
        .await
        .expect("response within deadline");

    assert_eq!(
        got, b"echo:ping",
        "expected the echo server's reply, got {got:?}"
    );

    // Echo handler should already be finished.
    let _ = tokio::time::timeout(Duration::from_secs(2), echo_handle).await;
}
