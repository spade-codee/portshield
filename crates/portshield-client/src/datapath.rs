//! Client-side WireGuard data plane.
//!
//! Owns the per-session `boringtun::Tunn`, the UDP socket used to talk
//! to the server, and the three background tasks that move bytes
//! between WireGuard and the in-process smoltcp bridge:
//!
//! 1. **RX** — `socket.recv_from` → `tunn.decapsulate` → if it produced
//!    an inner IPv4 packet, push it into the bridge's inbound queue; if
//!    it produced wire bytes (handshake reply or queued packet), send
//!    them back to the server endpoint.
//! 2. **TX** — `bridge_out.recv` → `tunn.encapsulate` → send the
//!    resulting datagram to the server endpoint.
//! 3. **Timer** — every 100 ms, call `tunn.update_timers`; if it
//!    returns wire bytes (keepalive, rekey), send them.
//!
//! The shape mirrors the server's `WireGuardListener` + outbound router
//! split, only from the peer's perspective. It also matches the
//! synthetic-client helpers used in
//! `crates/portshield-server/tests/wireguard_e2e.rs`, which is the
//! reference implementation for everything in this file.
//!
//! ## Handshake kick
//!
//! WireGuard is initiator-driven. [`Datapath::kick_handshake`] calls
//! `tunn.encapsulate(&[], …)` once to emit the 148-byte handshake init,
//! sends it, and returns. Without this the first packet flows only
//! after the smoltcp bridge tries to send something — which adds a
//! 250 ms-ish stall before the first proxy request and is hard to
//! diagnose. Eager kick puts the latency at startup where it belongs.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use portshield_core::WireGuardKeypair;
use portshield_proxy::BridgeHandle;
use x25519_dalek::PublicKey;

/// Maximum WireGuard datagram. Sized to match the server listener's
/// receive buffer so a single oversize packet can't be silently
/// truncated.
const WG_RECV_BUF: usize = 65535;

/// Output buffer for one `Tunn::encapsulate` / `decapsulate` call. WG
/// messages at the standard 1420-byte MTU fit comfortably in 2 KiB.
const TUNN_BUF: usize = 2048;

/// Cadence at which we drive `tunn.update_timers`. The boringtun docs
/// recommend "at least every second"; 100 ms matches the server side
/// and keeps rekey / keepalive latency negligible.
const TIMER_TICK: Duration = Duration::from_millis(100);

/// Handles to the three background tasks the data plane spawns. Held
/// by `commands::cmd_start` for the duration of the tunnel; dropping
/// it aborts them so the UDP socket and the boringtun state get
/// released promptly on Ctrl-C.
pub struct Datapath {
    /// The shared `Tunn` instance. Exposed so the heartbeat / shutdown
    /// path can take a snapshot of byte counters (`stats()`).
    pub tunn: Arc<Mutex<Tunn>>,
    rx_task: JoinHandle<()>,
    tx_task: JoinHandle<()>,
    timer_task: JoinHandle<()>,
}

impl Datapath {
    /// Abort all three background tasks. Idempotent — calling it twice
    /// is a no-op because `JoinHandle::abort` on an already-finished
    /// task is harmless.
    pub fn shutdown(&self) {
        self.rx_task.abort();
        self.tx_task.abort();
        self.timer_task.abort();
    }
}

impl Drop for Datapath {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Bring up the WireGuard data plane for one client session.
///
/// - `server_endpoint` — the resolved `host:port` of the server's WG
///   listener.
/// - `client_keys` — ephemeral keypair generated for this run.
/// - `server_public_key` — the server's static WG public key (from
///   `RegisterResponse::server_public_key`, base64-decoded).
/// - `bridge` — handle to the client's local smoltcp bridge (one was
///   spawned by the caller for `client_vpn_ip`).
/// - `bridge_out` — the outbound-packet receiver returned by
///   `spawn_bridge`. Owned by the TX task.
///
/// The returned [`Datapath`] also exposes the live `Tunn` so the
/// caller can query stats.
pub async fn spawn(
    server_endpoint: SocketAddr,
    client_keys: &WireGuardKeypair,
    server_public_key: PublicKey,
    bridge: BridgeHandle,
    bridge_out: mpsc::Receiver<Vec<u8>>,
) -> Result<Datapath> {
    // Bind on the wildcard so the OS picks an ephemeral source port.
    // The remote address only matters for `send_to`; we don't call
    // `connect()` because boringtun expects to see the source address
    // of each datagram in `decapsulate`, and a connected UDP socket
    // hides that. Using send_to with the recorded server_addr keeps
    // both directions explicit.
    let socket = Arc::new(
        UdpSocket::bind("0.0.0.0:0")
            .await
            .context("bind client UDP socket")?,
    );
    debug!(
        local_addr = ?socket.local_addr().ok(),
        ?server_endpoint,
        "client UDP socket bound"
    );

    let tunn = Arc::new(Mutex::new(Tunn::new(
        client_keys.private().clone(),
        server_public_key,
        None,
        Some(portshield_common::DEFAULT_KEEPALIVE_SECS),
        // boringtun calls this the "index"; it's the local sender
        // index that prefixes outbound transport packets. Each peer
        // chooses its own; the value doesn't have to match the other
        // side.
        rand::random::<u32>(),
        None,
    )));

    let rx_task = spawn_rx(Arc::clone(&socket), Arc::clone(&tunn), bridge);
    let tx_task = spawn_tx(
        Arc::clone(&socket),
        Arc::clone(&tunn),
        server_endpoint,
        bridge_out,
    );
    let timer_task = spawn_timer(Arc::clone(&socket), Arc::clone(&tunn), server_endpoint);

    // Kick the handshake. This must happen after spawn_rx so the
    // server's handshake response has a reader waiting; on bind+spawn
    // ordering, that's already true here.
    kick_handshake(&socket, &tunn, server_endpoint).await?;

    Ok(Datapath {
        tunn,
        rx_task,
        tx_task,
        timer_task,
    })
}

/// RX loop: `socket.recv_from` → `Tunn::decapsulate`.
///
/// Three outcomes from decapsulate matter:
/// - `WriteToTunnelV4(inner, _)` — inner IPv4 packet for our address.
///   Push into the bridge.
/// - `WriteToNetwork(reply)` — boringtun produced a handshake reply or
///   a queued transport packet. Send it. Then loop calling
///   `decapsulate(None, &[], …)` to drain anything else the state
///   machine has staged. This matches the server's listener behavior.
/// - `Done` / `Err` — nothing to do (silently drop on error: a bad
///   datagram from the wire shouldn't kill the tunnel).
fn spawn_rx(
    socket: Arc<UdpSocket>,
    tunn: Arc<Mutex<Tunn>>,
    bridge: BridgeHandle,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; WG_RECV_BUF];
        loop {
            let (n, src) = match socket.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    // The socket only errors on shutdown in practice.
                    debug!(error = %e, "client UDP recv error; rx loop exiting");
                    return;
                }
            };
            let mut tunn = tunn.lock().await;
            let mut out = vec![0u8; TUNN_BUF];
            match tunn.decapsulate(Some(src.ip()), &buf[..n], &mut out) {
                TunnResult::Done => {}
                TunnResult::WriteToNetwork(reply) => {
                    if let Err(e) = socket.send_to(reply, src).await {
                        warn!(error = %e, "send handshake reply failed");
                    }
                    // Drain. The first `decapsulate` triggers a
                    // handshake; subsequent ones with empty input let
                    // boringtun flush any transport packets it queued
                    // while waiting for the handshake to finish.
                    loop {
                        let mut drain = vec![0u8; TUNN_BUF];
                        match tunn.decapsulate(None, &[], &mut drain) {
                            TunnResult::WriteToNetwork(b) => {
                                if let Err(e) = socket.send_to(b, src).await {
                                    warn!(error = %e, "drain send failed");
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                }
                TunnResult::WriteToTunnelV4(inner, _src_ip) => {
                    if bridge.try_push_packet(inner.to_vec()).is_err() {
                        // Bridge is full or gone. TCP will retransmit;
                        // dropping a packet is the right move rather
                        // than blocking the whole RX loop.
                        trace!("bridge inbound queue full; dropping packet");
                    }
                }
                TunnResult::WriteToTunnelV6(..) => {
                    // We're IPv4-only inside the tunnel.
                }
                TunnResult::Err(e) => {
                    trace!(?e, "decapsulate error (dropping datagram)");
                }
            }
        }
    })
}

/// TX loop: pull outbound IPv4 packets from the bridge, encapsulate
/// with boringtun, send to the server endpoint.
fn spawn_tx(
    socket: Arc<UdpSocket>,
    tunn: Arc<Mutex<Tunn>>,
    server_endpoint: SocketAddr,
    mut bridge_out: mpsc::Receiver<Vec<u8>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(pkt) = bridge_out.recv().await {
            let mut tunn = tunn.lock().await;
            let mut out = vec![0u8; TUNN_BUF];
            match tunn.encapsulate(&pkt, &mut out) {
                TunnResult::WriteToNetwork(b) => {
                    if let Err(e) = socket.send_to(b, server_endpoint).await {
                        warn!(error = %e, "WG TX send failed");
                    }
                }
                TunnResult::Done => {
                    // Boringtun is still doing handshake; the packet
                    // gets queued internally and will flush on the
                    // next handshake-complete callback. Nothing to do.
                }
                TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                    // Encapsulate doesn't produce inner packets.
                }
                TunnResult::Err(e) => {
                    trace!(?e, "encapsulate error (dropping packet)");
                }
            }
        }
        debug!("bridge outbound channel closed; tx loop exiting");
    })
}

/// Timer loop: drive `update_timers` so rekey + keepalive packets
/// actually leave the host.
fn spawn_timer(
    socket: Arc<UdpSocket>,
    tunn: Arc<Mutex<Tunn>>,
    server_endpoint: SocketAddr,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(TIMER_TICK);
        // We don't care about catch-up bursts after a stall; just
        // resync to wall clock.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let mut tunn = tunn.lock().await;
            let mut buf = vec![0u8; TUNN_BUF];
            if let TunnResult::WriteToNetwork(b) = tunn.update_timers(&mut buf) {
                if let Err(e) = socket.send_to(b, server_endpoint).await {
                    warn!(error = %e, "timer send failed");
                }
            }
        }
    })
}

/// Send the initial handshake init datagram. Idempotent in practice —
/// boringtun rate-limits handshake retries internally — but we only
/// call it once at startup.
async fn kick_handshake(
    socket: &UdpSocket,
    tunn: &Mutex<Tunn>,
    server_endpoint: SocketAddr,
) -> Result<()> {
    let mut tunn = tunn.lock().await;
    let mut buf = vec![0u8; TUNN_BUF];
    match tunn.encapsulate(&[], &mut buf) {
        TunnResult::WriteToNetwork(init) => {
            // The init message is always 148 bytes (per the WG spec).
            // Assert in debug builds to catch boringtun version drift;
            // in release we just send whatever the library produced.
            debug_assert_eq!(init.len(), 148, "WG handshake init is 148 bytes");
            socket
                .send_to(init, server_endpoint)
                .await
                .context("send handshake init")?;
            debug!("handshake init sent");
            Ok(())
        }
        TunnResult::Done => {
            // Already handshaked, somehow. Not expected on first call
            // but not fatal either.
            debug!("kick_handshake: Tunn returned Done (no init produced)");
            Ok(())
        }
        other => Err(anyhow!("unexpected handshake-kick result: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    //! Most of the datapath is exercised end-to-end through the server
    //! crate's `wireguard_e2e` and `tcp_e2e` integration tests, which
    //! run the full WG handshake against the production server stack.
    //! What we add here are smoke tests that confirm the public
    //! surface compiles + behaves sensibly without standing up a peer.

    use super::*;

    #[tokio::test]
    async fn datapath_drop_shuts_tasks_down() {
        // We can't bring up a real peer here without a server, but we
        // can prove the spawn path runs end-to-end against a peer that
        // never replies, then verify Drop cleans up the tasks.
        let client_keys = WireGuardKeypair::generate();
        let dummy_server = WireGuardKeypair::generate();
        let (bridge, bridge_out) =
            portshield_proxy::spawn_bridge(std::net::Ipv4Addr::new(10, 0, 0, 5));

        // Bind a dummy server socket so the kick_handshake send_to has
        // a real destination — it won't be answered, but the syscall
        // must succeed.
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = server_sock.local_addr().unwrap();

        let dp = spawn(
            endpoint,
            &client_keys,
            dummy_server.public,
            bridge,
            bridge_out,
        )
        .await
        .expect("spawn datapath");

        // Confirm the handshake init landed (148 bytes).
        let mut buf = vec![0u8; 256];
        let recv = tokio::time::timeout(Duration::from_secs(2), server_sock.recv_from(&mut buf))
            .await
            .expect("handshake init within deadline")
            .expect("recv ok");
        assert_eq!(recv.0, 148, "expected 148-byte WG handshake init");

        let rx = dp.rx_task.abort_handle();
        let tx = dp.tx_task.abort_handle();
        let tm = dp.timer_task.abort_handle();
        drop(dp);
        // After drop, the abort handles report `is_finished()` once
        // the runtime processes the abort. Spin briefly.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if rx.is_finished() && tx.is_finished() && tm.is_finished() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "tasks did not shut down: rx={} tx={} timer={}",
                    rx.is_finished(),
                    tx.is_finished(),
                    tm.is_finished()
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
