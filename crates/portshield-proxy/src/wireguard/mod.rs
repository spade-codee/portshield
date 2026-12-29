//! Userspace WireGuard ↔ TCP bridge.
//!
//! ## Layering
//!
//! The proxy treats one WireGuard peer as one bridge: a self-contained
//! actor that owns a [`smoltcp`] interface, a virtual layer-3 device,
//! and a set of in-flight TCP sockets. Outbound (proxy → peer) bytes
//! become smoltcp socket writes, which become IPv4 packets emitted via
//! the device, which become inputs to boringtun's `encapsulate`, which
//! become UDP datagrams on the wire. Inbound flows the same path in
//! reverse.
//!
//! Step **7b.1** ships everything in this module *except* the WG/UDP
//! plumbing — that is, the bridge actor, its smoltcp stack, the
//! [`WireGuardTransport`] that looks bridges up by VPN IP, and an
//! integration test that cross-pipes two bridges to prove the smoltcp
//! handshake works end-to-end without involving boringtun yet. Step
//! **7b.2** then registers bridges from the server's WG layer and
//! routes real WG-decapsulated packets into [`BridgeHandle::push_packet`].
//!
//! ## Public surface
//!
//! - [`BridgeHandle`] — cheap-to-clone handle to a running bridge.
//!   Used to issue [`BridgeHandle::connect`] / [`BridgeHandle::accept`]
//!   and to push inbound packets via [`BridgeHandle::push_packet`].
//! - [`spawn_bridge`] — start a bridge actor and return the handle
//!   together with the outbound-packet receiver.
//! - [`WireGuardTransport`] — [`TunnelTransport`](crate::TunnelTransport)
//!   impl that fans connect-requests out to bridges by VPN IP.
//! - [`SocketStream`] — the tokio `AsyncRead+AsyncWrite` byte stream
//!   returned by `connect` and `accept`.

use std::net::Ipv4Addr;

use tokio::sync::{mpsc, oneshot};

use crate::transport::TransportError;

mod actor;
mod device;
mod stream;
mod transport;

pub use self::actor::AcceptError;
pub use self::stream::SocketStream;
pub use self::transport::WireGuardTransport;

use self::actor::{BridgeActor, BridgeCmd};

/// Handle to a running [`BridgeActor`]. Cheap to clone — internally
/// just `mpsc::Sender`s.
#[derive(Clone)]
pub struct BridgeHandle {
    /// The VPN IP this bridge represents. Stored here so the
    /// transport can log against it without round-tripping through
    /// the actor.
    pub vpn_ip: Ipv4Addr,
    cmd_tx: mpsc::Sender<BridgeCmd>,
    inbound_pkt_tx: mpsc::Sender<Vec<u8>>,
}

impl BridgeHandle {
    /// Open a TCP connection to `remote_ip:port` over this peer's
    /// tunnel. The future resolves once smoltcp reaches `Established`
    /// or determines the handshake failed.
    pub async fn connect(
        &self,
        remote_ip: Ipv4Addr,
        port: u16,
    ) -> Result<SocketStream, TransportError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(BridgeCmd::Connect {
                remote_ip,
                remote_port: port,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TransportError::Other("bridge actor terminated".into()))?;
        reply_rx
            .await
            .map_err(|_| TransportError::Other("bridge actor terminated".into()))?
    }

    /// Listen on `local_port` for one inbound TCP connection from any
    /// peer. Used by tests; production traffic always has the proxy
    /// initiating.
    pub async fn accept(&self, local_port: u16) -> Result<SocketStream, AcceptError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(BridgeCmd::Accept {
                local_port,
                reply: reply_tx,
            })
            .await
            .map_err(|_| AcceptError::BridgeGone)?;
        reply_rx.await.map_err(|_| AcceptError::BridgeGone)?
    }

    /// Hand the bridge a freshly-decapsulated inbound IPv4 packet.
    /// The bridge enqueues it for the next smoltcp poll.
    ///
    /// Returns the original packet (as `Err`) if the bridge actor's
    /// queue is full or it has shut down — the caller may choose to
    /// drop it (TCP will retransmit) or surface the failure.
    pub async fn push_packet(&self, pkt: Vec<u8>) -> Result<(), Vec<u8>> {
        self.inbound_pkt_tx.send(pkt).await.map_err(|e| e.0)
    }

    /// Non-blocking variant of [`Self::push_packet`].
    ///
    /// Used by the WireGuard listener so that one slow / saturated
    /// bridge can't stall the recv loop and starve every other peer's
    /// traffic. Returns the original packet on overflow or shutdown;
    /// the caller drops it and lets TCP retransmit.
    pub fn try_push_packet(&self, pkt: Vec<u8>) -> Result<(), Vec<u8>> {
        match self.inbound_pkt_tx.try_send(pkt) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(p)) => Err(p),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(p)) => Err(p),
        }
    }
}

/// Spawn a bridge actor for `vpn_ip` and return:
///
/// - the [`BridgeHandle`] (cloneable, used to issue connect/accept
///   and push inbound packets),
/// - the outbound-packet receiver (an `mpsc::Receiver<Vec<u8>>` —
///   each `Vec<u8>` is one freshly-built IPv4 packet that the WG
///   layer should `encapsulate` and send to the peer's UDP endpoint).
///
/// The actor stays alive until both the handle and the outbound
/// receiver are dropped, at which point its select loop terminates
/// and all open sockets get torn down.
pub fn spawn_bridge(vpn_ip: Ipv4Addr) -> (BridgeHandle, mpsc::Receiver<Vec<u8>>) {
    let (cmd_tx, inbound_pkt_tx, outbound_pkt_rx) = BridgeActor::spawn(vpn_ip);
    let handle = BridgeHandle {
        vpn_ip,
        cmd_tx,
        inbound_pkt_tx,
    };
    (handle, outbound_pkt_rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Cross-pipes two bridges' packet channels and proves that a
    /// real smoltcp TCP three-way handshake completes end-to-end —
    /// no WireGuard, no UDP, just the bridges talking IP to each
    /// other. This is the core proof that the bridge implementation
    /// is correct independent of the WG transport layer (Step 7b.2).
    #[tokio::test]
    async fn two_bridges_can_complete_a_tcp_round_trip() {
        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let ip_b = Ipv4Addr::new(10, 0, 0, 5);

        let (handle_a, mut a_out) = spawn_bridge(ip_a);
        let (handle_b, mut b_out) = spawn_bridge(ip_b);

        // A's outbound IPv4 packets → B's inbound queue, and vice
        // versa. This is the test's stand-in for the WG layer.
        let a_in = handle_a.clone();
        let b_in = handle_b.clone();
        let pipe_ab = tokio::spawn(async move {
            while let Some(pkt) = a_out.recv().await {
                if b_in.push_packet(pkt).await.is_err() {
                    break;
                }
            }
        });
        let pipe_ba = tokio::spawn(async move {
            while let Some(pkt) = b_out.recv().await {
                if a_in.push_packet(pkt).await.is_err() {
                    break;
                }
            }
        });

        // B starts listening before A connects. `accept` doesn't
        // return until a peer connects, so spawn it and connect from
        // A in parallel.
        let accept_fut = {
            let h = handle_b.clone();
            tokio::spawn(async move { h.accept(3000).await })
        };

        // Give the listen socket a moment to enter LISTEN state
        // before we connect. Without this, A's SYN can arrive at B
        // before B's accept command is processed, and B will RST.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let connect_res =
            tokio::time::timeout(Duration::from_secs(2), handle_a.connect(ip_b, 3000))
                .await
                .expect("connect did not time out")
                .expect("connect succeeded");
        let mut a_stream = connect_res;

        let mut b_stream = tokio::time::timeout(Duration::from_secs(2), accept_fut)
            .await
            .expect("accept did not time out")
            .expect("accept task joined")
            .expect("accept succeeded");

        // A → B
        a_stream.write_all(b"hello bridge").await.unwrap();
        let mut buf = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(2), b_stream.read_exact(&mut buf))
            .await
            .expect("B read did not time out")
            .expect("read ok");
        assert_eq!(&buf, b"hello bridge");

        // B → A
        b_stream.write_all(b"hi back").await.unwrap();
        let mut buf = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(2), a_stream.read_exact(&mut buf))
            .await
            .expect("A read did not time out")
            .expect("read ok");
        assert_eq!(&buf, b"hi back");

        drop(a_stream);
        drop(b_stream);
        drop(handle_a);
        drop(handle_b);
        // Cross-pipe tasks should drain shortly after the bridges
        // shut down.
        let _ = tokio::time::timeout(Duration::from_secs(1), pipe_ab).await;
        let _ = tokio::time::timeout(Duration::from_secs(1), pipe_ba).await;
    }

    #[tokio::test]
    async fn connect_to_nothing_returns_connection_refused_or_timeout() {
        // Bridge A is alone — no peer at 10.0.0.5. A's SYN goes into
        // a_out and nothing ever reads it. Smoltcp will retransmit a
        // few times then give up... actually no: smoltcp won't fail
        // by itself within a short window. So we wrap in our own
        // timeout and accept either Closed-RST or "no resolution
        // within deadline".
        let (handle_a, mut a_out) = spawn_bridge(Ipv4Addr::new(10, 0, 0, 1));
        // Drain outbound to prevent the channel from blocking smoltcp.
        tokio::spawn(async move { while a_out.recv().await.is_some() {} });

        let result = tokio::time::timeout(
            Duration::from_millis(500),
            handle_a.connect(Ipv4Addr::new(10, 0, 0, 5), 3000),
        )
        .await;
        // Either: we timed out (smoltcp still retransmitting), or
        // smoltcp gave up — both are acceptable since no peer ever
        // replied. What's NOT acceptable is Ok(Ok(stream)).
        match result {
            Err(_) => {}     // timeout — expected
            Ok(Err(_)) => {} // connection refused / closed — also fine
            Ok(Ok(_)) => panic!("connect to a nonexistent peer must not succeed"),
        }
    }

    #[tokio::test]
    async fn accept_on_port_zero_is_rejected() {
        let (handle, _out) = spawn_bridge(Ipv4Addr::new(10, 0, 0, 1));
        // Avoid `.unwrap_err()`: `SocketStream` (the Ok arm) has no
        // `Debug` impl by design.
        match handle.accept(0).await {
            Ok(_) => panic!("expected port-0 rejection"),
            Err(AcceptError::InvalidPort) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn wireguard_transport_returns_data_plane_unready_for_unknown_ip() {
        use crate::transport::TunnelTransport;
        let t = WireGuardTransport::new();
        let err = t
            .connect(Ipv4Addr::new(10, 0, 0, 99), 80)
            .await
            .err()
            .expect("unknown IP must error");
        assert!(matches!(err, TransportError::DataPlaneUnready));
    }

    /// Drives a connect through the [`WireGuardTransport`] dispatch
    /// path end-to-end. We register bridge A under destination IP
    /// `ip_b`, meaning "to reach `ip_b`, route through bridge A". The
    /// transport's `connect(ip_b, 3000)` therefore calls
    /// `bridge_a.connect(ip_b, 3000)` — A dials `ip_b`, and the
    /// cross-pipe delivers A's SYN to B's listening socket.
    #[tokio::test]
    async fn wireguard_transport_routes_connect_to_registered_bridge() {
        use crate::transport::TunnelTransport;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let ip_a = Ipv4Addr::new(10, 0, 0, 1);
        let ip_b = Ipv4Addr::new(10, 0, 0, 5);
        let (handle_a, mut a_out) = spawn_bridge(ip_a);
        let (handle_b, mut b_out) = spawn_bridge(ip_b);

        let a_in = handle_a.clone();
        let b_in = handle_b.clone();
        tokio::spawn(async move {
            while let Some(pkt) = a_out.recv().await {
                if b_in.push_packet(pkt).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(pkt) = b_out.recv().await {
                if a_in.push_packet(pkt).await.is_err() {
                    break;
                }
            }
        });

        let transport = WireGuardTransport::new();
        transport.register_bridge(ip_b, handle_a.clone());

        let accept_fut = {
            let h = handle_b.clone();
            tokio::spawn(async move { h.accept(3000).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut stream =
            tokio::time::timeout(Duration::from_secs(2), transport.connect(ip_b, 3000))
                .await
                .expect("transport connect did not time out")
                .expect("transport connect succeeded");

        let mut peer = tokio::time::timeout(Duration::from_secs(2), accept_fut)
            .await
            .expect("accept did not time out")
            .expect("accept join")
            .expect("accept ok");

        stream.write_all(b"via-transport").await.unwrap();
        let mut buf = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut buf))
            .await
            .expect("read did not time out")
            .expect("read ok");
        assert_eq!(&buf, b"via-transport");
    }
}
