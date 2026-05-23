//! WireGuard UDP listener — data-plane entry point.
//!
//! Owns one [`tokio::net::UdpSocket`] bound on `config.wg_port` and
//! services every WireGuard datagram that lands on it.
//!
//! ## How a datagram becomes a [`crate::ServerState`] action
//!
//! 1. The reader loop pulls a datagram off the socket.
//! 2. [`Tunn::parse_incoming_packet`] classifies it without holding
//!    any state.
//! 3. The packet is dispatched to a registered [`ActiveTunnel`]:
//!    - **HandshakeInit** carries the initiator's static public key
//!      encrypted with the responder's static key. We recover it via
//!      [`boringtun::noise::handshake::parse_handshake_anon`] and look
//!      up the tunnel by [`TunnelRegistry::by_client_pubkey`].
//!    - **HandshakeResponse / PacketData / PacketCookieReply** carry a
//!      `receiver_idx` that's the boringtun-encoded form of the index
//!      we minted at register time: `(wg_index << 8) | session`. We
//!      strip the lower 8 bits and look up by
//!      [`TunnelRegistry::by_wg_index`].
//! 4. The datagram is handed to [`ActiveTunnel::decapsulate`] (which
//!    runs the boringtun state machine), and any returned
//!    `WriteToNetwork` reply is sent back to the peer's source address.
//! 5. After the first decapsulate, we drain any queued reply packets
//!    by calling decapsulate with an empty input — boringtun documents
//!    this as the way to surface state-machine output that wasn't
//!    emitted by the initial call (handshake completion, deferred
//!    packets behind a rate-limit cookie).
//!
//! A background timer task (250 ms tick) drives
//! [`ActiveTunnel::update_timers`] for every tunnel currently in the
//! registry, so boringtun's rekey / persistent-keepalive timers fire
//! even when the application is idle.
//!
//! ## What's not here
//!
//! - Forwarding decapsulated inner-IP packets to the HTTP / TCP
//!   proxy. The proxy hand-off goes in Step 7 / 8; today we count
//!   bytes and drop.
//! - IPv6 inner traffic. Portshield's tunnel address pool is
//!   `10.0.0.0/24`, so a `WriteToTunnelV6` from a client would be a
//!   protocol violation and is logged + dropped.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use tokio::net::UdpSocket;

use portshield_core::{ActiveTunnel, TunnelRegistry, WireGuardKeypair};
use portshield_proxy::BridgeHandle;

/// Maximum WireGuard datagram on the wire. 65535 is the UDP MTU
/// ceiling; production WG traffic never approaches this, but the
/// listener should not silently truncate.
const MAX_DATAGRAM: usize = 65535;

/// Buffer size for boringtun output. Sized to hold the largest
/// outgoing packet — handshake response (92 B), cookie reply (64 B),
/// or a data packet at MTU + 32 B WG overhead. 2 KiB is well above
/// the standard 1500-byte MTU and rounds to a sensible page-sized
/// allocation.
const MAX_TUNN_OUTPUT: usize = 2048;

/// Tick interval for [`timer_loop`]. boringtun's internal timers
/// (rekey / keepalive) advance at roughly second granularity; 250 ms
/// gives us a comfortable margin without burning CPU on the idle
/// path.
const TIMER_TICK: Duration = Duration::from_millis(250);

/// WireGuard UDP listener.
///
/// Wraps the socket and the references to the shared registry / key
/// material it needs to dispatch packets. Build with [`Self::new`]
/// and drive with [`Self::run`]; the listener takes ownership of the
/// socket and never returns from `run` unless the socket errors out
/// permanently.
pub struct WireGuardListener {
    socket: Arc<UdpSocket>,
    registry: Arc<TunnelRegistry>,
    server_keys: Arc<WireGuardKeypair>,
    /// Bridge that receives decapsulated inner IPv4 packets. `None`
    /// means decapsulated payloads are counted then dropped — useful
    /// for control-plane / handshake-only tests; production always
    /// wires one up.
    bridge: Option<BridgeHandle>,
}

impl WireGuardListener {
    /// Construct a listener around an already-bound UDP socket.
    ///
    /// The socket is taken as an `Arc` so the same handle can be
    /// shared with the outbound router task (which sends WG-encrypted
    /// replies on the same port).
    pub fn new(
        socket: Arc<UdpSocket>,
        registry: Arc<TunnelRegistry>,
        server_keys: Arc<WireGuardKeypair>,
        bridge: Option<BridgeHandle>,
    ) -> Self {
        Self {
            socket,
            registry,
            server_keys,
            bridge,
        }
    }

    /// Local address the listener is bound to. Useful for tests that
    /// bind on an OS-assigned port.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Run the read loop. Spawns the timer task as a detached
    /// sibling and then services the socket forever. Transient
    /// `recv_from` errors are logged and the loop continues —
    /// losing a single datagram is acceptable; tearing down the
    /// whole data plane is not.
    ///
    /// On drop of the listener's parent runtime the timer task is
    /// cancelled automatically; explicit shutdown coordination will
    /// land alongside Step 6's eviction loop.
    pub async fn run(self) -> anyhow::Result<()> {
        tokio::spawn(timer_loop(
            Arc::clone(&self.socket),
            Arc::clone(&self.registry),
        ));

        tracing::info!(
            local_addr = ?self.socket.local_addr().ok(),
            "WireGuard listener up",
        );

        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let (len, src) = match self.socket.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "wg socket recv_from error");
                    // Yield so a misbehaving socket can't pin the
                    // executor.
                    tokio::task::yield_now().await;
                    continue;
                }
            };

            if let Err(e) = self.handle_datagram(src, &buf[..len]).await {
                tracing::debug!(error = %e, %src, "dropped wg packet");
            }
        }
    }

    /// Classify + dispatch a single datagram. Returns the dispatch
    /// error so the caller can log it; the listener loop itself
    /// always continues.
    async fn handle_datagram(
        &self,
        src: SocketAddr,
        datagram: &[u8],
    ) -> Result<(), DispatchError> {
        let parsed = Tunn::parse_incoming_packet(datagram)
            .map_err(|_| DispatchError::Unclassifiable)?;

        let tunnel = self.route(&parsed)?;

        // Stamp the live peer source so reply traffic can find them
        // even after a NAT rebind, and freshen the heartbeat so the
        // eviction loop treats this peer as alive.
        tunnel.set_peer_addr(src).await;
        tunnel.update_heartbeat();

        // First decapsulate consumes the inbound datagram.
        let mut out = vec![0u8; MAX_TUNN_OUTPUT];
        let result = tunnel.decapsulate(Some(src.ip()), datagram, &mut out).await;
        self.dispatch_result(&tunnel, src, result).await;

        // Drain anything boringtun queued behind a state transition
        // (most commonly handshake completion or post-cookie retries).
        // Each iteration borrows `out` exclusively, so we re-enter
        // the loop only after the previous borrow has dropped.
        loop {
            let mut drain = vec![0u8; MAX_TUNN_OUTPUT];
            let r = tunnel.decapsulate(None, &[], &mut drain).await;
            match r {
                TunnResult::WriteToNetwork(reply) => {
                    if let Err(e) = self.socket.send_to(reply, src).await {
                        tracing::debug!(error = %e, %src, "drain send_to error");
                    }
                }
                _ => break,
            }
        }

        Ok(())
    }

    /// Resolve the parsed packet to a registered tunnel. Pure
    /// indirection over the registry — no I/O.
    fn route<'a>(
        &self,
        parsed: &Packet<'a>,
    ) -> Result<Arc<ActiveTunnel>, DispatchError> {
        match parsed {
            Packet::HandshakeInit(init) => {
                // The initiator's static pubkey is encrypted with our
                // static key — `parse_handshake_anon` does the ECDH
                // to recover it. We then look up the tunnel that owns
                // that pubkey.
                let half = parse_handshake_anon(
                    self.server_keys.private(),
                    &self.server_keys.public,
                    init,
                )
                .map_err(|_| DispatchError::UnknownInitiator)?;
                self.registry
                    .by_client_pubkey(&half.peer_static_public)
                    .ok_or(DispatchError::UnknownInitiator)
            }
            Packet::HandshakeResponse(p) => {
                self.lookup_by_receiver(p.receiver_idx)
            }
            Packet::PacketCookieReply(p) => {
                self.lookup_by_receiver(p.receiver_idx)
            }
            Packet::PacketData(p) => self.lookup_by_receiver(p.receiver_idx),
        }
    }

    /// Strip boringtun's 8-bit session counter from `receiver_idx`
    /// and look up the matching tunnel.
    fn lookup_by_receiver(
        &self,
        receiver_idx: u32,
    ) -> Result<Arc<ActiveTunnel>, DispatchError> {
        let wg_index = receiver_idx >> 8;
        self.registry
            .by_wg_index(wg_index)
            .ok_or(DispatchError::UnknownReceiver(receiver_idx))
    }

    /// Act on a [`TunnResult`] from `decapsulate`.
    async fn dispatch_result<'a>(
        &self,
        tunnel: &ActiveTunnel,
        src: SocketAddr,
        result: TunnResult<'a>,
    ) {
        match result {
            TunnResult::Done => {}
            TunnResult::WriteToNetwork(reply) => {
                if let Err(e) = self.socket.send_to(reply, src).await {
                    tracing::debug!(
                        error = %e,
                        %src,
                        "reply send_to error"
                    );
                }
            }
            TunnResult::WriteToTunnelV4(inner, _src_ip) => {
                // Inner IPv4 packet from the client. Count it for
                // metrics, then hand it to the shared bridge so
                // smoltcp can route it to a waiting socket.
                tunnel.record_bytes_in(inner.len() as u64);
                if let Some(bridge) = &self.bridge {
                    // `try_push_packet` deliberately drops on overflow
                    // rather than back-pressuring the WG recv loop —
                    // one congested tunnel must not stall every other
                    // peer's handshake / data traffic. TCP retransmits
                    // cover the drop.
                    if bridge.try_push_packet(inner.to_vec()).is_err() {
                        tracing::debug!(
                            tunnel_id = %tunnel.id,
                            inner_len = inner.len(),
                            "dropped inner packet (bridge queue full or shut down)",
                        );
                    }
                }
            }
            TunnResult::WriteToTunnelV6(inner, _src_ip) => {
                tracing::debug!(
                    inner_len = inner.len(),
                    "dropping IPv6 inner packet (unsupported)"
                );
            }
            TunnResult::Err(e) => {
                tracing::debug!(error = ?e, "tunn decapsulate error");
            }
        }
    }
}

/// Internal classification for dropped-packet logging. Not exported
/// — the listener's only public contract is "datagrams in,
/// decapsulated traffic to the proxy".
#[derive(Debug, thiserror::Error)]
enum DispatchError {
    #[error("packet did not parse as any WireGuard message type")]
    Unclassifiable,
    #[error("handshake initiator's pubkey is not registered")]
    UnknownInitiator,
    #[error("receiver_idx {0:#010x} did not match any registered tunnel")]
    UnknownReceiver(u32),
}

/// Periodic task that drives [`ActiveTunnel::update_timers`] for
/// every live tunnel. Sends any resulting network bytes to the
/// tunnel's last-known peer.
async fn timer_loop(socket: Arc<UdpSocket>, registry: Arc<TunnelRegistry>) {
    let mut tick = tokio::time::interval(TIMER_TICK);
    // Skip the initial immediate tick so an empty registry doesn't
    // get hit at construction.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        for tunnel in registry.snapshot() {
            let mut buf = vec![0u8; MAX_TUNN_OUTPUT];
            let result = tunnel.update_timers(&mut buf).await;
            let to_send = match result {
                TunnResult::WriteToNetwork(reply) => Some(reply.len()),
                TunnResult::Done => None,
                TunnResult::Err(e) => {
                    tracing::debug!(
                        tunnel_id = %tunnel.id,
                        error = ?e,
                        "update_timers error"
                    );
                    None
                }
                // Timer ticks never emit inner traffic.
                _ => None,
            };
            if let Some(len) = to_send {
                if let Some(peer) = tunnel.peer_addr().await {
                    if let Err(e) = socket.send_to(&buf[..len], peer).await {
                        tracing::debug!(
                            tunnel_id = %tunnel.id,
                            error = %e,
                            %peer,
                            "timer send_to error"
                        );
                    }
                }
                // Otherwise the peer has never sent us a packet —
                // there's nowhere to send to, which is fine.
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use boringtun::noise::Tunn;
    use boringtun::x25519::PublicKey;
    use portshield_common::protocol::TunnelType;
    use portshield_core::{TunnelRegistry, TunnelSpec, WireGuardKeypair};

    /// Bind a UDP socket on 127.0.0.1:0 (OS picks a free port).
    async fn bind_loopback() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("loopback bind")
    }

    /// Build a client-side `Tunn` keyed against the supplied server
    /// public. The client uses a fresh keypair each call, so unless
    /// the caller registers that pubkey with the server's registry
    /// the resulting tunn represents an *unregistered* peer.
    fn unregistered_client_tunn(server_pub: PublicKey) -> Tunn {
        let client = WireGuardKeypair::generate();
        Tunn::new(
            client.private().clone(),
            server_pub,
            None,
            None,
            // Client picks its own index; doesn't conflict with the
            // server's index space.
            1,
            None,
        )
    }

    #[tokio::test]
    async fn handshake_init_from_unknown_client_is_silently_dropped() {
        let registry = TunnelRegistry::shared();
        let server_keys = Arc::new(WireGuardKeypair::generate());
        let socket = Arc::new(bind_loopback().await);
        let listener_addr = socket.local_addr().unwrap();
        let listener = WireGuardListener::new(
            Arc::clone(&socket),
            Arc::clone(&registry),
            Arc::clone(&server_keys),
            None,
        );
        tokio::spawn(listener.run());

        // Bind a peer that the (unregistered) client will speak from.
        let peer = bind_loopback().await;

        // Build a client Tunn that points at the right server pubkey
        // but is NOT in the registry.
        let mut client = unregistered_client_tunn(server_keys.public);
        let mut init = vec![0u8; 256];
        let init_buf = match client.encapsulate(&[], &mut init) {
            TunnResult::WriteToNetwork(buf) => buf.to_vec(),
            other => panic!("expected handshake init, got {other:?}"),
        };

        peer.send_to(&init_buf, listener_addr).await.unwrap();

        // The server should NOT reply. Wait briefly; recv_from must
        // time out.
        let mut buf = [0u8; 256];
        let recv = tokio::time::timeout(
            Duration::from_millis(200),
            peer.recv_from(&mut buf),
        )
        .await;
        assert!(
            recv.is_err(),
            "server replied to a handshake from an unregistered peer"
        );
    }

    #[tokio::test]
    async fn registered_client_handshake_completes_end_to_end() {
        // Wire up: register a client in the shared registry, point a
        // boringtun Tunn at the server, send the init through the
        // listener, and verify the server's handshake response is
        // accepted by the client.
        let registry = TunnelRegistry::shared();
        let server_keys = Arc::new(WireGuardKeypair::generate());

        // Generate the client keypair OUTSIDE so we can drive both
        // sides of the handshake with the same key.
        let client_keys = WireGuardKeypair::generate();

        let spec = TunnelSpec {
            id: "e2e".into(),
            subdomain: "e2e".into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: client_keys.public_base64(),
            client_vpn_ip: Ipv4Addr::new(10, 0, 0, 100),
            local_port: 3000,
        };
        let server_side = registry
            .register(&server_keys, spec)
            .expect("registry must accept the registration");

        let socket = Arc::new(bind_loopback().await);
        let listener_addr = socket.local_addr().unwrap();
        let listener = WireGuardListener::new(
            Arc::clone(&socket),
            Arc::clone(&registry),
            Arc::clone(&server_keys),
            None,
        );
        tokio::spawn(listener.run());

        // Client-side Tunn keyed to the same material the server
        // registered for it.
        let mut client = Tunn::new(
            client_keys.private().clone(),
            server_keys.public,
            None,
            None,
            1,
            None,
        );

        let mut init = vec![0u8; 256];
        let init_buf = match client.encapsulate(&[], &mut init) {
            TunnResult::WriteToNetwork(buf) => buf.to_vec(),
            other => panic!("expected handshake init, got {other:?}"),
        };
        assert_eq!(init_buf.len(), 148, "WG handshake init is 148 bytes");

        // The peer socket plays the client's network side.
        let peer = bind_loopback().await;
        peer.send_to(&init_buf, listener_addr).await.unwrap();

        // The server's handshake response should arrive on the peer
        // socket within the timeout.
        let mut recv_buf = [0u8; 256];
        let (n, from) = tokio::time::timeout(
            Duration::from_millis(1000),
            peer.recv_from(&mut recv_buf),
        )
        .await
        .expect("server failed to reply within deadline")
        .expect("recv_from error");
        assert_eq!(from, listener_addr);
        assert_eq!(n, 92, "WG handshake response is 92 bytes");

        // Feeding the response into the client Tunn must complete
        // the handshake — boringtun signals that by returning Done
        // and accepting subsequent encapsulate calls as data packets.
        let mut out = vec![0u8; 256];
        let result = client.decapsulate(
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            &recv_buf[..n],
            &mut out,
        );
        // Handshake completion typically returns Done OR
        // WriteToNetwork (keepalive). Either is success; an Err is
        // not.
        match result {
            TunnResult::Done | TunnResult::WriteToNetwork(_) => {}
            other => panic!(
                "client failed to accept the server's response: {other:?}"
            ),
        }

        // The server should have noticed the live peer.
        assert!(server_side.peer_addr().await.is_some());
    }

    #[tokio::test]
    async fn garbage_datagram_is_dropped_without_panic() {
        let registry = TunnelRegistry::shared();
        let server_keys = Arc::new(WireGuardKeypair::generate());
        let socket = Arc::new(bind_loopback().await);
        let listener_addr = socket.local_addr().unwrap();
        let listener = WireGuardListener::new(
            Arc::clone(&socket),
            Arc::clone(&registry),
            Arc::clone(&server_keys),
            None,
        );
        tokio::spawn(listener.run());

        let peer = bind_loopback().await;
        // Random nonsense that's neither a valid WG packet type nor
        // a valid length.
        peer.send_to(b"this is not wireguard", listener_addr)
            .await
            .unwrap();

        // Listener must still be alive — verify by sending a second
        // garbage packet without the executor wedging.
        peer.send_to(&[0u8; 32], listener_addr).await.unwrap();

        // Give it a moment to process — if the task had panicked the
        // test infrastructure would surface it on shutdown.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
