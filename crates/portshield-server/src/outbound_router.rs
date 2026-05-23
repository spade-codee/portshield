//! Outbound IPv4 packet router from the smoltcp bridge into WireGuard.
//!
//! The bridge emits a `Vec<u8>` per outbound packet on its outbound
//! channel — each one a freshly-built IPv4 datagram destined for some
//! VPN address inside `10.0.0.0/24`. This task drains that channel,
//! identifies the owning tunnel via the destination IP, runs the
//! packet through `boringtun::Tunn::encapsulate`, and sends the
//! resulting UDP datagram to the peer's last-known address.
//!
//! ## Why a separate task?
//!
//! Putting the encap/send loop in the WG listener would force the
//! listener to multiplex inbound UDP recv with outbound channel pulls
//! inside one `select!` — fine for low rates, but it would tie the
//! recv loop's responsiveness to whatever blocking the encap path
//! does (`tunnel.encapsulate` takes the per-tunnel boringtun mutex).
//! Keeping them separate lets each side run as fast as it can.
//!
//! ## Failure modes
//!
//! Every error is logged at `debug!` and the packet is dropped — TCP
//! will retransmit, and `tracing` is the operator's window into what's
//! getting silently discarded. Cascading the failure up would tear
//! down the data plane on a single bad packet, which is not what we
//! want for a long-lived server task.

use std::net::Ipv4Addr;
use std::sync::Arc;

use boringtun::noise::TunnResult;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use portshield_core::TunnelRegistry;

/// Encap output buffer.
///
/// `boringtun` writes at most `inner_len + 60` bytes (IPv4+UDP+WG
/// header+AEAD tag). 1600 comfortably covers a 1420-byte inner MTU
/// plus overhead with room to spare; rounding up to a power-of-two-ish
/// number avoids per-packet allocator churn for the common case.
const ENCAP_BUF: usize = 1600;

/// Spawn the outbound router on the current tokio runtime.
///
/// The task lives as long as `outbound_rx` has senders alive (i.e.
/// for the lifetime of the bridge). The returned [`JoinHandle`] can
/// be dropped — graceful shutdown for the whole data plane will be
/// wired into a single coordination point in a future step.
pub fn spawn(
    outbound_rx: mpsc::Receiver<Vec<u8>>,
    registry: Arc<TunnelRegistry>,
    socket: Arc<UdpSocket>,
) -> JoinHandle<()> {
    tokio::spawn(run(outbound_rx, registry, socket))
}

/// Long-running router loop. Public so tests can drive it on a custom
/// runtime / receiver pair without going through [`spawn`].
pub async fn run(
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    registry: Arc<TunnelRegistry>,
    socket: Arc<UdpSocket>,
) {
    tracing::info!("Outbound router started");
    while let Some(packet) = outbound_rx.recv().await {
        if let Err(e) = forward_one(&packet, &registry, &socket).await {
            tracing::debug!(error = %e, "dropped outbound packet");
        }
    }
    tracing::info!("Outbound router exited (bridge channel closed)");
}

/// All the ways a single packet's forwarding can fail. None of these
/// are exposed to callers — every variant is debug-logged and dropped.
#[derive(Debug, thiserror::Error)]
enum ForwardError {
    #[error("packet too short for IPv4 header ({0} bytes)")]
    TooShort(usize),
    #[error("not an IPv4 packet (version field = {0})")]
    NotIpv4(u8),
    #[error("no tunnel registered for dst IP {0}")]
    NoTunnel(Ipv4Addr),
    #[error("tunnel {0} has no known peer address yet")]
    NoPeerAddr(String),
    #[error("encapsulate failed: {0}")]
    Encap(String),
    #[error("socket send_to: {0}")]
    Send(#[from] std::io::Error),
}

/// Look up the destination tunnel, encapsulate, and send.
async fn forward_one(
    packet: &[u8],
    registry: &TunnelRegistry,
    socket: &UdpSocket,
) -> Result<(), ForwardError> {
    // Layer-3 IPv4 header is at least 20 bytes; anything shorter
    // can't carry a dst address. Smoltcp shouldn't be giving us
    // truncated packets but we're defensive.
    if packet.len() < 20 {
        return Err(ForwardError::TooShort(packet.len()));
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return Err(ForwardError::NotIpv4(version));
    }
    // IPv4 dst is bytes 16..20 of the header.
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    let tunnel = registry.by_ip(dst).ok_or(ForwardError::NoTunnel(dst))?;
    let peer = tunnel
        .peer_addr()
        .await
        .ok_or_else(|| ForwardError::NoPeerAddr(tunnel.id.clone()))?;

    let mut out = vec![0u8; ENCAP_BUF];
    let result = tunnel.encapsulate(packet, &mut out).await;
    let payload_len = match result {
        TunnResult::WriteToNetwork(buf) => buf.len(),
        // `Done` means boringtun consumed the input without emitting
        // a packet (e.g. queued behind a pending handshake). Nothing
        // to send right now — boringtun will surface it on a later
        // call.
        TunnResult::Done => return Ok(()),
        TunnResult::Err(e) => return Err(ForwardError::Encap(format!("{e:?}"))),
        // `encapsulate` should never return WriteToTunnel* — that's a
        // decapsulate-side variant. Treat as a no-op.
        _ => return Ok(()),
    };
    socket.send_to(&out[..payload_len], peer).await?;
    tunnel.record_bytes_out(packet.len() as u64);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::SocketAddr;

    use portshield_common::protocol::TunnelType;
    use portshield_core::{TunnelSpec, WireGuardKeypair};

    /// Build a minimal-but-valid IPv4 header with a configurable dst.
    /// Length / checksum aren't validated by [`forward_one`] (smoltcp
    /// produces them and boringtun ignores them for routing).
    fn ipv4_header(dst: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45; // version=4, IHL=5
        p[16] = dst.octets()[0];
        p[17] = dst.octets()[1];
        p[18] = dst.octets()[2];
        p[19] = dst.octets()[3];
        p
    }

    async fn bind_loopback_udp() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    #[tokio::test]
    async fn rejects_packet_too_short() {
        let registry = TunnelRegistry::shared();
        let socket = Arc::new(bind_loopback_udp().await);
        let pkt = vec![0u8; 5];
        let err = forward_one(&pkt, &registry, &socket).await.unwrap_err();
        assert!(matches!(err, ForwardError::TooShort(5)));
    }

    #[tokio::test]
    async fn rejects_non_ipv4_packet() {
        let registry = TunnelRegistry::shared();
        let socket = Arc::new(bind_loopback_udp().await);
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60; // version=6 in the upper nibble
        let err = forward_one(&pkt, &registry, &socket).await.unwrap_err();
        assert!(matches!(err, ForwardError::NotIpv4(6)));
    }

    #[tokio::test]
    async fn rejects_packet_to_unknown_destination() {
        let registry = TunnelRegistry::shared();
        let socket = Arc::new(bind_loopback_udp().await);
        let pkt = ipv4_header(Ipv4Addr::new(10, 0, 0, 99));
        let err = forward_one(&pkt, &registry, &socket).await.unwrap_err();
        assert!(matches!(err, ForwardError::NoTunnel(ip) if ip == Ipv4Addr::new(10, 0, 0, 99)));
    }

    #[tokio::test]
    async fn rejects_packet_when_tunnel_has_no_peer_addr_yet() {
        // Register a tunnel but never call `set_peer_addr` — the
        // router must refuse rather than panic on a `None` peer.
        let server_keys = WireGuardKeypair::generate();
        let registry = TunnelRegistry::shared();
        let client = WireGuardKeypair::generate();
        let spec = TunnelSpec {
            id: "no-peer".into(),
            subdomain: "noperer".into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: client.public_base64(),
            client_vpn_ip: Ipv4Addr::new(10, 0, 0, 7),
            local_port: 3000,
        };
        registry.register(&server_keys, spec).unwrap();
        let socket = Arc::new(bind_loopback_udp().await);
        let pkt = ipv4_header(Ipv4Addr::new(10, 0, 0, 7));
        let err = forward_one(&pkt, &registry, &socket).await.unwrap_err();
        assert!(matches!(err, ForwardError::NoPeerAddr(_)));
    }

    #[tokio::test]
    async fn forwards_to_peer_address_when_everything_is_set_up() {
        // Stand up a tunnel with a known peer address pointing at a
        // second UDP socket; send a minimal IPv4 packet through the
        // router and verify the peer socket sees an encapsulated WG
        // datagram (we don't decrypt it here — the existence and
        // origin port suffice).
        let server_keys = Arc::new(WireGuardKeypair::generate());
        let registry = TunnelRegistry::shared();

        let client = WireGuardKeypair::generate();
        let client_ip = Ipv4Addr::new(10, 0, 0, 8);
        let spec = TunnelSpec {
            id: "with-peer".into(),
            subdomain: "wp".into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: client.public_base64(),
            client_vpn_ip: client_ip,
            local_port: 3000,
        };
        let tunnel = registry.register(&server_keys, spec).unwrap();

        // The "server" UDP socket that the router sends from.
        let server_udp = Arc::new(bind_loopback_udp().await);
        // The "peer" socket whose addr we'll register as the peer
        // address. The router will send WG datagrams here.
        let peer_udp = bind_loopback_udp().await;
        let peer_addr: SocketAddr = peer_udp.local_addr().unwrap();
        tunnel.set_peer_addr(peer_addr).await;

        let pkt = ipv4_header(client_ip);
        forward_one(&pkt, &registry, &server_udp).await.unwrap();

        let mut buf = vec![0u8; 2048];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            peer_udp.recv_from(&mut buf),
        )
        .await
        .expect("peer should receive a WG datagram")
        .unwrap();
        assert!(n > 0, "received an empty datagram");
        assert_eq!(from, server_udp.local_addr().unwrap());
        // boringtun's first encapsulate before a handshake completes
        // emits the 148-byte handshake init (it doesn't wait for the
        // application data — it stages a handshake instead).
        assert_eq!(n, 148, "expected WG handshake init (148 bytes)");
    }
}
