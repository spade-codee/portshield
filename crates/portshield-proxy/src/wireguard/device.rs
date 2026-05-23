//! [`smoltcp::phy::Device`] implementation that exchanges raw IPv4
//! packets with the WireGuard data plane via tokio channels.
//!
//! The bridge actor owns one `BridgeDevice` per tunneled peer. The
//! device is *layer-3-only* (no Ethernet framing) which matches what
//! WireGuard transports: the inner packets boringtun yields from
//! `decapsulate` are bare IPv4 datagrams, and the bytes we hand back
//! to `encapsulate` go straight on the wire.
//!
//! ## How it plugs in
//!
//! - Inbound (peer → proxy): a packet pushed via [`BridgeDevice::queue_rx`]
//!   becomes one [`BridgeRxToken`] yielded from `receive()` on the
//!   next smoltcp poll.
//! - Outbound (proxy → peer): smoltcp's `transmit()` allocates a
//!   [`BridgeTxToken`] whose `consume` enqueues the freshly written
//!   bytes into the outbound channel; the actor drains that channel
//!   into the WG side (or, in tests, into another bridge's RX).
//!
//! Both directions are non-blocking on the smoltcp side: TX uses a
//! `try_send` and drops on overflow (smoltcp will retransmit), and RX
//! is a `VecDeque` the actor refills before each poll.

use std::collections::VecDeque;

use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::phy::{RxToken, TxToken};
use smoltcp::time::Instant;
use tokio::sync::mpsc;

/// MTU we present to smoltcp.
///
/// WireGuard adds 60 bytes of overhead to the inner packet on the
/// outer UDP datagram (IPv4 + UDP + WG header + AEAD tag). The
/// canonical inner MTU on a typical 1500-byte path is 1420, which is
/// what `wg-quick` and most BoringTun deployments use. Picking this
/// here means smoltcp will fragment large sends *before* they reach
/// the encapsulator, which is exactly the layering we want.
pub(super) const TUNNEL_MTU: usize = 1420;

/// Bounded RX queue depth.
///
/// Bounded so a stalled smoltcp poll loop can't unboundedly accumulate
/// inbound packets and OOM the process. The actor drains this on
/// every wake-up; at 1420-byte MTU and 256 slots, the cap is ~360 KB
/// in flight per tunnel.
pub(super) const RX_QUEUE_DEPTH: usize = 256;

/// The smoltcp-facing half of the device.
///
/// Owned by the [`BridgeActor`](super::actor::BridgeActor) — never
/// shared. RX-queueing from the actor's own task is done by direct
/// method call ([`Self::queue_rx`]); TX is sent into `outbound_tx`,
/// which the actor's spawn function exposes to the WG runtime.
pub(super) struct BridgeDevice {
    rx: VecDeque<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
}

impl BridgeDevice {
    pub(super) fn new(outbound_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            rx: VecDeque::with_capacity(RX_QUEUE_DEPTH),
            outbound_tx,
        }
    }

    /// Enqueue an inbound IPv4 packet for smoltcp to consume on the
    /// next poll. Returns `false` if the queue is full and the packet
    /// was dropped — the caller logs and moves on; TCP will retransmit.
    pub(super) fn queue_rx(&mut self, pkt: Vec<u8>) -> bool {
        if self.rx.len() >= RX_QUEUE_DEPTH {
            return false;
        }
        self.rx.push_back(pkt);
        true
    }

}

impl Device for BridgeDevice {
    type RxToken<'a> = BridgeRxToken<'a>;
    type TxToken<'a> = BridgeTxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // Pop the next inbound packet, if any. Hand smoltcp both an RX
        // token (so it can parse the packet) and a TX token (so it can
        // generate a reply without a fresh `transmit()` call — that's
        // the smoltcp contract).
        let pkt = self.rx.pop_front()?;
        let rx = BridgeRxToken::from(pkt);
        let tx = BridgeTxToken {
            outbound: &self.outbound_tx,
        };
        Some((rx, tx))
    }

    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        Some(BridgeTxToken {
            outbound: &self.outbound_tx,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = TUNNEL_MTU;
        // We're a virtual device; the kernel never sees these packets,
        // so smoltcp must compute checksums itself. Anything less and
        // tunneled TCP would arrive corrupt.
        let mut checksum = ChecksumCapabilities::default();
        checksum.ipv4 = Checksum::Both;
        checksum.tcp = Checksum::Both;
        checksum.udp = Checksum::Both;
        checksum.icmpv4 = Checksum::Both;
        caps.checksum = checksum;
        caps
    }
}

/// RX token: hands smoltcp the raw bytes of one inbound packet.
pub(super) struct BridgeRxToken<'a> {
    buf: Vec<u8>,
    // 'a is required by the `Device::RxToken<'a>` GAT bound even
    // though we don't actually borrow from the device — the buffer is
    // owned. Phantom lifetime tie-in via a zero-sized marker keeps the
    // GAT signature satisfied.
    _phantom: std::marker::PhantomData<&'a ()>,
}

// `receive()` builds the token from an owned `Vec<u8>` without having
// to spell out `PhantomData` at the call site.
impl<'a> From<Vec<u8>> for BridgeRxToken<'a> {
    fn from(buf: Vec<u8>) -> Self {
        Self {
            buf,
            _phantom: std::marker::PhantomData,
        }
    }
}

impl<'a> RxToken for BridgeRxToken<'a> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.buf)
    }
}

/// TX token: when consumed, fills the supplied buffer with one packet
/// and forwards it on the outbound channel.
pub(super) struct BridgeTxToken<'a> {
    outbound: &'a mpsc::Sender<Vec<u8>>,
}

impl<'a> TxToken for BridgeTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        // `try_send` is intentional: the smoltcp poll path is sync,
        // so we can't `.await`. If the outbound channel is full the
        // packet drops; TCP will retransmit on the next RTO. The actor
        // sizes the channel generously precisely to keep this rare.
        let _ = self.outbound.try_send(buf);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queue_rx_caps_at_depth() {
        let (tx, _rx) = mpsc::channel(8);
        let mut dev = BridgeDevice::new(tx);
        for _ in 0..RX_QUEUE_DEPTH {
            assert!(dev.queue_rx(vec![0u8; 16]));
        }
        assert!(!dev.queue_rx(vec![0u8; 16]), "should reject when full");
    }

    #[tokio::test]
    async fn receive_pops_in_fifo_order() {
        let (tx, _rx) = mpsc::channel(8);
        let mut dev = BridgeDevice::new(tx);
        dev.queue_rx(b"first".to_vec());
        dev.queue_rx(b"second".to_vec());

        let now = Instant::from_millis(0);
        let (rx_tok, _tx_tok) = dev.receive(now).expect("rx token");
        rx_tok.consume(|buf| assert_eq!(buf, b"first"));
        let (rx_tok, _tx_tok) = dev.receive(now).expect("rx token");
        rx_tok.consume(|buf| assert_eq!(buf, b"second"));
        assert!(dev.receive(now).is_none());
    }

    #[tokio::test]
    async fn transmit_forwards_into_outbound_channel() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut dev = BridgeDevice::new(tx);
        let now = Instant::from_millis(0);
        let tok = dev.transmit(now).expect("tx token");
        tok.consume(40, |buf| {
            // Stamp a recognizable pattern across the packet so we can
            // assert the *whole* buffer is what the receiver sees.
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot = i as u8;
            }
        });

        let pkt = rx.recv().await.expect("outbound packet");
        assert_eq!(pkt.len(), 40);
        assert_eq!(pkt[0], 0);
        assert_eq!(pkt[39], 39);
    }
}
