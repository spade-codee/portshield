//! [`TunnelTransport`] implementation backed by per-peer
//! [`BridgeHandle`]s.
//!
//! The [`WireGuardTransport`] owns a `DashMap<Ipv4Addr, BridgeHandle>`
//! (one bridge per tunneled peer), and translates a
//! `TunnelTransport::connect(vpn_ip, port)` call into a
//! `BridgeHandle::connect(port)` against the matching bridge.
//!
//! ## Step 7b vs Step 7b.1
//!
//! In Step 7b.1 the bridge registry is populated by tests directly
//! (via `register_bridge`). In Step 7b.2 the server's WireGuard layer
//! will register a fresh bridge each time a tunnel becomes active and
//! deregister on stale-eviction. The transport itself doesn't care
//! about that lifecycle — it just looks the bridge up by IP.

use std::net::Ipv4Addr;

use dashmap::DashMap;

use crate::transport::{ConnectFuture, TransportError, TunnelStream, TunnelTransport};

use super::BridgeHandle;

/// Lookup-by-IP transport. Cheap to clone — internal state lives
/// behind an `Arc<DashMap>`.
#[derive(Clone, Default)]
pub struct WireGuardTransport {
    bridges: std::sync::Arc<DashMap<Ipv4Addr, BridgeHandle>>,
}

impl WireGuardTransport {
    /// Build an empty transport.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or replace) the bridge for `vpn_ip`.
    ///
    /// Replacing is intentional: if a tunnel re-handshakes we'll get
    /// a fresh bridge and we want subsequent connects to use it.
    pub fn register_bridge(&self, vpn_ip: Ipv4Addr, bridge: BridgeHandle) {
        self.bridges.insert(vpn_ip, bridge);
    }

    /// Drop the bridge for `vpn_ip` (called when the tunnel is
    /// evicted as stale). Returns the dropped handle if present.
    pub fn deregister_bridge(&self, vpn_ip: Ipv4Addr) -> Option<BridgeHandle> {
        self.bridges.remove(&vpn_ip).map(|(_, h)| h)
    }
}

impl TunnelTransport for WireGuardTransport {
    fn connect(&self, vpn_ip: Ipv4Addr, port: u16) -> ConnectFuture<'_> {
        let bridge = self.bridges.get(&vpn_ip).map(|r| r.value().clone());
        Box::pin(async move {
            let bridge = bridge.ok_or(TransportError::DataPlaneUnready)?;
            let stream = bridge.connect(vpn_ip, port).await?;
            Ok(Box::new(stream) as TunnelStream)
        })
    }
}
