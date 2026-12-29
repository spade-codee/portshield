//! Active-tunnel state and the multi-index registry the server uses
//! to route packets and proxy requests.
//!
//! Each registered tunnel owns a `boringtun::noise::Tunn` state
//! machine. The state is private behind a [`tokio::sync::Mutex`] —
//! callers reach it through [`ActiveTunnel::encapsulate`] /
//! [`ActiveTunnel::decapsulate`] so we can swap the synchronization
//! strategy later without breaking downstream crates.
//!
//! The registry stores tunnels in three indexes so different
//! subsystems can look them up by their natural key:
//!
//! - **id** — control plane (`/api/v1/tunnels/{id}`).
//! - **subdomain** — HTTP proxy (Host header).
//! - **VPN IP** — WireGuard listener (inner-IP-packet routing).
//!
//! All three indexes are populated atomically by
//! [`TunnelRegistry::register`]: the subdomain reservation is taken
//! first via DashMap's `Entry` API, and the reservation is rolled
//! back if any subsequent step fails.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use boringtun::noise::{Tunn, TunnResult};
use chrono::{DateTime, Utc};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use tokio::sync::{Mutex, RwLock};

use portshield_common::protocol::TunnelType;
use portshield_common::PortshieldError;

use crate::keys::{public_from_base64, WireGuardKeypair};

/// Maximum `wg_index` allocatable to a single tunnel.
///
/// boringtun encodes our 32-bit "peer index" as `index << 8 | session_byte`
/// — that's the value echoed back in the `receiver_idx` field of every
/// data / handshake-response / cookie packet from the peer. Capping our
/// index at 24 bits keeps the encoded form inside `u32` and matches the
/// "16M peers per server" upper bound the boringtun maintainers document.
pub const MAX_WG_INDEX: u32 = (1 << 24) - 1;

/// Specification for a new tunnel handed to [`TunnelRegistry::register`].
///
/// The registry owns the wg-index allocation so callers can't get it
/// wrong (the previous design's "use the current count" pattern was
/// unsound after evictions).
#[derive(Debug, Clone)]
pub struct TunnelSpec {
    /// Unique tunnel identifier (the registry trusts it; the caller
    /// is responsible for using a UUID).
    pub id: String,
    /// Subdomain to reserve. Must not already be in use.
    pub subdomain: String,
    /// HTTP or raw TCP.
    pub tunnel_type: TunnelType,
    /// Base64-encoded client public key.
    pub client_public_b64: String,
    /// VPN IP allocated for the client end (from `IpPool`).
    pub client_vpn_ip: Ipv4Addr,
    /// Local port on the client machine that traffic should land on.
    pub local_port: u16,
}

/// All state for a single registered tunnel.
pub struct ActiveTunnel {
    /// Server-assigned tunnel id (UUID v4 as a string).
    pub id: String,
    /// Subdomain assigned at registration time.
    pub subdomain: String,
    /// HTTP or raw TCP.
    pub tunnel_type: TunnelType,
    /// VPN IP allocated to the client end of this tunnel.
    pub client_vpn_ip: Ipv4Addr,
    /// Local port on the client machine that traffic should land on.
    pub local_port: u16,
    /// The 24-bit peer index this tunnel was allocated. Matches the
    /// upper 24 bits of the `receiver_idx` boringtun echoes in every
    /// incoming packet, so the listener can map a datagram back to its
    /// tunnel in O(1).
    pub wg_index: u32,
    /// Raw 32 bytes of the client's X25519 public key. Stored alongside
    /// the registered Tunn so handshake initiations (which carry the
    /// initiator's public key, but no receiver index) can be routed by
    /// the listener.
    pub client_public_key_bytes: [u8; 32],
    /// When this tunnel was registered.
    pub created_at: DateTime<Utc>,
    /// Bytes the public side received from the client.
    pub bytes_in: AtomicU64,
    /// Bytes the public side sent to the client.
    pub bytes_out: AtomicU64,

    /// boringtun state machine. Private — access via [`encapsulate`]
    /// and [`decapsulate`] so the synchronization choice does not
    /// leak into downstream crates.
    ///
    /// [`encapsulate`]: ActiveTunnel::encapsulate
    /// [`decapsulate`]: ActiveTunnel::decapsulate
    wg: Mutex<Tunn>,
    /// Last-known UDP source of the WireGuard peer.
    peer_addr: RwLock<Option<SocketAddr>>,
    /// Last heartbeat as a Unix timestamp (seconds). Atomic so
    /// [`is_alive`] and the eviction loop can read it without
    /// awaiting a lock.
    ///
    /// [`is_alive`]: ActiveTunnel::is_alive
    last_heartbeat_unix: AtomicI64,
}

impl std::fmt::Debug for ActiveTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Skip the locked fields so Debug stays synchronous and safe
        // to call from any context.
        f.debug_struct("ActiveTunnel")
            .field("id", &self.id)
            .field("subdomain", &self.subdomain)
            .field("tunnel_type", &self.tunnel_type)
            .field("client_vpn_ip", &self.client_vpn_ip)
            .field("local_port", &self.local_port)
            .field("wg_index", &self.wg_index)
            .field("created_at", &self.created_at)
            .field("bytes_in", &self.bytes_in.load(Ordering::Relaxed))
            .field("bytes_out", &self.bytes_out.load(Ordering::Relaxed))
            .field("last_heartbeat", &self.last_heartbeat())
            .finish_non_exhaustive()
    }
}

impl ActiveTunnel {
    /// Construct an `ActiveTunnel`. Reserved for [`TunnelRegistry`];
    /// downstream callers should always go through
    /// [`TunnelRegistry::register`] so the wg-index allocation and
    /// the subdomain reservation cannot fall out of sync.
    fn new(
        spec: &TunnelSpec,
        server_keys: &WireGuardKeypair,
        wg_index: u32,
    ) -> Result<Arc<Self>, PortshieldError> {
        let client_pub = public_from_base64(&spec.client_public_b64)?;
        let client_public_key_bytes = *client_pub.as_bytes();
        let tunn = Tunn::new(
            server_keys.private().clone(),
            client_pub,
            None,
            Some(portshield_common::DEFAULT_KEEPALIVE_SECS),
            wg_index,
            None,
        );
        let now = Utc::now();
        Ok(Arc::new(Self {
            id: spec.id.clone(),
            subdomain: spec.subdomain.clone(),
            tunnel_type: spec.tunnel_type,
            client_vpn_ip: spec.client_vpn_ip,
            local_port: spec.local_port,
            wg_index,
            client_public_key_bytes,
            created_at: now,
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            wg: Mutex::new(tunn),
            peer_addr: RwLock::new(None),
            last_heartbeat_unix: AtomicI64::new(now.timestamp()),
        }))
    }

    /// Refresh the heartbeat timestamp to "now".
    pub fn update_heartbeat(&self) {
        self.last_heartbeat_unix
            .store(Utc::now().timestamp(), Ordering::Relaxed);
    }

    /// Test-only helper: stamp the heartbeat at an arbitrary Unix
    /// timestamp. Used by downstream crates (the server's eviction
    /// loop, integration tests) to simulate stale tunnels without
    /// having to sleep. Production code must use
    /// [`Self::update_heartbeat`].
    #[doc(hidden)]
    pub fn set_last_heartbeat_for_test(&self, unix_seconds: i64) {
        self.last_heartbeat_unix
            .store(unix_seconds, Ordering::Relaxed);
    }

    /// Snapshot the last heartbeat as a `DateTime<Utc>`.
    pub fn last_heartbeat(&self) -> DateTime<Utc> {
        let secs = self.last_heartbeat_unix.load(Ordering::Relaxed);
        DateTime::<Utc>::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
    }

    /// Return `true` when the last heartbeat is younger than
    /// `timeout_secs`. Wait-free.
    pub fn is_alive(&self, timeout_secs: u64) -> bool {
        let hb = self.last_heartbeat_unix.load(Ordering::Relaxed);
        let now = Utc::now().timestamp();
        let age = now.saturating_sub(hb);
        // `timeout_secs` clamped to the i64 range — values above that
        // mean "effectively never expires", which is the sensible
        // reading.
        let bound = i64::try_from(timeout_secs).unwrap_or(i64::MAX);
        age < bound
    }

    /// Last-known UDP source of the WireGuard peer.
    pub async fn peer_addr(&self) -> Option<SocketAddr> {
        *self.peer_addr.read().await
    }

    /// Update the last-known peer source address. Called by the
    /// WireGuard listener whenever a packet arrives.
    pub async fn set_peer_addr(&self, addr: SocketAddr) {
        *self.peer_addr.write().await = Some(addr);
    }

    /// Encapsulate an inner IP packet, producing a WireGuard message
    /// ready to send back to the peer.
    ///
    /// The returned [`TunnResult`] borrows `dst` (not the inner
    /// `Tunn`), so the mutex guard is released before this function
    /// returns.
    pub async fn encapsulate<'a>(&self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        let mut tunn = self.wg.lock().await;
        tunn.encapsulate(src, dst)
    }

    /// Decapsulate a WireGuard message received from the peer.
    pub async fn decapsulate<'a>(
        &self,
        src_addr: Option<std::net::IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        let mut tunn = self.wg.lock().await;
        tunn.decapsulate(src_addr, datagram, dst)
    }

    /// Drive boringtun's internal timers (rekey, keepalive). Should
    /// be called by the WireGuard listener on a periodic tick.
    pub async fn update_timers<'a>(&self, dst: &'a mut [u8]) -> TunnResult<'a> {
        let mut tunn = self.wg.lock().await;
        tunn.update_timers(dst)
    }

    /// Accumulate bytes proxied client→public.
    pub fn record_bytes_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
    }

    /// Accumulate bytes proxied public→client.
    pub fn record_bytes_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
    }
}

/// Why a [`TunnelRegistry::register`] call failed.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    /// The subdomain was already in use by another live tunnel.
    #[error("subdomain already in use: {0}")]
    SubdomainTaken(String),
    /// The supplied tunnel id was already registered. Indicates the
    /// caller is generating non-unique ids.
    #[error("tunnel id already in use: {0}")]
    IdTaken(String),
    /// Another live tunnel is already using the same client public key.
    /// Two distinct WireGuard peers with the same static public key
    /// cannot share one server — handshake routing would be ambiguous.
    #[error("client public key already in use")]
    PublicKeyTaken,
    /// The server has allocated `MAX_WG_INDEX + 1` indexes already and
    /// can't safely hand out another one.
    #[error("wg-index space exhausted")]
    IndexExhausted,
    /// Constructing the `boringtun::noise::Tunn` failed (typically a
    /// malformed client public key).
    #[error(transparent)]
    Wg(#[from] PortshieldError),
}

/// Multi-index registry of live tunnels.
pub struct TunnelRegistry {
    /// `id` → tunnel.
    by_id: DashMap<String, Arc<ActiveTunnel>>,
    /// `subdomain` → `id`. The Entry API on this map serves as the
    /// authoritative subdomain reservation.
    by_subdomain: DashMap<String, String>,
    /// `client_vpn_ip` → `id`.
    by_ip: DashMap<Ipv4Addr, String>,
    /// `wg_index` → `id`. Used by the WireGuard listener to route
    /// incoming data / handshake-response / cookie packets in O(1).
    by_wg_index: DashMap<u32, String>,
    /// `client public key (32 raw bytes)` → `id`. Used by the listener
    /// to route handshake initiations (which don't carry a receiver
    /// index because the initiator doesn't know one yet).
    by_client_pubkey: DashMap<[u8; 32], String>,
    /// Monotonic allocator for the boringtun session index. Never
    /// reused for the lifetime of the process; capped at
    /// [`MAX_WG_INDEX`] so the 24-bit/8-bit split that boringtun
    /// encodes into the wire `receiver_idx` field stays inside `u32`.
    next_wg_index: AtomicU32,
}

impl TunnelRegistry {
    /// Construct an empty registry. Wrap in `Arc` at the call site;
    /// the registry is `Send + Sync` already.
    pub fn new() -> Self {
        Self {
            by_id: DashMap::new(),
            by_subdomain: DashMap::new(),
            by_ip: DashMap::new(),
            by_wg_index: DashMap::new(),
            by_client_pubkey: DashMap::new(),
            next_wg_index: AtomicU32::new(0),
        }
    }

    /// Convenience wrapper that returns an `Arc<Self>` for callers
    /// that share the registry across tasks.
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::new())
    }

    /// Register a new tunnel.
    ///
    /// Reserves the subdomain via DashMap's `Entry` API first; if any
    /// subsequent step fails, *every* reservation made so far is
    /// rolled back. Returns the `Arc<ActiveTunnel>` ready for use by
    /// the listener and proxy.
    pub fn register(
        &self,
        server_keys: &WireGuardKeypair,
        spec: TunnelSpec,
    ) -> Result<Arc<ActiveTunnel>, RegistryError> {
        // 1. Reserve the subdomain atomically.
        let sub_entry = match self.by_subdomain.entry(spec.subdomain.clone()) {
            Entry::Vacant(v) => v.insert_entry(spec.id.clone()),
            Entry::Occupied(_) => {
                return Err(RegistryError::SubdomainTaken(spec.subdomain));
            }
        };
        // Drop the entry guard so we don't hold the shard lock across
        // potentially-slow Tunn construction below.
        drop(sub_entry);

        // 2. Allocate a wg-index. Monotonic; never reused. Cap at
        //    `MAX_WG_INDEX` so boringtun's `index << 8` encoding fits
        //    in u32.
        let wg_index = self.next_wg_index.fetch_add(1, Ordering::Relaxed);
        if wg_index > MAX_WG_INDEX {
            self.by_subdomain.remove(&spec.subdomain);
            return Err(RegistryError::IndexExhausted);
        }

        // 3. Build the tunnel. On failure, undo the subdomain
        //    reservation so the slot is freed for the next attempt.
        let tunnel = match ActiveTunnel::new(&spec, server_keys, wg_index) {
            Ok(t) => t,
            Err(e) => {
                self.by_subdomain.remove(&spec.subdomain);
                return Err(RegistryError::Wg(e));
            }
        };

        // 4. Reserve the client pubkey index BEFORE inserting into the
        //    other indexes — a duplicate pubkey is unrecoverable
        //    (handshake routing would be ambiguous) and rolling back
        //    after we've published into `by_id` would be observable to
        //    other threads.
        match self.by_client_pubkey.entry(tunnel.client_public_key_bytes) {
            Entry::Vacant(v) => {
                v.insert(spec.id.clone());
            }
            Entry::Occupied(_) => {
                self.by_subdomain.remove(&spec.subdomain);
                return Err(RegistryError::PublicKeyTaken);
            }
        }

        // 5. Refuse duplicate ids without polluting the other indexes.
        match self.by_id.entry(spec.id.clone()) {
            Entry::Vacant(v) => {
                v.insert(Arc::clone(&tunnel));
            }
            Entry::Occupied(_) => {
                self.by_subdomain.remove(&spec.subdomain);
                self.by_client_pubkey
                    .remove(&tunnel.client_public_key_bytes);
                return Err(RegistryError::IdTaken(spec.id));
            }
        }

        // 6. Populate the IP index. `Ipv4Addr` collisions shouldn't
        //    happen if `IpPool` is the only allocator, but we still
        //    refuse to clobber an existing entry.
        if self
            .by_ip
            .insert(spec.client_vpn_ip, spec.id.clone())
            .is_some()
        {
            self.by_id.remove(&spec.id);
            self.by_subdomain.remove(&spec.subdomain);
            self.by_client_pubkey
                .remove(&tunnel.client_public_key_bytes);
            return Err(RegistryError::Wg(PortshieldError::WireGuard(format!(
                "vpn ip already in use: {}",
                spec.client_vpn_ip
            ))));
        }

        // 7. Finally, the wg-index index. Insertion can't fail because
        //    each call to `register` got a unique value from `fetch_add`
        //    — but we assert that with `entry().or_insert` and roll
        //    back the impossible case for completeness.
        match self.by_wg_index.entry(wg_index) {
            Entry::Vacant(v) => {
                v.insert(spec.id.clone());
            }
            Entry::Occupied(_) => {
                self.by_id.remove(&spec.id);
                self.by_subdomain.remove(&spec.subdomain);
                self.by_ip.remove(&spec.client_vpn_ip);
                self.by_client_pubkey
                    .remove(&tunnel.client_public_key_bytes);
                return Err(RegistryError::Wg(PortshieldError::WireGuard(format!(
                    "wg_index collision: {wg_index} (this should be impossible)"
                ))));
            }
        }

        Ok(tunnel)
    }

    /// Remove a tunnel by id, returning the removed `Arc` so the
    /// caller can run shutdown / metrics-flush logic on the exact
    /// instance that left the registry.
    ///
    /// All five indexes are cleared. The `wg_index` itself is *not*
    /// returned to the allocator — see [`Self::next_wg_index`] for
    /// rationale (boringtun forbids reuse among live sessions; we
    /// extend that discipline to the entire process lifetime).
    pub fn remove(&self, id: &str) -> Option<Arc<ActiveTunnel>> {
        let (_, tunnel) = self.by_id.remove(id)?;
        self.by_subdomain.remove(&tunnel.subdomain);
        self.by_ip.remove(&tunnel.client_vpn_ip);
        self.by_wg_index.remove(&tunnel.wg_index);
        self.by_client_pubkey
            .remove(&tunnel.client_public_key_bytes);
        Some(tunnel)
    }

    /// Look up a tunnel by id.
    pub fn by_id(&self, id: &str) -> Option<Arc<ActiveTunnel>> {
        self.by_id.get(id).map(|r| Arc::clone(r.value()))
    }

    /// Look up a tunnel by subdomain.
    pub fn by_subdomain(&self, sub: &str) -> Option<Arc<ActiveTunnel>> {
        let id = self.by_subdomain.get(sub)?.value().clone();
        self.by_id(&id)
    }

    /// Look up a tunnel by VPN IP.
    pub fn by_ip(&self, ip: Ipv4Addr) -> Option<Arc<ActiveTunnel>> {
        let id = self.by_ip.get(&ip)?.value().clone();
        self.by_id(&id)
    }

    /// Look up a tunnel by its 24-bit wg-index. Used by the WireGuard
    /// listener for data, handshake-response, and cookie packets,
    /// whose `receiver_idx` field carries `(wg_index << 8) | session`.
    /// The caller passes the high 24 bits.
    pub fn by_wg_index(&self, wg_index: u32) -> Option<Arc<ActiveTunnel>> {
        let id = self.by_wg_index.get(&wg_index)?.value().clone();
        self.by_id(&id)
    }

    /// Look up a tunnel by the raw 32-byte client static public key.
    /// Used by the WireGuard listener for handshake initiations,
    /// which carry the initiator's static public key (encrypted with
    /// the responder's static key) but no `receiver_idx`.
    pub fn by_client_pubkey(&self, key: &[u8; 32]) -> Option<Arc<ActiveTunnel>> {
        let id = self.by_client_pubkey.get(key)?.value().clone();
        self.by_id(&id)
    }

    /// Snapshot every live tunnel. Used by the periodic timer task
    /// that drives `Tunn::update_timers` for rekey / keepalive.
    /// Allocates — callers should hold this for the duration of one
    /// timer tick only.
    pub fn snapshot(&self) -> Vec<Arc<ActiveTunnel>> {
        self.by_id.iter().map(|e| Arc::clone(e.value())).collect()
    }

    /// `true` when `sub` is currently registered. Useful for the
    /// random-subdomain generator's collision check.
    pub fn subdomain_exists(&self, sub: &str) -> bool {
        self.by_subdomain.contains_key(sub)
    }

    /// Count of live tunnels.
    pub fn count(&self) -> usize {
        self.by_id.len()
    }

    /// Drop tunnels whose last heartbeat is older than `timeout_secs`.
    ///
    /// The eviction is identity-checked: between the staleness scan
    /// and the actual removal, the same id may have been re-issued.
    /// We only remove an entry when the `Arc` we sampled is still
    /// pointer-equal to the current registry entry.
    ///
    /// Returns the `Arc`s for every tunnel that was actually
    /// removed. The caller is expected to run additional cleanup on
    /// each (token-tracker forget, metrics flush, etc.) — the
    /// registry deliberately knows nothing about higher-level state.
    pub fn evict_stale(&self, timeout_secs: u64) -> Vec<Arc<ActiveTunnel>> {
        // Snapshot ids and their current Arcs.
        let candidates: Vec<(String, Arc<ActiveTunnel>)> = self
            .by_id
            .iter()
            .filter_map(|e| {
                let t = Arc::clone(e.value());
                if !t.is_alive(timeout_secs) {
                    Some((e.key().clone(), t))
                } else {
                    None
                }
            })
            .collect();

        let mut evicted = Vec::with_capacity(candidates.len());
        for (id, sampled) in candidates {
            // Only remove if the registry still holds the *same*
            // tunnel — guards against a re-registration with the
            // same id between scan and removal.
            let still_same = self
                .by_id
                .get(&id)
                .map(|r| Arc::ptr_eq(r.value(), &sampled))
                .unwrap_or(false);
            if still_same {
                tracing::info!(tunnel_id = %id, "Evicting stale tunnel");
                if let Some(t) = self.remove(&id) {
                    evicted.push(t);
                }
            }
        }
        evicted
    }
}

impl Default for TunnelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: &str, sub: &str, ip_octet: u8) -> TunnelSpec {
        let client = WireGuardKeypair::generate();
        TunnelSpec {
            id: id.into(),
            subdomain: sub.into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: client.public_base64(),
            client_vpn_ip: Ipv4Addr::new(10, 0, 0, ip_octet),
            local_port: 3000,
        }
    }

    #[test]
    fn register_and_lookup_by_all_indexes() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let t = reg.register(&server, spec("t-1", "myapp", 5)).unwrap();
        assert_eq!(t.id, "t-1");
        assert!(reg.by_id("t-1").is_some());
        assert!(reg.by_subdomain("myapp").is_some());
        assert!(reg.by_ip(Ipv4Addr::new(10, 0, 0, 5)).is_some());
        assert!(reg.subdomain_exists("myapp"));
        assert_eq!(reg.count(), 1);
    }

    #[test]
    fn register_rejects_duplicate_subdomain() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        reg.register(&server, spec("a", "shared", 5)).unwrap();
        let err = reg
            .register(&server, spec("b", "shared", 6))
            .expect_err("must reject duplicate subdomain");
        assert!(matches!(err, RegistryError::SubdomainTaken(_)));
        // Nothing leaked into the other indexes.
        assert!(reg.by_id("b").is_none());
        assert!(reg.by_ip(Ipv4Addr::new(10, 0, 0, 6)).is_none());
        assert_eq!(reg.count(), 1);
    }

    #[test]
    fn register_rejects_duplicate_id() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        reg.register(&server, spec("dup", "first", 5)).unwrap();
        let err = reg
            .register(&server, spec("dup", "second", 6))
            .expect_err("must reject duplicate id");
        assert!(matches!(err, RegistryError::IdTaken(_)));
        // The "second" subdomain reservation was rolled back.
        assert!(!reg.subdomain_exists("second"));
        assert_eq!(reg.count(), 1);
    }

    #[test]
    fn register_rolls_back_on_bad_pubkey() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let bad = TunnelSpec {
            id: "z".into(),
            subdomain: "ghost".into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: "definitely-not-base64!!!".into(),
            client_vpn_ip: Ipv4Addr::new(10, 0, 0, 5),
            local_port: 3000,
        };
        let err = reg.register(&server, bad).expect_err("must fail");
        assert!(matches!(err, RegistryError::Wg(_)));
        // The subdomain reservation must have been rolled back.
        assert!(!reg.subdomain_exists("ghost"));
        assert!(reg.by_id("z").is_none());
    }

    #[test]
    fn remove_clears_every_index_and_returns_tunnel() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let inserted = reg.register(&server, spec("t-1", "x", 6)).unwrap();
        let wg_index = inserted.wg_index;
        let pubkey = inserted.client_public_key_bytes;
        let removed = reg.remove("t-1").expect("must return removed tunnel");
        assert!(Arc::ptr_eq(&inserted, &removed));
        assert!(reg.by_id("t-1").is_none());
        assert!(reg.by_subdomain("x").is_none());
        assert!(reg.by_ip(Ipv4Addr::new(10, 0, 0, 6)).is_none());
        assert!(reg.by_wg_index(wg_index).is_none());
        assert!(reg.by_client_pubkey(&pubkey).is_none());
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn by_wg_index_and_by_client_pubkey_resolve_to_the_same_tunnel() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let inserted = reg.register(&server, spec("by-idx", "idxsub", 20)).unwrap();

        let by_idx = reg.by_wg_index(inserted.wg_index).expect("wg_index lookup");
        assert!(Arc::ptr_eq(&inserted, &by_idx));

        let by_pk = reg
            .by_client_pubkey(&inserted.client_public_key_bytes)
            .expect("pubkey lookup");
        assert!(Arc::ptr_eq(&inserted, &by_pk));
    }

    #[test]
    fn by_wg_index_misses_return_none() {
        let reg = TunnelRegistry::new();
        assert!(reg.by_wg_index(0).is_none());
        assert!(reg.by_wg_index(MAX_WG_INDEX).is_none());
    }

    #[test]
    fn by_client_pubkey_misses_return_none() {
        let reg = TunnelRegistry::new();
        assert!(reg.by_client_pubkey(&[0u8; 32]).is_none());
    }

    #[test]
    fn register_rejects_duplicate_client_pubkey() {
        // Two registrations with the same client public key are
        // ambiguous for handshake routing — boringtun looks up the
        // initiator by pubkey, and we'd have no way to pick a Tunn.
        // The registry refuses the second registration and rolls back
        // the subdomain reservation it took along the way.
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let client = WireGuardKeypair::generate();
        let shared_pub_b64 = client.public_base64();

        let first = TunnelSpec {
            id: "first".into(),
            subdomain: "one".into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: shared_pub_b64.clone(),
            client_vpn_ip: Ipv4Addr::new(10, 0, 0, 50),
            local_port: 3000,
        };
        reg.register(&server, first).unwrap();

        let second = TunnelSpec {
            id: "second".into(),
            subdomain: "two".into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: shared_pub_b64,
            client_vpn_ip: Ipv4Addr::new(10, 0, 0, 51),
            local_port: 3000,
        };
        let err = reg
            .register(&server, second)
            .expect_err("must reject duplicate pubkey");
        assert!(matches!(err, RegistryError::PublicKeyTaken));
        // The failed registration must not have leaked any state.
        assert!(reg.by_id("second").is_none());
        assert!(!reg.subdomain_exists("two"));
        assert!(reg.by_ip(Ipv4Addr::new(10, 0, 0, 51)).is_none());
        assert_eq!(reg.count(), 1);
    }

    #[test]
    fn snapshot_returns_every_live_tunnel() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        assert!(reg.snapshot().is_empty());
        reg.register(&server, spec("s1", "snapa", 30)).unwrap();
        reg.register(&server, spec("s2", "snapb", 31)).unwrap();
        reg.register(&server, spec("s3", "snapc", 32)).unwrap();
        let snap = reg.snapshot();
        assert_eq!(snap.len(), 3);
        let mut ids: Vec<&str> = snap.iter().map(|t| t.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec!["s1", "s2", "s3"]);
    }

    #[test]
    fn snapshot_excludes_removed_tunnels() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        reg.register(&server, spec("keep", "keepme", 40)).unwrap();
        reg.register(&server, spec("drop", "dropme", 41)).unwrap();
        reg.remove("drop");
        let snap = reg.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].id, "keep");
    }

    #[test]
    fn wg_index_exhausted_returns_clear_error() {
        // Bumping the allocator just past MAX_WG_INDEX should make the
        // next register call refuse rather than silently mint an index
        // that boringtun can't encode.
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        reg.next_wg_index.store(MAX_WG_INDEX + 1, Ordering::Relaxed);
        let err = reg
            .register(&server, spec("never", "never", 60))
            .expect_err("must refuse when index space exhausted");
        assert!(matches!(err, RegistryError::IndexExhausted));
        // Nothing must have leaked into the indexes.
        assert!(reg.by_id("never").is_none());
        assert!(!reg.subdomain_exists("never"));
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn remove_missing_returns_none() {
        let reg = TunnelRegistry::new();
        assert!(reg.remove("nothing-here").is_none());
    }

    #[test]
    fn missing_lookups_return_none() {
        let reg = TunnelRegistry::new();
        assert!(reg.by_id("nope").is_none());
        assert!(reg.by_subdomain("nope").is_none());
        assert!(reg.by_ip(Ipv4Addr::new(10, 0, 0, 99)).is_none());
    }

    #[test]
    fn heartbeat_keeps_tunnel_alive() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let t = reg.register(&server, spec("hb", "hb", 7)).unwrap();
        assert!(t.is_alive(1));
        t.update_heartbeat();
        assert!(t.is_alive(1));
    }

    #[test]
    fn evict_stale_removes_old_tunnels_and_reports_them() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let t = reg.register(&server, spec("stale", "old", 8)).unwrap();
        // Backdate the heartbeat by 2 minutes.
        t.last_heartbeat_unix
            .store(Utc::now().timestamp() - 120, Ordering::Relaxed);
        let evicted = reg.evict_stale(60);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].id, "stale");
        assert!(Arc::ptr_eq(&evicted[0], &t));
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn evict_stale_keeps_fresh_tunnels() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        reg.register(&server, spec("fresh", "new", 9)).unwrap();
        let evicted = reg.evict_stale(60);
        assert!(evicted.is_empty());
        assert_eq!(reg.count(), 1);
    }

    #[test]
    fn evict_stale_is_safe_on_empty_registry() {
        let reg = TunnelRegistry::new();
        let evicted = reg.evict_stale(60);
        assert!(evicted.is_empty());
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn evict_stale_evicts_only_the_stale_subset() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let stale = reg.register(&server, spec("a-stale", "a", 10)).unwrap();
        let fresh = reg.register(&server, spec("b-fresh", "b", 11)).unwrap();
        stale
            .last_heartbeat_unix
            .store(Utc::now().timestamp() - 999, Ordering::Relaxed);
        let evicted = reg.evict_stale(60);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].id, "a-stale");
        assert_eq!(reg.count(), 1);
        assert!(reg.by_id("b-fresh").is_some());
        // The fresh Arc the caller still holds is unaffected.
        assert!(fresh.is_alive(60));
    }

    #[test]
    fn byte_counters_accumulate() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let t = reg.register(&server, spec("c", "bytes", 10)).unwrap();
        t.record_bytes_in(100);
        t.record_bytes_in(50);
        t.record_bytes_out(25);
        assert_eq!(t.bytes_in.load(Ordering::Relaxed), 150);
        assert_eq!(t.bytes_out.load(Ordering::Relaxed), 25);
    }

    #[tokio::test]
    async fn peer_addr_is_recorded() {
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let t = reg.register(&server, spec("p", "peer", 11)).unwrap();
        assert!(t.peer_addr().await.is_none());
        let addr: SocketAddr = "203.0.113.5:51820".parse().unwrap();
        t.set_peer_addr(addr).await;
        assert_eq!(t.peer_addr().await, Some(addr));
    }

    #[tokio::test]
    async fn encapsulate_produces_handshake_init() {
        // The very first encapsulate call on a fresh tunnel returns
        // a WriteToNetwork variant carrying the handshake initiation
        // packet (148 bytes). This single test catches: key clamping
        // mistakes, wrong wg_index handling, missing keepalive arg,
        // and boringtun feature-flag regressions.
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        let t = reg.register(&server, spec("hs", "hs", 12)).unwrap();
        let mut dst = vec![0u8; 1500];
        let result = t.encapsulate(&[], &mut dst).await;
        match result {
            TunnResult::WriteToNetwork(buf) => {
                assert_eq!(
                    buf.len(),
                    148,
                    "WireGuard handshake init is exactly 148 bytes"
                );
            }
            other => panic!("expected handshake init packet, got {other:?}"),
        }
    }

    #[test]
    fn concurrent_register_same_subdomain_exactly_one_wins() {
        use std::sync::Arc as StdArc;
        use std::thread;

        let server = StdArc::new(WireGuardKeypair::generate());
        let reg = StdArc::new(TunnelRegistry::new());
        let mut handles = vec![];
        for n in 0..16 {
            let server = StdArc::clone(&server);
            let reg = StdArc::clone(&reg);
            handles.push(thread::spawn(move || {
                let s = spec(
                    &format!("id-{n}"),
                    "race",
                    // Each thread picks a distinct VPN IP so the
                    // failure can only be on the subdomain.
                    20 + n as u8,
                );
                reg.register(&server, s).is_ok()
            }));
        }
        let wins: usize = handles
            .into_iter()
            .map(|h| h.join().unwrap() as usize)
            .sum();
        assert_eq!(wins, 1, "exactly one thread should win the subdomain");
        assert_eq!(reg.count(), 1);
    }

    #[test]
    fn wg_index_is_monotonic_across_evictions() {
        // After an eviction and a re-registration, the wg_index must
        // not be reused (boringtun requires uniqueness among live
        // sessions). We can't observe the index directly, but we can
        // observe `next_wg_index` monotonically increments — the
        // critical invariant.
        let server = WireGuardKeypair::generate();
        let reg = TunnelRegistry::new();
        for n in 0..5 {
            reg.register(
                &server,
                spec(&format!("t{n}"), &format!("s{n}"), 20 + n as u8),
            )
            .unwrap();
        }
        let before = reg.next_wg_index.load(Ordering::Relaxed);
        for n in 0..5 {
            reg.remove(&format!("t{n}"));
        }
        // Index does NOT roll back on removal.
        assert_eq!(reg.next_wg_index.load(Ordering::Relaxed), before);
        reg.register(&server, spec("reborn", "reborn", 50)).unwrap();
        // And advances on subsequent registration.
        assert_eq!(reg.next_wg_index.load(Ordering::Relaxed), before + 1);
    }
}
