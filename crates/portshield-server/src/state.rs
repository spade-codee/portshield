//! Shared server state.
//!
//! Everything the control plane, the WireGuard listener, and the proxy
//! need lives on [`ServerState`] and is handed out as an axum
//! `State<Arc<ServerState>>`. The fields are intentionally read-only
//! after boot — mutability is encapsulated inside the per-field types
//! (atomics, dashmaps, mutexes) so we never have to reach for an outer
//! `RwLock<ServerState>`.

use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;
use portshield_common::config::ServerConfig;
use portshield_core::{IpPool, TcpPortPool, TunnelRegistry, WireGuardKeypair};
use portshield_proxy::{BridgeHandle, ForwarderShutdown, WireGuardTransport};

use crate::auth::TokenTracker;
use crate::rate_limit::RateLimiter;

/// All long-lived server state. Wrap in [`Arc`] before sharing.
pub struct ServerState {
    /// Parsed and validated server configuration. Immutable after boot.
    pub config: ServerConfig,
    /// Server's long-lived WireGuard keypair.
    pub server_keys: Arc<WireGuardKeypair>,
    /// VPN-IP allocator (monotonic).
    pub ip_pool: Arc<IpPool>,
    /// Active-tunnel registry, indexed by id / subdomain / VPN IP.
    pub tunnels: Arc<TunnelRegistry>,
    /// Token quota + ownership tracker.
    pub tokens: Arc<TokenTracker>,
    /// Per-token sliding-window registration rate limit.
    pub rate_limiter: Arc<RateLimiter>,
    /// The smoltcp bridge for the server's VPN address. The control
    /// plane registers each new tunnel's `client_vpn_ip` against this
    /// bridge in [`Self::transport`] so the proxy can dial it. `None`
    /// in tests that don't touch the data plane.
    pub bridge: Option<BridgeHandle>,
    /// Transport used by the HTTP / TCP proxies to obtain a byte
    /// stream into a tunneled peer. Populated lazily as tunnels
    /// register; depopulated on delete / eviction.
    pub transport: Arc<WireGuardTransport>,
    /// Public TCP-port allocator. Hands out one port per
    /// [`portshield_common::protocol::TunnelType::Tcp`] tunnel from the
    /// operator-configured range. `None` only when the configured range
    /// was rejected by [`TcpPortPool::new`] — `ServerState::new` panics
    /// on that path because [`ServerConfig::validate`] already prevents
    /// it, so by the time we get here the range is well-formed.
    pub tcp_port_pool: Arc<TcpPortPool>,
    /// Per-tunnel TCP forwarder handles, keyed by tunnel id. The
    /// `u16` is the public port the listener bound — kept alongside
    /// the handle so eviction / delete can return it to the pool
    /// without a parallel map. Removing the entry from the map
    /// triggers `ForwarderShutdown::drop`, which stops new accepts;
    /// in-flight copies finish naturally.
    pub tcp_forwarders: Arc<DashMap<String, (ForwarderShutdown, u16)>>,
    /// Process start instant — used to compute `/api/v1/health.uptime`.
    pub started_at: Instant,
}

impl ServerState {
    /// Build a [`ServerState`] from a validated config and a server
    /// keypair. The keypair is taken by value so the caller can't
    /// retain a separate handle to it; downstream code reaches it
    /// through `server_keys`. The `bridge` is the smoltcp bridge for
    /// the server's VPN address — `None` produces a state with no
    /// data-plane wiring, suitable for control-plane-only tests.
    pub fn new(
        config: ServerConfig,
        server_keys: WireGuardKeypair,
        bridge: Option<BridgeHandle>,
    ) -> Self {
        // `ServerConfig::validate` already rejects an inverted range, so
        // this should only ever fire if the caller skipped validation —
        // crashing here surfaces that bug at boot rather than at the
        // first TCP-tunnel register.
        let tcp_port_pool =
            TcpPortPool::new(config.tcp_port_range_start, config.tcp_port_range_end)
                .expect("tcp port range was not validated: end < start");
        Self {
            config,
            server_keys: Arc::new(server_keys),
            ip_pool: Arc::new(IpPool::new()),
            tunnels: TunnelRegistry::shared(),
            tokens: Arc::new(TokenTracker::new()),
            rate_limiter: Arc::new(RateLimiter::default_policy()),
            bridge,
            transport: Arc::new(WireGuardTransport::new()),
            tcp_port_pool: Arc::new(tcp_port_pool),
            tcp_forwarders: Arc::new(DashMap::new()),
            started_at: Instant::now(),
        }
    }

    /// Build a state suitable for unit tests — uses the default config
    /// with the given auth tokens, a fresh keypair, and the default
    /// rate-limit policy. The data plane (bridge) is left disabled;
    /// control-plane tests don't exercise it. Production code should
    /// call [`ServerState::new`] with a config loaded from disk.
    #[cfg(test)]
    pub fn for_test(auth_tokens: Vec<String>) -> Self {
        let config = ServerConfig {
            auth_tokens,
            ..ServerConfig::default()
        };
        Self::new(config, WireGuardKeypair::generate(), None)
    }

    /// Seconds since [`Self::started_at`]. Saturating: a clock that
    /// somehow goes backwards reports `0` instead of underflowing.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Validate a bearer token against the configured list.
    pub fn is_valid_token(&self, token: &str) -> bool {
        // Linear scan over the configured token list. Token lists are
        // tiny in practice (single-digit count for the hosted server);
        // a HashSet would just complicate the toml round-trip.
        self.config.auth_tokens.iter().any(|t| t == token)
    }
}

impl std::fmt::Debug for ServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Auth tokens are secrets; never let them slip into logs via
        // `Debug`. Print only the count.
        f.debug_struct("ServerState")
            .field("config.domain", &self.config.domain)
            .field("config.control_plane_port", &self.config.control_plane_port)
            .field("config.wg_port", &self.config.wg_port)
            .field(
                "config.auth_tokens",
                &format_args!("<{} tokens>", self.config.auth_tokens.len()),
            )
            .field("server_keys", &"<keypair>")
            .field("tunnels.count", &self.tunnels.count())
            .field("uptime_secs", &self.uptime_secs())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_is_zero_immediately_after_construction() {
        let s = ServerState::for_test(vec!["secret".into()]);
        // `elapsed().as_secs()` truncates, so it's basically zero.
        assert!(s.uptime_secs() < 2);
    }

    #[test]
    fn is_valid_token_matches_configured_list() {
        let s = ServerState::for_test(vec!["abc".into(), "def".into()]);
        assert!(s.is_valid_token("abc"));
        assert!(s.is_valid_token("def"));
        assert!(!s.is_valid_token("ghi"));
        assert!(!s.is_valid_token(""));
    }

    #[test]
    fn is_valid_token_rejects_everything_when_empty() {
        let s = ServerState::for_test(vec![]);
        assert!(!s.is_valid_token(""));
        assert!(!s.is_valid_token("anything"));
    }

    #[test]
    fn debug_redacts_auth_tokens() {
        let s = ServerState::for_test(vec!["super-secret".into()]);
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(dbg.contains("<1 tokens>"));
    }
}
