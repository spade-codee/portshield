//! Stale-tunnel cleanup task.
//!
//! Sweeps the [`portshield_core::TunnelRegistry`] on a fixed cadence
//! and drops every tunnel whose last heartbeat is older than
//! `config.tunnel_timeout_secs`. The CLI is expected to call
//! `PUT /api/v1/tunnels/{id}/heartbeat` every ~30 seconds; a tunnel
//! that misses the timeout (default 60 s) is assumed to have crashed,
//! lost network, or quit without sending `DELETE`.
//!
//! Each removed tunnel also has its token-tracker ownership entry
//! forgotten so the owning token's quota frees up immediately. The
//! VPN-IP and wg-index slots, by design, are *not* returned to their
//! allocators — both are monotonic and never reused for the lifetime
//! of the process (see [`portshield_core::IpPool`] /
//! [`portshield_core::TunnelRegistry::next_wg_index`] rationale).
//!
//! The eviction work itself is split into two functions:
//!
//! - [`evict_once`] — one synchronous pass. Public so tests can drive
//!   it without waiting for the timer.
//! - [`run`] — the long-lived async loop. Wraps [`evict_once`] in a
//!   `tokio::time::interval`.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::ServerState;

/// How often the eviction loop wakes up.
///
/// Chosen as a fraction of the default
/// `tunnel_timeout_secs = 60` so a typical stale tunnel is reaped
/// within ~10 seconds of its deadline. Operators who lengthen the
/// timeout don't gain much from changing this — the constant cost
/// of one DashMap scan is negligible at the tunnel counts the server
/// is designed for.
pub const EVICTION_TICK: Duration = Duration::from_secs(10);

/// Spawn the eviction task. The returned [`JoinHandle`] can be
/// dropped — the task lives as long as the runtime; explicit
/// shutdown coordination will be wired in when the server gets a
/// graceful-shutdown path.
pub fn spawn(state: Arc<ServerState>) -> JoinHandle<()> {
    tokio::spawn(run(state, EVICTION_TICK))
}

/// The eviction loop body. Exposed for tests that want to drive the
/// loop with a custom tick interval.
pub async fn run(state: Arc<ServerState>, tick: Duration) {
    let mut interval = tokio::time::interval(tick);
    // If the executor falls behind (a CPU spike, a long lock hold),
    // collapse missed ticks into a single delayed one instead of
    // racing through a burst of evictions.
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tracing::info!(?tick, "Eviction loop started");
    loop {
        interval.tick().await;
        evict_once(&state);
    }
}

/// Run one eviction pass. Removes stale tunnels from the registry
/// and forgets their token-tracker ownership entries.
///
/// Safe to call concurrently with `register` / `remove` / lookups —
/// every step is built on the same DashMap operations the registry
/// uses internally.
pub fn evict_once(state: &ServerState) {
    let evicted = state
        .tunnels
        .evict_stale(state.config.tunnel_timeout_secs);
    if evicted.is_empty() {
        return;
    }
    for tunnel in &evicted {
        state.tokens.forget(&tunnel.id);
        // Mirror the API-side delete path: clear the transport entry
        // so the proxy stops trying to dial a dead tunnel.
        state.transport.deregister_bridge(tunnel.client_vpn_ip);
        // And shut down the public TCP forwarder (if this was a TCP
        // tunnel), releasing the public port back to the pool.
        if let Some((_, (_handle, port))) = state.tcp_forwarders.remove(&tunnel.id) {
            state.tcp_port_pool.release(port);
        }
    }
    tracing::info!(count = evicted.len(), "Evicted stale tunnels");
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;
    use std::time::Duration;

    use chrono::Utc;
    use portshield_common::protocol::TunnelType;
    use portshield_core::TunnelSpec;

    /// Register a single tunnel against `state` under `token`. The
    /// `Arc<ActiveTunnel>` is returned so tests can backdate the
    /// heartbeat or assert identity later.
    fn register(
        state: &ServerState,
        token: &str,
        id: &str,
        sub: &str,
        ip_octet: u8,
    ) -> Arc<portshield_core::ActiveTunnel> {
        let client = portshield_core::WireGuardKeypair::generate();
        let spec = TunnelSpec {
            id: id.into(),
            subdomain: sub.into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: client.public_base64(),
            client_vpn_ip: Ipv4Addr::new(10, 0, 0, ip_octet),
            local_port: 3000,
        };
        let t = state
            .tunnels
            .register(&state.server_keys, spec)
            .expect("register");
        state.tokens.record(token.to_string(), id.to_string());
        t
    }

    /// Stamp `t`'s heartbeat at `secs` seconds ago.
    fn backdate(t: &portshield_core::ActiveTunnel, secs: i64) {
        t.set_last_heartbeat_for_test(Utc::now().timestamp() - secs);
    }

    #[test]
    fn evict_once_removes_stale_tunnel_and_forgets_token_owner() {
        let state = ServerState::for_test(vec!["tok".into()]);
        let t = register(&state, "tok", "stale", "sub", 5);
        // `tunnel_timeout_secs` defaults to 60; backdate well past it.
        backdate(&t, 120);
        assert_eq!(state.tunnels.count(), 1);
        assert_eq!(state.tokens.active_count("tok"), 1);

        evict_once(&state);

        assert_eq!(state.tunnels.count(), 0);
        assert_eq!(state.tokens.active_count("tok"), 0);
        // The id-level ownership pointer is gone too.
        assert!(state.tokens.owner("stale").is_none());
    }

    #[test]
    fn evict_once_leaves_fresh_tunnel_alone() {
        let state = ServerState::for_test(vec!["tok".into()]);
        let _t = register(&state, "tok", "fresh", "sub", 5);
        evict_once(&state);
        assert_eq!(state.tunnels.count(), 1);
        assert_eq!(state.tokens.active_count("tok"), 1);
    }

    #[test]
    fn evict_once_is_a_noop_on_empty_registry() {
        let state = ServerState::for_test(vec!["tok".into()]);
        evict_once(&state);
        assert_eq!(state.tunnels.count(), 0);
    }

    #[test]
    fn evict_once_only_evicts_the_stale_subset() {
        // Stale-and-fresh tunnels owned by the *same* token: the
        // stale one must be reaped and the token's quota must reflect
        // the surviving tunnel only.
        let state = ServerState::for_test(vec!["tok".into()]);
        let stale = register(&state, "tok", "a", "asub", 5);
        let _fresh = register(&state, "tok", "b", "bsub", 6);
        backdate(&stale, 999);

        evict_once(&state);

        assert_eq!(state.tunnels.count(), 1);
        assert_eq!(state.tokens.active_count("tok"), 1);
        assert!(state.tunnels.by_id("b").is_some());
        assert!(state.tunnels.by_id("a").is_none());
    }

    #[tokio::test]
    async fn run_loop_evicts_on_tick() {
        // End-to-end: spawn the loop with a very short tick, register
        // a backdated tunnel, and verify the loop reaps it within a
        // bounded wait. Tests the wiring (interval, tick cadence,
        // evict_once call) without depending on real wall-clock time.
        let state = Arc::new(ServerState::for_test(vec!["tok".into()]));
        let t = register(&state, "tok", "stale", "sub", 5);
        backdate(&t, 999);
        assert_eq!(state.tunnels.count(), 1);

        let handle = tokio::spawn(run(Arc::clone(&state), Duration::from_millis(50)));

        // Poll up to ~500 ms — the first tick fires immediately, so
        // realistically this completes on the first iteration.
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        loop {
            if state.tunnels.count() == 0 {
                break;
            }
            if std::time::Instant::now() > deadline {
                panic!(
                    "eviction loop did not reap a stale tunnel within deadline"
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(state.tokens.active_count("tok"), 0);
        handle.abort();
    }
}
