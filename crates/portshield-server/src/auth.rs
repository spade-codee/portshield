//! Token bookkeeping for the control plane.
//!
//! Two responsibilities, kept in one place so the indexes stay
//! consistent:
//!
//! - **Quota** — enforce `ServerConfig::max_tunnels_per_token` so a
//!   single token cannot pin every available VPN IP.
//! - **Ownership** — record which token registered which tunnel so
//!   subsequent heartbeat / status / delete calls can verify the bearer
//!   actually owns the resource it's trying to touch.
//!
//! Both directions are needed:
//!
//! - `token → set of tunnel ids` for the quota check on register.
//! - `tunnel id → token` for ownership checks on per-tunnel routes.
//!
//! Both indexes are kept in sync through this module's API; downstream
//! callers never mutate them directly.

use std::collections::HashSet;

use dashmap::DashMap;

/// Tracks which token owns which tunnels and how many each holds.
#[derive(Debug, Default)]
pub struct TokenTracker {
    /// `token` → set of tunnel ids it currently owns.
    by_token: DashMap<String, HashSet<String>>,
    /// `tunnel id` → owning token.
    by_tunnel: DashMap<String, String>,
}

impl TokenTracker {
    /// Construct an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently-active tunnels owned by `token`.
    pub fn active_count(&self, token: &str) -> usize {
        self.by_token.get(token).map(|s| s.len()).unwrap_or(0)
    }

    /// `true` when `token` is still below `max` active tunnels.
    pub fn can_register(&self, token: &str, max: usize) -> bool {
        self.active_count(token) < max
    }

    /// Record that `token` registered `tunnel_id`.
    ///
    /// Idempotent: re-inserting the same `(token, tunnel_id)` pair is a
    /// no-op. If `tunnel_id` was previously owned by a different token
    /// (which should never happen in practice, since tunnel ids are
    /// UUIDs allocated server-side), the prior owner's set entry is
    /// removed so the indexes stay consistent.
    pub fn record(&self, token: String, tunnel_id: String) {
        if let Some(prior) = self.by_tunnel.insert(tunnel_id.clone(), token.clone()) {
            if prior != token {
                if let Some(mut set) = self.by_token.get_mut(&prior) {
                    set.remove(&tunnel_id);
                }
            }
        }
        self.by_token
            .entry(token)
            .or_default()
            .insert(tunnel_id);
    }

    /// `true` when `token` currently owns `tunnel_id`.
    pub fn owns(&self, token: &str, tunnel_id: &str) -> bool {
        self.by_tunnel
            .get(tunnel_id)
            .map(|t| t.value() == token)
            .unwrap_or(false)
    }

    /// Owning token for `tunnel_id`, if any. Used by the eviction loop
    /// (Step 6) to clean up tracker state when a tunnel leaves the
    /// registry without an explicit `DELETE`.
    pub fn owner(&self, tunnel_id: &str) -> Option<String> {
        self.by_tunnel.get(tunnel_id).map(|t| t.value().clone())
    }

    /// Forget a tunnel from both indexes.
    pub fn forget(&self, tunnel_id: &str) {
        if let Some((_, token)) = self.by_tunnel.remove(tunnel_id) {
            if let Some(mut set) = self.by_token.get_mut(&token) {
                set.remove(tunnel_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_increments_active_count() {
        let t = TokenTracker::new();
        assert_eq!(t.active_count("a"), 0);
        t.record("a".into(), "tunnel-1".into());
        assert_eq!(t.active_count("a"), 1);
        t.record("a".into(), "tunnel-2".into());
        assert_eq!(t.active_count("a"), 2);
    }

    #[test]
    fn record_is_idempotent_for_same_pair() {
        let t = TokenTracker::new();
        t.record("a".into(), "x".into());
        t.record("a".into(), "x".into());
        assert_eq!(t.active_count("a"), 1);
    }

    #[test]
    fn can_register_respects_limit() {
        let t = TokenTracker::new();
        assert!(t.can_register("a", 2));
        t.record("a".into(), "x".into());
        assert!(t.can_register("a", 2));
        t.record("a".into(), "y".into());
        assert!(!t.can_register("a", 2));
    }

    #[test]
    fn owns_checks_exact_match() {
        let t = TokenTracker::new();
        t.record("alice".into(), "tunnel-1".into());
        assert!(t.owns("alice", "tunnel-1"));
        assert!(!t.owns("bob", "tunnel-1"));
        assert!(!t.owns("alice", "tunnel-2"));
    }

    #[test]
    fn forget_removes_from_both_indexes() {
        let t = TokenTracker::new();
        t.record("a".into(), "x".into());
        assert_eq!(t.active_count("a"), 1);
        assert!(t.owns("a", "x"));
        t.forget("x");
        assert_eq!(t.active_count("a"), 0);
        assert!(!t.owns("a", "x"));
        assert!(t.owner("x").is_none());
    }

    #[test]
    fn forget_unknown_id_is_noop() {
        let t = TokenTracker::new();
        t.forget("never-existed"); // should not panic
        assert_eq!(t.active_count("a"), 0);
    }

    #[test]
    fn owner_returns_token() {
        let t = TokenTracker::new();
        t.record("alice".into(), "x".into());
        assert_eq!(t.owner("x").as_deref(), Some("alice"));
        assert_eq!(t.owner("nope"), None);
    }

    #[test]
    fn concurrent_record_keeps_indexes_consistent() {
        use std::sync::Arc;
        use std::thread;

        let t = Arc::new(TokenTracker::new());
        let mut handles = vec![];
        for n in 0..32 {
            let t = Arc::clone(&t);
            handles.push(thread::spawn(move || {
                t.record("shared".into(), format!("tunnel-{n}"));
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(t.active_count("shared"), 32);
        for n in 0..32 {
            assert!(t.owns("shared", &format!("tunnel-{n}")));
        }
    }
}
