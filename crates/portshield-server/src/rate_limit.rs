//! Per-token sliding-window rate limiter for tunnel registrations.
//!
//! Each token keeps a [`VecDeque`] of recent registration timestamps.
//! [`RateLimiter::allow_at`] prunes entries older than `window` and
//! refuses the call once the deque holds `limit` entries.
//!
//! The free-tier policy is "3 registrations per hour per token". A
//! denied attempt does *not* consume a slot, so a paused-and-retrying
//! client doesn't accidentally burn through its quota.
//!
//! Each token's queue lives behind a `std::sync::Mutex` (not a `tokio`
//! mutex) because the critical section is a few `Instant` comparisons
//! and a `VecDeque::push_back`. Lock contention is bounded by the
//! shard granularity of [`DashMap`].

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Default per-hour registration cap per token.
pub const DEFAULT_LIMIT: usize = 3;
/// Default sliding window length.
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(60 * 60);

/// Per-token sliding-window rate limiter.
#[derive(Debug)]
pub struct RateLimiter {
    by_token: DashMap<String, Mutex<VecDeque<Instant>>>,
    limit: usize,
    window: Duration,
}

impl RateLimiter {
    /// Construct a limiter with explicit cap and window.
    pub fn new(limit: usize, window: Duration) -> Self {
        Self {
            by_token: DashMap::new(),
            limit,
            window,
        }
    }

    /// Construct the limiter Portshield ships with by default
    /// ([`DEFAULT_LIMIT`] per [`DEFAULT_WINDOW`]).
    pub fn default_policy() -> Self {
        Self::new(DEFAULT_LIMIT, DEFAULT_WINDOW)
    }

    /// Test whether `token` may register a tunnel right now. Returns
    /// `true` and consumes a slot on success, `false` on rejection.
    pub fn allow(&self, token: &str) -> bool {
        self.allow_at(token, Instant::now())
    }

    /// Same as [`allow`], but uses an explicit clock. Public for tests;
    /// production code uses [`allow`].
    ///
    /// [`allow`]: RateLimiter::allow
    pub fn allow_at(&self, token: &str, now: Instant) -> bool {
        // `entry().or_default()` returns a guard that holds the shard
        // lock — the per-token Mutex inside is fine to lock under it.
        let entry = self
            .by_token
            .entry(token.to_string())
            .or_default();
        let mut q = entry
            .value()
            .lock()
            .expect("rate-limit mutex poisoned — another thread panicked while holding it");
        while let Some(&front) = q.front() {
            if now.duration_since(front) > self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.limit {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Configured per-token cap.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Configured window length.
    pub fn window(&self) -> Duration {
        self.window
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::default_policy()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_limit_then_blocks() {
        let rl = RateLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.allow_at("a", t0));
        assert!(rl.allow_at("a", t0));
        assert!(rl.allow_at("a", t0));
        assert!(!rl.allow_at("a", t0));
    }

    #[test]
    fn each_token_has_its_own_window() {
        let rl = RateLimiter::new(1, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.allow_at("a", t0));
        // Different token — independent budget.
        assert!(rl.allow_at("b", t0));
        assert!(!rl.allow_at("a", t0));
        assert!(!rl.allow_at("b", t0));
    }

    #[test]
    fn old_entries_are_pruned_after_window() {
        let rl = RateLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.allow_at("x", t0));
        assert!(rl.allow_at("x", t0 + Duration::from_secs(30)));
        assert!(!rl.allow_at("x", t0 + Duration::from_secs(40)));
        // Past the window — the first entry ages out, leaving one slot.
        let later = t0 + Duration::from_secs(61);
        assert!(rl.allow_at("x", later));
        // Then the second entry ages out too.
        let much_later = t0 + Duration::from_secs(120);
        assert!(rl.allow_at("x", much_later));
    }

    #[test]
    fn rejected_calls_do_not_consume_a_slot() {
        let rl = RateLimiter::new(1, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.allow_at("z", t0));
        assert!(!rl.allow_at("z", t0 + Duration::from_secs(10)));
        // After window expires, the one allowed entry ages out and we
        // can register again — proving the rejections did not also
        // count.
        let after = t0 + Duration::from_secs(61);
        assert!(rl.allow_at("z", after));
    }

    #[test]
    fn default_policy_exposes_hourly_cap() {
        let rl = RateLimiter::default_policy();
        assert_eq!(rl.limit(), DEFAULT_LIMIT);
        assert_eq!(rl.window(), DEFAULT_WINDOW);
    }

    #[test]
    fn concurrent_allow_is_consistent() {
        use std::sync::Arc;
        use std::thread;
        let rl = Arc::new(RateLimiter::new(50, Duration::from_secs(60)));
        let mut handles = vec![];
        for _ in 0..16 {
            let rl = Arc::clone(&rl);
            handles.push(thread::spawn(move || {
                let mut wins = 0;
                for _ in 0..10 {
                    if rl.allow("race") {
                        wins += 1;
                    }
                }
                wins
            }));
        }
        let total: i32 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        // 16 threads × 10 calls = 160 attempts; cap = 50.
        assert_eq!(total, 50, "exactly `limit` calls should succeed");
    }
}
