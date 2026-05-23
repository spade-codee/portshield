//! Lock-free VPN address allocator.
//!
//! Portshield carves clients out of `10.0.0.0/24`. The server keeps
//! `10.0.0.1` for itself, leaving `10.0.0.2` – `10.0.0.254` for
//! clients (`.255` is the broadcast address and excluded).
//!
//! [`IpPool`] hands out a fresh address each [`IpPool::allocate`]
//! call. Allocation is monotonic — released addresses are not
//! recycled. That's fine for v1: 253 simultaneous tunnels per server
//! is well past the realistic capacity of a single VPS, and skipping
//! reuse eliminates an entire class of address-confusion bugs after a
//! tunnel evicts and a new one binds.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};

/// Lowest client address inside the pool (`10.0.0.2`).
pub const POOL_FIRST_OCTET: u8 = 2;
/// Highest client address inside the pool (`10.0.0.254`).
pub const POOL_LAST_OCTET: u8 = 254;

/// Monotonic allocator handing out addresses from `10.0.0.2` upward.
pub struct IpPool {
    next: AtomicU32,
    max: u32,
}

impl Default for IpPool {
    fn default() -> Self {
        Self::new()
    }
}

impl IpPool {
    /// Construct a new pool covering `10.0.0.2`–`10.0.0.254`.
    pub fn new() -> Self {
        Self {
            next: AtomicU32::new(POOL_FIRST_OCTET as u32),
            max: POOL_LAST_OCTET as u32,
        }
    }

    /// Reserve the next free address, or `None` when the pool is
    /// exhausted.
    ///
    /// Implementation note: `fetch_add` may briefly overshoot `max`
    /// during contention, but we never publish an address past
    /// [`POOL_LAST_OCTET`] — the overshooting allocators receive
    /// `None` instead.
    pub fn allocate(&self) -> Option<Ipv4Addr> {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        if n > self.max {
            return None;
        }
        Some(Ipv4Addr::new(10, 0, 0, n as u8))
    }

    /// Approximate number of addresses still available.
    ///
    /// Saturating arithmetic so the return value is always sensible
    /// even after the pool is exhausted (returns `0`, never `1`).
    pub fn available(&self) -> u32 {
        let used = self.next.load(Ordering::Relaxed);
        // `max + 1` because the pool is inclusive of `max`: when
        // `used == max`, exactly one address remains.
        (self.max + 1).saturating_sub(used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_sequentially_starting_at_2() {
        let pool = IpPool::new();
        assert_eq!(pool.allocate(), Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(pool.allocate(), Some(Ipv4Addr::new(10, 0, 0, 3)));
        assert_eq!(pool.allocate(), Some(Ipv4Addr::new(10, 0, 0, 4)));
    }

    #[test]
    fn exhausts_at_254_then_returns_none() {
        let pool = IpPool::new();
        let mut last = None;
        // Drain every address. 2..=254 is 253 addresses.
        for _ in POOL_FIRST_OCTET..=POOL_LAST_OCTET {
            last = pool.allocate();
        }
        assert_eq!(last, Some(Ipv4Addr::new(10, 0, 0, 254)));
        assert_eq!(pool.allocate(), None);
        assert_eq!(pool.allocate(), None);
    }

    #[test]
    fn available_decreases_monotonically() {
        let pool = IpPool::new();
        let before = pool.available();
        pool.allocate();
        let after = pool.available();
        assert!(after < before);
    }

    #[test]
    fn available_is_zero_after_exhaustion() {
        let pool = IpPool::new();
        for _ in POOL_FIRST_OCTET..=POOL_LAST_OCTET {
            pool.allocate();
        }
        // Pool is now exactly drained. Should be zero — not one.
        assert_eq!(pool.available(), 0);
        // And remains zero after additional failed allocations.
        pool.allocate();
        pool.allocate();
        assert_eq!(pool.available(), 0);
    }

    #[test]
    fn never_yields_255_or_higher() {
        let pool = IpPool::new();
        for _ in 0..1000 {
            if let Some(ip) = pool.allocate() {
                let octets = ip.octets();
                assert_eq!(octets[0], 10);
                assert_eq!(octets[1], 0);
                assert_eq!(octets[2], 0);
                assert!(octets[3] >= POOL_FIRST_OCTET);
                assert!(octets[3] <= POOL_LAST_OCTET);
            }
        }
    }

    #[test]
    fn concurrent_allocations_are_unique() {
        use std::collections::HashSet;
        use std::sync::Arc;
        use std::thread;

        let pool = Arc::new(IpPool::new());
        let mut handles = vec![];
        for _ in 0..16 {
            let pool = Arc::clone(&pool);
            handles.push(thread::spawn(move || {
                let mut got = vec![];
                for _ in 0..10 {
                    if let Some(ip) = pool.allocate() {
                        got.push(ip);
                    }
                }
                got
            }));
        }
        let mut seen = HashSet::new();
        for h in handles {
            for ip in h.join().unwrap() {
                assert!(
                    seen.insert(ip),
                    "address {ip} handed out more than once"
                );
            }
        }
        assert_eq!(seen.len(), 160);
    }
}
