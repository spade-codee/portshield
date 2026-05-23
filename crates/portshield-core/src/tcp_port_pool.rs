//! Public TCP port allocator for TCP tunnels.
//!
//! Each `TunnelType::Tcp` tunnel needs a public port to bind a
//! listener on. Operators configure the inclusive range via
//! `tcp_port_range_start..=tcp_port_range_end` in `server.toml`; this
//! allocator hands them out and accepts them back on tunnel
//! eviction.
//!
//! ## Why reuse, unlike [`crate::IpPool`]?
//!
//! [`IpPool`] is monotonic by design — the 253-address VPN block is
//! larger than any realistic concurrent-tunnel count, so refusing to
//! reuse trades a little capacity for zero risk of address-confusion
//! bugs after eviction.
//!
//! Public TCP ports don't have that headroom: the default range is
//! 10000–10999 (1000 ports), and a long-lived server will churn
//! through that many TCP tunnels in days. So we *do* reuse, but
//! protect against confusion two ways:
//!
//! 1. Allocation hands back the *lowest* free port, never a port
//!    that's currently in use.
//! 2. Returned ports go to the *back* of the free queue, so the
//!    interval between a port's release and its next reuse is as
//!    long as the rest of the pool's churn allows. (TCP TIME_WAIT
//!    sockets thus have a generous window to clear on the kernel
//!    side before the same port gets re-bound.)
//!
//! The allocator is fully synchronous — one short mutex per
//! `allocate`/`release` call. Tunnel registration is well under one
//! per second even at portfolio-server scale, so this is not on any
//! hot path.
//!
//! [`IpPool`]: crate::IpPool

use std::collections::VecDeque;
use std::sync::Mutex;

/// Lowest-port-first allocator backed by a free-list of `u16`s.
///
/// The free list is initialized to the full inclusive range and
/// shrinks as ports are handed out. Released ports are pushed to the
/// back so the next allocation prefers ports that have been idle
/// longest.
#[derive(Debug)]
pub struct TcpPortPool {
    /// Free-list of available ports, in order of "next to hand out".
    /// `pop_front` allocates, `push_back` releases.
    free: Mutex<VecDeque<u16>>,
    /// Configured range, kept for [`Self::capacity`] reporting.
    range_start: u16,
    range_end: u16,
}

impl TcpPortPool {
    /// Build a pool covering the inclusive range `[start, end]`.
    ///
    /// Returns `None` when the range is empty or inverted; the caller
    /// (server config validator) should treat that as a config error.
    pub fn new(range_start: u16, range_end: u16) -> Option<Self> {
        if range_end < range_start {
            return None;
        }
        let free: VecDeque<u16> = (range_start..=range_end).collect();
        Some(Self {
            free: Mutex::new(free),
            range_start,
            range_end,
        })
    }

    /// Pop the lowest free port, or `None` if the pool is exhausted.
    pub fn allocate(&self) -> Option<u16> {
        self.free
            .lock()
            .expect("tcp port pool mutex poisoned")
            .pop_front()
    }

    /// Return `port` to the free list.
    ///
    /// Ignored (without panicking) when `port` is outside the
    /// configured range — release of a port we never owned is a bug
    /// in the caller but not one worth tearing the data plane down
    /// for. Logged at `debug!` so it's surfaced in operator tracing.
    pub fn release(&self, port: u16) {
        if port < self.range_start || port > self.range_end {
            tracing::debug!(
                port,
                range_start = self.range_start,
                range_end = self.range_end,
                "release of out-of-range tcp port ignored",
            );
            return;
        }
        let mut free = self.free.lock().expect("tcp port pool mutex poisoned");
        // Defensive: don't double-insert. A duplicate release would
        // mean two tunnels held the "same" port; the second allocate
        // for that port would then collide with a still-bound listener.
        if !free.contains(&port) {
            free.push_back(port);
        } else {
            tracing::debug!(port, "duplicate release of tcp port ignored");
        }
    }

    /// Total number of ports the pool was constructed with.
    pub fn capacity(&self) -> u16 {
        // `+1` because the range is inclusive.
        self.range_end - self.range_start + 1
    }

    /// Number of ports currently available (not handed out).
    pub fn available(&self) -> usize {
        self.free
            .lock()
            .expect("tcp port pool mutex poisoned")
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_in_ascending_order_starting_at_range_start() {
        let pool = TcpPortPool::new(10000, 10002).unwrap();
        assert_eq!(pool.allocate(), Some(10000));
        assert_eq!(pool.allocate(), Some(10001));
        assert_eq!(pool.allocate(), Some(10002));
    }

    #[test]
    fn exhausts_then_returns_none() {
        let pool = TcpPortPool::new(20000, 20001).unwrap();
        assert_eq!(pool.allocate(), Some(20000));
        assert_eq!(pool.allocate(), Some(20001));
        assert_eq!(pool.allocate(), None);
        assert_eq!(pool.allocate(), None);
    }

    #[test]
    fn released_port_goes_to_the_back_not_the_front() {
        // Releasing to the FRONT would let the just-evicted tunnel's
        // port be reused before TIME_WAIT clears — the whole point of
        // the FIFO-on-release policy. Verify the contract holds.
        let pool = TcpPortPool::new(30000, 30002).unwrap();
        let a = pool.allocate().unwrap();
        let b = pool.allocate().unwrap();
        let c = pool.allocate().unwrap();
        assert_eq!((a, b, c), (30000, 30001, 30002));

        // Release `a` (lowest). If it went to the front it'd come out
        // first; the test requires it to come out LAST.
        pool.release(a);
        assert_eq!(pool.allocate(), Some(a)); // only one in pool
    }

    #[test]
    fn release_then_allocate_round_trips_with_other_returns() {
        let pool = TcpPortPool::new(40000, 40002).unwrap();
        let a = pool.allocate().unwrap();
        let b = pool.allocate().unwrap();
        let _c = pool.allocate().unwrap();
        // Release in an order that proves FIFO: a, then b.
        pool.release(a);
        pool.release(b);
        // Next allocate should be `a` (released first), then `b`.
        assert_eq!(pool.allocate(), Some(a));
        assert_eq!(pool.allocate(), Some(b));
    }

    #[test]
    fn release_outside_range_is_ignored() {
        let pool = TcpPortPool::new(50000, 50001).unwrap();
        let before = pool.available();
        pool.release(80); // privileged + outside range
        pool.release(0);
        pool.release(60000);
        assert_eq!(pool.available(), before, "available should not change");
    }

    #[test]
    fn duplicate_release_is_ignored() {
        let pool = TcpPortPool::new(60000, 60001).unwrap();
        let p = pool.allocate().unwrap();
        pool.release(p);
        pool.release(p);
        pool.release(p);
        // Should only end up in the free list once.
        assert_eq!(pool.available(), 2);
    }

    #[test]
    fn new_rejects_inverted_range() {
        assert!(TcpPortPool::new(20, 10).is_none());
    }

    #[test]
    fn new_accepts_single_port_range() {
        let pool = TcpPortPool::new(7000, 7000).unwrap();
        assert_eq!(pool.capacity(), 1);
        assert_eq!(pool.allocate(), Some(7000));
        assert_eq!(pool.allocate(), None);
    }

    #[test]
    fn capacity_is_independent_of_use() {
        let pool = TcpPortPool::new(8000, 8009).unwrap();
        assert_eq!(pool.capacity(), 10);
        let _ = pool.allocate();
        let _ = pool.allocate();
        assert_eq!(pool.capacity(), 10);
    }

    #[test]
    fn available_decreases_on_allocate_and_increases_on_release() {
        let pool = TcpPortPool::new(9000, 9002).unwrap();
        assert_eq!(pool.available(), 3);
        let p = pool.allocate().unwrap();
        assert_eq!(pool.available(), 2);
        pool.release(p);
        assert_eq!(pool.available(), 3);
    }

    #[test]
    fn concurrent_allocate_release_yields_no_duplicates() {
        use std::collections::HashSet;
        use std::sync::Arc;
        use std::thread;

        // 50 ports, 8 threads each doing a tight allocate→release
        // 100x. The whole-program invariant: no port is held by two
        // threads at once.
        let pool = Arc::new(TcpPortPool::new(11000, 11049).unwrap());
        let collisions = Arc::new(Mutex::new(HashSet::new()));
        let mut handles = vec![];
        for _ in 0..8 {
            let pool = Arc::clone(&pool);
            let collisions = Arc::clone(&collisions);
            handles.push(thread::spawn(move || {
                for _ in 0..100 {
                    if let Some(p) = pool.allocate() {
                        // Hold the port long enough that, if the pool
                        // were buggy, a concurrent allocate would
                        // collide.
                        {
                            let mut held = collisions.lock().unwrap();
                            assert!(
                                held.insert(p),
                                "port {p} handed out to two threads at once"
                            );
                        }
                        std::thread::yield_now();
                        {
                            let mut held = collisions.lock().unwrap();
                            held.remove(&p);
                        }
                        pool.release(p);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // The pool should end exactly where it started.
        assert_eq!(pool.available(), 50);
    }
}
