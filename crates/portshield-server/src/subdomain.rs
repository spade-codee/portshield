//! Random subdomain allocation.
//!
//! When a client registers without specifying a subdomain, the server
//! picks one. The format is 8 characters from `[a-z0-9]`: that's
//! 36⁸ ≈ 2.8 × 10¹² possibilities, so collisions among the few hundred
//! tunnels a single server holds at once are vanishingly unlikely.
//!
//! Even so, we double-check against the live registry and retry a few
//! times before giving up — and even then, the atomic `register()`
//! call is what authoritatively claims the subdomain.

use rand::rngs::ThreadRng;
use rand::{thread_rng, Rng};

use portshield_core::TunnelRegistry;

/// Alphabet used for random subdomain characters.
const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
/// Length of generated subdomains.
pub const SUBDOMAIN_LEN: usize = 8;
/// Number of times to retry before giving up on a free subdomain.
pub const MAX_ATTEMPTS: u8 = 16;

/// Generate a fresh random subdomain. Does not consult the registry —
/// callers should use [`generate_unique`] when registering.
pub fn random_subdomain(rng: &mut ThreadRng) -> String {
    (0..SUBDOMAIN_LEN)
        .map(|_| {
            // `gen_range(0..ALPHABET.len())` is uniform — no modulo
            // bias because we sample from a known-small range.
            let i = rng.gen_range(0..ALPHABET.len());
            ALPHABET[i] as char
        })
        .collect()
}

/// Generate a subdomain that doesn't currently collide with any tunnel
/// in `reg`. Returns `None` if [`MAX_ATTEMPTS`] consecutive samples all
/// collide — that condition is statistically impossible under normal
/// load and a sign of either a stuck RNG or a registry the size of
/// the address space.
pub fn generate_unique(reg: &TunnelRegistry) -> Option<String> {
    let mut rng = thread_rng();
    for _ in 0..MAX_ATTEMPTS {
        let candidate = random_subdomain(&mut rng);
        if !reg.subdomain_exists(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    use portshield_common::protocol::validate_subdomain;

    #[test]
    fn random_subdomain_has_correct_length() {
        let mut rng = thread_rng();
        let s = random_subdomain(&mut rng);
        assert_eq!(s.len(), SUBDOMAIN_LEN);
    }

    #[test]
    fn random_subdomain_uses_allowed_alphabet() {
        let mut rng = thread_rng();
        for _ in 0..200 {
            let s = random_subdomain(&mut rng);
            for c in s.chars() {
                assert!(
                    c.is_ascii_lowercase() || c.is_ascii_digit(),
                    "unexpected char {c} in {s}"
                );
            }
        }
    }

    #[test]
    fn random_subdomain_passes_validation() {
        // Whatever we generate must satisfy `validate_subdomain` so the
        // server never produces a value it would reject from a client.
        let mut rng = thread_rng();
        for _ in 0..100 {
            let s = random_subdomain(&mut rng);
            validate_subdomain(&s).unwrap_or_else(|e| {
                panic!("generated subdomain {s} failed validation: {e}")
            });
        }
    }

    #[test]
    fn random_subdomains_are_practically_unique() {
        use std::collections::HashSet;
        let mut rng = thread_rng();
        let mut seen = HashSet::new();
        // 1000 samples from 36⁸ = ~2.8 trillion — collisions astronomically
        // unlikely.
        for _ in 0..1000 {
            seen.insert(random_subdomain(&mut rng));
        }
        assert_eq!(seen.len(), 1000);
    }

    #[test]
    fn generate_unique_returns_some_on_empty_registry() {
        let reg = TunnelRegistry::new();
        let s = generate_unique(&reg).unwrap();
        assert_eq!(s.len(), SUBDOMAIN_LEN);
        assert!(!reg.subdomain_exists(&s));
    }
}
