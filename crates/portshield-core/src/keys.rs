//! X25519 keypair handling for Portshield WireGuard tunnels.
//!
//! The server keeps one long-lived [`WireGuardKeypair`] persisted to
//! disk; clients generate a fresh keypair on every `portshield` run.
//! Keys are exchanged on the wire as standard WireGuard base64-encoded
//! 32-byte values.
//!
//! ## Secret-handling discipline
//!
//! - `StaticSecret` from `x25519-dalek` zeroizes on drop (the
//!   `zeroize` feature is enabled by default).
//! - [`WireGuardKeypair::private`] is private — callers reach the
//!   secret only through a borrowing accessor or through the
//!   `Zeroizing<String>` returned by [`WireGuardKeypair::private_base64`].
//! - [`Debug`] redacts the private half so accidental `println!` /
//!   `tracing` calls cannot leak material.
//! - Intermediate `Vec<u8>` / `[u8; 32]` buffers used during base64
//!   decoding are explicitly zeroized before they go out of scope.

use std::fmt;

use base64::engine::general_purpose;
use base64::Engine;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use portshield_common::PortshieldError;

/// A WireGuard X25519 keypair.
///
/// Cloning is intentional — the server clones its private scalar into
/// every `boringtun::noise::Tunn` instance during handshake. The
/// `Clone` derive is allowed only because `StaticSecret` carries
/// `Zeroize`-on-drop semantics.
#[derive(Clone)]
pub struct WireGuardKeypair {
    private: StaticSecret,
    /// X25519 public key (derived). Safe to expose.
    pub public: PublicKey,
}

impl fmt::Debug for WireGuardKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardKeypair")
            .field("public", &self.public_base64())
            .field("private", &"<redacted>")
            .finish()
    }
}

impl WireGuardKeypair {
    /// Generate a fresh keypair using the OS RNG.
    pub fn generate() -> Self {
        let private = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&private);
        Self { private, public }
    }

    /// Borrow the private scalar. Reserved for callers who need to
    /// hand it to `boringtun` (which takes an owned `StaticSecret`
    /// and then zeroizes on its own drop).
    pub fn private(&self) -> &StaticSecret {
        &self.private
    }

    /// Base64-encoded public key (the value clients send in
    /// `RegisterRequest::client_public_key`).
    pub fn public_base64(&self) -> String {
        general_purpose::STANDARD.encode(self.public.as_bytes())
    }

    /// Base64-encoded private key, wrapped so the heap allocation is
    /// zeroized when the returned value is dropped.
    ///
    /// Only used when persisting the server's long-lived key to disk.
    /// Never log or transmit this value.
    pub fn private_base64(&self) -> Zeroizing<String> {
        let mut bytes = self.private.to_bytes();
        let encoded = general_purpose::STANDARD.encode(bytes);
        bytes.zeroize();
        Zeroizing::new(encoded)
    }

    /// Restore a keypair from a base64-encoded private key.
    ///
    /// All intermediate buffers holding the raw scalar are zeroized
    /// before this function returns.
    pub fn from_private_base64(b64: &str) -> Result<Self, PortshieldError> {
        let mut decoded =
            general_purpose::STANDARD.decode(b64.trim()).map_err(|e| {
                PortshieldError::WireGuard(format!(
                    "invalid base64 private key: {e}"
                ))
            })?;
        if decoded.len() != 32 {
            let len = decoded.len();
            decoded.zeroize();
            return Err(PortshieldError::WireGuard(format!(
                "private key must be 32 bytes (got {len})"
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        decoded.zeroize();
        let private = StaticSecret::from(arr);
        arr.zeroize();
        let public = PublicKey::from(&private);
        Ok(Self { private, public })
    }
}

/// Decode a base64-encoded WireGuard public key into a [`PublicKey`].
pub fn public_from_base64(b64: &str) -> Result<PublicKey, PortshieldError> {
    let bytes = general_purpose::STANDARD.decode(b64.trim()).map_err(|e| {
        PortshieldError::WireGuard(format!("invalid base64 public key: {e}"))
    })?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        PortshieldError::WireGuard(format!(
            "public key must be 32 bytes (got {})",
            bytes.len()
        ))
    })?;
    Ok(PublicKey::from(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_round_trip_via_private_base64() {
        let original = WireGuardKeypair::generate();
        let b64 = original.private_base64();
        let restored = WireGuardKeypair::from_private_base64(&b64).unwrap();
        assert_eq!(
            original.public.as_bytes(),
            restored.public.as_bytes(),
            "public key must be recoverable from the private half"
        );
        assert_eq!(
            *original.private_base64(),
            *restored.private_base64()
        );
    }

    #[test]
    fn distinct_keypairs_are_distinct() {
        let a = WireGuardKeypair::generate();
        let b = WireGuardKeypair::generate();
        assert_ne!(a.public.as_bytes(), b.public.as_bytes());
    }

    #[test]
    fn public_base64_is_44_chars() {
        let kp = WireGuardKeypair::generate();
        assert_eq!(kp.public_base64().len(), 44);
        assert_eq!(kp.private_base64().len(), 44);
    }

    #[test]
    fn public_from_base64_round_trip() {
        let kp = WireGuardKeypair::generate();
        let parsed = public_from_base64(&kp.public_base64()).unwrap();
        assert_eq!(parsed.as_bytes(), kp.public.as_bytes());
    }

    #[test]
    fn public_from_base64_rejects_garbage() {
        assert!(public_from_base64("not base64!!!").is_err());
        assert!(public_from_base64("AAAA").is_err());
    }

    #[test]
    fn from_private_base64_trims_whitespace() {
        let kp = WireGuardKeypair::generate();
        let with_newline = format!("{}\n", *kp.private_base64());
        let restored = WireGuardKeypair::from_private_base64(&with_newline).unwrap();
        assert_eq!(restored.public_base64(), kp.public_base64());
    }

    #[test]
    fn from_private_base64_rejects_wrong_length() {
        // 31 bytes (valid base64 of "A" * 31 = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==" — actually
        // simpler: encode 31 zero bytes.
        let too_short = general_purpose::STANDARD.encode([0u8; 31]);
        let too_long = general_purpose::STANDARD.encode([0u8; 33]);
        assert!(WireGuardKeypair::from_private_base64(&too_short).is_err());
        assert!(WireGuardKeypair::from_private_base64(&too_long).is_err());
    }

    #[test]
    fn debug_redacts_private_key() {
        let kp = WireGuardKeypair::generate();
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"));
        // The private half must not appear in any form.
        let priv_b64 = kp.private_base64();
        assert!(!dbg.contains(priv_b64.as_str()));
    }

    #[test]
    fn private_accessor_returns_same_secret() {
        // Round-trip via the accessor to confirm we hand out the live
        // scalar (boringtun will clone it for its own state machine).
        let kp = WireGuardKeypair::generate();
        let derived = PublicKey::from(kp.private());
        assert_eq!(derived.as_bytes(), kp.public.as_bytes());
    }
}
