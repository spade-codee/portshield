//! Shared error type for the Portshield crates.
//!
//! All Portshield crates surface failures through [`PortshieldError`].
//! The control plane converts inbound errors into the
//! [`crate::protocol::ApiError`] envelope at the HTTP boundary; see
//! [`PortshieldError::as_api_error`] for that mapping.

use crate::protocol::{ApiError, SubdomainError};

/// Convenience alias used throughout the workspace.
pub type Result<T> = std::result::Result<T, PortshieldError>;

/// Error variants used across Portshield crates.
#[derive(Debug, thiserror::Error)]
pub enum PortshieldError {
    /// A WireGuard primitive failed (handshake, decap, key parse).
    #[error("WireGuard error: {0}")]
    WireGuard(String),

    /// The requested tunnel does not exist in the registry.
    #[error("tunnel not found: {0}")]
    TunnelNotFound(String),

    /// The requested subdomain is already in use.
    #[error("subdomain taken: {0}")]
    SubdomainTaken(String),

    /// The requested subdomain failed schema validation.
    #[error("subdomain invalid: {0}")]
    SubdomainInvalid(#[from] SubdomainError),

    /// The supplied auth token was missing or unknown.
    #[error("authentication failed")]
    AuthFailed,

    /// The auth token's per-hour quota was exhausted.
    #[error("rate limit exceeded")]
    RateLimited,

    /// The VPN address pool ran out of free addresses.
    #[error("vpn pool exhausted")]
    PoolExhausted,

    /// The HTTP/TCP proxy failed to forward a request.
    #[error("proxy error: {0}")]
    Proxy(String),

    /// An IO operation failed.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Configuration could not be loaded, parsed, or validated.
    #[error("configuration error: {0}")]
    Config(String),
}

impl PortshieldError {
    /// Map a domain error to the stable [`ApiError`] envelope returned
    /// over the wire.
    pub fn as_api_error(&self) -> ApiError {
        match self {
            PortshieldError::AuthFailed => ApiError::unauthorized(),
            PortshieldError::RateLimited => ApiError::rate_limited(),
            PortshieldError::PoolExhausted => ApiError::pool_exhausted(),
            PortshieldError::TunnelNotFound(_) => ApiError::tunnel_not_found(),
            PortshieldError::SubdomainTaken(sub) => {
                ApiError::subdomain_taken(sub)
            }
            PortshieldError::SubdomainInvalid(reason) => {
                ApiError::subdomain_invalid(reason.clone())
            }
            PortshieldError::WireGuard(msg)
            | PortshieldError::Proxy(msg)
            | PortshieldError::Config(msg) => ApiError::internal(msg.clone()),
            PortshieldError::Io(e) => ApiError::internal(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_auth_failed_to_unauthorized() {
        let e = PortshieldError::AuthFailed;
        assert_eq!(e.as_api_error().code, "UNAUTHORIZED");
    }

    #[test]
    fn maps_subdomain_taken_to_envelope() {
        let e = PortshieldError::SubdomainTaken("myapp".into());
        let api = e.as_api_error();
        assert_eq!(api.code, "SUBDOMAIN_TAKEN");
        assert!(api.message.contains("myapp"));
    }

    #[test]
    fn maps_subdomain_invalid_to_envelope() {
        let e = PortshieldError::SubdomainInvalid(SubdomainError::TooShort);
        let api = e.as_api_error();
        assert_eq!(api.code, "SUBDOMAIN_INVALID");
    }

    #[test]
    fn maps_proxy_to_internal() {
        let e = PortshieldError::Proxy("upstream closed".into());
        assert_eq!(e.as_api_error().code, "INTERNAL");
    }

    #[test]
    fn io_error_converts_via_from() {
        let io = std::io::Error::other("nope");
        let e: PortshieldError = io.into();
        assert!(matches!(e, PortshieldError::Io(_)));
    }
}
