//! Portshield shared types.
//!
//! This crate is intentionally dependency-light — it carries the wire
//! protocol, on-disk configuration, and shared error type used by both
//! `portshield-server` and `portshield-client`. No networking, crypto,
//! or business logic lives here, so it stays trivially auditable and
//! buildable for any target the client supports.
//!
//! ## Layout
//!
//! - [`protocol`] — control-plane request/response shapes plus the
//!   `ApiError` envelope returned by the server.
//! - [`config`] — `ServerConfig` (`server.toml`) and `ClientConfig`
//!   (`~/.portshield/config.toml`).
//! - [`error`] — `PortshieldError`, used by all crates that consume
//!   `portshield-common`.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms, missing_docs)]

pub mod config;
pub mod error;
pub mod protocol;

pub use error::{PortshieldError, Result};

/// WireGuard persistent-keepalive interval the client uses by default.
///
/// 25 s is the conventional value: low enough to keep most NAT mappings
/// open, high enough that the handshake overhead is negligible.
pub const DEFAULT_KEEPALIVE_SECS: u16 = 25;

/// VPN address assigned to the server inside the `10.0.0.0/24` pool.
///
/// Clients route `10.0.0.1/32` over the tunnel and the public proxy
/// dials clients on their allocated `10.0.0.x` IPs.
pub const SERVER_VPN_IP: &str = "10.0.0.1";

/// CIDR prefix length used for individual client VPN allocations.
pub const VPN_CIDR_PREFIX: u8 = 32;

/// Wire-protocol version exposed to clients via the `/api/v1/info`
/// endpoint. Bumping this signals a breaking control-plane change.
pub const PROTOCOL_VERSION: u32 = 1;
