//! Portshield core: WireGuard key handling, VPN address allocation,
//! and the active-tunnel registry shared between the control plane,
//! the WireGuard listener, and the public proxy.
//!
//! All cryptography lives behind `boringtun`; this crate never reaches
//! into raw cryptographic primitives directly.
//!
//! ## Modules
//!
//! - [`keys`] — `WireGuardKeypair` (X25519) plus base64 codec helpers.
//! - [`ip_pool`] — Lock-free allocator for the `10.0.0.0/24` VPN block.
//! - [`tcp_port_pool`] — Reusable public-port allocator for TCP tunnels.
//! - [`tunnel`] — `ActiveTunnel` plus the `TunnelRegistry` indexed by
//!   id, subdomain, and VPN IP.

#![deny(rust_2018_idioms, missing_docs)]
// `unsafe_code` is permitted only inside `boringtun` internals, never here.
#![forbid(unsafe_code)]

pub mod ip_pool;
pub mod keys;
pub mod tcp_port_pool;
pub mod tunnel;

pub use ip_pool::IpPool;
pub use keys::{public_from_base64, WireGuardKeypair};
pub use tcp_port_pool::TcpPortPool;
pub use tunnel::{ActiveTunnel, RegistryError, TunnelRegistry, TunnelSpec};
