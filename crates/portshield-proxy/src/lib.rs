//! Portshield public-traffic proxy.
//!
//! The proxy terminates client requests on the public internet and
//! forwards them, byte-for-byte, into the WireGuard tunnel of the
//! Portshield client that owns the destination subdomain (HTTP) or
//! port (TCP).
//!
//! ## Layering
//!
//! - [`transport`] defines the [`TunnelTransport`] trait — the *only*
//!   surface the HTTP/TCP proxies use to obtain a byte stream into a
//!   tunnel. Step 7a ships this with the [`mock`] in-process
//!   implementation for tests; Step 7b ships the real `smoltcp` +
//!   WireGuard bridge against the same trait.
//! - [`http`] is the HTTP reverse proxy: an axum service that demuxes
//!   requests by `Host` header, asks the transport for a tunnel
//!   stream, and proxies the request/response with hyper.
//! - [`tcp`] is the raw TCP forwarder: one bound listener per
//!   `TunnelType::Tcp` tunnel, byte-for-byte
//!   `tokio::io::copy_bidirectional` against the same transport.

#![deny(rust_2018_idioms, missing_docs)]
#![forbid(unsafe_code)]

pub mod http;
pub mod mock;
pub mod tcp;
pub mod transport;
pub mod wireguard;

pub use http::{HttpProxyConfig, HttpProxyState};
pub use mock::MockTransport;
pub use tcp::{spawn as spawn_tcp_forwarder, ForwarderShutdown};
pub use transport::{
    AsyncReadWrite, ConnectFuture, TransportError, TunnelStream, TunnelTransport,
};
pub use wireguard::{spawn_bridge, AcceptError, BridgeHandle, SocketStream, WireGuardTransport};
