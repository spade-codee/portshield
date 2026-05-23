//! The byte-stream transport between the proxy and tunneled clients.
//!
//! Everything downstream of the proxy — the smoltcp/WireGuard bridge
//! built in Step 7b, the mock used by Step 7a's tests, and any future
//! transport (loopback, in-process, etc.) — implements
//! [`TunnelTransport`]. The proxy never reaches past this trait, so
//! every test exercises the exact same call shape the production
//! transport will see.
//!
//! ## Trait shape
//!
//! [`TunnelTransport::connect`] takes a VPN address + destination
//! port and yields a [`TunnelStream`], an erased tokio
//! `AsyncRead + AsyncWrite + Send + Unpin` handle. The proxy hands
//! that handle to hyper, which speaks HTTP/1.1 over it. The transport
//! itself does *not* know or care that the bytes are HTTP — the same
//! trait will back the raw TCP forwarder in Step 8.
//!
//! ## Timeouts
//!
//! Timeouts are the proxy's responsibility, not the transport's. The
//! proxy wraps every call to [`TunnelTransport::connect`] (and every
//! request it sends afterwards) in `tokio::time::timeout` so all
//! transports — including ones that have no native deadline — get
//! consistent timeout behavior. Transports report only their own,
//! transport-shaped errors via [`TransportError`].

use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

/// A bidirectional byte stream into the destination tunnel peer.
///
/// `Box<dyn AsyncReadWrite>` is intentional: the proxy needs to own a
/// type-erased handle so it can store transports behind
/// `Arc<dyn TunnelTransport>`. Boxing once at the trait boundary keeps
/// the hot read/write path free of further indirection.
pub type TunnelStream = Box<dyn AsyncReadWrite>;

/// The future returned by [`TunnelTransport::connect`].
///
/// Borrows from `&self` so transports that hold connection pools or
/// shared state can return a future that references them without
/// cloning. `Send` is required because the proxy spawns the future
/// onto a tokio worker.
pub type ConnectFuture<'a> = Pin<
    Box<dyn Future<Output = Result<TunnelStream, TransportError>> + Send + 'a>,
>;

/// Marker trait combining the read/write/send/unpin bounds the proxy
/// needs from a tunnel byte stream.
///
/// The blanket impl auto-applies to every concrete tokio type that
/// already meets the bounds (`tokio::net::TcpStream`,
/// `tokio::io::DuplexStream`, and the smoltcp bridge built in 7b).
/// Callers should not implement this trait directly.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + ?Sized> AsyncReadWrite for T {}

/// Errors a transport can report from [`TunnelTransport::connect`].
///
/// Each variant carries enough context for the proxy to translate it
/// into a stable HTTP status code without inspecting the underlying
/// error chain — that translation lives in
/// [`crate::http`] and is the only place the wire-status mapping is
/// defined.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The tunnel peer is registered but actively refused the
    /// connection (typically: the local app exited or never opened
    /// the listening port). Maps to `502 Bad Gateway`.
    #[error("connection to {vpn_ip}:{port} refused")]
    ConnectionRefused {
        /// VPN IP we tried to reach.
        vpn_ip: Ipv4Addr,
        /// Destination port on the tunnel peer.
        port: u16,
    },

    /// The transport itself is not ready to ferry traffic (typically:
    /// WireGuard handshake has not completed yet, or the peer's
    /// endpoint address has not been learned). Maps to
    /// `503 Service Unavailable` — the client should retry.
    #[error("tunnel data plane not ready")]
    DataPlaneUnready,

    /// The peer is reachable in principle but the transport could not
    /// deliver bytes (lost packets, dead session, etc.). Maps to
    /// `502 Bad Gateway`.
    #[error("peer unreachable")]
    PeerUnreachable,

    /// Catch-all for transport-shaped failures that do not fit any of
    /// the above. Maps to `502 Bad Gateway`. The string should be
    /// human-readable; the proxy logs it but does not include it in
    /// the public response body.
    #[error("{0}")]
    Other(String),
}

/// The contract the public proxy uses to obtain a stream into a
/// tunneled peer.
///
/// Implementations must be safe to invoke concurrently from many
/// tasks: a single transport handle is shared across every active
/// request via `Arc<dyn TunnelTransport>`. Trait-object-safety is
/// preserved (no generics on methods, no `Self: Sized` bounds).
pub trait TunnelTransport: Send + Sync + 'static {
    /// Open a fresh byte stream to `vpn_ip:port`.
    ///
    /// The proxy treats the returned [`TunnelStream`] as a clean
    /// connection — equivalent to a fresh `TcpStream` to a real host.
    /// Transports that can pool or reuse underlying state should do
    /// so transparently.
    fn connect(&self, vpn_ip: Ipv4Addr, port: u16) -> ConnectFuture<'_>;
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A `Box<dyn AsyncReadWrite>` must usable as a tokio stream
    /// without further wrapping — the proxy hands it to hyper which
    /// expects that shape.
    #[tokio::test]
    async fn boxed_dyn_stream_round_trips_bytes() {
        let (a, b) = tokio::io::duplex(64);
        let mut boxed: TunnelStream = Box::new(a);
        let mut server = b;

        boxed.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        server.write_all(b"pong").await.unwrap();
        let mut buf = [0u8; 4];
        boxed.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }

    /// Transports must be storable behind `Arc<dyn TunnelTransport>`.
    /// This compiles only if the trait stays object-safe; a
    /// regression that adds `Self: Sized` would fail here at build
    /// time, not at runtime.
    #[test]
    fn transport_is_object_safe() {
        struct Stub;
        impl TunnelTransport for Stub {
            fn connect(
                &self,
                _vpn_ip: Ipv4Addr,
                _port: u16,
            ) -> ConnectFuture<'_> {
                Box::pin(async {
                    Err(TransportError::Other("stub".into()))
                })
            }
        }
        let _: std::sync::Arc<dyn TunnelTransport> =
            std::sync::Arc::new(Stub);
    }
}
