//! In-process [`TunnelTransport`] for tests and local development.
//!
//! `MockTransport` is intentionally *not* `cfg(test)` — Step 7b's
//! integration tests need to assert that the real WireGuard transport
//! behaves the same way the mock does, and the mock is also useful
//! for local "no-WireGuard" smoke runs of the proxy. The contract:
//!
//! > Given a closure `Fn(Ipv4Addr, u16) -> Future<Output = Result<TunnelStream, TransportError>>`,
//! > the mock produces a [`TunnelTransport`] whose `connect` simply
//! > delegates to the closure.
//!
//! That is enough flexibility to model every transport outcome the
//! proxy must handle: success (return a duplex stream), connection
//! refused (return [`TransportError::ConnectionRefused`]), data-plane
//! unready, peer unreachable, or a hung connect (a closure that
//! `tokio::time::sleep`s past the proxy's deadline).
//!
//! See [`crate::http`]'s test module for concrete usage.

use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;

use crate::transport::{ConnectFuture, TransportError, TunnelStream, TunnelTransport};

type BoxedConnectFn = Arc<
    dyn Fn(Ipv4Addr, u16) -> Pin<Box<dyn Future<Output = Result<TunnelStream, TransportError>> + Send>>
        + Send
        + Sync,
>;

/// Programmable in-process transport.
///
/// Construct with [`MockTransport::new`], passing the connect
/// behavior as a closure. Cheap to clone — the underlying closure is
/// behind an `Arc`.
#[derive(Clone)]
pub struct MockTransport {
    connect_fn: BoxedConnectFn,
}

impl MockTransport {
    /// Build a mock from a connect closure.
    ///
    /// The closure receives the VPN IP and destination port the
    /// proxy resolved from the request's `Host` header, exactly as
    /// the real transport will. It returns a future yielding either
    /// a connected [`TunnelStream`] or a [`TransportError`].
    ///
    /// `'static` bounds on `F` and `Fut` are required so the closure
    /// can be stored behind an `Arc<dyn Fn ...>` and called from any
    /// task without lifetime gymnastics.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(Ipv4Addr, u16) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<TunnelStream, TransportError>> + Send + 'static,
    {
        Self {
            connect_fn: Arc::new(move |ip, port| Box::pin(f(ip, port))),
        }
    }

    /// Convenience: a mock whose `connect` always yields the given
    /// transport error. Useful for the 502/503/504 error-path tests.
    ///
    /// The error must be cloneable (which [`TransportError`] is not),
    /// so this helper takes a *factory* closure that builds a fresh
    /// instance per invocation.
    pub fn always_err<F>(make_err: F) -> Self
    where
        F: Fn() -> TransportError + Send + Sync + 'static,
    {
        Self::new(move |_, _| {
            let e = make_err();
            async move { Err(e) }
        })
    }

    /// Convenience: a mock whose `connect` future never resolves.
    /// Used to drive the proxy's connect-timeout path.
    pub fn hang_forever() -> Self {
        Self::new(|_, _| async {
            std::future::pending::<()>().await;
            unreachable!("hang_forever never resolves")
        })
    }
}

impl TunnelTransport for MockTransport {
    fn connect(&self, vpn_ip: Ipv4Addr, port: u16) -> ConnectFuture<'_> {
        (self.connect_fn)(vpn_ip, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn always_err_returns_the_supplied_error() {
        let mock = MockTransport::always_err(|| {
            TransportError::ConnectionRefused {
                vpn_ip: Ipv4Addr::new(10, 0, 0, 7),
                port: 8080,
            }
        });
        // Avoid `expect_err`: `TunnelStream` (the Ok arm) doesn't
        // implement `Debug`, which `expect_err` requires.
        match mock.connect(Ipv4Addr::new(10, 0, 0, 7), 8080).await {
            Ok(_) => panic!("expected error"),
            Err(TransportError::ConnectionRefused { port: 8080, .. }) => {}
            Err(other) => panic!("unexpected variant: {other:?}"),
        }
    }

    #[tokio::test]
    async fn happy_path_yields_a_working_duplex_stream() {
        // Verify the mock can hand the caller one half of a duplex
        // pair while a background task drives the other half — the
        // exact pattern the proxy tests use.
        let mock = MockTransport::new(|_ip, _port| async {
            let (client, server) = tokio::io::duplex(64);
            tokio::spawn(async move {
                let mut s = server;
                let mut buf = [0u8; 5];
                s.read_exact(&mut buf).await.unwrap();
                s.write_all(b"world").await.unwrap();
            });
            Ok(Box::new(client) as TunnelStream)
        });

        let mut stream = mock
            .connect(Ipv4Addr::new(10, 0, 0, 1), 3000)
            .await
            .expect("connect");
        stream.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
    }

    #[tokio::test]
    async fn hang_forever_does_not_resolve_within_a_short_window() {
        let mock = MockTransport::hang_forever();
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            mock.connect(Ipv4Addr::new(10, 0, 0, 1), 80),
        )
        .await;
        assert!(res.is_err(), "expected timeout");
    }
}
