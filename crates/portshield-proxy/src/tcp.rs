//! Raw TCP forwarder.
//!
//! One forwarder per registered `TunnelType::Tcp` tunnel. It accepts
//! on a public TCP port (the operator-configured `public_port`),
//! dials the tunneled peer via the shared [`TunnelTransport`], and
//! shovels bytes between the two halves with [`tokio::io::copy_bidirectional`].
//!
//! ## Lifecycle
//!
//! - [`spawn`] takes ownership of an already-bound [`tokio::net::TcpListener`]
//!   (so the caller knows the port is reserved before the forwarder
//!   starts) and returns a [`ForwarderShutdown`] — drop or call
//!   `.shutdown()` on it to stop accepting new connections.
//! - In-flight bidirectional copies continue running to completion
//!   when the listener stops; they terminate naturally on EOF, an I/O
//!   error, or when one peer closes the connection. We do not
//!   cancel mid-copy, because doing so would tear down legitimate
//!   long-lived TCP streams (SSH, custom protocols, etc.) at exactly
//!   the moment the operator is asking us to "stop accepting new
//!   ones".
//!
//! ## Errors
//!
//! Forwarder errors are logged but never propagated up. A misbehaving
//! tunnel — peer gone, transport unhappy, public TCP client RSTs
//! mid-stream — must not be able to take down the whole forwarder
//! and starve every connection that *was* working.

use std::net::Ipv4Addr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::transport::TunnelTransport;

/// Handle returned by [`spawn`] for stopping the forwarder.
///
/// Dropping the handle is equivalent to calling [`Self::shutdown`] —
/// the accept loop unblocks and exits, but in-flight copies finish
/// on their own terms. The inner [`JoinHandle`] can be awaited if
/// the caller wants to confirm the accept loop has actually stopped
/// (most callers don't bother).
pub struct ForwarderShutdown {
    /// Drop this to signal shutdown. The accept loop selects on the
    /// receiver; when it fires (either explicit `send` or drop), the
    /// loop returns.
    tx: Option<oneshot::Sender<()>>,
    /// Join handle for the accept loop task. Exposed so callers can
    /// `.await` graceful termination during tests; not used in
    /// production.
    pub task: JoinHandle<()>,
}

impl ForwarderShutdown {
    /// Stop accepting new connections.
    ///
    /// Idempotent — calling twice is a no-op. In-flight bidirectional
    /// copies continue running.
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.tx.take() {
            // Dropping the sender is what the accept loop watches for;
            // `send` is just an explicit way to say "now". Either
            // works for our purposes.
            let _ = tx.send(());
        }
    }
}

impl Drop for ForwarderShutdown {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawn a TCP forwarder on `listener` that dials `vpn_ip:peer_port`
/// over `transport` for every accepted connection.
///
/// The listener is taken by value because the forwarder owns it for
/// its lifetime — if the caller kept a clone they could accept twice
/// on the same socket and get into a confusing two-listener state.
pub fn spawn(
    listener: TcpListener,
    transport: Arc<dyn TunnelTransport>,
    vpn_ip: Ipv4Addr,
    peer_port: u16,
) -> ForwarderShutdown {
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(run(listener, transport, vpn_ip, peer_port, rx));
    ForwarderShutdown { tx: Some(tx), task }
}

/// The accept loop. Public so tests can drive it on a custom runtime
/// without going through [`spawn`].
pub async fn run(
    listener: TcpListener,
    transport: Arc<dyn TunnelTransport>,
    vpn_ip: Ipv4Addr,
    peer_port: u16,
    mut shutdown: oneshot::Receiver<()>,
) {
    let local = listener.local_addr().ok();
    tracing::info!(
        ?local,
        %vpn_ip,
        peer_port,
        "TCP forwarder started",
    );

    loop {
        tokio::select! {
            // Bias `shutdown` so an already-fired signal wins over a
            // queued accept. Without this, a noisy port could starve
            // shutdown indefinitely.
            biased;
            _ = &mut shutdown => {
                tracing::info!(?local, "TCP forwarder shutting down");
                return;
            }
            accept = listener.accept() => {
                match accept {
                    Ok((public_stream, peer_addr)) => {
                        let transport = Arc::clone(&transport);
                        tokio::spawn(handle_one(
                            public_stream,
                            peer_addr,
                            transport,
                            vpn_ip,
                            peer_port,
                        ));
                    }
                    Err(e) => {
                        // `accept` can fail transiently when the
                        // process is out of file descriptors. Logging +
                        // continuing matches the WireGuard listener's
                        // behavior — never tear down the data plane on
                        // a single bad event.
                        tracing::warn!(error = %e, "tcp accept error");
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    }
}

/// Forward one accepted connection. Dials the peer via the transport
/// and runs `copy_bidirectional` until either side closes.
async fn handle_one(
    mut public: tokio::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    transport: Arc<dyn TunnelTransport>,
    vpn_ip: Ipv4Addr,
    peer_port: u16,
) {
    let stream = match transport.connect(vpn_ip, peer_port).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(
                error = %e,
                %peer_addr,
                %vpn_ip,
                peer_port,
                "tcp forward dial failed",
            );
            // Dropping `public` here issues an RST/FIN to the public
            // client, which is the right signal that we couldn't
            // honor the connection.
            return;
        }
    };
    // `copy_bidirectional` returns `(a→b bytes, b→a bytes)` once one
    // direction closes and the other drains. We log the totals so
    // operators can spot stuck or runaway streams in tracing.
    let mut tunnel = stream;
    match tokio::io::copy_bidirectional(&mut public, &mut tunnel).await {
        Ok((up, down)) => {
            tracing::debug!(
                %peer_addr,
                bytes_public_to_tunnel = up,
                bytes_tunnel_to_public = down,
                "tcp forward completed",
            );
        }
        Err(e) => {
            tracing::debug!(
                error = %e,
                %peer_addr,
                "tcp forward errored mid-stream",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use crate::mock::MockTransport;
    use crate::transport::{TransportError, TunnelStream};

    async fn bind_loopback() -> (TcpListener, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        (l, a)
    }

    /// Stand up a fake "upstream" on a duplex stream, hand the other
    /// half to the mock transport as the connect result, and prove
    /// bytes round-trip in both directions.
    #[tokio::test]
    async fn forwards_bytes_in_both_directions() {
        let (listener, addr) = bind_loopback().await;

        // The mock transport spawns a duplex pair on each connect; one
        // end goes to the forwarder, the other becomes the synthetic
        // upstream. Echo the first 5 bytes back so we can assert in
        // both directions.
        let transport = Arc::new(MockTransport::new(|_ip, _port| async {
            let (client, server) = tokio::io::duplex(64);
            tokio::spawn(async move {
                let mut s = server;
                let mut buf = [0u8; 5];
                s.read_exact(&mut buf).await.expect("upstream read");
                // Echo with a known suffix so the public side can
                // tell incoming from outgoing on the wire.
                s.write_all(b"ack:").await.expect("upstream write 1");
                s.write_all(&buf).await.expect("upstream write 2");
            });
            Ok(Box::new(client) as TunnelStream)
        }));

        let _shutdown = spawn(listener, transport, Ipv4Addr::new(10, 0, 0, 5), 3000);

        // The public TCP client.
        let mut conn = TcpStream::connect(addr).await.expect("public connect");
        conn.write_all(b"hello").await.expect("public write");

        let mut got = [0u8; 9];
        tokio::time::timeout(
            Duration::from_secs(2),
            conn.read_exact(&mut got),
        )
        .await
        .expect("read deadline")
        .expect("read ok");
        assert_eq!(&got, b"ack:hello");
    }

    #[tokio::test]
    async fn dial_failure_closes_the_public_connection() {
        // When the transport refuses to connect, the public side must
        // not be left dangling — it should observe EOF as we drop the
        // stream.
        let (listener, addr) = bind_loopback().await;
        let transport = Arc::new(MockTransport::always_err(|| {
            TransportError::ConnectionRefused {
                vpn_ip: Ipv4Addr::new(10, 0, 0, 5),
                port: 3000,
            }
        }));
        let _shutdown = spawn(listener, transport, Ipv4Addr::new(10, 0, 0, 5), 3000);

        let mut conn = TcpStream::connect(addr).await.expect("public connect");
        // Writing should succeed (the kernel buffer absorbs the write
        // before the forwarder gets to drop the stream).
        let _ = conn.write_all(b"unwanted").await;

        // The kernel may surface the dropped socket as EOF *or* as
        // ECONNRESET (if our writes hadn't been drained when the
        // forwarder dropped the stream). Both are valid "connection
        // dead" signals — what matters is that the read returns
        // promptly rather than hanging.
        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            conn.read(&mut buf),
        )
        .await
        .expect("read deadline");
        match res {
            Ok(0) => {}  // clean EOF
            Ok(n) => panic!("expected EOF/RST, got {n} bytes: {:?}", &buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("unexpected read error: {e}"),
        }
    }

    #[tokio::test]
    async fn shutdown_stops_accepting_new_connections() {
        // Verifies the loop's `select!` honors the shutdown channel.
        let (listener, addr) = bind_loopback().await;
        let transport = Arc::new(MockTransport::hang_forever());
        let mut shutdown = spawn(listener, transport, Ipv4Addr::new(10, 0, 0, 5), 3000);

        // Before shutdown: connect succeeds (the OS accepts queued).
        let pre = TcpStream::connect(addr).await;
        assert!(pre.is_ok(), "connect before shutdown should work");
        drop(pre);

        shutdown.shutdown();

        // After shutdown, the accept-loop task should join within a
        // generous deadline.
        tokio::time::timeout(Duration::from_secs(2), &mut shutdown.task)
            .await
            .expect("accept loop should terminate after shutdown")
            .expect("task joined cleanly");

        // The listener was moved into the loop and dropped on exit, so
        // the OS port is released. A subsequent connect should fail
        // with refused (or simply not reach a listener).
        let post = TcpStream::connect(addr).await;
        assert!(
            post.is_err(),
            "connect after shutdown should fail (listener gone)",
        );
    }

    #[tokio::test]
    async fn dropping_the_handle_also_shuts_down() {
        // The `Drop` impl on `ForwarderShutdown` calls `shutdown`. We
        // can't move `task` out of the struct (Drop prevents that), so
        // verify the side-effect: after the handle is dropped, the
        // listener stops accepting and the OS port becomes unbindable
        // by the forwarder (so `connect` to it should fail).
        let (listener, addr) = bind_loopback().await;
        let transport = Arc::new(MockTransport::hang_forever());
        {
            let _shutdown = spawn(
                listener,
                transport,
                Ipv4Addr::new(10, 0, 0, 5),
                3000,
            );
            // Scope ends → handle dropped → shutdown fires.
        }
        // The accept loop is async, so give it a moment to actually
        // exit and drop the listener. Poll within a generous deadline.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match TcpStream::connect(addr).await {
                Err(_) => break, // listener gone, success
                Ok(_) if std::time::Instant::now() >= deadline => {
                    panic!("listener still accepting after handle drop");
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    }

    #[tokio::test]
    async fn in_flight_copy_continues_after_shutdown_signal() {
        // The contract: shutdown stops ACCEPTING, not in-flight
        // copies. A user mid-SSH-session shouldn't be torn down
        // because the operator evicted the tunnel.
        let (listener, addr) = bind_loopback().await;

        // Upstream that returns bytes only after a delay long enough
        // for us to fire the shutdown in between.
        let transport = Arc::new(MockTransport::new(|_ip, _port| async {
            let (client, server) = tokio::io::duplex(64);
            tokio::spawn(async move {
                let mut s = server;
                let mut buf = [0u8; 4];
                s.read_exact(&mut buf).await.expect("read");
                tokio::time::sleep(Duration::from_millis(150)).await;
                s.write_all(b"late").await.expect("write");
            });
            Ok(Box::new(client) as TunnelStream)
        }));

        let mut shutdown = spawn(listener, transport, Ipv4Addr::new(10, 0, 0, 5), 3000);

        let mut conn = TcpStream::connect(addr).await.expect("public connect");
        conn.write_all(b"ping").await.expect("public write");

        // Fire shutdown WHILE the bidirectional copy is in flight.
        tokio::time::sleep(Duration::from_millis(20)).await;
        shutdown.shutdown();

        // The in-flight copy must complete and the late bytes must
        // land on the public side.
        let mut got = [0u8; 4];
        tokio::time::timeout(
            Duration::from_secs(2),
            conn.read_exact(&mut got),
        )
        .await
        .expect("read deadline")
        .expect("read ok");
        assert_eq!(&got, b"late");
    }
}
