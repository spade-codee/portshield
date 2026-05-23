//! Local TCP forwarder.
//!
//! Inverse of `portshield-proxy::tcp`: the server's TCP forwarder
//! accepts on the public side and dials the bridge; *this* one accepts
//! on the bridge and dials `127.0.0.1:<local_port>`. The two together
//! complete the round trip from public TCP byte to the developer's
//! local app.
//!
//! ## Lifecycle
//!
//! `spawn_local_forwarder` returns a [`LocalForwarderShutdown`] guard;
//! drop the guard to stop accepting new connections. In-flight copies
//! continue until either side EOFs — same semantics as the server-side
//! forwarder, and the same reason: a `copy_bidirectional` mid-flight is
//! someone's request in flight; ripping it apart for a clean process
//! exit is worse UX than letting it drain.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

use portshield_proxy::{AcceptError, BridgeHandle};

/// Drop-guard returned by [`spawn_local_forwarder`].
///
/// Holding it keeps the accept loop running. Dropping it sends a
/// shutdown signal to the loop; the loop stops accepting **new**
/// connections, but does not abort in-flight `copy_bidirectional`
/// futures — those continue in detached tasks until both halves close.
pub struct LocalForwarderShutdown {
    // Wrapped in `Option` so `Drop::drop` can `take()` the sender,
    // and so `await_join` (test-only) can pull the handle out.
    shutdown: Option<oneshot::Sender<()>>,
    // The JoinHandle is only awaited from tests; in production we
    // rely on Drop firing the shutdown channel and the task draining
    // on its own. Suppress the dead-code warning that the production
    // build would otherwise emit.
    #[cfg_attr(not(test), allow(dead_code))]
    accept_loop: Option<JoinHandle<()>>,
}

impl LocalForwarderShutdown {
    /// Test-only: await the accept loop's join handle. Production
    /// code doesn't need this — it just drops the guard.
    #[cfg(test)]
    pub async fn join(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.accept_loop.take() {
            let _ = h.await;
        }
    }
}

impl Drop for LocalForwarderShutdown {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            // The oneshot::Sender's `send` returns Err if the receiver
            // already went away (e.g. the loop hit a fatal accept
            // error). That's fine — nothing to recover from in Drop.
            let _ = tx.send(());
        }
        // Don't await the JoinHandle in Drop — we have no async
        // context. The loop will see the shutdown signal on its next
        // select tick and exit; in-flight copy tasks are detached and
        // run to completion.
    }
}

/// Notification an in-flight copy uses to learn the peer closed. Not
/// strictly required for correctness — `copy_bidirectional` already
/// finishes on EOF — but exposing one would let a future telemetry
/// layer count active connections without polling. Reserved for later.
#[allow(dead_code)]
type InflightNotify = Arc<Notify>;

/// Bring up the local forwarder.
///
/// Spawns a background task that loops on `bridge.accept(local_port)`;
/// for each accepted connection, spawns a detached task that dials
/// `127.0.0.1:<local_port>` and runs `copy_bidirectional`.
///
/// Returns immediately with the shutdown guard.
pub fn spawn_local_forwarder(
    bridge: BridgeHandle,
    local_port: u16,
) -> LocalForwarderShutdown {
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let accept_loop = tokio::spawn(accept_loop(bridge, local_port, shutdown_rx));
    LocalForwarderShutdown {
        shutdown: Some(shutdown_tx),
        accept_loop: Some(accept_loop),
    }
}

async fn accept_loop(
    bridge: BridgeHandle,
    local_port: u16,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    info!(%local_port, "local forwarder accepting on bridge");
    loop {
        // `biased` so a shutdown signal that arrives concurrently with
        // a ready accept wins. Without this the select would
        // round-robin and we'd process one extra accept on the way out
        // — harmless, but the biased form is clearer.
        tokio::select! {
            biased;
            _ = &mut shutdown_rx => {
                info!(%local_port, "local forwarder shutdown signal");
                return;
            }
            accept = bridge.accept(local_port) => {
                match accept {
                    Ok(stream) => {
                        tokio::spawn(handle_one(stream, local_port));
                    }
                    Err(AcceptError::BridgeGone) => {
                        // Bridge actor terminated. Nothing more to do.
                        warn!(%local_port, "bridge gone; local forwarder exiting");
                        return;
                    }
                    Err(other) => {
                        // E.g. InvalidPort on port 0 — but the only
                        // call site passes the validated `local_port`,
                        // so reaching this arm means a bug in the
                        // caller. Bail rather than busy-loop.
                        warn!(
                            ?other,
                            %local_port,
                            "fatal accept error; local forwarder exiting"
                        );
                        return;
                    }
                }
            }
        }
    }
}

/// Per-connection task: dial the local app, then shovel bytes.
async fn handle_one<S>(public: S, local_port: u16)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let local = match dial_local(local_port).await {
        Ok(s) => s,
        Err(e) => {
            // Dropping `public` half-closes both directions of the
            // smoltcp socket; the public side observes EOF / RST and
            // its proxy gives up. This is the right behavior — we
            // don't pretend a connection succeeded when it didn't.
            warn!(error = %e, %local_port, "dial 127.0.0.1 failed");
            return;
        }
    };

    let (mut public, mut local) = (public, local);
    match copy_bidirectional(&mut public, &mut local).await {
        Ok((c2s, s2c)) => {
            trace!(public_to_local = c2s, local_to_public = s2c, "copy done");
        }
        Err(e) => {
            // ConnectionReset / BrokenPipe are normal when one side
            // hangs up mid-flight; everything else gets logged at debug.
            debug!(error = %e, "copy_bidirectional ended with error");
        }
    }
}

async fn dial_local(local_port: u16) -> Result<TcpStream, std::io::Error> {
    // 5-second dial timeout — same order of magnitude as the
    // server-side proxy's connect_timeout. Longer than this is almost
    // certainly the app being misconfigured (wrong port, not bound on
    // loopback), and failing fast is friendlier than holding the
    // public connection open while the user wonders.
    let fut = TcpStream::connect(("127.0.0.1", local_port));
    match tokio::time::timeout(Duration::from_secs(5), fut).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "dial to local app timed out after 5s",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use portshield_proxy::spawn_bridge;

    /// Spawn a TCP echo server on a fresh ephemeral port. Returns the
    /// port.
    async fn spawn_local_echo() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1024];
                    loop {
                        let n = match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if s.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    /// Cross-pipe two bridges so packets on one end up as inbound on
    /// the other. Mirrors the proxy's bridge-test helper.
    fn cross_pipe(
        bridge_a: BridgeHandle,
        mut a_out: tokio::sync::mpsc::Receiver<Vec<u8>>,
        bridge_b: BridgeHandle,
        mut b_out: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) {
        let bridge_b_in = bridge_b.clone();
        tokio::spawn(async move {
            while let Some(pkt) = a_out.recv().await {
                if bridge_b_in.push_packet(pkt).await.is_err() {
                    break;
                }
            }
        });
        let bridge_a_in = bridge_a.clone();
        tokio::spawn(async move {
            while let Some(pkt) = b_out.recv().await {
                if bridge_a_in.push_packet(pkt).await.is_err() {
                    break;
                }
            }
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn forwards_bytes_from_bridge_to_local_app() {
        // Server-side bridge (the "public" side from the forwarder's
        // POV) and client-side bridge (where the forwarder lives).
        let server_ip = Ipv4Addr::new(10, 0, 0, 1);
        let client_ip = Ipv4Addr::new(10, 0, 0, 5);
        let (server_bridge, server_out) = spawn_bridge(server_ip);
        let (client_bridge, client_out) = spawn_bridge(client_ip);
        cross_pipe(
            server_bridge.clone(),
            server_out,
            client_bridge.clone(),
            client_out,
        );

        let local_port = spawn_local_echo().await;
        let _guard = spawn_local_forwarder(client_bridge.clone(), local_port);

        // Give the forwarder's accept call a moment to register
        // before we connect. The bridge actor processes `Accept` on
        // the same loop as `Connect`, so a tight race here can SYN
        // before LISTEN — same hazard as the proxy's bridge tests.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            server_bridge.connect(client_ip, local_port),
        )
        .await
        .expect("connect within deadline")
        .expect("connect ok");

        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.read_exact(&mut buf),
        )
        .await
        .expect("read within deadline")
        .expect("read ok");
        assert_eq!(&buf, b"ping");
    }

    /// Contract: dropping the [`LocalForwarderShutdown`] guard causes
    /// the accept loop's task to exit promptly.
    ///
    /// We don't assert that *no future connection* can land — when the
    /// loop is cancelled mid-`bridge.accept()`, smoltcp may have
    /// already opened the underlying LISTEN socket; that socket
    /// persists in the bridge actor until the actor itself shuts
    /// down. That's a smoltcp-level concern, not a forwarder-level
    /// one, and in production it's irrelevant because the bridge
    /// shuts down at the same time as the forwarder.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_guard_exits_the_accept_loop() {
        let server_ip = Ipv4Addr::new(10, 0, 0, 1);
        let client_ip = Ipv4Addr::new(10, 0, 0, 5);
        let (server_bridge, server_out) = spawn_bridge(server_ip);
        let (client_bridge, client_out) = spawn_bridge(client_ip);
        cross_pipe(
            server_bridge.clone(),
            server_out,
            client_bridge.clone(),
            client_out,
        );

        let local_port = spawn_local_echo().await;
        let guard = spawn_local_forwarder(client_bridge.clone(), local_port);

        tokio::time::sleep(Duration::from_millis(20)).await;
        // Prove the forwarder is alive by completing one round trip.
        let mut s = tokio::time::timeout(
            Duration::from_secs(5),
            server_bridge.connect(client_ip, local_port),
        )
        .await
        .expect("first connect within deadline")
        .expect("first connect ok");
        s.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .expect("first read within deadline")
            .expect("first read ok");

        // Fire the shutdown signal and confirm the loop joins. If the
        // guard's Drop signal got lost, `join` would hang forever, so
        // we wrap in our own deadline to fail loud rather than fail
        // slow.
        tokio::time::timeout(Duration::from_secs(2), guard.join())
            .await
            .expect("accept loop joined within deadline");
    }
}
