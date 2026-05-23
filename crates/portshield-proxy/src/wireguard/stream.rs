//! Caller-side handle to a tunneled TCP connection.
//!
//! [`SocketStream`] is the bridge's analogue of `tokio::net::TcpStream`
//! — it implements [`AsyncRead`] + [`AsyncWrite`] over a pair of
//! tokio channels wired into the [`BridgeActor`](super::actor) on the
//! other side.
//!
//! ## Why channels rather than a `DuplexStream`?
//!
//! A duplex would force the actor to do its own async reads in the
//! poll loop, which is fighting smoltcp's sync API. Channels let the
//! actor remain a single synchronous polling loop that reacts to
//! discrete events: "more bytes arrived from the user", "more bytes
//! came off the smoltcp socket". Each direction is independently
//! flow-controlled by the channel depth.
//!
//! Dropping a `SocketStream` closes the outbound channel; the actor
//! interprets that as a half-close and shuts the smoltcp socket down.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// Inbound channel depth (smoltcp → user).
///
/// Bounded so a slow consumer can't unboundedly accumulate buffered
/// TCP payload. At ~4 KB per recv slice and 64 slots that's ~256 KB
/// of per-connection buffering before the actor stops draining the
/// smoltcp RX buffer, which is the right knob for TCP backpressure
/// (smoltcp's RX buffer fills, the window closes, the peer slows
/// down).
pub(super) const TO_USER_DEPTH: usize = 64;

/// Outbound channel depth (user → smoltcp).
///
/// Same reasoning, opposite direction. If the smoltcp TX buffer is
/// full, the actor leaves user bytes queued in this channel; once it
/// drains, `poll_write` unblocks the caller.
pub(super) const FROM_USER_DEPTH: usize = 64;

/// A tokio-shaped byte stream backed by a smoltcp TCP socket inside a
/// [`BridgeActor`](super::actor). Cheap to construct; the actor sets
/// up the channels and hands the stream back via the `Connect` /
/// `Accept` reply.
pub struct SocketStream {
    rx: mpsc::Receiver<Bytes>,
    /// `Option` so `poll_shutdown` can drop the only outbound sender
    /// and signal half-close to the actor.
    tx: Option<mpsc::Sender<Bytes>>,
    /// Leftover from the most recent chunk we pulled off `rx` — held
    /// here so `poll_read` can split a single chunk across multiple
    /// caller buffers without re-fetching.
    leftover: Option<Bytes>,
    /// Once we observe an EOF from `rx`, subsequent reads complete
    /// immediately with zero bytes (the tokio convention for EOF).
    eof: bool,
}

impl SocketStream {
    pub(super) fn new(rx: mpsc::Receiver<Bytes>, tx: mpsc::Sender<Bytes>) -> Self {
        Self {
            rx,
            tx: Some(tx),
            leftover: None,
            eof: false,
        }
    }
}

impl AsyncRead for SocketStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // If we have leftover bytes from a previous chunk, finish
        // those before pulling anything new off the channel — this
        // is what lets a 4 KB smoltcp recv slice satisfy four 1 KB
        // caller reads without four extra `await`s.
        if let Some(mut chunk) = self.leftover.take() {
            let n = std::cmp::min(buf.remaining(), chunk.len());
            buf.put_slice(&chunk[..n]);
            if n < chunk.len() {
                let rest = chunk.split_off(n);
                self.leftover = Some(rest);
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(mut chunk)) => {
                let n = std::cmp::min(buf.remaining(), chunk.len());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    let rest = chunk.split_off(n);
                    self.leftover = Some(rest);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for SocketStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // After `poll_shutdown`, `self.tx` is `None` and any further
        // writes are broken-pipe errors.
        let tx = match self.tx.as_ref() {
            Some(tx) => tx.clone(),
            None => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream shut down",
                )));
            }
        };
        // `reserve_owned` is the only way to get a poll-shaped
        // capacity wait without pulling in `tokio-util`. We build the
        // future fresh each invocation: when capacity is unavailable
        // the future registers `cx`'s waker, gets dropped on Pending,
        // and is rebuilt on the next poll. Cancel-safe.
        let fut = tx.reserve_owned();
        tokio::pin!(fut);
        match fut.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "bridge actor gone",
            ))),
            Poll::Ready(Ok(permit)) => {
                let bytes = Bytes::copy_from_slice(buf);
                let n = bytes.len();
                permit.send(bytes);
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The channel itself is unbuffered from the caller's POV —
        // every `poll_write` either queues into smoltcp's TX buffer
        // or returns Pending. There's no extra flush state on our
        // side; smoltcp will retransmit as needed.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Drop the only outbound sender. The ferry task's
        // `from_user_rx.recv()` returns `None` on the next poll, the
        // actor sees `ConnEvent::UserClosed`, and the smoltcp socket
        // gets a graceful close (peer sees FIN).
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn read_splits_one_chunk_across_two_caller_buffers() {
        let (to_user_tx, to_user_rx) = mpsc::channel(4);
        let (from_user_tx, _from_user_rx) = mpsc::channel(4);
        let mut stream = SocketStream::new(to_user_rx, from_user_tx);

        to_user_tx
            .send(Bytes::from_static(b"hello world"))
            .await
            .unwrap();

        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        let mut buf = [0u8; 6];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b" world");
    }

    #[tokio::test]
    async fn dropping_inbound_sender_signals_eof_to_reader() {
        let (to_user_tx, to_user_rx) = mpsc::channel(4);
        let (from_user_tx, _from_user_rx) = mpsc::channel(4);
        let mut stream = SocketStream::new(to_user_rx, from_user_tx);

        to_user_tx
            .send(Bytes::from_static(b"final"))
            .await
            .unwrap();
        drop(to_user_tx);

        let mut buf = Vec::new();
        let n = stream.read_to_end(&mut buf).await.unwrap();
        assert_eq!(n, 5);
        assert_eq!(&buf, b"final");
    }

    #[tokio::test]
    async fn writes_become_bytes_on_the_outbound_channel() {
        let (to_user_tx, to_user_rx) = mpsc::channel(4);
        let (from_user_tx, mut from_user_rx) = mpsc::channel(4);
        let mut stream = SocketStream::new(to_user_rx, from_user_tx);

        stream.write_all(b"abc").await.unwrap();
        let chunk = from_user_rx.recv().await.expect("chunk");
        assert_eq!(&chunk[..], b"abc");
        // Keep to_user_tx alive so the stream isn't accidentally EOF'd
        // by the test harness.
        drop(to_user_tx);
    }

    #[tokio::test]
    async fn write_after_shutdown_returns_broken_pipe() {
        let (_to_user_tx, to_user_rx) = mpsc::channel(4);
        let (from_user_tx, _from_user_rx) = mpsc::channel(4);
        let mut stream = SocketStream::new(to_user_rx, from_user_tx);

        stream.shutdown().await.unwrap();
        let err = stream.write_all(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
