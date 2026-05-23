//! The per-tunnel [`BridgeActor`] — a single tokio task that owns
//! one userspace TCP/IP stack and pumps it.
//!
//! ## Responsibilities
//!
//! 1. Drive [`smoltcp::iface::Interface::poll`] in response to three
//!    kinds of events:
//!      - an inbound IPv4 packet arrived from the WireGuard side,
//!      - a control command ([`BridgeCmd::Connect`] /
//!        [`BridgeCmd::Accept`]) arrived from the bridge handle,
//!      - bytes were written by a user (or a user closed their stream).
//! 2. After every poll, walk each connection and move bytes across
//!    the boundary between smoltcp's sync API and the async tokio
//!    channels exposed to callers via [`SocketStream`].
//! 3. Resolve pending `Connect` / `Accept` replies once a socket
//!    actually reaches `Established`, or fail them with a typed
//!    [`TransportError`] / [`AcceptError`] if the handshake never
//!    completes.
//!
//! ## Lifecycle
//!
//! The actor is alive as long as either its [`BridgeCmd`] sender or
//! its inbound-packet sender is held. Both are owned by
//! [`BridgeHandle`](super::BridgeHandle); when the last handle drops
//! and there's no inbound traffic, the actor's select-loop terminates
//! gracefully and closes all open sockets.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::OnceLock;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, SocketBuffer};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use tokio::sync::{mpsc, oneshot};

use super::device::{BridgeDevice, RX_QUEUE_DEPTH};
use super::stream::{SocketStream, FROM_USER_DEPTH, TO_USER_DEPTH};

/// Per-socket buffer size in bytes. Picked to comfortably exceed a
/// single MTU so smoltcp's window can stay open and to amortize the
/// per-poll cost across multiple packets in flight.
const SOCKET_BUF_BYTES: usize = 32 * 1024;

/// Smoltcp insists local-port = 0 is invalid for both `connect` and
/// `listen`. We hand out ports starting at the IANA ephemeral range
/// and wrap before we run out. Each `BridgeActor` has its own counter,
/// so collisions are scoped to a single tunnel.
const EPHEMERAL_PORT_BASE: u16 = 49152;

/// Commands the actor accepts via [`BridgeHandle`].
pub(super) enum BridgeCmd {
    /// Open a TCP connection from our VPN IP to `remote_ip:remote_port`.
    Connect {
        remote_ip: Ipv4Addr,
        remote_port: u16,
        reply: oneshot::Sender<Result<SocketStream, crate::transport::TransportError>>,
    },
    /// Begin listening on `local_port` for one inbound TCP connection
    /// from any peer. The reply fires once a peer's SYN/ACK reaches
    /// `Established`. Used by the bridge's own integration tests
    /// (real production traffic always has the proxy initiating).
    Accept {
        local_port: u16,
        reply: oneshot::Sender<Result<SocketStream, AcceptError>>,
    },
}

/// Errors returned from [`BridgeCmd::Accept`].
#[derive(Debug, thiserror::Error)]
pub enum AcceptError {
    /// `local_port == 0` — smoltcp rejects this and so do we.
    #[error("invalid port: 0 is reserved")]
    InvalidPort,
    /// Smoltcp refused to enter the LISTEN state. Carries the
    /// stringified `ListenError` so callers can surface it.
    #[error("listen failed: {0}")]
    ListenFailed(String),
    /// The bridge actor exited before a peer connected.
    #[error("bridge shut down before connection arrived")]
    BridgeGone,
}

/// Events the per-conn ferry tasks (or the wakeup-pumper) push back
/// onto the actor's main select.
enum ConnEvent {
    /// User wrote `Bytes` to their [`SocketStream`]'s write half.
    UserWrote(Bytes),
    /// User dropped the write half (graceful half-close).
    UserClosed,
    /// The `to_user` channel had capacity again — retry draining the
    /// smoltcp RX buffer for this connection.
    Drainable,
}

/// Which kind of reply (if any) the actor still owes for this conn.
enum PendingReply {
    Connect(oneshot::Sender<Result<SocketStream, crate::transport::TransportError>>),
    Accept(oneshot::Sender<Result<SocketStream, AcceptError>>),
    /// Reply already fired; the conn is in the data-pumping phase.
    Done,
}

impl PendingReply {
    fn is_done(&self) -> bool {
        matches!(self, PendingReply::Done)
    }
}

struct ConnState {
    /// Outbound channel: actor → user. Held here so we can `try_send`
    /// recv'd smoltcp bytes; the user holds the matching `Receiver`
    /// inside their `SocketStream`.
    to_user: mpsc::Sender<Bytes>,
    /// Held until the reply fires, then handed to the user inside the
    /// `SocketStream`.
    pending_to_user_rx: Option<mpsc::Receiver<Bytes>>,
    pending_from_user_tx: Option<mpsc::Sender<Bytes>>,
    /// The receiver fed by the ferry task. Spawned once the reply
    /// fires; until then no `UserWrote` events can flow.
    pending_from_user_rx: Option<mpsc::Receiver<Bytes>>,
    /// Buffered user writes that didn't fit in smoltcp's TX buffer
    /// last time we tried to push.
    pending_writes: VecDeque<Bytes>,
    /// Set once the user has half-closed (dropped write half / called
    /// shutdown). Translated into `socket.close()` once all
    /// `pending_writes` have been flushed into smoltcp.
    user_closed: bool,
    /// True while a waker task is in flight waiting for `to_user`
    /// capacity. Prevents us from spawning a new waker every poll.
    drain_pending: bool,
    reply: PendingReply,
    /// Logged only — useful for debugging.
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

/// The actor itself. Constructed and spawned by
/// [`BridgeActor::spawn`]. Owns the smoltcp stack and runs until all
/// command/packet senders are dropped.
pub(super) struct BridgeActor {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: BridgeDevice,
    conns: HashMap<SocketHandle, ConnState>,
    cmd_rx: mpsc::Receiver<BridgeCmd>,
    inbound_pkt_rx: mpsc::Receiver<Vec<u8>>,
    conn_events_tx: mpsc::Sender<(SocketHandle, ConnEvent)>,
    conn_events_rx: mpsc::Receiver<(SocketHandle, ConnEvent)>,
    ephemeral_port: AtomicU16,
}

impl BridgeActor {
    /// Build and spawn an actor for a single VPN peer.
    ///
    /// Returns:
    /// - the command sender (for the public [`BridgeHandle`]),
    /// - the inbound-packet sender (where the WG layer pushes
    ///   decapsulated IPv4 packets destined for this peer),
    /// - the outbound-packet receiver (where the WG layer pulls
    ///   freshly-built IPv4 packets that need to be encapsulated and
    ///   sent on the UDP wire).
    pub(super) fn spawn(
        vpn_ip: Ipv4Addr,
    ) -> (
        mpsc::Sender<BridgeCmd>,
        mpsc::Sender<Vec<u8>>,
        mpsc::Receiver<Vec<u8>>,
    ) {
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (inbound_pkt_tx, inbound_pkt_rx) = mpsc::channel(RX_QUEUE_DEPTH);
        let (outbound_pkt_tx, outbound_pkt_rx) = mpsc::channel(RX_QUEUE_DEPTH);
        let (conn_events_tx, conn_events_rx) = mpsc::channel(256);

        let mut device = BridgeDevice::new(outbound_pkt_tx);
        let config = Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut device, smoltcp_now());
        iface.update_ip_addrs(|addrs| {
            // `heapless::Vec::push` returns `Err` if full; the cap is
            // generous (≥1) and we only push one address, so .ok() is
            // safe.
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(
                    vpn_ip.octets()[0],
                    vpn_ip.octets()[1],
                    vpn_ip.octets()[2],
                    vpn_ip.octets()[3],
                )),
                24,
            ));
        });

        let actor = BridgeActor {
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            conns: HashMap::new(),
            cmd_rx,
            inbound_pkt_rx,
            conn_events_tx,
            conn_events_rx,
            ephemeral_port: AtomicU16::new(EPHEMERAL_PORT_BASE),
        };

        tokio::spawn(actor.run());

        (cmd_tx, inbound_pkt_tx, outbound_pkt_rx)
    }

    async fn run(mut self) {
        loop {
            // Compute when smoltcp itself wants to be polled next
            // (retransmit timers, delayed ACKs, etc.). `None` means
            // "no timer pending" — sleep until something external
            // happens.
            let now = smoltcp_now();
            let poll_delay = self.iface.poll_delay(now, &self.sockets);
            let wake_at = poll_delay
                .map(|d| StdInstant::now() + StdDuration::from_micros(d.total_micros()));

            let stop = tokio::select! {
                biased;
                // Inbound packets first: SYNs/ACKs/data drive every
                // other state transition in the actor.
                pkt = self.inbound_pkt_rx.recv() => {
                    match pkt {
                        Some(p) => { let _ = self.device.queue_rx(p); false }
                        None => true,
                    }
                }
                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(c) => { self.handle_cmd(c); false }
                        None => {
                            // No more command senders. If there are
                            // also no live conns and no inbound
                            // packets coming, we may as well exit.
                            // Otherwise keep pumping until everything
                            // drains.
                            self.conns.is_empty()
                        }
                    }
                }
                evt = self.conn_events_rx.recv() => {
                    match evt {
                        Some((h, e)) => { self.handle_conn_event(h, e); false }
                        None => false,
                    }
                }
                _ = sleep_until_opt(wake_at) => { false }
            };

            self.drive();

            if stop {
                self.shutdown();
                return;
            }
        }
    }

    fn handle_cmd(&mut self, cmd: BridgeCmd) {
        match cmd {
            BridgeCmd::Connect {
                remote_ip,
                remote_port,
                reply,
            } => {
                let handle = self.new_socket();
                let local_port = self.next_ephemeral_port();

                let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
                let remote = IpAddress::Ipv4(ipv4_to_smol(remote_ip));
                if let Err(e) = socket.connect(self.iface.context(), (remote, remote_port), local_port)
                {
                    // Connect setup failed before any packet went on
                    // the wire — surface immediately.
                    let _ = reply.send(Err(crate::transport::TransportError::Other(format!(
                        "smoltcp connect: {e:?}"
                    ))));
                    self.sockets.remove(handle);
                    return;
                }

                let conn = self.build_conn_state(remote_ip, remote_port, PendingReply::Connect(reply));
                self.conns.insert(handle, conn);
            }
            BridgeCmd::Accept { local_port, reply } => {
                if local_port == 0 {
                    let _ = reply.send(Err(AcceptError::InvalidPort));
                    return;
                }
                let handle = self.new_socket();
                let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
                if let Err(e) = socket.listen(IpListenEndpoint::from(local_port)) {
                    let _ = reply.send(Err(AcceptError::ListenFailed(format!("{e:?}"))));
                    self.sockets.remove(handle);
                    return;
                }
                let conn = self.build_conn_state(
                    Ipv4Addr::UNSPECIFIED,
                    local_port,
                    PendingReply::Accept(reply),
                );
                self.conns.insert(handle, conn);
            }
        }
    }

    fn handle_conn_event(&mut self, handle: SocketHandle, evt: ConnEvent) {
        let Some(conn) = self.conns.get_mut(&handle) else {
            // Conn was torn down between the ferry sending and us
            // receiving. Drop silently — the bytes are already gone.
            return;
        };
        match evt {
            ConnEvent::UserWrote(b) => conn.pending_writes.push_back(b),
            ConnEvent::UserClosed => conn.user_closed = true,
            ConnEvent::Drainable => conn.drain_pending = false,
        }
    }

    fn build_conn_state(
        &self,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        reply: PendingReply,
    ) -> ConnState {
        let (to_user_tx, to_user_rx) = mpsc::channel(TO_USER_DEPTH);
        let (from_user_tx, from_user_rx) = mpsc::channel(FROM_USER_DEPTH);
        ConnState {
            to_user: to_user_tx,
            pending_to_user_rx: Some(to_user_rx),
            pending_from_user_tx: Some(from_user_tx),
            pending_from_user_rx: Some(from_user_rx),
            pending_writes: VecDeque::new(),
            user_closed: false,
            drain_pending: false,
            reply,
            remote_ip,
            remote_port,
        }
    }

    fn new_socket(&mut self) -> SocketHandle {
        let rx = SocketBuffer::new(vec![0u8; SOCKET_BUF_BYTES]);
        let tx = SocketBuffer::new(vec![0u8; SOCKET_BUF_BYTES]);
        let socket = tcp::Socket::new(rx, tx);
        self.sockets.add(socket)
    }

    fn next_ephemeral_port(&self) -> u16 {
        let raw = self.ephemeral_port.fetch_add(1, Ordering::Relaxed);
        // Wrap inside the ephemeral band rather than letting it walk
        // through reserved low ports.
        if raw < EPHEMERAL_PORT_BASE {
            self.ephemeral_port
                .store(EPHEMERAL_PORT_BASE + 1, Ordering::Relaxed);
            EPHEMERAL_PORT_BASE
        } else {
            raw
        }
    }

    /// One round of: poll smoltcp, then ferry bytes between sockets
    /// and user channels, then poll smoltcp once more if we pushed
    /// new bytes into TX buffers (so they actually go on the wire
    /// before we sleep again).
    fn drive(&mut self) {
        loop {
            let _ = self.iface.poll(smoltcp_now(), &mut self.device, &mut self.sockets);
            let pushed_tx = self.pump_conns();
            self.collect_closed_conns();
            if !pushed_tx {
                break;
            }
        }
    }

    /// Returns `true` if any conn pushed new bytes into its smoltcp
    /// TX buffer (meaning another `iface.poll()` is needed to emit
    /// outbound packets).
    fn pump_conns(&mut self) -> bool {
        let mut wrote_to_socket = false;
        let handles: Vec<SocketHandle> = self.conns.keys().copied().collect();
        for handle in handles {
            // Resolve pending reply if the socket has reached the
            // right state.
            self.maybe_resolve_reply(handle);
            // Move bytes in both directions.
            if self.pump_conn(handle) {
                wrote_to_socket = true;
            }
        }
        wrote_to_socket
    }

    fn maybe_resolve_reply(&mut self, handle: SocketHandle) {
        let conn = self.conns.get_mut(&handle).expect("handle in map");
        if conn.reply.is_done() {
            return;
        }
        let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
        match socket.state() {
            tcp::State::Established => {
                // Hand the user-facing halves off as a SocketStream
                // and spawn the ferry that drains user writes.
                let to_user_rx = conn.pending_to_user_rx.take().expect("rx present");
                let from_user_tx = conn.pending_from_user_tx.take().expect("tx present");
                let from_user_rx = conn.pending_from_user_rx.take().expect("ferry rx present");
                let stream = SocketStream::new(to_user_rx, from_user_tx);

                let events = self.conn_events_tx.clone();
                tokio::spawn(ferry_user_writes(handle, from_user_rx, events));

                let prev = std::mem::replace(&mut conn.reply, PendingReply::Done);
                match prev {
                    PendingReply::Connect(tx) => {
                        let _ = tx.send(Ok(stream));
                    }
                    PendingReply::Accept(tx) => {
                        let _ = tx.send(Ok(stream));
                    }
                    PendingReply::Done => unreachable!("checked above"),
                }
            }
            // Sock went straight to Closed without ever connecting:
            // RST from peer, port unreachable, peer dropped, etc.
            tcp::State::Closed => {
                let prev = std::mem::replace(&mut conn.reply, PendingReply::Done);
                match prev {
                    PendingReply::Connect(tx) => {
                        let _ =
                            tx.send(Err(crate::transport::TransportError::ConnectionRefused {
                                vpn_ip: conn.remote_ip,
                                port: conn.remote_port,
                            }));
                    }
                    PendingReply::Accept(tx) => {
                        let _ = tx.send(Err(AcceptError::BridgeGone));
                    }
                    PendingReply::Done => unreachable!("checked above"),
                }
            }
            _ => {} // still negotiating
        }
    }

    /// Move bytes between smoltcp's socket buffers and the per-conn
    /// channels. Returns `true` if any bytes were written into the
    /// smoltcp TX buffer.
    fn pump_conn(&mut self, handle: SocketHandle) -> bool {
        let mut wrote = false;

        // Borrowing dance: we want a `&mut tcp::Socket` and a
        // `&mut ConnState` simultaneously, which we can do because
        // they live in different maps (the socket lives in
        // `self.sockets`, the conn state in `self.conns`).
        let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
        let conn = self.conns.get_mut(&handle).expect("handle in map");

        // ----- Drain smoltcp RX into to_user -----
        if !conn.drain_pending {
            let mut scratch = [0u8; 4096];
            while socket.can_recv() {
                // try_reserve, then recv into scratch with len=min.
                let permit = match conn.to_user.try_reserve() {
                    Ok(p) => p,
                    Err(mpsc::error::TrySendError::Full(())) => {
                        // Channel full: stop draining, spawn a one-shot
                        // waker that pings us via Drainable when there's
                        // capacity again. Skip if already pending.
                        if !conn.drain_pending {
                            conn.drain_pending = true;
                            let tx = conn.to_user.clone();
                            let events = self.conn_events_tx.clone();
                            tokio::spawn(async move {
                                if tx.reserve().await.is_ok() {
                                    let _ =
                                        events.send((handle, ConnEvent::Drainable)).await;
                                }
                            });
                        }
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        // User dropped their read side. Close socket
                        // and stop draining.
                        socket.close();
                        break;
                    }
                };
                let n = match socket.recv_slice(&mut scratch) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break, // socket closed concurrently
                };
                permit.send(Bytes::copy_from_slice(&scratch[..n]));
            }
        }

        // ----- Push pending user writes into smoltcp TX -----
        while socket.can_send() {
            let Some(mut chunk) = conn.pending_writes.pop_front() else {
                break;
            };
            match socket.send_slice(&chunk) {
                Ok(n) if n == chunk.len() => {
                    wrote = true;
                }
                Ok(n) if n > 0 => {
                    let rest = chunk.split_off(n);
                    conn.pending_writes.push_front(rest);
                    wrote = true;
                    break;
                }
                Ok(_) => {
                    // 0-byte send: TX buffer full; put it back.
                    conn.pending_writes.push_front(chunk);
                    break;
                }
                Err(_) => {
                    // Send error means socket is closed; drop the chunk.
                    break;
                }
            }
        }

        // ----- Translate user half-close into smoltcp close -----
        if conn.user_closed && conn.pending_writes.is_empty() && socket.may_send() {
            socket.close();
        }

        wrote
    }

    /// Find and remove conns whose socket has fully closed. Dropping
    /// `to_user_tx` here is what tells the user's `SocketStream` that
    /// reads have hit EOF.
    fn collect_closed_conns(&mut self) {
        let mut dead = Vec::new();
        for (&handle, conn) in &self.conns {
            // Only reap once the reply is resolved — otherwise we'd
            // leak a never-fulfilled oneshot. `maybe_resolve_reply`
            // converts unestablished Closed → reply Err in the same
            // poll pass, so by the time we're here it's safe.
            if !conn.reply.is_done() {
                continue;
            }
            let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
            if matches!(socket.state(), tcp::State::Closed) {
                dead.push(handle);
            }
        }
        for handle in dead {
            self.conns.remove(&handle);
            self.sockets.remove(handle);
            // (Dropping `conn` here drops its `to_user` sender, which
            // is what closes the read half of the user's stream.)
        }
    }

    fn shutdown(mut self) {
        // Reply to anyone still waiting, drop everything else.
        for (_, conn) in self.conns.drain() {
            match conn.reply {
                PendingReply::Connect(tx) => {
                    let _ = tx.send(Err(crate::transport::TransportError::Other(
                        "bridge actor terminated".into(),
                    )));
                }
                PendingReply::Accept(tx) => {
                    let _ = tx.send(Err(AcceptError::BridgeGone));
                }
                PendingReply::Done => {}
            }
        }
    }
}

async fn ferry_user_writes(
    handle: SocketHandle,
    mut rx: mpsc::Receiver<Bytes>,
    events: mpsc::Sender<(SocketHandle, ConnEvent)>,
) {
    while let Some(bytes) = rx.recv().await {
        if events
            .send((handle, ConnEvent::UserWrote(bytes)))
            .await
            .is_err()
        {
            return;
        }
    }
    let _ = events.send((handle, ConnEvent::UserClosed)).await;
}

async fn sleep_until_opt(at: Option<StdInstant>) {
    match at {
        Some(t) => tokio::time::sleep_until(t.into()).await,
        None => std::future::pending::<()>().await,
    }
}

fn ipv4_to_smol(ip: Ipv4Addr) -> Ipv4Address {
    let o = ip.octets();
    Ipv4Address::new(o[0], o[1], o[2], o[3])
}

/// Smoltcp uses millisecond `Instant`s relative to an arbitrary
/// monotonic origin. We anchor that origin at process start so two
/// actors in the same process agree on time (matters for tests that
/// cross-pipe bridges).
fn smoltcp_now() -> Instant {
    static START: OnceLock<StdInstant> = OnceLock::new();
    let start = START.get_or_init(StdInstant::now);
    let elapsed = start.elapsed();
    Instant::from_millis(elapsed.as_millis() as i64)
}
