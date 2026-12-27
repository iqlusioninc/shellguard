//! Nonblocking UDP for one ShellGuard peer on a host Tokio runtime.
//! Waiting is cancellation safe. It never reads a packet or drives a peer.

use anyhow::{Result, ensure};
use jiff::Timestamp;
use shellguard_protocol::{Delivery, Hash, MAX_DATAGRAM, Msg, Packet, Peer};
use std::{
    future::poll_fn,
    io::{self, ErrorKind},
    net::SocketAddr,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

#[cfg(unix)]
use libc::ENOBUFS;
#[cfg(unix)]
pub(crate) const EMSGSIZE: i32 = libc::EMSGSIZE;
// WSAEMSGSIZE and WSAENOBUFS. Winsock reports its own numbers here.
#[cfg(windows)]
pub(crate) const EMSGSIZE: i32 = 10040;
#[cfg(windows)]
const ENOBUFS: i32 = 10055;

/// One nonblocking source and sink for opaque WireGuard datagrams. A host
/// can provide a kernel socket or a userspace transport. The source address
/// selects a return route. Only [Peer] can authenticate the packet and
/// establish a binding. Keep the queue bounded and give it a single reader.
pub trait Datagram: Send + Sync + 'static {
    /// Consume one whole datagram and its source, or return `WouldBlock`.
    /// If it cannot fit, discard the excess and report at least `buf.len()`.
    /// Never present a truncated prefix as a smaller valid packet. The
    /// endpoint supplies [MAX_DATAGRAM] plus one byte to detect truncation.
    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;

    /// Accept all bytes as one packet for exactly this destination or
    /// return an error. On `WouldBlock` retain nothing for a later send.
    fn try_send_to(&self, packet: &[u8], dst: SocketAddr) -> io::Result<usize>;

    /// Register the latest waker when empty. Wake on input or failure,
    /// and stay ready while packets remain queued. The owner may drop
    /// this wait at any time. Never consume a packet here.
    fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

impl Datagram for UdpSocket {
    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::try_recv_from(self, buf)
    }

    fn try_send_to(&self, packet: &[u8], dst: SocketAddr) -> io::Result<usize> {
        UdpSocket::try_send_to(self, packet, dst)
    }

    fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        UdpSocket::poll_recv_ready(self, cx)
    }
}

/// Route changes and a full send queue behave like packet loss.
pub fn transient(error: &io::Error) -> bool {
    #[cfg(any(unix, windows))]
    if matches!(error.raw_os_error(), Some(EMSGSIZE | ENOBUFS)) {
        return true;
    }
    // WSAENETRESET, an ICMP time-exceeded reply. It has no ErrorKind.
    if cfg!(windows) && error.raw_os_error() == Some(10052) {
        return true;
    }
    matches!(
        error.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::AddrNotAvailable
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::TimedOut
    )
}

/// Submit a single encrypted datagram. Never retain it across a rekey.
pub fn send(udp: &dyn Datagram, packet: &[u8], dst: SocketAddr) -> Result<bool> {
    submit(udp, packet, dst, false)
}

/// Report local MTU refusal during setup. Once the link is live, a
/// route change should leave the peer free to retransmit.
pub fn initiate(udp: &dyn Datagram, packet: &[u8], dst: SocketAddr) -> Result<bool> {
    submit(udp, packet, dst, true)
}

fn submit(udp: &dyn Datagram, packet: &[u8], dst: SocketAddr, _initial: bool) -> Result<bool> {
    match udp.try_send_to(packet, dst) {
        #[cfg(any(unix, windows))]
        Err(e) if _initial && e.raw_os_error() == Some(EMSGSIZE) => Err(anyhow::Error::new(e)
            .context(format!(
                "cannot send {}-byte handshake packet, check the path MTU",
                packet.len()
            ))),
        Ok(n) => Ok(n == packet.len()),
        Err(e) if transient(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Wait for an input hint, the transport timer or an absolute host deadline.
/// Supply the same nondecreasing time base as [shellguard_protocol::Peer::tick]. On any wake,
/// recheck policy before acting. A spurious wake confers no authority.
pub async fn wait(
    udp: &dyn Datagram,
    deadline: Option<Timestamp>,
    now: Timestamp,
    until: Instant,
) -> io::Result<()> {
    wait_until(udp, deadline, now, Some(until)).await
}

async fn wait_until(
    udp: &dyn Datagram,
    deadline: Option<Timestamp>,
    now: Timestamp,
    until: Option<Instant>,
) -> io::Result<()> {
    if until.is_none() && deadline.is_none() {
        return poll_fn(|cx| udp.poll_recv_ready(cx)).await;
    }
    let mut timeout = until.map_or(Duration::MAX, |at| {
        at.saturating_duration_since(Instant::now())
    });
    if let Some(at) = deadline {
        timeout = timeout.min(Duration::try_from(at.duration_since(now)).unwrap_or_default());
    }
    if timeout.is_zero() {
        tokio::task::yield_now().await;
        return Ok(());
    }
    tokio::select! {
        result = poll_fn(|cx| udp.poll_recv_ready(cx)) => result,
        () = tokio::time::sleep(timeout) => Ok(()),
    }
}

/// A single owner drives the peer and its transport timers. The datagram
/// adapter sees only the encrypted transport, never the resulting plaintext.
pub struct Endpoint {
    socket: Box<dyn Datagram>,
    peer: Box<Peer>,
    clock: Instant,
    last: Timestamp,
    more_udp: bool,
}

impl Endpoint {
    /// Pair a fresh peer with a transport. No handshake is sent here.
    /// When initiating on a Tokio UDP socket, await its first writable
    /// notification before calling [Self::connect].
    pub fn new(socket: impl Datagram, peer: Peer) -> Self {
        Self {
            socket: Box::new(socket),
            peer: Box::new(peer),
            clock: Instant::now(),
            last: Timestamp::now(),
            more_udp: false,
        }
    }

    /// Start the client handshake. A responder waits for the paired initiator.
    pub fn connect(&mut self) -> Result<()> {
        self.peer
            .connect(|bytes, dst| initiate(self.socket.as_ref(), bytes, dst))
    }

    // As in the synchronous transport, count elapsed time once even
    // across suspend or a wall-clock adjustment.
    fn now(&self, clock: Instant) -> Timestamp {
        self.last
            .saturating_add(clock.duration_since(self.clock))
            .unwrap_or(Timestamp::MAX)
            .max(Timestamp::now())
    }

    /// Advance transport deadlines before receiving or sending on each turn.
    pub fn tick(&mut self) -> Result<()> {
        let clock = Instant::now();
        self.last = self.now(clock);
        self.clock = clock;
        self.peer.tick(self.last, |bytes, dst| {
            send(self.socket.as_ref(), bytes, dst)
        })
    }

    /// Process up to eight datagrams and deliver at most one plaintext.
    /// Keep its authenticated binding with the request until dispatch.
    /// Return to timers and local work even when the socket stays readable.
    pub fn try_recv(&mut self) -> Result<Option<(Hash, Packet)>> {
        // A plaintext may fill the caller's batch. Eight transport-only
        // packets can exhaust our own budget. In either case schedule
        // another turn unless we actually find the queue drained.
        self.more_udp = true;
        let mut buf = [0; MAX_DATAGRAM + 1];
        for _ in 0..8 {
            let (n, src) = match self.socket.try_recv_from(&mut buf) {
                Ok(packet) => packet,
                Err(e) if transient(&e) => {
                    self.more_udp = e.kind() == ErrorKind::Interrupted;
                    break;
                }
                Err(e) => return Err(e.into()),
            };
            // Userspace adapters may report the original length, even
            // when the datagram was larger than the supplied buffer.
            if n > MAX_DATAGRAM {
                continue;
            }
            if let Some(packet) = self.peer.receive(src, &buf[..n], |bytes, dst| {
                send(self.socket.as_ref(), bytes, dst)
            })? {
                return Ok(Some(packet));
            }
        }
        Ok(None)
    }

    /// Start a probe or fresh login. Replies, proofs and attachment
    /// traffic must go through [Self::send_on] with an explicit binding.
    pub fn begin(&mut self, msg: &Msg<'_>) -> Result<Delivery> {
        ensure!(
            matches!(msg, Msg::Ping(_) | Msg::Hello(..)),
            "message requires a binding"
        );
        self.peer.transmit(msg, None, |bytes, dst| {
            send(self.socket.as_ref(), bytes, dst)
        })
    }

    /// Constrain the actual transmission. Pause on [Delivery::BindingChanged]
    /// and let the state machine decide how to recover.
    pub fn send_on(&mut self, binding: Hash, msg: &Msg<'_>) -> Result<Delivery> {
        self.peer.transmit(msg, Some(binding), |bytes, dst| {
            send(self.socket.as_ref(), bytes, dst)
        })
    }

    /// Retest a deferred reply before committing any associated effect.
    pub fn can_reply_on(&mut self, binding: Hash) -> bool {
        self.peer.can_reply_on(binding)
    }

    /// Observe the sending binding for continuity checks.
    pub fn sending_binding(&mut self) -> Option<Hash> {
        self.peer.sending_binding()
    }

    /// A cancellation-safe readiness hint. Supply the earliest absolute
    /// application deadline, including retries and authorization expiry.
    /// The earlier transport deadline also wakes this wait.
    pub async fn wait(&mut self, until: Instant) -> io::Result<()> {
        self.wait_until(Some(until)).await
    }

    /// Listeners with no work and no transport timers may sleep until
    /// the first datagram. A host deadline only shortens this wait.
    pub async fn wait_until(&mut self, until: Option<Instant>) -> io::Result<()> {
        if self.more_udp {
            tokio::task::yield_now().await;
            self.more_udp = false;
            return Ok(());
        }
        wait_until(
            self.socket.as_ref(),
            self.peer.deadline(),
            self.now(Instant::now()),
            until,
        )
        .await
    }
}
