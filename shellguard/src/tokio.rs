//! Drive one paired endpoint on the host's Tokio runtime.
//!
//! The caller supplies the socket and a freshly configured [Peer]. Constructing
//! a link sends nothing. After any local approval, the initiator calls
//! [Link::connect]. Each turn calls [Link::tick], [Link::try_recv], then
//! the relevant client or server state machines. Wait only after exhausting
//! runnable work. Race [Link::wait] with local input or cancellation.
//!
//! For a client use [Link::terminal], [Link::command], [Link::observe] or
//! [Link::control] after connecting. Attachment methods take ownership of
//! the link. Each runs the existing state machines on the caller's task.
//! The host chooses the signer and checks its own policy at signing time.
//! No worker inherits a signing identity, host I/O or process policy.

pub mod pipe;
mod session;
pub mod terminal;

pub use session::{Cancellation, Decision};

use crate::protocol::HandshakeProtocol;
use crate::protocol::{Delivery, Hash, MAX_DATAGRAM, Msg, Packet, Peer};
use ::tokio::net::UdpSocket;
use anyhow::{Result, ensure};
use jiff::Timestamp;
use shellguard_network::udp;
use std::{io, net::SocketAddr, time::Instant};
use zeroize::Zeroizing;

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("OS randomness: {e}"))?;
    Ok(bytes)
}

/// A single owner couples socket readiness to one WireGuard peer. Keep the
/// owner in the host task. No background reader or unbounded mailbox.
pub struct Link {
    socket: UdpSocket,
    peer: Box<Peer>,
    clock: Instant,
    last: Timestamp,
}

impl Link {
    /// Take an unconnected UDP socket and a fresh peer. Await the initial
    /// writable notification before the first nonblocking handshake send.
    pub async fn new(socket: UdpSocket, peer: Peer) -> io::Result<Self> {
        socket.writable().await?;
        Ok(Self {
            socket,
            peer: Box::new(peer),
            clock: Instant::now(),
            last: Timestamp::now(),
        })
    }

    /// Prepare an initiator using a paired key and a fresh OS seed.
    /// The caller supplies the socket and selects the route. Call
    /// [Self::connect] only after local approval is still current.
    pub async fn initiator(
        socket: UdpSocket,
        remote: SocketAddr,
        secret: Zeroizing<[u8; 32]>,
        pin: Hash,
        protocol: HandshakeProtocol,
    ) -> Result<Self> {
        let peer = Peer::new_with_protocol(
            Some(remote),
            secret,
            pin,
            Zeroizing::new(random()?),
            Timestamp::now(),
            protocol,
        )?;
        Ok(Self::new(socket, peer).await?)
    }

    /// Start the client handshake. A responder waits for the paired initiator.
    pub fn connect(&mut self) -> Result<()> {
        self.peer
            .connect(|bytes, dst| udp::initiate(&self.socket, bytes, dst))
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
        self.peer
            .tick(self.last, |bytes, dst| udp::send(&self.socket, bytes, dst))
    }

    /// Process up to eight datagrams and deliver at most one plaintext.
    /// Keep its authenticated binding with the request until dispatch.
    /// Return to timers and local work even when the socket stays readable.
    pub fn try_recv(&mut self) -> Result<Option<(Hash, Packet)>> {
        let mut buf = [0; MAX_DATAGRAM + 1];
        for _ in 0..8 {
            let (n, src) = match self.socket.try_recv_from(&mut buf) {
                Ok(packet) => packet,
                Err(e) if udp::transient(&e) => break,
                Err(e) => return Err(e.into()),
            };
            if let Some(packet) = self.peer.receive(src, &buf[..n], |bytes, dst| {
                udp::send(&self.socket, bytes, dst)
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
        self.peer
            .transmit(msg, None, |bytes, dst| udp::send(&self.socket, bytes, dst))
    }

    /// Constrain the actual transmission. Pause on [Delivery::BindingChanged]
    /// and let the state machine decide how to recover.
    pub fn send_on(&mut self, binding: Hash, msg: &Msg<'_>) -> Result<Delivery> {
        self.peer.transmit(msg, Some(binding), |bytes, dst| {
            udp::send(&self.socket, bytes, dst)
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
        udp::wait(
            &self.socket,
            self.peer.deadline(),
            self.now(Instant::now()),
            until,
        )
        .await
    }
}
