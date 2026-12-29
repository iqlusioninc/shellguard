//! Drive one paired endpoint on the host's Tokio runtime.
//!
//! The caller supplies a [Datagram] transport and a fresh [Peer]. Constructing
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
#[cfg(feature = "tailscale")]
pub mod tailscale;
pub mod terminal;

pub use session::{Cancellation, Decision};
pub use shellguard_network::udp::Datagram;
pub use shellguard_network::{
    firewall,
    firewall::{Firewall, Network},
};

use crate::protocol::{Delivery, HandshakeProtocol, Hash, Msg, Packet, Peer};
use ::tokio::net::UdpSocket;
use anyhow::Result;
use jiff::Timestamp;
use shellguard_network::udp::Endpoint;
use std::{io, net::SocketAddr, time::Instant};
use zeroize::Zeroizing;

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("OS randomness: {e}"))?;
    Ok(bytes)
}

/// A single owner couples socket readiness to one WireGuard peer. Keep the
/// owner in the host task. No background reader or unbounded mailbox.
pub struct Link(Endpoint);

impl Link {
    /// Take an unconnected UDP socket and a fresh peer. Await the initial
    /// writable notification before the first nonblocking handshake send.
    pub async fn new(socket: UdpSocket, peer: Peer) -> io::Result<Self> {
        socket.writable().await?;
        Ok(Self::with_datagrams(socket, peer))
    }

    /// Use a custom datagram transport, for example a userspace UDP stack.
    /// Supply a fresh peer and call [Self::connect] only on the initiator,
    /// after approving the operation and preparing the transport for sends.
    pub fn with_datagrams(socket: impl Datagram, peer: Peer) -> Self {
        Self(Endpoint::new(socket, peer))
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
        socket.writable().await?;
        Self::initiator_with_datagrams(socket, remote, secret, pin, protocol)
    }

    /// Pair over a send-ready transport, for example [Network::bind].
    /// The route selects a destination. The independent pin still selects
    /// the only WireGuard identity that may answer the handshake.
    pub fn initiator_with_datagrams(
        socket: impl Datagram,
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
        Ok(Self::with_datagrams(socket, peer))
    }

    /// Start the client handshake. A responder waits for the paired initiator.
    pub fn connect(&mut self) -> Result<()> {
        self.0.connect()
    }

    /// Advance transport deadlines before receiving or sending on each turn.
    pub fn tick(&mut self) -> Result<()> {
        self.0.tick()
    }

    /// Process up to eight datagrams and deliver at most one plaintext.
    /// Keep its authenticated binding with the request until dispatch.
    pub fn try_recv(&mut self) -> Result<Option<(Hash, Packet)>> {
        self.0.try_recv()
    }

    /// Start a probe or fresh login. Replies, proofs and attachment
    /// traffic must go through [Self::send_on] with an explicit binding.
    pub fn begin(&mut self, msg: &Msg<'_>) -> Result<Delivery> {
        self.0.begin(msg)
    }

    /// Constrain the actual transmission. Pause on [Delivery::BindingChanged]
    /// and let the state machine decide how to recover.
    pub fn send_on(&mut self, binding: Hash, msg: &Msg<'_>) -> Result<Delivery> {
        self.0.send_on(binding, msg)
    }

    /// Retest a deferred reply before committing any associated effect.
    pub fn can_reply_on(&mut self, binding: Hash) -> bool {
        self.0.can_reply_on(binding)
    }

    /// Observe the sending binding for continuity checks.
    pub fn sending_binding(&mut self) -> Option<Hash> {
        self.0.sending_binding()
    }

    /// A cancellation-safe readiness hint. Supply the earliest absolute
    /// application deadline, including retries and authorization expiry.
    /// The earlier transport deadline also wakes this wait.
    pub async fn wait(&mut self, until: Instant) -> io::Result<()> {
        self.0.wait(until).await
    }
}
