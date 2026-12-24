//! Limit the listener to replies on an authenticated request's channel.
//!
//! A peer can have more than one live WireGuard handshake. A delayed request
//! still belongs to the batch which authenticated it. Only this module holds
//! the raw link. Handlers retain a reply path for deferred work, and every
//! datagram checks its sending batch again before encryption.
//!
//! Imagine a proof received on handshake A. While a verifier is busy,
//! handshake B becomes the transport's preferred sender. The listener
//! checks A again before admitting the request. If the change happens
//! even later, [`ReplyPath::send`] checks the actual outgoing batch. A
//! cached decision can outlive our ability to deliver it on A.

use anyhow::Result;
use shellguard_network::udp::{Datagram, Endpoint};
use shellguard_protocol::{Delivery, Hash, Msg, Packet, Peer};
use std::{io, time::Instant};

/// The listener can drive timers and accept packets here. To reply it
/// must also supply the path captured by [`Self::recv`].
pub struct ServerLink {
    endpoint: Endpoint,
    deferred: bool,
    #[cfg(test)]
    pub(crate) frame_attempts: usize,
    #[cfg(test)]
    pub(crate) history_attempts: usize,
}

impl ServerLink {
    pub fn new(socket: impl Datagram, peer: Peer) -> Self {
        Self {
            endpoint: Endpoint::new(socket, peer),
            deferred: false,
            #[cfg(test)]
            frame_attempts: 0,
            #[cfg(test)]
            history_attempts: 0,
        }
    }

    pub async fn wait(&mut self, until: Option<Instant>) -> io::Result<()> {
        self.endpoint.wait_until(until).await
    }

    pub fn tick(&mut self) -> Result<()> {
        self.deferred = false;
        self.endpoint.tick()
    }

    /// A stale binding or a full send queue can leave frames eligible
    /// immediately. Back off failed sends until a timer or other wake.
    pub fn next_attempt(&self, at: Instant) -> Instant {
        if self.deferred {
            at.max(Instant::now() + std::time::Duration::from_millis(50))
        } else {
            at
        }
    }

    /// Keep authenticated plaintext and its handshake hash together.
    /// A timer or handshake packet can advance the transport without
    /// yielding any application message for the current turn.
    pub fn recv(&mut self) -> Result<Option<(ReplyPath, Packet)>> {
        Ok(self
            .endpoint
            .try_recv()?
            .map(|(hash, packet)| (ReplyPath(hash), packet)))
    }
}

/// Evidence of the handshake that authenticated a received packet.
/// The hash is public context. User authorization comes from the
/// [login](crate::handshake) or the existing attachment's live grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplyPath(Hash);

impl ReplyPath {
    pub fn hash(self) -> Hash {
        self.0
    }

    /// Preflight before committing a login. The batch may change again
    /// before the actual send, so this cannot authorize a later packet.
    pub fn is_current(self, link: &mut ServerLink) -> bool {
        link.endpoint.can_reply_on(self.0)
    }

    /// Restrict this message to the captured handshake. Even
    /// [`Delivery::Sent`] records only a successful local send. Each
    /// protocol decides what reply would establish remote acceptance.
    pub fn send(self, link: &mut ServerLink, message: Msg<'_>) -> Result<Delivery> {
        #[cfg(test)]
        if matches!(&message, Msg::Frame(..)) {
            link.frame_attempts += 1;
        }
        #[cfg(test)]
        if matches!(&message, Msg::HistoryFrame(..)) {
            link.history_attempts += 1;
        }
        let result = link.endpoint.send_on(self.0, &message)?;
        link.deferred |= !matches!(result, Delivery::Sent(_));
        Ok(result)
    }

    #[cfg(test)]
    pub fn fixture(value: u8) -> Self {
        Self([value; 32])
    }
}
