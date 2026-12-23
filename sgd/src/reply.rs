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
use shellguard_protocol::{Delivery, Hash, Link, Msg, Packet};

/// The listener can drive timers and accept packets here. To reply it
/// must also supply the path captured by [`Self::recv`].
pub struct ServerLink(Link);

impl From<Link> for ServerLink {
    fn from(link: Link) -> Self {
        Self(link)
    }
}

impl ServerLink {
    /// Allocate one state machine per pinned device. Peer slots remain
    /// fixed for the lifetime of the listener, including across rekeys.
    pub fn peer_states<S: Default>(&self) -> Vec<S> {
        (0..self.0.peer_count()).map(|_| S::default()).collect()
    }

    pub fn tick(&mut self) -> Result<()> {
        self.0.tick()
    }

    /// Borrow the underlying UDP socket descriptor for event-driven polling.
    pub fn socket_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.socket_fd()
    }

    /// Keep authenticated plaintext and its handshake hash together.
    /// A timer or handshake packet can advance the transport without
    /// yielding any application message for the current turn.
    pub fn recv(&mut self) -> Result<Option<(ReplyPath, Packet)>> {
        Ok(self.0.recv()?.map(|(hash, packet)| {
            (
                ReplyPath {
                    hash,
                    slot: packet.peer_slot(),
                },
                packet,
            )
        }))
    }
}

/// Evidence of the handshake that authenticated a received packet.
/// The hash is public context. User authorization comes from the
/// [login](crate::handshake) or the existing attachment's live grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplyPath {
    hash: Hash,
    slot: usize,
}

impl ReplyPath {
    pub fn hash(self) -> Hash {
        self.hash
    }

    /// Local index of the authenticated device, stable across rekeys.
    /// This selects pending state. Authorization still requires the full path.
    pub fn slot(self) -> usize {
        self.slot
    }

    /// Preflight before committing a login. The batch may change again
    /// before the actual send, so this cannot authorize a later packet.
    pub fn is_current(self, link: &mut ServerLink) -> bool {
        link.0.can_reply_on(self.hash)
    }

    /// Restrict this message to the captured handshake. Even
    /// [`Delivery::Sent`] records only a successful local send. Each
    /// protocol decides what reply would establish remote acceptance.
    pub fn send(self, link: &mut ServerLink, message: Msg<'_>) -> Result<Delivery> {
        message.send_on(&mut link.0, self.hash)
    }

    #[cfg(test)]
    pub fn fixture(value: u8) -> Self {
        Self {
            hash: [value; 32],
            slot: 0,
        }
    }
}
