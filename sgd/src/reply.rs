//! Limit the listener to replies on an authenticated request's channel.
//!
//! A peer can have more than one live WireGuard handshake. A delayed request
//! still belongs to the batch which authenticated it. Only this module holds
//! the raw link. Handlers retain a reply path for deferred work, and every
//! datagram checks its sending batch again before encryption.

use anyhow::Result;
use shellguard_protocol::{Delivery, Hash, Link, Msg, Packet};

pub struct ServerLink(Link);

impl From<Link> for ServerLink {
    fn from(link: Link) -> Self {
        Self(link)
    }
}

impl ServerLink {
    pub fn tick(&mut self) -> Result<()> {
        self.0.tick()
    }

    pub fn recv(&mut self) -> Result<Option<(ReplyPath, Packet)>> {
        Ok(self
            .0
            .recv()?
            .map(|(hash, packet)| (ReplyPath(hash), packet)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplyPath(Hash);

impl ReplyPath {
    pub fn hash(self) -> Hash {
        self.0
    }

    /// Preflight before committing a login. The batch may change again
    /// before the actual send, so this cannot authorize a later packet.
    pub fn is_current(self, link: &mut ServerLink) -> bool {
        link.0.can_reply_on(self.0)
    }

    pub fn send(self, link: &mut ServerLink, message: Msg<'_>) -> Result<Delivery> {
        message.send_on(&mut link.0, self.0)
    }

    #[cfg(test)]
    pub fn fixture(value: u8) -> Self {
        Self([value; 32])
    }
}
