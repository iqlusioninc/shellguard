//! Unified client transport over either a direct UDP [`Link`] or a local
//! `sg mux` Unix domain socket.

use crate::mux::MuxClient;
use anyhow::Result;
use nix::poll::{PollFd, PollFlags, poll};
use shellguard_protocol::{Delivery, Hash, Link, Msg, Packet};
use std::{ops::Deref, os::fd::BorrowedFd, time::Duration};
use zeroize::Zeroizing;

/// Plaintext application datagram received from either a direct WireGuard
/// link or the local mux socket. Wiped on drop.
pub(crate) enum ClientPacket {
    Direct(Packet),
    Mux(Zeroizing<Vec<u8>>),
}

impl Deref for ClientPacket {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Direct(p) => p,
            Self::Mux(v) => v,
        }
    }
}

/// Client transport handle shared by `client`, `exec`, `cp`, and `forward`.
pub(crate) enum ClientLink {
    Direct(Box<Link>),
    Mux(MuxClient),
}

impl From<Link> for ClientLink {
    fn from(link: Link) -> Self {
        Self::Direct(Box::new(link))
    }
}

impl From<MuxClient> for ClientLink {
    fn from(mux: MuxClient) -> Self {
        Self::Mux(mux)
    }
}

impl ClientLink {
    pub(crate) fn tick(&mut self) -> Result<()> {
        match self {
            Self::Direct(link) => link.tick(),
            Self::Mux(mux) => mux.tick(),
        }
    }

    pub(crate) fn recv(&mut self) -> Result<Option<(Hash, ClientPacket)>> {
        match self {
            Self::Direct(link) => Ok(link.recv()?.map(|(h, p)| (h, ClientPacket::Direct(p)))),
            Self::Mux(mux) => Ok(mux.recv()?.map(|(h, v)| (h, ClientPacket::Mux(v)))),
        }
    }

    pub(crate) fn sending_binding(&mut self) -> Option<Hash> {
        match self {
            Self::Direct(link) => link.sending_binding(),
            Self::Mux(mux) => mux.sending_binding(),
        }
    }

    pub(crate) fn send(&mut self, msg: &Msg<'_>) -> Result<Option<Hash>> {
        match self {
            Self::Direct(link) => msg.send(link),
            Self::Mux(mux) => Ok(match mux.send(msg, None)? {
                Delivery::Sent(h) => Some(h),
                _ => None,
            }),
        }
    }

    pub(crate) fn send_on(&mut self, msg: &Msg<'_>, binding: Hash) -> Result<Delivery> {
        match self {
            Self::Direct(link) => msg.send_on(link, binding),
            Self::Mux(mux) => mux.send(msg, Some(binding)),
        }
    }

    pub(crate) fn poll_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Direct(link) => link.socket_fd(),
            Self::Mux(mux) => mux.poll_fd(),
        }
    }

    /// Wait up to `timeout` for incoming transport data (event-driven).
    pub(crate) fn wait(&self, timeout: Duration) -> Result<()> {
        if matches!(self, Self::Mux(mux) if mux.has_buffered()) {
            return Ok(());
        }
        let ms = timeout.as_millis().min(u16::MAX as u128) as u16;
        let mut fds = [PollFd::new(self.poll_fd(), PollFlags::POLLIN)];
        let _ = poll(&mut fds, ms);
        Ok(())
    }

    pub(crate) fn register_forward(&mut self, scope_id: shellguard_protocol::Id, desc: String) {
        if let Self::Mux(mux) = self {
            mux.register_forward(scope_id, desc);
        }
    }

    pub(crate) fn unregister_forward(&mut self, scope_id: shellguard_protocol::Id) {
        if let Self::Mux(mux) = self {
            mux.unregister_forward(scope_id);
        }
    }

    pub(crate) fn take_close_forward(&mut self) -> Option<shellguard_protocol::Id> {
        match self {
            Self::Mux(mux) => mux.take_close_request(),
            Self::Direct(_) => None,
        }
    }
}
