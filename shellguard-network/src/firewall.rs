//! Attach exact UDP peers to host-selected networks.
//!
//! Each [Firewall] owns a rule set. [Firewall::network] binds a pair of
//! locations to that policy revision. [Network::bind] further restricts a
//! datagram transport to one address. Replacing the rules invalidates every
//! older attachment, even if a later update restores the same grant.
//!
//! The host owns the firewall and assigns labels. Pass only the restricted
//! transport to the peer driver. Cryptographic identity, operation grants,
//! and the SDK's own address ownership checks remain independent.

pub use shellguard_protocol::firewall::{Direction, Flow, Location, NetworkId, Rule, Zone};

use crate::udp::Datagram;
use shellguard_protocol::{MAX_DATAGRAM, firewall::Revision};
use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::{Arc, RwLock, RwLockReadGuard},
    task::{Context, Poll},
};

struct Policy {
    revision: Option<Revision>,
    rules: Box<[Rule]>,
}

/// The host's authority to replace policy and attach new routes.
/// Start with [Firewall::default] for an empty, closed firewall.
#[derive(Clone)]
pub struct Firewall(Arc<RwLock<Policy>>);

impl Default for Firewall {
    fn default() -> Self {
        Self::new([])
    }
}

impl Firewall {
    /// Install an initial set of directional UDP rules.
    pub fn new(rules: impl Into<Box<[Rule]>>) -> Self {
        Self(Arc::new(RwLock::new(Policy {
            revision: Some(Revision::default()),
            rules: rules.into(),
        })))
    }

    /// Replace the entire policy in one step, retiring all attachments.
    /// If the revision space runs out, even old routes stay closed.
    pub fn replace(&self, rules: impl Into<Box<[Rule]>>) -> io::Result<()> {
        let rules = rules.into();
        let mut state = self.0.write().map_err(|_| denied())?;
        state.revision = state.revision.and_then(Revision::next);
        state.revision.ok_or_else(denied)?;
        state.rules = rules;
        Ok(())
    }

    /// Attach two trusted locations to the current revision. A network can
    /// carry only traffic for which its host supplied an explicit rule.
    pub fn network(&self, local: Location, peer: Location) -> io::Result<Network> {
        let bound = self
            .0
            .read()
            .map_err(|_| denied())?
            .revision
            .ok_or_else(denied)?;
        Ok(Network {
            policy: self.0.clone(),
            bound,
            local,
            peer,
        })
    }
}

/// A fixed pair of zones in one policy revision. Clones expire together.
/// A different firewall cannot refresh this attachment.
#[derive(Clone)]
pub struct Network {
    policy: Arc<RwLock<Policy>>,
    bound: Revision,
    local: Location,
    peer: Location,
}

impl Network {
    /// A private two-zone network for a single requested UDP service.
    /// The client explicitly allows requests and replies. The same names
    /// in another instance live in a completely separate policy.
    pub fn single_service(port: u16) -> Self {
        let local = Location {
            network: NetworkId(0),
            zone: Zone(0),
        };
        let peer = Location {
            network: NetworkId(1),
            zone: Zone(0),
        };
        Firewall::new([
            Rule::allow(Flow::send(local, peer, port)),
            Rule::allow(Flow::receive(local, peer, port)),
        ])
        .network(local, peer)
        .expect("fresh private firewall")
    }

    fn check(&self, flow: Flow) -> io::Result<RwLockReadGuard<'_, Policy>> {
        let policy = self.policy.read().map_err(|_| denied())?;
        let current = policy.revision.ok_or_else(denied)?;
        if flow.port == 0 || !current.permits(self.bound, &policy.rules, flow) {
            return Err(denied());
        }
        Ok(policy)
    }

    /// Check an outgoing request now. Queues must check again at release.
    pub fn check_send(&self, port: u16) -> io::Result<()> {
        self.check(Flow::send(self.local, self.peer, port))
            .map(drop)
    }

    /// Check an incoming packet from the remote service now.
    pub fn check_receive(&self, port: u16) -> io::Result<()> {
        self.check(Flow::receive(self.local, self.peer, port))
            .map(drop)
    }

    /// Serialize one nonblocking submission with policy replacement.
    /// The callback holds a shared lock. Never block, reenter the firewall,
    /// or await while inside it. For async I/O wrap each individual poll.
    /// Once submitted, a packet belongs to the underlying transport.
    pub fn with_send<T>(&self, port: u16, submit: impl FnOnce() -> T) -> io::Result<T> {
        let _guard = self.check(Flow::send(self.local, self.peer, port))?;
        Ok(submit())
    }

    /// Restrict a transport to one resolved service. The transport must
    /// obey the nonblocking contract of [Datagram]. Its send operation must
    /// not reenter this firewall. A transport with its own queue should
    /// additionally use [Self::with_send] when releasing queued datagrams.
    pub fn bind(self, socket: impl Datagram, remote: SocketAddr) -> impl Datagram {
        Bound {
            network: self,
            socket,
            remote,
        }
    }
}

fn denied() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "UDP flow denied or network retired",
    )
}

struct Bound<D> {
    network: Network,
    socket: D,
    remote: SocketAddr,
}

impl<D: Datagram> Datagram for Bound<D> {
    fn try_send_to(&self, packet: &[u8], dst: SocketAddr) -> io::Result<usize> {
        if dst != self.remote {
            return Err(denied());
        }
        self.network
            .with_send(dst.port(), || self.socket.try_send_to(packet, dst))?
    }

    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        // A datagram's address is known only after reception. Keep even a
        // discarded prefix out of the caller's buffer, and preserve the
        // extra byte the endpoint uses to recognize oversized packets.
        self.network.check_receive(self.remote.port())?;
        let mut scratch = [0; MAX_DATAGRAM + 1];
        let (n, src) = self.socket.try_recv_from(&mut scratch)?;
        if src != self.remote || n > MAX_DATAGRAM {
            // Make the owner reschedule immediately after discarding input.
            return Err(ErrorKind::Interrupted.into());
        }

        // A replacement can race the receive. Keep the final check and
        // copying the authorized bytes on the same side of that update.
        let _guard = self.network.check(Flow::receive(
            self.network.local,
            self.network.peer,
            src.port(),
        ))?;
        let n = n.min(buf.len());
        buf[..n].copy_from_slice(&scratch[..n]);
        Ok((n, src))
    }

    fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.network.check_receive(self.remote.port())?;
        self.socket.poll_recv_ready(cx)
    }
}

#[cfg(test)]
mod tests;
