//! Directional UDP policy, independent of address assignment and transport.
//!
//! A host assigns both locations when it attaches a route. No packet can
//! supply these labels. The port identifies the remote service in either
//! direction. Reverse traffic needs its own rule. A path through intermediate
//! zones confers no direct permission between its endpoints.

/// A routing domain within one firewall. Addresses can overlap across domains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkId(pub u32);

/// A host-defined trust zone, scoped to a network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Zone(pub u16);

/// The host selects both names, independent of the peer's IP address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Location {
    /// Domain in which this zone is meaningful.
    pub network: NetworkId,
    /// Group of endpoints with shared policy.
    pub zone: Zone,
}

/// The service port always belongs to the remote side. Distinguish
/// requests and replies even when both locations share a single zone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// From this host to the peer.
    Send,
    /// From the peer to this host.
    Receive,
}

/// A single direction between a trusted local and peer location.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flow {
    /// Location of the attaching host.
    pub local: Location,
    /// Location of the remote service.
    pub peer: Location,
    /// Remote UDP service port, including on replies.
    pub port: u16,
    /// Which side sends the datagram.
    pub direction: Direction,
}

impl Flow {
    /// Send to a remote UDP service.
    pub const fn send(local: Location, peer: Location, port: u16) -> Self {
        Self {
            local,
            peer,
            port,
            direction: Direction::Send,
        }
    }

    /// Receive from a remote UDP service.
    pub const fn receive(local: Location, peer: Location, port: u16) -> Self {
        Self {
            local,
            peer,
            port,
            direction: Direction::Receive,
        }
    }
}

/// An exact decision. There are no wildcards or ordering exceptions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rule {
    scope: Flow,
    grant: bool,
}

impl Rule {
    /// Allow this flow unless explicitly denied.
    pub const fn allow(scope: Flow) -> Self {
        Self { scope, grant: true }
    }

    /// Override every grant for this flow.
    pub const fn deny(scope: Flow) -> Self {
        Self {
            scope,
            grant: false,
        }
    }
}

/// Identity of a policy within a single firewall. The host must keep each
/// attachment with the firewall that issued it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Revision(u64);

impl Revision {
    /// Advance for every replacement, even if the rules compare equal.
    /// Exhaustion retires the firewall. Never recycle the initial revision.
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    /// Evaluate the whole policy at this revision. An empty policy has no
    /// grant, and a denial anywhere in the list overrides every grant.
    pub fn permits(self, bound: Self, rules: &[Rule], packet: Flow) -> bool {
        let mut prefix = Prefix::default();
        for rule in rules {
            prefix = prefix.extend(*rule, packet);
        }
        prefix.release(bound, self)
    }
}

// The inductive summary records whether at least one rule of each kind
// matches. Both bits only grow, so permuting or repeating rules is harmless.
#[derive(Clone, Copy, Default)]
struct Prefix {
    allowed: bool,
    denied: bool,
}

impl Prefix {
    fn extend(self, rule: Rule, packet: Flow) -> Self {
        if rule.scope != packet {
            return self;
        }

        Self {
            allowed: self.allowed || rule.grant,
            denied: self.denied || !rule.grant,
        }
    }

    fn release(self, bound: Revision, current: Revision) -> bool {
        bound == current && self.allowed && !self.denied
    }
}

#[cfg(any(kani, test))]
mod proofs;
