//! TCP policy for one private service across WireGuard handovers.
//! The adapter supplies the observed binding, clocks and revocation state.
//! It checks the packet format and IP endpoints independently.
//! No tuple grants authority to install a forward or select a host target.

/// Private setup port on the WireGuard responder.
pub const SETUP: u16 = 9000;
/// Private service port on the host connector.
pub const SERVICE: u16 = 9001;
/// First private source port on the host listener. Setup uses the preceding port.
pub const FIRST: u16 = 49152;
/// Lifetime connection budget. No tuple is recycled across handovers.
pub const LIMIT: u16 = 8;

/// Select the certificate permission required by one pending operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Permission {
    /// Existing account login policy.
    Shell,
    /// A fixed forward in the direction approved by the listener.
    Forward,
    /// Deliver a file to the server.
    Upload,
    /// Deliver a file to the client.
    Download,
}

/// The direction is relative to the WireGuard initiator. Both host
/// endpoints of a forward are fixed to IPv4 loopback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Client listens and server connects. The listener port comes first.
    Local(u16, u16),
    /// Server listens and client connects. The listener port comes first.
    Remote(u16, u16),
    /// Client sends the exact number of bytes.
    Upload(u64),
    /// Server sends the exact number of bytes.
    Download(u64),
}

/// The local half of a fixed forward. Carry only the port this host needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endpoint {
    /// Accept connections on this local loopback port.
    Listen(u16),
    /// Connect to this local loopback backend.
    Connect(u16),
}

/// One host's part in an operation. This describes an effect, not a grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    /// Serve one end of the forward.
    Forward(Endpoint),
    /// Send the agreed number of bytes from the local file.
    Send(u64),
    /// Publish that many bytes under the locally chosen name.
    Publish(u64),
}

impl Operation {
    /// Certificate permission needed to perform this operation.
    pub fn permission(self) -> Permission {
        match self {
            Self::Local(..) | Self::Remote(..) => Permission::Forward,
            Self::Upload(_) => Permission::Upload,
            Self::Download(_) => Permission::Download,
        }
    }

    /// Narrow a signed operation to one endpoint. The role comes from
    /// the local transport. Neither filenames nor permissions travel here.
    pub fn effect(self, client: bool) -> Effect {
        use Endpoint::{Connect, Listen};
        match (self, client) {
            (Self::Local(port, _), true) | (Self::Remote(port, _), false) => {
                Effect::Forward(Listen(port))
            }
            (Self::Local(_, port), false) | (Self::Remote(_, port), true) => {
                Effect::Forward(Connect(port))
            }
            (Self::Upload(n), true) | (Self::Download(n), false) => Effect::Send(n),
            (Self::Upload(n), false) | (Self::Download(n), true) => Effect::Publish(n),
        }
    }
}

/// Principal and extension checks for one certificate and one account.
/// These facts alone cannot authorize a connection. The verifier also
/// checks issuer, signature, time, and the locally selected operation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Permissions {
    /// The certificate names the account itself.
    pub account: bool,
    /// The only principal is the network principal for that account.
    pub dedicated: bool,
    /// Empty `permit-pty` extension.
    pub pty: bool,
    /// Empty `permit-port-forwarding` extension.
    pub forward: bool,
    /// Empty `permit-upload@shellguard.sh` extension.
    pub upload: bool,
    /// Empty `permit-download@shellguard.sh` extension.
    pub download: bool,
}

impl Permissions {
    /// A network principal cannot substitute for the account at login.
    /// Each service requires its own extension even on a login certificate.
    pub fn allows(&self, permission: Permission) -> bool {
        let service = match permission {
            Permission::Shell => return crate::proof::permits_shell(self.account, self.pty),
            Permission::Forward => self.forward,
            Permission::Upload => self.upload,
            Permission::Download => self.download,
        };
        (self.account || self.dedicated) && service
    }
}

/// Resume only when the receipt for our proof and our verification of
/// the peer's proof identify the same current sending binding. Each
/// direction advances its own epoch. The original lease still applies.
pub fn confirmed(outgoing: &[u8; 32], incoming: &[u8; 32], observed: Option<&[u8; 32]>) -> bool {
    outgoing == incoming && observed == Some(outgoing)
}

/// Check an approved binding at admission or delivery. The host measures
/// elapsed milliseconds from the original start and must fail closed on
/// clock errors. Only a confirmed handover can change the approved binding.
pub fn live(
    approved: &[u8; 32],
    observed: Option<&[u8; 32]>,
    revoked: bool,
    elapsed: u64,
    lease: u64,
) -> bool {
    !revoked && elapsed < lease && observed == Some(approved)
}

/// Check a TCP tuple from the local endpoint's perspective. The WireGuard
/// initiator is the client. Only setup traffic is allowed with `None`.
/// After authorization and readiness, use `Some(true)` at the host listener
/// and `Some(false)` at the host connector. A reverse forward swaps these
/// roles without changing the initiator of the setup connection.
pub fn admits(client: bool, outbound: bool, listener: Option<bool>, src: u16, dst: u16) -> bool {
    let (local, remote) = if outbound { (src, dst) } else { (dst, src) };
    let setup = if client {
        (FIRST - 1, SETUP)
    } else {
        (SETUP, FIRST - 1)
    };
    if (local, remote) == setup {
        return true;
    }
    let (source, target) = match listener {
        Some(true) => (local, remote),
        Some(false) => (remote, local),
        None => return false,
    };
    target == SERVICE && (FIRST..FIRST + LIMIT).contains(&source)
}

/// Backend dial budget for a single forward. Keep this until teardown,
/// including across failed connects and closed private sockets.
#[derive(Default)]
pub struct Dials([bool; LIMIT as usize]);

impl Dials {
    /// Spend one private source port before attempting its first host dial.
    /// Every subsequent claim on this port fails, even if the dial failed.
    pub fn claim(&mut self, source: u16) -> bool {
        let Some(index) = source.checked_sub(FIRST) else {
            return false;
        };
        let Some(spent) = self.0.get_mut(usize::from(index)) else {
            return false;
        };
        !core::mem::replace(spent, true)
    }
}

#[cfg(any(test, kani))]
mod proofs;
