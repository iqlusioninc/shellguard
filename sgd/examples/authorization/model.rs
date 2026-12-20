//! Executable authorization model. No network, real keys, PTYs or clocks.
//! Both designs assume honest enforcement and authentic transport bindings.
//! A read of a frontend's verification material grants no control over the
//! trusted decision maker, the binding source or any running PTY.
//! A path denotes the hash of an authenticated batch. The route is separate.
//! We fix the service, account, enrolled device, owner and job for one run.

use Binding::*;
use Effect::*;
use Event::*;
use Operation::*;

// Small synthetic time units. The relative ordering matters, not the values.
const LEASE: u8 = 4;
const RETAIN: u8 = 6;
const WINDOW: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Binding {
    A,
    B,
    C,
    X,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Id {
    First,
    Second,
}

/// Symbolic key identities. Only the designated holders can issue proofs.
/// Sign and Proof denote authentication under either construction.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Key {
    Initial,
    Replacement,
    Outsider,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Scope {
    pub id: Id,
    pub epoch: u8,
    pub path: Binding,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Grant {
    pub scope: Scope,
    pub key: Key,
    pub until: u8,
    pub writable: bool,
}

/// A signed handover covers the entire challenge, including the old scope.
/// The purpose, protocol version, grant, policy and job are fixed in this run.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Challenge {
    pub from: Scope,
    pub to: Binding,
    pub nonce: u8,
    pub until: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Proof {
    pub signed: Challenge,
    pub signer: Key,
}

impl Challenge {
    fn successor(self) -> Scope {
        Scope {
            id: self.from.id,
            epoch: self.from.epoch.checked_add(1).expect("bounded epoch"),
            path: self.to,
        }
    }

    /// The client must check its *local* authenticated channel. A peer-supplied
    /// target hash alone would turn the client into a signing oracle.
    fn approve(self, client: Grant, intent: Option<Proof>, observed: Binding) -> Option<Proof> {
        // The server may have moved just before an ACK was lost and a
        // second rekey occurred. Only one locally approved step can be
        // unconfirmed. Never adopt arbitrary state sent by the network.
        let known = client.scope == self.from
            || intent.is_some_and(|p| {
                p.signer == client.key
                    && p.signed.from == client.scope
                    && p.signed.successor() == self.from
            });
        (known && observed == self.to && observed != self.from.path).then_some(Proof {
            signed: self,
            signer: client.key,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Operation {
    Pull,
    Input(u8),
    Resize(u8),
    Detach,
    Close,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Event {
    // Transport events are independent of the current authorization.
    Roam,
    Rekey,
    Select(Binding),
    // Receive a challenge request, sign a challenge, deliver or repeat a proof.
    Offer(Binding),
    Sign,
    WrongKey,
    // Read a snapshot, then try to use it on an independent handshake.
    CopyVerifier,
    UseCopy,
    Deliver(Binding),
    DropProof,
    Retransmit,
    DropAck,
    Confirm(Binding),
    // One delayed snapshot can remain queued across a handover.
    Record(Binding, Id, Operation),
    Release,
    RetryEnd(Binding, Id),
    Tick,
    ExpireCertificate,
    Revoke,
    // Fresh verified user operation for the retained job. One generation only.
    Resume,
    Exit,
    Restart,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    // Negative control. Only the v3 record admission rule is modeled here.
    IdOnly,
    Delegated,
    // Only the trusted service sees the secret, including inside Welcome.
    IsolatedMac,
    // A separate verifier holds the same MAC key as the client.
    SharedMac,
}

/// Material a read of the frontend can recover. A public key identifies
/// the signer but conveys no capability to issue a new proof.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Material {
    Public(Key),
    Shared(Key),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    Silent,
    Offered,
    Buffered,
    Moved,
    Repeated,
    Applied,
    Duplicate,
    Queued,
    Frame(Scope),
    Ended,
    EndReceipt(Scope),
    Attached,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct End {
    pub scope: Scope,
    pub closed: bool,
    pub accepted: u8,
    pub until: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct State {
    pub route: bool,
    // Independently observed client and server sending batches.
    pub local: Binding,
    pub sending: Binding,
    pub now: u8,
    pub credential_expired: bool,
    pub revoked: bool,
    pub retained: bool,
    pub resumed: bool,
    pub active: Option<Grant>,
    pub client: Grant,
    // What the client approved survives loss of any in-flight copy.
    pub intent: Option<Proof>,
    pub ack: Option<Proof>,
    pub accepted: u8,
    pub pending: Option<Challenge>,
    pub last_move: Option<Proof>,
    pub last_end: Option<End>,
    // Network / work queues. Intentionally survive invalidation to exercise
    // stale delivery. Delivering a proof leaves a copy available for retry.
    pub packet: Option<Proof>,
    pub frame: Option<Scope>,
    // A read of the old verifier can persist past a fresh Resume.
    copied: Option<Material>,
    serial: u8,
}

impl State {
    /// Start after a verified New, successful exec and key provisioning.
    /// Assume either a user-signed delegation or a confidential Welcome.
    pub fn initial() -> Self {
        let login = Grant {
            scope: Scope {
                id: Id::First,
                epoch: 0,
                path: A,
            },
            key: Key::Initial,
            until: LEASE,
            writable: true,
        };
        Self {
            route: false,
            local: A,
            sending: A,
            now: 0,
            credential_expired: false,
            revoked: false,
            retained: true,
            resumed: false,
            active: Some(login),
            client: login,
            intent: None,
            ack: None,
            accepted: 0,
            pending: None,
            last_move: None,
            last_end: None,
            packet: None,
            frame: None,
            copied: None,
            serial: 0,
        }
    }

    fn live(&self) -> Option<Grant> {
        self.active.filter(|g| {
            self.retained && !self.revoked && !self.credential_expired && self.now < g.until
        })
    }

    fn invalidate(&mut self) {
        self.active = None;
        self.pending = None;
        self.last_move = None;
    }

    /// Client-side send gate only. The server still checks every record,
    /// including those already in flight when it invalidates a grant.
    pub fn client_channel_ready(&self) -> bool {
        self.local == self.client.scope.path && self.intent.is_none()
    }

    pub fn step(&mut self, policy: Policy, event: Event) -> Effect {
        match event {
            Roam => self.route = !self.route,
            // The fixture supplies two successive local handshakes. No
            // ordering on hashes, and no remote event can install X here.
            Rekey => {
                self.local = match self.local {
                    A => B,
                    B | C => C,
                    X => unreachable!(),
                };
            }
            Select(path) => self.sending = path,
            Offer(to) => {
                let Some(g) = self.live() else { return Silent };
                if to == g.scope.path || self.sending != to {
                    return Silent;
                }
                if self.pending.is_none_or(|p| p.to != to) {
                    self.serial = self.serial.checked_add(1).expect("bounded nonce space");
                    self.pending = Some(Challenge {
                        from: g.scope,
                        to,
                        nonce: self.serial,
                        until: self.now + WINDOW,
                    });
                }
                return Offered;
            }
            CopyVerifier => {
                if let Some(g) = self.live() {
                    self.copied = match policy {
                        Policy::Delegated => Some(Material::Public(g.key)),
                        Policy::SharedMac => Some(Material::Shared(g.key)),
                        Policy::IdOnly | Policy::IsolatedMac => None,
                    };
                }
            }
            Sign | WrongKey | UseCopy => {
                let Some(c) = self.pending else {
                    return Silent;
                };
                // Give X the device key, IDs and even the current scope.
                // A, B and C belong to the same honest client.
                let proof = match event {
                    UseCopy => {
                        // X can request a challenge on its own channel only.
                        if c.to != X {
                            return Silent;
                        }
                        let Some(Material::Shared(signer)) = self.copied else {
                            return Silent;
                        };
                        Proof { signed: c, signer }
                    }
                    WrongKey => Proof {
                        signed: c,
                        signer: Key::Outsider,
                    },
                    Sign => {
                        let Some(p) = c.approve(self.client, self.intent, self.local) else {
                            return Silent;
                        };
                        // If the previous ACK was lost, keep the authenticated
                        // source of this challenge as the new confirmed scope.
                        self.client.scope = c.from;
                        self.intent = Some(p);
                        p
                    }
                    _ => return Silent,
                };
                self.packet = Some(proof);
                return Buffered;
            }
            Deliver(received) => {
                let Some(p) = self.packet else { return Silent };
                return self.handover(received, p);
            }
            DropProof => self.packet = None,
            Retransmit => {
                if let Some(p) = self.intent {
                    self.packet = Some(p);
                    return Buffered;
                }
            }
            DropAck => self.ack = None,
            Confirm(received) => {
                if let Some(ack) = self.ack
                    && received == ack.signed.to
                    && self.intent == Some(ack)
                    && self.client.scope == ack.signed.from
                    && self.client.key == ack.signer
                {
                    self.ack = None;
                    self.client.scope = ack.signed.successor();
                    self.intent = None;
                }
            }
            Record(path, id, op) => return self.record(policy, path, id, op),
            Release => {
                // Check immediately before releasing plaintext to encryption.
                if let Some(scope) = self.frame.take()
                    && self.live().is_some_and(|g| g.scope == scope)
                    && self.sending == scope.path
                {
                    return Frame(scope);
                }
            }
            RetryEnd(path, id) => {
                if let Some(end) = self.last_end
                    && end.scope.id == id
                    && end.scope.path == path
                    && self.sending == path
                    && self.now < end.until
                    && !self.revoked
                    && !self.credential_expired
                {
                    return EndReceipt(end.scope);
                }
            }
            Tick => {
                self.now = (self.now + 1).min(RETAIN + WINDOW);
                if self.now >= RETAIN {
                    self.retained = false;
                }
                if self.live().is_none() {
                    self.invalidate();
                }
                if self.pending.is_some_and(|p| self.now >= p.until) {
                    self.pending = None;
                }
                if self.last_end.is_some_and(|e| self.now >= e.until) {
                    self.last_end = None;
                }
            }
            ExpireCertificate | Revoke => {
                self.credential_expired |= event == ExpireCertificate;
                self.revoked |= event == Revoke;
                self.invalidate();
                self.last_end = None;
            }
            Resume => {
                // A separate, fresh user-signed grant, scoped to B. It can
                // replace an expired lease but cannot resurrect a dead job.
                if !self.retained
                    || self.active.is_some()
                    || self.resumed
                    || self.revoked
                    || self.credential_expired
                    || self.sending != B
                    || self.local != B
                {
                    return Silent;
                }
                self.client = Grant {
                    scope: Scope {
                        id: Id::Second,
                        epoch: 0,
                        path: B,
                    },
                    key: Key::Replacement,
                    until: self.now + LEASE,
                    writable: true,
                };
                self.active = Some(self.client);
                self.intent = None;
                self.accepted = 0;
                self.last_end = None;
                self.resumed = true;
                return Attached;
            }
            Exit | Restart => {
                self.retained = false;
                self.invalidate();
                self.last_end = None;
            }
        }
        Silent
    }

    /// The only place an established attachment may change its approved binding.
    pub fn handover(&mut self, received: Binding, proof: Proof) -> Effect {
        let Some(mut g) = self.live() else {
            return Silent;
        };
        let c = proof.signed;
        if received != c.to || self.sending != received || proof.signer != g.key {
            return Silent;
        }
        if self.last_move == Some(proof) && g.scope.path == received {
            // The original ACK may have been lost. No renewal or second move.
            self.ack = Some(proof);
            return Repeated;
        }
        if self.pending != Some(c) || c.from != g.scope || self.now >= c.until {
            return Silent;
        }
        g.scope = c.successor();
        self.active = Some(g);
        self.pending = None;
        self.last_move = Some(proof);
        self.ack = Some(proof);
        Moved
    }

    fn record(&mut self, policy: Policy, path: Binding, id: Id, op: Operation) -> Effect {
        let Some(g) = self.live() else { return Silent };
        if g.scope.id != id || (policy != Policy::IdOnly && g.scope.path != path) {
            return Silent;
        }
        match op {
            Pull => {
                self.frame = Some(g.scope);
                Queued
            }
            Input(n) | Resize(n) if g.writable => {
                if self.accepted.checked_add(1) == Some(n) {
                    self.accepted = n;
                    Applied
                } else if n != 0 && self.accepted == n {
                    Duplicate
                } else {
                    Silent
                }
            }
            Detach | Close if op == Detach || g.writable => {
                self.last_end = Some(End {
                    scope: g.scope,
                    accepted: self.accepted,
                    closed: op == Close,
                    until: (self.now + WINDOW).min(g.until),
                });
                self.retained = op == Detach;
                self.invalidate();
                Ended
            }
            _ => Silent,
        }
    }
}
