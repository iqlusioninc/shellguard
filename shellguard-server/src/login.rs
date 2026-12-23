//! Turn a request into one admission decision, even when the reply gets lost.
//!
//! The transport has identified a paired device. The listener still needs
//! to establish which user is asking for which operation on this connection.
//! Keep one [`Login`] per peer. Use a binding type `B` whose equality tracks
//! the authenticated handshake that carried a packet. A UDP address can
//! change during that handshake or stay the same through several handshakes.
//!
//! # Follow one request
//!
//! 1. Call [`Login::expire`] before [`Login::receive`]. For a new hello,
//!    [`Action::Challenge`] asks you to generate a fresh random nonce, send
//!    [`Offer::message`], and register that same nonce with [`Login::issued`].
//! 2. Answer [`Action::Send`] on the receiving binding. The client may need
//!    several datagrams to carry its certificate and signature. Only the
//!    packet filling the last gap produces [`Action::Verify`].
//! 3. Have a verifier check the [signed login][spec]. Call [`Login::finish`]
//!    even on error. If a [`Decision`] survives, recheck the reply path,
//!    certificate interval, and local policy before applying the operation.
//!    A listing needs user authorization too.
//! 4. Call [`Login::record`] with fresh clock readings **before** sending its
//!    return value. [`Action::Retry`] uses that result without launching
//!    another shell. Only the live attachment holds the welcome key.
//!
//! # A lost challenge
//!
//! Here the first send succeeds locally, but the client never sees it.
//! Use fixed stand-ins for the authenticated binding, attempt, and nonce
//! to make the retransmission visible.
//!
//! ```
//! use core::time::Duration;
//! use shellguard_server::{
//!     login::{Action, Login, Time},
//!     protocol::{MAX_PAYLOAD, Msg, SessionRequest, parse},
//! };
//!
//! let mut login = Login::default();
//! let binding = [1_u8; 32];
//! let attempt = [2; 16];
//! let nonce = [3; 32];
//! let mut now = Time { elapsed: Duration::ZERO, unix: Some(100) };
//! let mut buf = [0; MAX_PAYLOAD];
//! let bytes = Msg::Hello(attempt, 0, 0, SessionRequest::List)
//!     .encode(&mut buf).unwrap();
//!
//! login.expire(now, None);
//! let action = login.receive(now, binding, (bytes, parse(bytes).unwrap()));
//! let Some(Action::Challenge(offer)) = action else { panic!("expected offer") };
//!
//! // Simulate the host sending offer.message(nonce) on this binding.
//! login.issued(offer, nonce, now.elapsed);
//!
//! now.elapsed = Duration::from_millis(180);
//! login.expire(now, None);
//! let retry = login.receive(now, binding, (bytes, parse(bytes).unwrap()));
//! assert!(matches!(retry, Some(Action::Send(Msg::Challenge(id, n)))
//!     if id == attempt && n == nonce));
//! ```
//!
//! [spec]: https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#signed-message

use crate::VERIFY_INTERVAL;
use crate::jobs::{ObserveGapReceipt, StatusReceipt};
use alloc::vec::Vec;
use core::{ops::Range, time::Duration};
use shellguard_protocol::{
    Hash, Id, LoginReply, MAX_PAYLOAD, Msg, SessionRequest,
    jobs::{JobRef, Reply, Request},
    proof::{Assembly, Progress},
    valid_size,
};

const LOGIN: Duration = Duration::from_secs(15);

/// Read both clocks for each transition. Missing Unix time fails certificate checks.
#[derive(Clone, Copy)]
pub struct Time {
    /// Elapsed since a fixed monotonic origin.
    pub elapsed: Duration,
    /// Whole seconds since the Unix epoch.
    pub unix: Option<u64>,
}

/// Resolve every welcome against the live, unconfirmed attachment on
/// the original path immediately before sending.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Attachment identifier and slot, with slot zero reserved for commands.
    Welcome(Id, u8),
    /// Read-only output observer attachment identifier.
    ObserverWelcome(Id),
    /// Multiplexed TCP port-forwarding attachment identifier and slot (`128..=131`).
    TunnelWelcome(Id, u8),
    /// Shared PTY viewer attachment identifier and slot (`132..=135`).
    SharedWelcome(Id, u8),
    /// Ephemeral PTY control attachment identifier and slot (`136..=139`).
    ControlWelcome(Id, u8),
    /// Resolve against the live observer grant at delivery, including retries.
    ObserveGap(ObserveGapReceipt),
    /// Resolve against the live reader grant at delivery, including retries.
    Status(StatusReceipt),
    /// A decision carrying no attachment key.
    Reply(LoginReply),
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Exchange<B> {
    attempt: Id,
    binding: B,
}

/// A fresh challenge. Retain the previous exchange until this challenge
/// was actually sent on the request's binding.
#[derive(Eq, PartialEq)]
pub struct Offer<B> {
    exchange: Exchange<B>,
    size: (u16, u16),
    request: SessionRequest,
}

impl<B> Offer<B> {
    /// Supply a fresh, independent cryptographic nonce.
    pub fn message(&self, nonce: Hash) -> Msg<'static> {
        Msg::Challenge(self.exchange.attempt, nonce)
    }
}

struct Challenge<B> {
    offer: Offer<B>,
    nonce: Hash,
    issued: Duration,
    proof: Assembly,
}

/// Verify the proof against precisely this binding, nonce, and request
/// for the local account.
pub struct Proof<B> {
    /// Correlates the decision with the requesting client.
    pub attempt: Id,
    /// Authenticated receive path. Use its handshake hash in the signed message.
    pub binding: B,
    /// Fresh challenge sent by the listener.
    pub nonce: Hash,
    /// Columns and rows from the hello. Like the attempt ID, these belong
    /// to the challenge state and are outside the signed message.
    pub size: (u16, u16),
    /// Operation to encode canonically when checking the signature.
    pub request: SessionRequest,
    /// Complete binary proof, including the certificate and SSHSIG.
    pub bytes: Vec<u8>,
}

/// Immediate work for the host. Send responses only on the receiving path.
pub enum Action<B> {
    /// Send a fresh challenge and call [Login::issued] on successful delivery.
    Challenge(Offer<B>),
    /// Repeat a pending challenge or acknowledge incomplete proof delivery.
    Send(Msg<'static>),
    /// Resolve a cached decision without repeating the operation.
    Retry(Id, Admission),
    /// Dispatch one verification and call [Login::finish] even on failure.
    Verify(Proof<B>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    Owner,
    Job,
    Status(JobRef),
    Observe(JobRef),
    Tunnel,
    Control,
}

/// The exact completing packet, retained across deferred verification.
pub struct Decision<B> {
    exchange: Exchange<B>,
    packet: Vec<u8>,
    role: Role,
}

impl<B: Copy> Decision<B> {
    /// Attempt from the completing proof.
    pub fn attempt(&self) -> Id {
        self.exchange.attempt
    }

    /// Recheck that the transport can reply on this path before admission.
    pub fn binding(&self) -> B {
        self.exchange.binding
    }
}

struct Completion<B> {
    decision: Decision<B>,
    reply: Admission,
    at: Duration,
    validity: Option<Range<u64>>,
}

impl<B> Completion<B> {
    fn live(&self, now: Time) -> bool {
        // The retry window limits how long we remember the outcome. A
        // certificate may expire sooner. Only a denial discloses nothing
        // that requires a still-valid grant.
        now.elapsed.saturating_sub(self.at) < LOGIN
            && (self.reply == Admission::Reply(LoginReply::Denied)
                || self
                    .validity
                    .as_ref()
                    .is_some_and(|range| now.unix.is_some_and(|second| range.contains(&second))))
    }
}

/// A bounded challenge, one verification, and independent receipts.
/// A denial, listing, reader query, or observer result cannot evict an
/// unconfirmed welcome from another role.
///
/// The 15 seconds to **verify** start when the challenge is issued. The
/// 15 seconds to **retry** start when the decision is recorded. A duplicate
/// extends neither interval. Use elapsed time from the same origin for both.
pub struct Login<B> {
    pending: Option<Challenge<B>>,
    verifying: Option<(Duration, Decision<B>)>,
    welcome: Option<Completion<B>>,
    other: Option<Completion<B>>,
    // Keep concurrent job, reader, observer, and tunnel receipts isolated.
    job_welcome: Option<Completion<B>>,
    status: Option<Completion<B>>,
    observer_welcome: Option<Completion<B>>,
    observer_other: Option<Completion<B>>,
    tunnel_welcome: Option<Completion<B>>,
    tunnel_other: Option<Completion<B>>,
    control_welcome: Option<Completion<B>>,
    control_other: Option<Completion<B>>,
    next_check: Duration,
}

impl<B> Default for Login<B> {
    fn default() -> Self {
        Self {
            pending: None,
            verifying: None,
            welcome: None,
            other: None,
            job_welcome: None,
            status: None,
            observer_welcome: None,
            observer_other: None,
            tunnel_welcome: None,
            tunnel_other: None,
            control_welcome: None,
            control_other: None,
            next_check: Duration::ZERO,
        }
    }
}

impl<B: Copy + Eq> Login<B> {
    /// Retire state on timeout and after every change to the attachment,
    /// including confirmation or teardown earlier in the same packet batch.
    /// Pass the current unconfirmed attachment ID, or `None` after its first
    /// accepted session record, a handover, or retirement.
    pub fn expire(&mut self, now: Time, unconfirmed: Option<Id>) {
        self.expire_with(now, |id| unconfirmed == Some(id));
    }

    /// Retire state checking each unconfirmed welcome against a predicate
    /// so owner and observer welcomes expire independently.
    pub fn expire_with(&mut self, now: Time, unconfirmed: impl Fn(Id) -> bool) {
        if self
            .pending
            .as_ref()
            .is_some_and(|c| now.elapsed.saturating_sub(c.issued) >= LOGIN)
        {
            self.pending = None;
        }
        for slot in [
            &mut self.welcome,
            &mut self.other,
            &mut self.job_welcome,
            &mut self.status,
            &mut self.observer_welcome,
            &mut self.observer_other,
            &mut self.tunnel_welcome,
            &mut self.tunnel_other,
            &mut self.control_welcome,
            &mut self.control_other,
        ] {
            if slot.as_ref().is_some_and(|c| {
                !c.live(now)
                    || matches!(
                        c.reply,
                        Admission::Welcome(id, _)
                            | Admission::ObserverWelcome(id)
                            | Admission::TunnelWelcome(id, _)
                            | Admission::SharedWelcome(id, _)
                            | Admission::ControlWelcome(id, _)
                            if !unconfirmed(id)
                    )
            }) {
                *slot = None;
            }
        }
    }

    /// Install a challenge only after successful transmission of [Offer::message].
    pub fn issued(&mut self, offer: Offer<B>, nonce: Hash, now: Duration) {
        self.pending = Some(Challenge {
            offer,
            nonce,
            issued: now,
            proof: Assembly::default(),
        });
    }

    /// Pass the exact bounded application datagram alongside its parsed
    /// message. Call [Self::expire] first with the current attachment.
    /// Parse the same bytes with [`crate::protocol::parse`] or, on an
    /// experimental jobs listener, [`crate::protocol::parse_jobs`]. Re-encoding a
    /// decoded message can lose the exact byte representation used for retry.
    /// A return value of `None` requires no response.
    pub fn receive(
        &mut self,
        now: Time,
        binding: B,
        (packet, msg): (&[u8], Msg<'_>),
    ) -> Option<Action<B>> {
        self.receive_with_capacity(now, binding, (packet, msg), true)
    }

    /// Like [Self::receive], sharing a verifier with other peers. If the
    /// listener is at capacity, allow exact retries and challenge traffic
    /// but leave pending proofs untouched until the client retransmits.
    pub fn receive_with_capacity(
        &mut self,
        now: Time,
        binding: B,
        (packet, msg): (&[u8], Msg<'_>),
        available: bool,
    ) -> Option<Action<B>> {
        if !(1..=MAX_PAYLOAD).contains(&packet.len()) {
            return None;
        }
        let attempt = match msg {
            Msg::Hello(id, ..) | Msg::Proof(id, _) | Msg::ProofPart(id, ..) => id,
            _ => return None,
        };
        let exchange = Exchange { attempt, binding };

        // Look up completed exchanges before testing verifier availability.
        // A retry can recover a lost decision while another proof is being
        // checked. Reusing the attempt with different bytes gets no reply.
        if let Some(c) = self
            .welcome
            .iter()
            .chain(&self.other)
            .chain(&self.job_welcome)
            .chain(&self.status)
            .chain(&self.observer_welcome)
            .chain(&self.observer_other)
            .chain(&self.tunnel_welcome)
            .chain(&self.tunnel_other)
            .chain(&self.control_welcome)
            .chain(&self.control_other)
            .find(|c| c.decision.exchange.attempt == attempt)
        {
            return (c.decision.exchange == exchange && c.decision.packet == packet && c.live(now))
                .then_some(Action::Retry(attempt, c.reply));
        }
        if self.verifying.is_some() {
            return None;
        }

        if let Msg::Hello(_, cols, rows, request) = msg {
            // Only attaching a viewer needs a terminal size here. A jobs
            // shell submission carries dimensions inside its signed plan.
            let size = (cols, rows);
            let valid = match request {
                SessionRequest::New(_)
                | SessionRequest::Resume(_)
                | SessionRequest::Jobs(Request::Attach(_)) => valid_size(cols, rows),
                SessionRequest::Forward(req) => size == (0, 0) && req.valid(),
                SessionRequest::Control(req) => {
                    use shellguard_protocol::control::ControlRequest;
                    let size_ok = match req {
                        ControlRequest::StartDetached(_) => valid_size(cols, rows),
                        ControlRequest::Capture { .. }
                        | ControlRequest::SendInput { .. }
                        | ControlRequest::Wait { .. }
                        | ControlRequest::AttachShared { .. } => size == (0, 0),
                    };
                    size_ok && req.valid()
                }
                _ => size == (0, 0),
            };
            if !valid {
                return None;
            }
            let offer = Offer {
                exchange,
                size,
                request,
            };

            // A retransmission preserves the nonce, selection, proof, and
            // original deadline. A different binding needs a fresh attempt.
            if let Some(c) = &self.pending
                && c.offer.exchange.attempt == attempt
            {
                return (c.offer == offer && now.elapsed.saturating_sub(c.issued) < LOGIN)
                    .then(|| Action::Send(offer.message(c.nonce)));
            }
            return (now.elapsed >= self.next_check).then_some(Action::Challenge(offer));
        }

        if !available {
            return None;
        }
        // A delayed packet from an earlier handshake must not set even
        // one bit in the current assembly.
        let c = self.pending.as_mut()?;
        if c.offer.exchange != exchange || now.elapsed.saturating_sub(c.issued) >= LOGIN {
            return None;
        }
        let bytes = match c.proof.accept(msg)? {
            Progress::Ack(mask) => return Some(Action::Send(Msg::ProofAck(attempt, mask))),
            Progress::Complete(bytes) => bytes.to_vec(),
        };

        // With reordering, part zero could have arrived last. Keep just
        // this completing datagram as the retry key and hand the whole
        // proof to the verifier. Wait at least 100 ms before admitting
        // a fresh challenge, even if a worker rejects a proof immediately.
        let c = self.pending.take()?;
        self.next_check = now.elapsed.saturating_add(VERIFY_INTERVAL);
        self.verifying = Some((
            c.issued,
            Decision {
                exchange,
                packet: packet.to_vec(),
                role: match c.offer.request {
                    SessionRequest::Jobs(Request::Status(job)) => Role::Status(job),
                    SessionRequest::Jobs(Request::Observe(job, _)) => Role::Observe(job),
                    SessionRequest::Exec(_) | SessionRequest::Recover(..) => Role::Job,
                    SessionRequest::Forward(_) => Role::Tunnel,
                    SessionRequest::Control(_) => Role::Control,
                    _ => Role::Owner,
                },
            },
        ));
        Some(Action::Verify(Proof {
            attempt,
            binding,
            nonce: c.nonce,
            size: c.offer.size,
            request: c.offer.request,
            bytes,
        }))
    }

    /// Release the verifier slot. Recheck the sending binding and certificate
    /// before acting on a result. Drop the decision on a dispatch failure.
    /// A returned decision says the deadline held. The caller still needs
    /// the verifier's independent verdict. Discard late results.
    pub fn finish(&mut self, now: Duration) -> Option<Decision<B>> {
        let (issued, decision) = self.verifying.take()?;
        (now.saturating_sub(issued) < LOGIN).then_some(decision)
    }

    /// Cache before sending. If launch crossed a certificate boundary, the
    /// job may exist, but the welcome must never be sent or recovered.
    ///
    /// Send the **returned** admission, which can differ from `reply`.
    /// Supply the verified certificate's half-open Unix interval in seconds.
    /// Resolve [`Admission::Welcome`] against the original live attachment and
    /// [`Admission::Status`] with [`crate::jobs::Window::resolve_status`].
    pub fn record(
        &mut self,
        now: Time,
        decision: Decision<B>,
        reply: Admission,
        validity: Option<Range<u64>>,
    ) -> Admission {
        // Only an opaque receipt for the selected job may cross the reader
        // boundary. Never cache a pre-encoded summary as an ordinary result.
        let denied = Admission::Reply(LoginReply::Denied);
        let reply = match (decision.role, reply) {
            (Role::Status(job), Admission::Status(snapshot)) if job == snapshot.job => reply,
            (Role::Status(_), _)
            | (_, Admission::Status(_))
            | (_, Admission::Reply(LoginReply::Jobs(Reply::Summary(..)))) => denied,
            (Role::Observe(_), Admission::ObserverWelcome(_)) => reply,
            (Role::Observe(job), Admission::ObserveGap(receipt)) if job == receipt.job => reply,
            (
                Role::Observe(_),
                Admission::Reply(LoginReply::Unavailable | LoginReply::Busy | LoginReply::Denied),
            ) => reply,
            (Role::Observe(_), _)
            | (_, Admission::ObserverWelcome(_))
            | (_, Admission::ObserveGap(_))
            | (_, Admission::Reply(LoginReply::Jobs(Reply::ObserveGap(..)))) => denied,
            (Role::Tunnel, Admission::TunnelWelcome(..)) => reply,
            (
                Role::Tunnel,
                Admission::Reply(
                    LoginReply::Denied
                    | LoginReply::Busy
                    | LoginReply::Unavailable
                    | LoginReply::Full,
                ),
            ) => reply,
            (Role::Tunnel, _) | (_, Admission::TunnelWelcome(..)) => denied,
            (Role::Control, Admission::SharedWelcome(..) | Admission::ControlWelcome(..)) => reply,
            (
                Role::Control,
                Admission::Reply(
                    LoginReply::Control(_)
                    | LoginReply::Sessions(_)
                    | LoginReply::Denied
                    | LoginReply::Full
                    | LoginReply::Unavailable
                    | LoginReply::Exists
                    | LoginReply::Busy,
                ),
            ) => reply,
            (Role::Control, _)
            | (_, Admission::SharedWelcome(..))
            | (_, Admission::ControlWelcome(..))
            | (_, Admission::Reply(LoginReply::Control(_))) => denied,
            (Role::Owner | Role::Job, _) => reply,
        };

        let receipt = Completion {
            decision,
            reply,
            at: now.elapsed,
            validity,
        };
        if !receipt.live(now) {
            return if matches!(
                receipt.decision.role,
                Role::Status(_) | Role::Observe(_) | Role::Tunnel
            ) {
                denied
            } else {
                Admission::Reply(LoginReply::Unavailable)
            };
        }

        // One slot per kind keeps reader, observer, job, and tunnel
        // receipts independent of an unconfirmed shell welcome.
        match receipt.decision.role {
            Role::Status(_) => self.status = Some(receipt),
            Role::Observe(_) if matches!(reply, Admission::ObserverWelcome(_)) => {
                self.observer_welcome = Some(receipt)
            }
            Role::Observe(_) => self.observer_other = Some(receipt),
            Role::Tunnel if matches!(reply, Admission::TunnelWelcome(..)) => {
                self.tunnel_welcome = Some(receipt)
            }
            Role::Tunnel => self.tunnel_other = Some(receipt),
            Role::Control
                if matches!(
                    reply,
                    Admission::SharedWelcome(..) | Admission::ControlWelcome(..)
                ) =>
            {
                self.control_welcome = Some(receipt)
            }
            Role::Control => self.control_other = Some(receipt),
            Role::Job if matches!(reply, Admission::Welcome(..)) => {
                self.job_welcome = Some(receipt)
            }
            Role::Owner if matches!(reply, Admission::Welcome(..)) => self.welcome = Some(receipt),
            Role::Owner | Role::Job => self.other = Some(receipt),
        }
        reply
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_protocol::parse;

    const NOW: Time = Time {
        elapsed: Duration::ZERO,
        unix: Some(10),
    };
    const ATTEMPT: Id = [2; 16];
    const NONCE: Hash = [4; 32];
    const ID: Id = [5; 16];
    const WELCOME: Admission = Admission::Welcome(ID, 1);

    fn receive(state: &mut Login<u8>, now: Time, path: u8, msg: Msg<'_>) -> Option<Action<u8>> {
        let mut wire = [0; MAX_PAYLOAD];
        let packet = msg.encode(&mut wire).unwrap();
        state.receive(
            now,
            path,
            (packet, shellguard_protocol::parse_tunnel(packet).unwrap()),
        )
    }

    fn hello() -> Msg<'static> {
        Msg::Hello(ATTEMPT, 80, 24, SessionRequest::New(None))
    }

    fn challenge() -> Login<u8> {
        let mut state = Login::default();
        let Some(Action::Challenge(offer)) = receive(&mut state, NOW, 1, hello()) else {
            panic!("expected challenge");
        };
        state.issued(offer, NONCE, NOW.elapsed);
        state
    }

    #[test]
    fn only_the_challenged_exchange_can_update_an_assembly() {
        let mut state = challenge();
        let first = |id| Msg::ProofPart(id, 1051, 0, &[7; 1024]);
        let last = || Msg::ProofPart(ATTEMPT, 1051, 1, &[8; 27]);
        assert!(receive(&mut state, NOW, 2, first(ATTEMPT)).is_none());
        assert!(receive(&mut state, NOW, 1, first([3; 16])).is_none());
        assert!(matches!(
            receive(&mut state, NOW, 1, last()),
            Some(Action::Send(Msg::ProofAck(ATTEMPT, 2)))
        ));
        assert!(receive(&mut state, NOW, 2, hello()).is_none());
        let different = Msg::Hello(ATTEMPT, 0, 0, SessionRequest::List);
        assert!(receive(&mut state, NOW, 1, different).is_none());
        assert!(matches!(
            receive(&mut state, NOW, 1, hello()),
            Some(Action::Send(Msg::Challenge(ATTEMPT, NONCE)))
        ));

        // The first fragment completes this reordered proof. Only that
        // datagram can recover the reply on the original path.
        let Some(Action::Verify(proof)) = receive(&mut state, NOW, 1, first(ATTEMPT)) else {
            panic!("expected proof");
        };
        assert_eq!(proof.bytes.len(), 1051);
        assert_eq!(proof.nonce, NONCE);
        assert_eq!(proof.size, (80, 24));
        assert_eq!(proof.request, SessionRequest::New(None));
        assert!(receive(&mut state, NOW, 1, hello()).is_none());
        let decision = state.finish(NOW.elapsed).unwrap();
        assert_eq!(state.record(NOW, decision, WELCOME, Some(10..20)), WELCOME);
        assert!(receive(&mut state, NOW, 1, last()).is_none());
        assert!(receive(&mut state, NOW, 2, first(ATTEMPT)).is_none());
        assert!(receive(&mut state, NOW, 1, first([3; 16])).is_none());
        assert!(matches!(
            receive(&mut state, NOW, 1, first(ATTEMPT)),
            Some(Action::Retry(ATTEMPT, WELCOME))
        ));
    }

    #[test]
    fn tunnel_and_job_welcomes_do_not_displace_shell_welcome() {
        let mut state = challenge();
        let shell_dec = {
            let Some(Action::Verify(_)) =
                receive(&mut state, NOW, 1, Msg::Proof(ATTEMPT, b"shell"))
            else {
                panic!("expected shell verify");
            };
            state.finish(NOW.elapsed).unwrap()
        };
        assert_eq!(state.record(NOW, shell_dec, WELCOME, Some(10..20)), WELCOME);

        // Record a tunnel welcome on a separate attempt after the rate-limit interval.
        let later = Time {
            elapsed: VERIFY_INTERVAL,
            unix: NOW.unix,
        };
        let t_attempt = [9; 16];
        let t_req = SessionRequest::Forward(shellguard_protocol::tunnel::ForwardRequest {
            kind: shellguard_protocol::tunnel::ForwardKind::Local {
                target: core::net::SocketAddr::from(([127, 0, 0, 1], 3000)).into(),
            },
            max_streams: 4,
        });
        let Some(Action::Challenge(offer)) =
            receive(&mut state, later, 1, Msg::Hello(t_attempt, 0, 0, t_req))
        else {
            panic!("expected tunnel challenge");
        };
        state.issued(offer, NONCE, later.elapsed);
        let Some(Action::Verify(_)) = receive(&mut state, later, 1, Msg::Proof(t_attempt, b"tun"))
        else {
            panic!("expected tunnel verify");
        };
        let t_dec = state.finish(later.elapsed).unwrap();
        let t_welcome = Admission::TunnelWelcome([8; 16], 128);
        assert_eq!(
            state.record(later, t_dec, t_welcome, Some(10..20)),
            t_welcome
        );

        // Both welcomes remain independently recoverable.
        assert!(matches!(
            receive(&mut state, later, 1, Msg::Proof(ATTEMPT, b"shell")),
            Some(Action::Retry(ATTEMPT, WELCOME))
        ));
        assert!(matches!(
            receive(&mut state, later, 1, Msg::Proof(t_attempt, b"tun")),
            Some(Action::Retry(id, reply)) if id == t_attempt && reply == t_welcome
        ));
    }

    #[test]
    fn peers_share_capacity_but_keep_independent_assemblies_and_receipts() {
        let mut a = challenge();
        let mut b = Login::default();
        // Even a colliding attempt ID must not mix the two signed proofs.
        let Some(Action::Challenge(offer)) = receive(&mut b, NOW, 2, hello()) else {
            panic!("expected second challenge");
        };
        b.issued(offer, [9; 32], NOW.elapsed);
        for (state, path) in [(&mut a, 1), (&mut b, 2)] {
            let first = Msg::ProofPart(ATTEMPT, 1051, 0, &[path; 1024]);
            assert!(matches!(
                receive(state, NOW, path, first),
                Some(Action::Send(Msg::ProofAck(ATTEMPT, 1)))
            ));
        }
        let last = Msg::ProofPart(ATTEMPT, 1051, 1, &[8; 27]);
        let mut wire = [0; MAX_PAYLOAD];
        let packet = last.encode(&mut wire).unwrap();
        let deliver = |state: &mut Login<u8>, path, now, available| {
            state.receive_with_capacity(now, path, (packet, parse(packet).unwrap()), available)
        };
        let Some(Action::Verify(proof)) = deliver(&mut a, 1, NOW, true) else {
            panic!("expected first proof");
        };
        assert_eq!(proof.bytes[..1024], [1; 1024]);
        assert!(deliver(&mut b, 2, NOW, false).is_none());
        let decision = a.finish(NOW.elapsed).unwrap();
        a.record(NOW, decision, WELCOME, Some(10..20));

        let later = Time {
            elapsed: VERIFY_INTERVAL,
            ..NOW
        };
        let Some(Action::Verify(proof)) = deliver(&mut b, 2, later, true) else {
            panic!("expected intact second proof");
        };
        assert_eq!(proof.bytes[..1024], [2; 1024]);
        assert_eq!(proof.nonce, [9; 32]);
        assert!(matches!(
            deliver(&mut a, 1, later, false),
            Some(Action::Retry(ATTEMPT, WELCOME))
        ));
        assert!(deliver(&mut a, 2, later, false).is_none());
    }

    #[test]
    fn retry_cannot_extend_the_verification_deadline() {
        let mut state = challenge();
        let late = Time {
            elapsed: LOGIN - Duration::from_millis(1),
            ..NOW
        };
        assert!(matches!(
            receive(&mut state, late, 1, hello()),
            Some(Action::Send(_))
        ));
        assert!(matches!(
            receive(&mut state, late, 1, Msg::Proof(ATTEMPT, b"proof")),
            Some(Action::Verify(_))
        ));
        assert!(state.finish(LOGIN).is_none());
        let expired = Time {
            elapsed: LOGIN,
            ..NOW
        };
        assert!(receive(&mut state, expired, 1, hello()).is_none());
        let ready = Time {
            elapsed: late.elapsed + VERIFY_INTERVAL,
            ..NOW
        };
        assert!(matches!(
            receive(&mut state, ready, 1, hello()),
            Some(Action::Challenge(_))
        ));
        let proof = Msg::Proof(ATTEMPT, b"proof");
        assert!(receive(&mut challenge(), expired, 1, proof).is_none());
    }

    fn decision(attempt: Id) -> Decision<u8> {
        Decision {
            exchange: Exchange {
                attempt,
                binding: 1,
            },
            role: Role::Owner,
            packet: Msg::Proof(attempt, b"proof")
                .encode(&mut [0; MAX_PAYLOAD])
                .unwrap()
                .to_vec(),
        }
    }

    #[test]
    fn only_denials_survive_a_missing_or_expired_certificate() {
        for unix in [None, Some(9), Some(20)] {
            let expired = Time { unix, ..NOW };
            for reply in [
                WELCOME,
                Admission::Reply(LoginReply::Sessions(Default::default())),
            ] {
                let mut state = Login::default();
                assert_eq!(
                    state.record(expired, decision(ATTEMPT), reply, Some(10..20)),
                    Admission::Reply(LoginReply::Unavailable)
                );
                assert!(state.welcome.is_none() && state.other.is_none());
                assert_eq!(
                    state.record(NOW, decision(ATTEMPT), reply, Some(10..20)),
                    reply
                );
                assert!(receive(&mut state, expired, 1, Msg::Proof(ATTEMPT, b"proof")).is_none());
                state.expire(expired, Some(ID));
                assert!(state.welcome.is_none() && state.other.is_none());
            }
            let denied = Admission::Reply(LoginReply::Denied);
            let mut state = Login::default();
            assert_eq!(
                state.record(expired, decision(ATTEMPT), denied, None),
                denied
            );
            assert!(
                matches!(receive(&mut state, expired, 1, Msg::Proof(ATTEMPT, b"proof")), Some(Action::Retry(ATTEMPT, reply)) if reply == denied)
            );
        }
    }

    #[test]
    fn status_receipts_have_their_own_slot_and_require_the_original_exchange() {
        use crate::jobs::{Decision as Claim, Plan, Window};
        use shellguard_protocol::jobs::{OperationId, Summary};
        let mut w = Window::<u8, u8>::with_status_reader(1, ID, Duration::ZERO, 2, LOGIN).unwrap();
        let op = OperationId {
            window: ID,
            nonce: ATTEMPT,
        };
        let job = JobRef(ID);
        assert!(matches!(
            w.authorize(&1).unwrap().claim(
                op,
                job,
                Plan::Shell(None, 80, 24),
                Duration::ZERO,
                None
            ),
            Claim::Proceed(())
        ));
        let snapshot = Admission::Status(
            w.status(&2, job, Duration::ZERO, || unreachable!())
                .unwrap(),
        );
        let mut cache = Login::default();
        let known = Admission::Reply(LoginReply::Jobs(Reply::Known(job)));
        cache.record(NOW, decision(ATTEMPT), known, Some(10..20));
        let request = |target| Decision {
            role: Role::Status(target),
            ..decision(ID)
        };
        let denied = Admission::Reply(LoginReply::Denied);
        let raw = Admission::Reply(LoginReply::Jobs(Reply::Summary(job, Summary::Pending)));
        for (target, wrong) in [
            (job, WELCOME),
            (job, known),
            (job, raw),
            (JobRef(ATTEMPT), snapshot),
        ] {
            assert_eq!(
                cache.record(NOW, request(target), wrong, Some(10..20)),
                denied
            );
        }
        assert_eq!(
            cache.record(NOW, request(job), snapshot, Some(10..20)),
            snapshot
        );
        let proof = || Msg::Proof(ID, b"proof");
        assert!(receive(&mut cache, NOW, 2, proof()).is_none());
        assert!(receive(&mut cache, NOW, 1, Msg::Proof(ID, b"changed")).is_none());
        for unix in [None, Some(9), Some(20)] {
            assert!(receive(&mut cache, Time { unix, ..NOW }, 1, proof()).is_none());
        }
        assert!(
            matches!(receive(&mut cache,NOW,1,proof()),Some(Action::Retry(ID,r)) if r == snapshot)
        );
        assert!(
            matches!(receive(&mut cache,NOW,1,Msg::Proof(ATTEMPT,b"proof")),Some(Action::Retry(ATTEMPT,r)) if r == known)
        );
        assert!(
            receive(
                &mut cache,
                Time {
                    elapsed: LOGIN,
                    ..NOW
                },
                1,
                proof()
            )
            .is_none()
        );
    }

    #[test]
    fn independent_results_do_not_evict_an_unconfirmed_welcome() {
        let mut state = Login::default();
        state.record(NOW, decision(ATTEMPT), WELCOME, Some(10..20));
        for (number, reply) in [(7, LoginReply::Denied), (8, LoginReply::Busy)] {
            let attempt = [number; 16];
            state.record(
                NOW,
                decision(attempt),
                Admission::Reply(reply),
                Some(10..20),
            );
            state.expire(NOW, Some(ID));
            assert!(matches!(
                receive(&mut state, NOW, 1, Msg::Proof(ATTEMPT, b"proof")),
                Some(Action::Retry(ATTEMPT, WELCOME))
            ));
            assert!(
                matches!(receive(&mut state, NOW, 1, Msg::Proof(attempt, b"proof")), Some(Action::Retry(_, Admission::Reply(r))) if r == reply)
            );
        }
        assert!(receive(&mut state, NOW, 1, Msg::Proof([7; 16], b"proof")).is_none());
        state.expire(NOW, None);
        assert!(state.welcome.is_none());
        assert!(state.other.is_some());
        state.record(NOW, decision(ATTEMPT), WELCOME, Some(10..20));
        state.expire(NOW, Some([8; 16]));
        assert!(state.welcome.is_none());
        state.record(NOW, decision(ATTEMPT), WELCOME, Some(10..20));
        state.expire(
            Time {
                elapsed: LOGIN,
                ..NOW
            },
            Some(ID),
        );
        assert!(state.welcome.is_none() && state.other.is_none());
    }

    #[test]
    fn observer_receipts_stay_isolated_and_cannot_be_forged() {
        use crate::jobs::{Decision as Claim, ObserverPolicy, Plan, Window};
        use shellguard_protocol::jobs::OperationId;
        use shellguard_protocol::pipe::Command;

        let mut w = Window::<u8, u8>::with_readers(
            1,
            ID,
            Duration::ZERO,
            None,
            Some(ObserverPolicy {
                subject: 3,
                lifetime: LOGIN,
                live_only: false,
            }),
        )
        .unwrap();
        let op = OperationId {
            window: ID,
            nonce: ATTEMPT,
        };
        let job = JobRef(ID);
        let (spec, _) = Command::encode_bytes("obs".parse().unwrap(), &[b"true"], 60).unwrap();
        assert!(matches!(
            w.authorize(&1).unwrap().claim(
                op,
                job,
                Plan::Command(spec),
                Duration::ZERO,
                Some(LOGIN),
            ),
            Claim::Proceed(())
        ));
        w.authorize(&1)
            .unwrap()
            .stage(
                Duration::ZERO,
                Request::Stage(job, 0, spec.length, spec.digest),
                ID,
                1,
                0..100,
            )
            .unwrap();
        w.part(NOW, 1, job, ID, (0, b"true\0"), || Some(ATTEMPT))
            .unwrap();
        assert!(matches!(
            w.authorize(&1).unwrap().start(Duration::ZERO, job, ATTEMPT),
            Claim::Proceed(_)
        ));
        let gap =
            Admission::ObserveGap(w.observe_gap_receipt(job, [5, 0], Duration::ZERO).unwrap());
        let raw_gap = Admission::Reply(LoginReply::Jobs(Reply::ObserveGap(job, [5, 0])));
        let obs_welcome = Admission::ObserverWelcome([9; 16]);
        let denied = Admission::Reply(LoginReply::Denied);

        let mut cache = Login::default();
        assert_eq!(
            cache.record(NOW, decision(ATTEMPT), WELCOME, Some(10..20)),
            WELCOME
        );
        // Owner cannot forge observer replies.
        assert_eq!(
            cache.record(NOW, decision([4; 16]), obs_welcome, Some(10..20)),
            denied
        );
        assert_eq!(
            cache.record(NOW, decision([5; 16]), gap, Some(10..20)),
            denied
        );
        assert_eq!(
            cache.record(NOW, decision([6; 16]), raw_gap, Some(10..20)),
            denied
        );

        let obs_decision = |attempt| Decision {
            role: Role::Observe(job),
            ..decision(attempt)
        };
        assert_eq!(
            cache.record(NOW, obs_decision([7; 16]), raw_gap, Some(10..20)),
            denied
        );
        assert_eq!(
            cache.record(NOW, obs_decision([8; 16]), WELCOME, Some(10..20)),
            denied
        );
        assert_eq!(
            cache.record(NOW, obs_decision([9; 16]), gap, Some(10..20)),
            gap
        );
        assert_eq!(
            cache.record(NOW, obs_decision([10; 16]), obs_welcome, Some(10..20)),
            obs_welcome
        );
        // Owner welcome stays intact across observer welcome and gap receipts.
        assert!(cache.welcome.is_some());
        assert!(cache.observer_welcome.is_some());
        assert!(cache.observer_other.is_some());
    }
}
