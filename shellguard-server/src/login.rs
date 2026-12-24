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

use crate::jobs::{ObserverReceipt, StatusReceipt};
use alloc::vec::Vec;
use core::{ops::Range, time::Duration};
use shellguard_protocol::{
    Hash, Id, LoginReply, MAX_PAYLOAD, Msg, SessionRequest,
    jobs::{JobRef, Reply, Request},
    proof::{Assembly, Progress},
    valid_size,
};

const LOGIN: Duration = Duration::from_secs(15);
const VERIFY_INTERVAL: Duration = Duration::from_millis(100);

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
    /// Ephemeral serialized `SendInput` attachment identifier (slot `SEND_SLOT`).
    SendWelcome(Id),
    /// Resolve against the live observer grant at delivery, including retries.
    Observer(ObserverReceipt),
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
    Status(JobRef),
    Observe(JobRef),
    SendInput,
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
    // A reader query, even a denial, must not displace the owner's reply.
    status: Option<Completion<B>>,
    observer_welcome: Option<Completion<B>>,
    observer_other: Option<Completion<B>>,
    send_welcome: Option<Completion<B>>,
    send_other: Option<Completion<B>>,
    next_check: Duration,
}

impl<B> Default for Login<B> {
    fn default() -> Self {
        Self {
            pending: None,
            verifying: None,
            welcome: None,
            other: None,
            status: None,
            observer_welcome: None,
            observer_other: None,
            send_welcome: None,
            send_other: None,
            next_check: Duration::ZERO,
        }
    }
}

impl<B: Copy + Eq> Login<B> {
    /// Earliest monotonic expiry for [Self::expire_with], measured from
    /// the origin of [Time::elapsed]. Certificate validity and confirmation
    /// can retire receipts sooner. [Self::finish] checks in-flight proofs
    /// on completion, so they do not schedule a wakeup.
    pub fn deadline(&self) -> Option<Duration> {
        self.receipts()
            .map(|c| c.at)
            .chain(self.pending.iter().map(|p| p.issued))
            .min()?
            .checked_add(LOGIN)
    }

    fn receipts(&self) -> impl Iterator<Item = &Completion<B>> {
        self.welcome
            .iter()
            .chain(&self.other)
            .chain(&self.status)
            .chain(&self.observer_welcome)
            .chain(&self.observer_other)
            .chain(&self.send_welcome)
            .chain(&self.send_other)
    }

    /// Retire state on timeout and after every change to the attachment,
    /// including confirmation or teardown earlier in the same packet batch.
    /// Pass the current unconfirmed attachment ID, or `None` after its first
    /// accepted session record, a handover, or retirement.
    pub fn expire(&mut self, now: Time, unconfirmed: Option<Id>) {
        self.expire_with(now, |id| unconfirmed == Some(id));
    }

    /// Retire state checking each unconfirmed welcome against a predicate
    /// so owner, observer, and send welcomes expire independently.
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
            &mut self.status,
            &mut self.observer_welcome,
            &mut self.observer_other,
            &mut self.send_welcome,
            &mut self.send_other,
        ] {
            if slot.as_ref().is_some_and(|c| {
                !c.live(now)
                    || matches!(
                        c.reply,
                        Admission::Welcome(id, _)
                            | Admission::ObserverWelcome(id)
                            | Admission::SendWelcome(id)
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
            .receipts()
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
                SessionRequest::SendInput(spec) => size == (0, 0) && spec.valid(),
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
                    SessionRequest::SendInput(_) => Role::SendInput,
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
    /// Resolve [`Admission::Observer`] with [`crate::jobs::Window::resolve_observer`]
    /// even when the snapshot reports a refused join.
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
            (Role::Observe(job), Admission::Observer(receipt)) if job == receipt.job => reply,
            // Even Busy and Unavailable are grant-dependent for an observer.
            (Role::Observe(_), _)
            | (_, Admission::ObserverWelcome(_))
            | (_, Admission::Observer(_))
            | (_, Admission::Reply(LoginReply::Jobs(Reply::ObserveGap(..)))) => denied,
            (Role::SendInput, Admission::SendWelcome(_)) => reply,
            (
                Role::SendInput,
                Admission::Reply(LoginReply::Denied | LoginReply::Busy | LoginReply::Unavailable),
            ) => reply,
            (Role::SendInput, _) | (_, Admission::SendWelcome(_)) => denied,
            (Role::Owner, _) => reply,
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
                Role::Status(_) | Role::Observe(_) | Role::SendInput
            ) {
                denied
            } else {
                Admission::Reply(LoginReply::Unavailable)
            };
        }

        // One slot per kind keeps a reader query independent of the
        // owner's decision, and a listing independent of a lost welcome.
        match receipt.decision.role {
            Role::Status(_) => self.status = Some(receipt),
            Role::Observe(_) if matches!(reply, Admission::ObserverWelcome(_)) => {
                self.observer_welcome = Some(receipt)
            }
            Role::Observe(_) => self.observer_other = Some(receipt),
            Role::SendInput if matches!(reply, Admission::SendWelcome(_)) => {
                self.send_welcome = Some(receipt)
            }
            Role::SendInput => self.send_other = Some(receipt),
            Role::Owner if matches!(reply, Admission::Welcome(..)) => self.welcome = Some(receipt),
            Role::Owner => self.other = Some(receipt),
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
        state.receive(now, path, (packet, parse(packet).unwrap()))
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
        assert_eq!(state.deadline(), Some(LOGIN));
        assert!(matches!(
            receive(&mut state, late, 1, Msg::Proof(ATTEMPT, b"proof")),
            Some(Action::Verify(_))
        ));
        assert_eq!(state.deadline(), None);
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
    fn deadline_advances_through_independent_receipts_and_a_pending_challenge() {
        let mut state = Login::default();
        let job = JobRef(ID);
        let denied = Admission::Reply(LoginReply::Denied);
        let at = |elapsed| Time { elapsed, ..NOW };
        let mut elapsed = Duration::ZERO;
        for (attempt, role, reply) in [
            (10, Role::Owner, WELCOME),
            (11, Role::Owner, denied),
            (12, Role::Status(job), denied),
            (13, Role::Observe(job), Admission::ObserverWelcome([8; 16])),
            (14, Role::Observe(job), denied),
        ] {
            let d = Decision {
                role,
                ..decision([attempt; 16])
            };
            assert_eq!(state.record(at(elapsed), d, reply, Some(10..20)), reply);
            elapsed += VERIFY_INTERVAL;
        }
        let Some(Action::Challenge(offer)) = receive(&mut state, at(elapsed), 1, hello()) else {
            panic!("expected challenge");
        };
        state.issued(offer, NONCE, elapsed);

        for i in 0..=5 {
            let end = LOGIN + VERIFY_INTERVAL * i;
            assert_eq!(state.deadline(), Some(end));
            state.expire_with(at(end), |_| true);
        }
        assert_eq!(state.deadline(), None);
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
        let gap = Admission::Observer(
            w.observer_receipt(
                job,
                crate::jobs::ObserverOutcome::Gap([5, 0]),
                Duration::ZERO,
            )
            .unwrap(),
        );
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
        for raw in [
            raw_gap,
            Admission::Reply(LoginReply::Busy),
            Admission::Reply(LoginReply::Unavailable),
        ] {
            assert_eq!(
                cache.record(NOW, obs_decision([7; 16]), raw, Some(10..20)),
                denied
            );
        }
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

    #[test]
    fn send_input_welcome_is_isolated_and_validates_hello() {
        use shellguard_protocol::send::SendSpec;

        let mut cache = Login::default();
        let denied = Admission::Reply(LoginReply::Denied);
        let send_id = [9; 16];
        let send_welcome = Admission::SendWelcome(send_id);
        let send_decision = |attempt| Decision {
            role: Role::SendInput,
            ..decision(attempt)
        };

        let spec = SendSpec::new("build".parse().unwrap(), b"hi\n").unwrap();
        let bad_spec = SendSpec { len: 0, ..spec };
        let receive_send = |state: &mut Login<u8>, msg: Msg<'_>| {
            let mut wire = [0; MAX_PAYLOAD];
            let packet = msg.encode(&mut wire).unwrap();
            state.receive(
                NOW,
                1,
                (packet, shellguard_protocol::parse_send(packet).unwrap()),
            )
        };
        assert!(
            receive_send(
                &mut cache,
                Msg::Hello(ATTEMPT, 80, 24, SessionRequest::SendInput(spec))
            )
            .is_none()
        );
        assert!(
            receive_send(
                &mut cache,
                Msg::Hello(ATTEMPT, 0, 0, SessionRequest::SendInput(bad_spec))
            )
            .is_none()
        );
        assert!(matches!(
            receive_send(
                &mut cache,
                Msg::Hello(ATTEMPT, 0, 0, SessionRequest::SendInput(spec))
            ),
            Some(Action::Challenge(_))
        ));

        assert_eq!(
            cache.record(NOW, decision(ATTEMPT), WELCOME, Some(10..20)),
            WELCOME
        );
        assert_eq!(
            cache.record(NOW, send_decision([7; 16]), WELCOME, Some(10..20)),
            denied
        );
        assert_eq!(
            cache.record(NOW, decision([6; 16]), send_welcome, Some(10..20)),
            denied
        );
        assert_eq!(
            cache.record(NOW, send_decision([8; 16]), send_welcome, Some(10..20)),
            send_welcome
        );
        assert!(cache.welcome.is_some());
        assert!(cache.send_welcome.is_some());
        assert!(cache.send_other.is_some());

        cache.expire_with(NOW, |id| id == ID);
        assert!(cache.welcome.is_some());
        assert!(cache.send_welcome.is_none());
    }
}
