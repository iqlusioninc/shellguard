//! Authenticate each operation on one WireGuard transport binding. The login
//! never migrates mid-proof. Roaming does not change a binding, but a new
//! handshake does. Only an established attachment can survive a rekey.

use crate::{
    reply::{ReplyPath, ServerLink},
    server::Sessions,
};
use anyhow::Result;
use shellguard_protocol::{
    Delivery, Id, LoginReply, Msg, SessionRequest,
    auth::{Authority, Owner},
    keys::random,
    proof::{Assembly, Progress},
    valid_size,
};
use std::{
    ops::Range,
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LOGIN: Duration = Duration::from_secs(15);
// Bound verification starts independently of the client's 180 ms retry timer.
const VERIFY_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Exchange {
    attempt: Id,
    binding: ReplyPath,
}

struct Challenge {
    exchange: Exchange,
    nonce: [u8; 32],
    issued: Instant,
    size: (u16, u16),
    request: SessionRequest,
    proof: Assembly,
}

impl Challenge {
    /// A delayed datagram can still decrypt after a new handshake. Check
    /// its exchange before letting it mutate even one assembly bit.
    fn assembly(&mut self, exchange: Exchange) -> Option<&mut Assembly> {
        (self.exchange == exchange && self.issued.elapsed() < LOGIN).then_some(&mut self.proof)
    }
}

/// A local decision can be cached. Only a live attachment can turn a
/// Welcome into a wire message with the matching key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Admission {
    Welcome(Id, u8),
    Reply(LoginReply),
}

pub struct Grant {
    pub owner: Owner,
    pub size: (u16, u16),
    pub request: SessionRequest,
    pub binding: ReplyPath,
    pub validity: Validity,
}

/// Carry the certified interval through retries, live I/O and handover.
/// Transport deadlines run on a separate monotonic clock.
#[derive(Clone)]
pub struct Validity(pub Range<u64>);

impl Validity {
    pub fn contains(&self, now: SystemTime) -> bool {
        now.duration_since(UNIX_EPOCH)
            .is_ok_and(|elapsed| self.0.contains(&elapsed.as_secs()))
    }

    pub fn live(&self) -> bool {
        self.contains(SystemTime::now())
    }
}

// The certificate clock can cross a boundary while signature checks run
// or while the listener waits to apply the worker's result.
impl Grant {
    fn apply(
        self,
        now: SystemTime,
        login: impl FnOnce(Grant) -> Result<Admission>,
    ) -> Result<Admission> {
        if self.validity.contains(now) {
            login(self)
        } else {
            Ok(Admission::Reply(LoginReply::Denied))
        }
    }
}

/// At most one bounded proof is being verified. The worker has no socket,
/// terminal, or authority to launch a child. The listener applies the result.
struct Verification {
    exchange: Exchange,
    packet: Vec<u8>,
    issued: Instant,
    task: JoinHandle<Option<Grant>>,
}

/// A lost reply can be repeated only for the original exchange and exact
/// completing record. A Welcome is retired on first use or attachment end.
struct Completion {
    exchange: Exchange,
    packet: Vec<u8>,
    reply: Admission,
    at: Instant,
    validity: Option<Validity>,
}

impl Completion {
    fn authorized(&self) -> bool {
        self.reply == Admission::Reply(LoginReply::Denied)
            || self.validity.as_ref().is_some_and(Validity::live)
    }

    fn retry(&self, exchange: Exchange, packet: &[u8]) -> Option<Admission> {
        (self.exchange == exchange
            && self.packet == packet
            && self.at.elapsed() < LOGIN
            && self.authorized())
        .then_some(self.reply)
    }

    fn live(&self, now: Instant, unconfirmed: Option<Id>) -> bool {
        now.duration_since(self.at) < LOGIN
            && self.authorized()
            && match self.reply {
                Admission::Welcome(id, _) => unconfirmed == Some(id),
                _ => true,
            }
    }
}

#[derive(Default)]
pub struct Handshake {
    pending: Option<Challenge>,
    verifying: Option<Verification>,
    // A denial or list request must not displace a still unconfirmed login.
    welcome: Option<Completion>,
    other: Option<Completion>,
    next_check: Option<Instant>,
}

impl Handshake {
    pub fn expire(&mut self, unconfirmed: Option<Id>) {
        let now = Instant::now();
        if self
            .pending
            .as_ref()
            .is_some_and(|c| now.duration_since(c.issued) >= LOGIN)
        {
            self.pending = None;
        }
        for slot in [&mut self.welcome, &mut self.other] {
            if slot.as_ref().is_some_and(|c| !c.live(now, unconfirmed)) {
                *slot = None;
            }
        }
    }

    fn remember(&mut self, receipt: Completion) {
        if matches!(receipt.reply, Admission::Welcome(..)) {
            self.welcome = Some(receipt);
        } else {
            self.other = Some(receipt);
        }
    }

    fn receipt(&self, attempt: Id) -> Option<&Completion> {
        self.welcome
            .iter()
            .chain(&self.other)
            .find(|c| c.exchange.attempt == attempt)
    }

    /// Poll without waiting for credential verification. A rekey, timeout,
    /// or worker failure cannot turn a pending proof into a new attachment.
    pub fn poll(&mut self, link: &mut ServerLink, sessions: &mut Sessions) -> Result<()> {
        if !self
            .verifying
            .as_ref()
            .is_some_and(|v| v.task.is_finished())
        {
            return Ok(());
        }
        let Some(v) = self.verifying.take() else {
            return Ok(());
        };
        let grant = v.task.join().ok().flatten();
        let Exchange { attempt, binding } = v.exchange;
        if v.issued.elapsed() >= LOGIN || !binding.is_current(link) {
            return Ok(());
        }
        let validity = grant.as_ref().map(|g| g.validity.clone());
        let reply = match grant {
            Some(grant) => grant.apply(SystemTime::now(), |grant| sessions.login(grant))?,
            None => Admission::Reply(LoginReply::Denied),
        };
        let receipt = Completion {
            exchange: v.exchange,
            packet: v.packet,
            reply,
            at: Instant::now(),
            validity,
        };
        // The synchronous launch step can span the certificate deadline.
        // A late welcome must not escape or be recoverable on retry.
        // The job may already exist, so direct the user to check inventory.
        if !receipt.authorized() {
            binding.send(link, Msg::Login(attempt, LoginReply::Unavailable))?;
            return Ok(());
        }
        self.remember(receipt);
        if let Some(msg) = sessions.login_message(binding, attempt, reply) {
            binding.send(link, msg)?;
        }
        Ok(())
    }

    pub fn receive(
        &mut self,
        link: &mut ServerLink,
        authority: &Authority,
        user: &str,
        binding: ReplyPath,
        (packet, msg): (&[u8], Msg<'_>),
        sessions: &Sessions,
    ) -> Result<()> {
        let attempt = match msg {
            Msg::Hello(id, ..) | Msg::Proof(id, _) | Msg::ProofPart(id, ..) => id,
            _ => return Ok(()),
        };
        let exchange = Exchange { attempt, binding };
        if let Some(c) = self.receipt(attempt) {
            if let Some(reply) = c.retry(exchange, packet)
                && let Some(msg) = sessions.login_message(binding, attempt, reply)
            {
                binding.send(link, msg)?;
            }
            return Ok(());
        }
        if self.verifying.is_some() {
            return Ok(());
        }

        if let Msg::Hello(_, cols, rows, request) = msg {
            if !matches!(request, SessionRequest::New(_) | SessionRequest::Resume(_)) {
                if (cols, rows) != (0, 0) {
                    return Ok(());
                }
            } else if !valid_size(cols, rows) {
                return Ok(());
            }
            // Do not reset the nonce, assembly, selection, or deadline on
            // a retransmission. A different transport needs a new attempt.
            if let Some(c) = &self.pending
                && c.exchange.attempt == attempt
            {
                if c.exchange == exchange && c.size == (cols, rows) && c.request == request {
                    binding.send(link, Msg::Challenge(attempt, c.nonce))?;
                }
                return Ok(());
            }
            if self.next_check.is_some_and(|at| Instant::now() < at) {
                return Ok(());
            }
            let nonce = random()?;
            if let Delivery::Sent(_) = binding.send(link, Msg::Challenge(attempt, nonce))? {
                self.pending = Some(Challenge {
                    exchange,
                    nonce,
                    issued: Instant::now(),
                    size: (cols, rows),
                    request,
                    proof: Assembly::default(),
                });
            }
            return Ok(());
        }

        let Some(c) = self.pending.as_mut() else {
            return Ok(());
        };
        let Some(assembly) = c.assembly(exchange) else {
            return Ok(());
        };
        let proof = match assembly.accept(msg) {
            Some(Progress::Complete(bytes)) => bytes.to_vec(),
            Some(Progress::Ack(mask)) => {
                binding.send(link, Msg::ProofAck(attempt, mask))?;
                return Ok(());
            }
            None => return Ok(()),
        };
        let (issued, nonce, size, request) = (c.issued, c.nonce, c.size, c.request);
        self.pending = None;
        self.next_check = Some(Instant::now() + VERIFY_INTERVAL);
        let authority = authority.clone();
        let user = user.to_owned();
        let task = thread::Builder::new()
            .name("sgd-verify".into())
            .spawn(move || {
                authority
                    .verify_with_validity(&binding.hash(), &nonce, &user, &proof, request)
                    .ok()
                    .map(|(owner, validity)| Grant {
                        owner,
                        size,
                        request,
                        binding,
                        validity: Validity(validity),
                    })
            });
        match task {
            Ok(task) => {
                self.verifying = Some(Verification {
                    exchange,
                    packet: packet.to_vec(),
                    issued,
                    task,
                })
            }
            Err(_) => {
                binding.send(link, Msg::Login(attempt, LoginReply::Denied))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_rechecks_both_certificate_bounds_after_verification() -> Result<()> {
        let second = Duration::from_secs(1);
        for (now, allowed) in [
            (UNIX_EPOCH - second, false),
            (UNIX_EPOCH + 9 * second, false),
            (UNIX_EPOCH + 10 * second, true),
            (UNIX_EPOCH + 20 * second - Duration::from_nanos(1), true),
            (UNIX_EPOCH + 20 * second, false),
        ] {
            let verified = Grant {
                owner: Owner::Sha256([1; 32]),
                size: (80, 24),
                request: SessionRequest::New(None),
                binding: ReplyPath::fixture(2),
                validity: Validity(10..20),
            };
            let mut called = false;
            let reply = verified.apply(now, |_| {
                called = true;
                Ok(Admission::Welcome([3; 16], 1))
            })?;
            assert_eq!(called, allowed);
            assert_eq!(reply == Admission::Reply(LoginReply::Denied), !allowed);
        }
        Ok(())
    }

    fn completion(reply: Admission) -> Completion {
        Completion {
            exchange: Exchange {
                attempt: [2; 16],
                binding: ReplyPath::fixture(3),
            },
            packet: b"completion".to_vec(),
            reply,
            at: Instant::now(),
            validity: Some(Validity(0..u64::MAX)),
        }
    }

    #[test]
    fn expired_certificate_retires_cached_logins_and_inventory() {
        let id = [4; 16];
        for reply in [
            Admission::Welcome(id, 1),
            Admission::Reply(LoginReply::Sessions(Default::default())),
        ] {
            let mut c = completion(reply);
            c.validity = Some(Validity(0..1));
            assert!(!c.live(c.at, Some(id)));
            assert!(c.retry(c.exchange, &c.packet).is_none());
        }
    }

    #[test]
    fn a_lost_reply_is_scoped_to_the_original_exchange() {
        for reply in [
            Admission::Welcome([4; 16], 1),
            Admission::Reply(LoginReply::Sessions(Default::default())),
        ] {
            let c = completion(reply);
            let original = c.exchange;
            assert_eq!(c.retry(original, &c.packet), Some(reply));
            assert_eq!(c.retry(original, b"other"), None);
            assert_eq!(
                c.retry(
                    Exchange {
                        binding: ReplyPath::fixture(5),
                        ..original
                    },
                    &c.packet
                ),
                None
            );
            assert_eq!(
                c.retry(
                    Exchange {
                        attempt: [6; 16],
                        ..original
                    },
                    &c.packet
                ),
                None
            );
        }
    }

    #[test]
    fn only_the_challenged_exchange_can_update_an_assembly() {
        let original = Exchange {
            attempt: [2; 16],
            binding: ReplyPath::fixture(1),
        };
        let mut challenge = Challenge {
            exchange: original,
            nonce: [0; 32],
            issued: Instant::now(),
            size: (80, 24),
            request: SessionRequest::New(None),
            proof: Assembly::default(),
        };
        assert!(
            challenge
                .assembly(Exchange {
                    binding: ReplyPath::fixture(2),
                    ..original
                })
                .is_none()
        );
        assert!(
            challenge
                .assembly(Exchange {
                    attempt: [3; 16],
                    ..original
                })
                .is_none()
        );
        assert!(challenge.assembly(original).is_some());
        challenge.issued -= LOGIN;
        assert!(challenge.assembly(original).is_none());
    }

    #[test]
    fn independent_results_do_not_evict_an_unconfirmed_welcome() {
        let mut state = Handshake::default();
        let id = [4; 16];
        let welcome = Admission::Welcome(id, 1);
        state.remember(completion(welcome));
        for (number, reply) in [
            (7, Admission::Reply(LoginReply::Denied)),
            (8, Admission::Reply(LoginReply::Busy)),
        ] {
            let mut other = completion(reply);
            other.exchange.attempt = [number; 16];
            state.remember(other);
            state.expire(Some(id));
            assert_eq!(state.receipt([2; 16]).unwrap().reply, welcome);
            assert_eq!(state.receipt([number; 16]).unwrap().reply, reply);
        }
        assert!(state.receipt([7; 16]).is_none());
        state.expire(None);
        assert!(state.receipt([2; 16]).is_none());
        assert_eq!(
            state.receipt([8; 16]).unwrap().reply,
            Admission::Reply(LoginReply::Busy)
        );
    }

    #[test]
    fn welcome_expires_on_confirmation_removal_replacement_or_timeout() {
        let id = [4; 16];
        let c = completion(Admission::Welcome(id, 1));
        assert!(c.live(c.at, Some(id)));
        assert!(!c.live(c.at, None));
        assert!(!c.live(c.at, Some([5; 16])));
        assert!(!c.live(c.at + LOGIN, Some(id)));
        let mut expired = c;
        expired.at -= LOGIN;
        assert!(expired.retry(expired.exchange, &expired.packet).is_none());
    }
}
