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
    jobs::Request,
    keys::random,
};
pub(crate) use shellguard_server::login::Admission;
use shellguard_server::login::{Action, Login, Time};
use std::{
    ops::Range,
    thread::{self, JoinHandle},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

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
pub struct Handshake {
    origin: Instant,
    login: Login<ReplyPath>,
    verifying: Option<JoinHandle<Option<Grant>>>,
}

impl Default for Handshake {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            login: Login::default(),
            verifying: None,
        }
    }
}

impl Handshake {
    fn now(&self) -> Time {
        Time {
            elapsed: self.origin.elapsed(),
            unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|t| t.as_secs()),
        }
    }

    pub fn expire(&mut self, unconfirmed: Option<Id>) {
        self.login.expire(self.now(), unconfirmed);
    }

    /// Poll without waiting for credential verification. A rekey, timeout,
    /// or worker failure cannot turn a pending proof into a new attachment.
    pub fn poll(&mut self, link: &mut ServerLink, sessions: &mut Sessions) -> Result<()> {
        if !self.verifying.as_ref().is_some_and(JoinHandle::is_finished) {
            return Ok(());
        }
        let Some(task) = self.verifying.take() else {
            return Ok(());
        };
        let grant = task.join().ok().flatten();
        let Some(decision) = self.login.finish(self.origin.elapsed()) else {
            return Ok(());
        };
        let binding = decision.binding();
        let attempt = decision.attempt();
        if !binding.is_current(link) {
            return Ok(());
        }
        let validity = grant.as_ref().map(|g| g.validity.0.clone());
        let reply = match grant {
            Some(grant) => grant.apply(SystemTime::now(), |grant| sessions.login(grant))?,
            None => Admission::Reply(LoginReply::Denied),
        };
        // Sample both clocks again after the synchronous launch.
        let reply = self.login.record(self.now(), decision, reply, validity);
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
        packet: (&[u8], Msg<'_>),
        sessions: &Sessions,
    ) -> Result<()> {
        match self.login.receive(self.now(), binding, packet) {
            Some(Action::Challenge(offer)) => {
                let nonce = random()?;
                if let Delivery::Sent(_) = binding.send(link, offer.message(nonce))? {
                    self.login.issued(offer, nonce, self.origin.elapsed());
                }
            }
            Some(Action::Send(msg)) => {
                binding.send(link, msg)?;
            }
            Some(Action::Retry(attempt, reply)) => {
                if let Some(msg) = sessions.login_message(binding, attempt, reply) {
                    binding.send(link, msg)?;
                }
            }
            Some(Action::Verify(proof)) => {
                let authority = authority.clone();
                let user = user.to_owned();
                let task =
                    thread::Builder::new()
                        .name("sgd-verify".into())
                        .spawn(move || {
                            let binding = &proof.binding.hash();
                            match proof.request {
                                SessionRequest::Jobs(Request::Status(job)) => authority
                                    .verify_status(binding, &proof.nonce, &user, &proof.bytes, job),
                                request => authority.verify_with_validity(
                                    binding,
                                    &proof.nonce,
                                    &user,
                                    &proof.bytes,
                                    request,
                                ),
                            }
                            .ok()
                            .map(|(owner, validity)| Grant {
                                owner,
                                size: proof.size,
                                request: proof.request,
                                binding: proof.binding,
                                validity: Validity(validity),
                            })
                        });
                match task {
                    Ok(task) => self.verifying = Some(task),
                    Err(_) => {
                        self.login.finish(self.origin.elapsed());
                        binding.send(link, Msg::Login(proof.attempt, LoginReply::Denied))?;
                    }
                }
            }
            None => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
}
