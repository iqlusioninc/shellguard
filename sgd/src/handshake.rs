//! Authenticate each operation on one WireGuard transport binding. The login
//! never migrates mid-proof. Roaming does not change a binding, but a new
//! handshake does. Only an established attachment can survive a rekey.
//!
//! This module handles the **user login** inside the device transport.
//! [`Login`] assembles a bounded proof and remembers which decision a
//! retry can recover. [`Handshake`] supplies fresh challenges, runs the
//! signature checks in a thread, and applies the result to [`Sessions`].
//! The listener can continue draining PTYs while a large signature is
//! being checked.

mod credential;

use credential::{Access, Verified};
pub(crate) use credential::{
    ObserverGrant, ObserverRequest, OwnerGrant, StatusAnswer, StatusQuery, ViewerGrant,
    ViewerRequest,
};

use crate::{
    reply::{ReplyPath, ServerLink},
    server::Sessions,
    verification::Pending,
};
use anyhow::Result;
use shellguard_protocol::{
    Delivery, Id, LoginReply, Msg, SessionRequest,
    auth::{Authority, Owner},
    keys::random,
};
pub(crate) use shellguard_server::login::Admission;
use shellguard_server::{
    login::{Action, Login, Time},
    session::authority::{Tenure, ViewerTenure},
};
use std::{
    ops::Range,
    task::{Context, Poll},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// Data extracted inside owner admission. Constructing these fields
/// cannot replace the single-use [`OwnerGrant`] required for entry.
/// The signed request and challenge belong to `binding`. The terminal
/// size comes from the hello. The listener must still validate the
/// dimensions and decide whether this user may operate on this job.
pub(crate) struct OwnerRequest {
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

/// Local identity paired with a cached Welcome retry. Keeps driver and
/// read-only viewer tenures distinct.
#[derive(Clone, Copy)]
pub(crate) enum WelcomeTarget {
    Driver(Tenure),
    Viewer(ViewerTenure),
}

/// Only the handshake can pair a checked decision with its original exchange.
/// A copied status receipt alone cannot ask the listener to disclose a reply.
pub(crate) struct LoginDelivery(ReplyPath, Id, Admission, Option<WelcomeTarget>);

impl LoginDelivery {
    pub(crate) fn into_parts(self) -> (ReplyPath, Id, Admission, Option<WelcomeTarget>) {
        (self.0, self.1, self.2, self.3)
    }
}

/// At most one bounded proof is being verified. The worker has no socket,
/// terminal, or authority to launch a child. The listener applies the result.
pub struct Handshake {
    origin: Instant,
    login: Login<ReplyPath>,
    // Local identities for the portable cache's unconfirmed Welcomes.
    // Replace each only when recording a new Welcome of that kind.
    terminal: Option<Tenure>,
    viewer: Option<ViewerTenure>,
    verifying: Pending<Verified>,
}

impl Default for Handshake {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            login: Login::default(),
            terminal: None,
            viewer: None,
            verifying: Pending::default(),
        }
    }
}

impl Handshake {
    /// Measure an attempt's age relative to this listener's origin. A
    /// certificate instead names whole Unix seconds in the half-open
    /// interval `valid_after <= now < valid_before`.
    fn now(&self) -> Time {
        Time {
            elapsed: self.origin.elapsed(),
            unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|t| t.as_secs()),
        }
    }

    pub fn expire(&mut self, unconfirmed: impl Fn(Id) -> bool) {
        self.login.expire_with(self.now(), unconfirmed);
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.origin.checked_add(self.login.deadline()?)
    }

    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.verifying.poll_ready(cx)
    }

    /// Poll without waiting for credential verification. A rekey, timeout,
    /// or worker failure cannot turn a pending proof into a new attachment.
    pub fn poll(&mut self, link: &mut ServerLink, sessions: &mut Sessions) -> Result<()> {
        let Some(verified) = self.verifying.take() else {
            return Ok(());
        };

        // The proof may be valid even though the attempt has timed out
        // or the transport has switched its sending keys. Resolve both
        // before a decision can have local effects such as opening a PTY.
        let Some(decision) = self.login.finish(self.origin.elapsed()) else {
            return Ok(());
        };
        let binding = decision.binding();
        let attempt = decision.attempt();
        if !binding.is_current(link) {
            return Ok(());
        }

        // The dispatcher owns the inventory. Narrow it to the one-shot
        // reader or observer slot before handling either restricted role.
        // No role can choose which certificate interval the cache enforces.
        let denied = Admission::Reply(LoginReply::Denied);
        let (reply, validity) = match verified
            .and_then(|v| v.open(attempt, binding, SystemTime::now()))
        {
            Some((Access::Owner(grant), validity)) => (sessions.login(grant)?, Some(validity.0)),
            Some((Access::Observe(grant), validity)) => {
                let reply = match sessions.observer_slot() {
                    Some(slot) => ObserverGrant::join(grant, slot)?.0,
                    None => denied,
                };
                (reply, Some(validity.0))
            }
            Some((Access::Status(query), validity)) => {
                let reply = sessions
                    .status_reader()
                    .and_then(|reader| reader.query(query))
                    .map_or(denied, |answer| Admission::Status(answer.0));
                (reply, Some(validity.0))
            }
            Some((Access::View(grant), validity)) => {
                (sessions.login_viewer(grant)?, Some(validity.0))
            }
            None => (denied, None),
        };

        // Sample both clocks again after the synchronous launch. Record
        // the outcome before sending it. Losing a Welcome must never
        // repeat the launch that made that Welcome possible.
        let reply = self.login.record(self.now(), decision, reply, validity);
        match reply {
            Admission::Welcome(id, number) => {
                self.terminal = if number == 0 {
                    None
                } else {
                    sessions.welcome_target(binding, id)
                };
            }
            Admission::ViewerWelcome(id, _) => {
                self.viewer = sessions.viewer_welcome_target(binding, id);
            }
            _ => {}
        }
        let target = self.welcome_target(reply);
        sessions.send_login(link, LoginDelivery(binding, attempt, reply, target))
    }

    fn welcome_target(&self, reply: Admission) -> Option<WelcomeTarget> {
        match reply {
            Admission::Welcome(_, number) if number != 0 => {
                self.terminal.map(WelcomeTarget::Driver)
            }
            Admission::ViewerWelcome(..) => self.viewer.map(WelcomeTarget::Viewer),
            _ => None,
        }
    }

    /// Turn a packet into at most one action. Only a complete proof
    /// needs a worker. Duplicates and partial proofs stay on this thread.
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
                // Save a challenge only if we sent it on the same
                // transport that accepted the hello.
                let nonce = random()?;
                if let Delivery::Sent(_) = binding.send(link, offer.message(nonce))? {
                    self.login.issued(offer, nonce, self.origin.elapsed());
                }
            }
            Some(Action::Send(msg)) => {
                binding.send(link, msg)?;
            }
            Some(Action::Retry(attempt, reply)) => {
                // Resolve a receipt against the live attachment or
                // reader policy again. The cache has no handover key.
                let target = self.welcome_target(reply);
                sessions.send_login(link, LoginDelivery(binding, attempt, reply, target))?;
            }
            Some(Action::Verify(proof)) => {
                // The proof carries the original path through the worker.
                // A status reader signs a separate request so a status
                // proof cannot stand in for an owner's operation.
                let authority = authority.clone();
                let user = user.to_owned();
                let attempt = proof.attempt;
                // Starting the thread itself can fail. Release the pending
                // verifier in that case so the next login can proceed.
                if self
                    .verifying
                    .start("sgd-verify", move || {
                        Verified::check(&authority, &user, proof)
                    })
                    .is_err()
                {
                    self.login.finish(self.origin.elapsed());
                    binding.send(link, Msg::Login(attempt, LoginReply::Denied))?;
                }
            }
            None => {}
        }
        Ok(())
    }
}
