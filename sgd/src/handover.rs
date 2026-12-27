//! The SSH login worker is independent of the handover worker. Each has
//! at most one verification in flight. Neither worker can change the
//! binding, extend a deadline, or operate a PTY.
//!
//! After rekey, the new transport can carry a challenge. The client
//! answers it using the handover key from its original Welcome. Three
//! different checks precede a move.
//!
//! 1. [`Handover::receive`] passes the current attachment and the proposed
//!    destination to the portable verifier. It checks the client's MAC.
//! 2. [`Handover::poll`] checks whether we can still send on that destination.
//! 3. [The listener](crate::server::Sessions::commit_handover) matches the
//!    live predecessor again and advances the epoch. Only then may
//!    [`Handover::confirm`] issue the acknowledgment.

use crate::{
    reply::{ReplyPath, ServerLink},
    verification::Pending,
};
use anyhow::Result;
use shellguard_protocol::{Id, Msg, Scope, handover::HandoverKey, keys::random};
use shellguard_server::handover::{self, Action};
use std::{
    sync::{Arc, Weak},
    task::{Context, Poll},
    time::Instant,
};

/// A short borrow of the current attachment. The listener retains
/// ownership and can revoke it while verification is in progress.
pub struct Active<'a> {
    pub id: Id,
    pub binding: ReplyPath,
    pub epoch: u64,
    pub key: &'a Arc<HandoverKey>,
}

/// Only verification can propose a move. The weak pointer binds the proof
/// to the exact key allocation without extending its lifetime. Even if all
/// public fields repeat, a different attachment cannot use this result.
pub(crate) struct Move {
    key: Weak<HandoverKey>,
    predecessor: Scope,
    from: ReplyPath,
    to: ReplyPath,
}

impl Move {
    pub(crate) fn id(&self) -> Id {
        self.predecessor.id
    }

    pub(crate) fn apply(
        self,
        scope: &mut Scope,
        binding: &mut ReplyPath,
        key: &Arc<HandoverKey>,
    ) -> bool {
        let Some(next) = self.predecessor.epoch.checked_add(1) else {
            return false;
        };
        if self.from == self.to
            || *scope != self.predecessor
            || *binding != self.from
            || !self.key.ptr_eq(&Arc::downgrade(key))
        {
            return false;
        }
        scope.epoch = next;
        *binding = self.to;
        true
    }

    #[cfg(all(test, unix))]
    pub(crate) fn fixture(
        key: &Arc<HandoverKey>,
        predecessor: Scope,
        from: ReplyPath,
        to: ReplyPath,
    ) -> Self {
        Self {
            key: Arc::downgrade(key),
            predecessor,
            from,
            to,
        }
    }
}

pub type Commit = handover::Commit<ReplyPath>;
type Verified = handover::Verified<ReplyPath>;

/// One pending verification and the protocol state for challenge and
/// acknowledgment retries, all timed from a common monotonic origin.
pub struct Handover {
    origin: Instant,
    moves: handover::Handover<ReplyPath>,
    verifying: Pending<(Verified, Weak<HandoverKey>)>,
}

impl Default for Handover {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            moves: handover::Handover::default(),
            verifying: Pending::default(),
        }
    }
}

impl Handover {
    pub fn receive(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        msg: Msg<'_>,
        active: &[Active<'_>],
    ) -> Result<()> {
        if !binding.is_current(link) {
            return Ok(());
        }
        let now = self.origin.elapsed();
        if let Msg::MoveHello(attempt) = msg {
            let reply = self.moves.challenge(now, attempt, binding, random)?;
            binding.send(link, reply)?;
            return Ok(());
        }

        // A challenge can be answered only for an existing attachment.
        // An exact retry after a lost ACK can recover the earlier reply
        // without advancing the epoch a second time.
        if active.is_empty() {
            return Ok(());
        }
        let candidates: Vec<handover::Active<ReplyPath>> = active
            .iter()
            .map(|a| handover::Active {
                id: a.id,
                binding: a.binding,
                epoch: a.epoch,
            })
            .collect();
        match self.moves.proof_any(now, binding, msg, &candidates) {
            Some(Action::Retry(reply)) => {
                binding.send(link, reply)?;
            }
            Some(Action::Verify(proof)) => {
                // Match the exact attachment ID before borrowing its key.
                // A queued worker cannot keep a retired key alive. Once
                // running, its result still needs a live grant at commit.
                let Some(owner) = active.iter().find(|a| a.id == proof.id()) else {
                    self.moves.finish(self.origin.elapsed(), None);
                    return Ok(());
                };
                let key = Arc::downgrade(owner.key);
                if self
                    .verifying
                    .start("sgd-handover", move || {
                        let live = key.upgrade()?;
                        Some((proof.verify(&live, ReplyPath::hash).ok()?, key))
                    })
                    .is_err()
                {
                    self.moves.finish(self.origin.elapsed(), None);
                }
            }
            None => {}
        }
        Ok(())
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.origin.checked_add(self.moves.deadline()?)
    }

    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.verifying.poll_ready(cx)
    }

    /// Return a proposed move. The listener may still reject it if the
    /// original attachment changed while verification was in flight.
    pub fn poll(&mut self, link: &mut ServerLink) -> Option<(Move, Commit)> {
        self.moves.expire(self.origin.elapsed());
        let Some((verified, key)) = self.verifying.take()? else {
            self.moves.finish(self.origin.elapsed(), None);
            return None;
        };
        let commit = self.moves.finish(self.origin.elapsed(), Some(verified))?;
        if !commit.to.is_current(link) {
            return None;
        }
        let proposed = Move {
            key,
            predecessor: Scope {
                id: commit.id,
                epoch: commit.epoch,
            },
            from: commit.from,
            to: commit.to,
        };
        Some((proposed, commit))
    }

    /// Record an already committed move and send the ACK on its successor.
    pub fn confirm(&mut self, link: &mut ServerLink, commit: Commit) -> Result<()> {
        let binding = commit.to;
        if let Some(msg) = self.moves.confirm(self.origin.elapsed(), commit) {
            binding.send(link, msg)?;
        }
        Ok(())
    }
}
