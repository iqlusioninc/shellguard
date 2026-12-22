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
    verifier::Verifier,
};
use anyhow::Result;
use shellguard_protocol::{Id, Msg, handover::HandoverKey, keys::random};
use shellguard_server::handover::{self, Action};
use std::{sync::Arc, thread, time::Instant};

/// A short borrow of the current attachment. The listener retains
/// ownership and can revoke it while verification is in progress.
pub struct Active<'a> {
    pub id: Id,
    pub binding: ReplyPath,
    pub epoch: u64,
    pub key: &'a Arc<HandoverKey>,
}

pub type Commit = handover::Commit<ReplyPath>;
type Verified = handover::Verified<ReplyPath>;

/// One pending verification and the protocol state for challenge and
/// acknowledgment retries, all timed from a common monotonic origin.
pub struct Handover {
    origin: Instant,
    moves: Vec<handover::Handover<ReplyPath>>,
    verifier: Verifier<Verified>,
}

impl Handover {
    pub fn new(link: &ServerLink) -> Self {
        Self {
            origin: Instant::now(),
            moves: link.peer_states(),
            verifier: Verifier::default(),
        }
    }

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
        let moves = &mut self.moves[binding.slot()];
        if let Msg::MoveHello(attempt) = msg {
            let reply = moves.challenge(now, attempt, binding, random)?;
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
        match moves.proof_with_capacity(
            now,
            binding,
            msg,
            &candidates,
            self.verifier.available(now),
        ) {
            Some(Action::Retry(reply)) => {
                binding.send(link, reply)?;
            }
            Some(Action::Verify(proof)) => {
                // Match the exact attachment ID before borrowing its key.
                // A queued worker cannot keep a retired key alive. Once
                // running, its result still needs a live grant at commit.
                let Some(owner) = active.iter().find(|a| a.id == proof.id()) else {
                    moves.finish(self.origin.elapsed(), None);
                    return Ok(());
                };
                let key = Arc::downgrade(owner.key);
                let task = thread::Builder::new()
                    .name("sgd-handover".into())
                    .spawn(move || {
                        let key = key.upgrade()?;
                        proof.verify(&key, ReplyPath::hash).ok()
                    });
                if self.verifier.start(now, binding, task).is_err() {
                    moves.finish(self.origin.elapsed(), None);
                }
            }
            None => {}
        }
        Ok(())
    }

    /// Return a proposed move. The listener may still reject it if the
    /// original attachment changed while verification was in flight.
    pub fn poll(&mut self, link: &mut ServerLink) -> Option<Commit> {
        let now = self.origin.elapsed();
        for moves in &mut self.moves {
            moves.expire(now);
        }
        let (path, verified) = self.verifier.poll()?;
        self.moves[path.slot()]
            .finish(self.origin.elapsed(), verified)
            .filter(|mv| mv.to.is_current(link))
    }

    /// Record an already committed move and send the ACK on its successor.
    pub fn confirm(&mut self, link: &mut ServerLink, commit: Commit) -> Result<()> {
        let binding = commit.to;
        if let Some(msg) = self.moves[binding.slot()].confirm(self.origin.elapsed(), commit) {
            binding.send(link, msg)?;
        }
        Ok(())
    }
}
