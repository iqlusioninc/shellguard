//! The SSH login worker is independent of the handover worker. Each has
//! at most one verification in flight. Neither worker can change the
//! binding, extend a deadline, or operate a PTY.

use crate::reply::{ReplyPath, ServerLink};
use anyhow::Result;
use shellguard_protocol::{Id, Msg, handover::HandoverKey, keys::random};
use shellguard_server::handover::{self, Action};
use std::{
    sync::Arc,
    thread::{self, JoinHandle},
    time::Instant,
};

pub struct Active<'a> {
    pub id: Id,
    pub binding: ReplyPath,
    pub epoch: u64,
    pub key: &'a Arc<HandoverKey>,
}

pub type Commit = handover::Commit<ReplyPath>;
type Verified = handover::Verified<ReplyPath>;

pub struct Handover {
    origin: Instant,
    moves: handover::Handover<ReplyPath>,
    verifying: Option<JoinHandle<Option<Verified>>>,
}

impl Default for Handover {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            moves: handover::Handover::default(),
            verifying: None,
        }
    }
}

impl Handover {
    pub fn receive(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        msg: Msg<'_>,
        active: Option<Active<'_>>,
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
        let Some(active) = active else { return Ok(()) };
        let predecessor = handover::Active {
            id: active.id,
            binding: active.binding,
            epoch: active.epoch,
        };
        match self.moves.proof(now, binding, msg, predecessor) {
            Some(Action::Retry(reply)) => {
                binding.send(link, reply)?;
            }
            Some(Action::Verify(proof)) => {
                // A queued worker cannot keep a retired key alive. Once
                // running, its result still needs a live grant at commit.
                let key = Arc::downgrade(active.key);
                let task = thread::Builder::new()
                    .name("sgd-handover".into())
                    .spawn(move || {
                        let key = key.upgrade()?;
                        proof.verify(&key, ReplyPath::hash).ok()
                    });
                match task {
                    Ok(task) => self.verifying = Some(task),
                    Err(_) => {
                        self.moves.finish(self.origin.elapsed(), None);
                    }
                }
            }
            None => {}
        }
        Ok(())
    }

    pub fn poll(&mut self, link: &mut ServerLink) -> Option<Commit> {
        self.moves.expire(self.origin.elapsed());
        if !self.verifying.as_ref().is_some_and(JoinHandle::is_finished) {
            return None;
        }
        let verified = self.verifying.take()?.join().ok().flatten();
        self.moves
            .finish(self.origin.elapsed(), verified)
            .filter(|mv| mv.to.is_current(link))
    }

    pub fn confirm(&mut self, link: &mut ServerLink, commit: Commit) -> Result<()> {
        let binding = commit.to;
        if let Some(msg) = self.moves.confirm(self.origin.elapsed(), commit) {
            binding.send(link, msg)?;
        }
        Ok(())
    }
}
