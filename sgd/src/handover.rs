//! The SSH login worker is independent of the handover worker. Each has
//! at most one verification in flight. A handover proof fits in one packet.
//! Neither worker can change the binding, extend a deadline, or operate a PTY.

use crate::reply::{ReplyPath, ServerLink};
use anyhow::Result;
use shellguard_protocol::{
    Hash, Id, Msg,
    handover::{Challenge, HandoverKey, Point, accept},
    keys::random,
};
use std::{
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_millis(100);

pub struct Active<'a> {
    pub id: Id,
    pub binding: ReplyPath,
    pub epoch: u64,
    pub key: &'a Arc<HandoverKey>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Exchange {
    attempt: Id,
    target: ReplyPath,
}

struct Offer {
    exchange: Exchange,
    nonce: Hash,
    issued: Instant,
}

/// One completed proof. Never install its result before checking the
/// attachment and its certificate again on the serving thread.
pub struct Commit {
    pub id: Id,
    pub from: ReplyPath,
    pub epoch: u64,
    pub to: ReplyPath,
    attempt: Id,
    nonce: Hash,
    proof: Vec<u8>,
}

impl Commit {
    fn current(&self, active: &Active<'_>) -> bool {
        active.id == self.id
            && active.binding == self.to
            && self.epoch.checked_add(1) == Some(active.epoch)
    }

    fn acknowledge(&self, link: &mut ServerLink) -> Result<()> {
        if let Some(next) = self.epoch.checked_add(1) {
            self.to
                .send(link, Msg::Moved(self.attempt, self.nonce, next))?;
        }
        Ok(())
    }
}

struct Verification {
    issued: Instant,
    task: JoinHandle<Option<Commit>>,
}

struct Receipt {
    commit: Commit,
    at: Instant,
}

impl Receipt {
    // Require the complete proof, even after a lost confirmation.
    fn retry(&self, total: u16, index: u8, bytes: &[u8]) -> bool {
        accept(total, index, bytes) == Some(self.commit.proof.as_slice())
    }
}

#[derive(Default)]
pub struct Handover {
    pending: Option<Offer>,
    verifying: Option<Verification>,
    last: Option<Receipt>,
    next_check: Option<Instant>,
}

impl Handover {
    fn expire(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.issued.elapsed() >= WINDOW)
        {
            self.pending = None;
        }
        if self.last.as_ref().is_some_and(|r| r.at.elapsed() >= WINDOW) {
            self.last = None;
        }
    }

    pub fn receive(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        msg: Msg<'_>,
        active: Option<Active<'_>>,
    ) -> Result<()> {
        self.expire();
        if !binding.is_current(link) {
            return Ok(());
        }
        let (attempt, total, index, bytes) = match msg {
            Msg::MoveHello(attempt) => {
                // No predecessor, inventory, or even attachment ID in this
                // exchange. Issue the same kind of challenge with no live job.
                let exchange = Exchange {
                    attempt,
                    target: binding,
                };
                if self.pending.as_ref().is_none_or(|p| p.exchange != exchange) {
                    self.pending = Some(Offer {
                        exchange,
                        nonce: random()?,
                        issued: Instant::now(),
                    });
                }
                if let Some(p) = &self.pending {
                    binding.send(link, Msg::MoveChallenge(attempt, p.nonce))?;
                }
                return Ok(());
            }
            Msg::MovePart(attempt, total, index, bytes) => (attempt, total, index, bytes),
            _ => return Ok(()),
        };
        let Some(active) = active else { return Ok(()) };
        if active.binding == binding {
            // After committing B an ACK may be lost. Only recover the exact
            // result while this grant is still live on B. Never move twice.
            if let Some(last) = &self.last
                && last.commit.current(&active)
                && last.commit.attempt == attempt
                && last.retry(total, index, bytes)
            {
                last.commit.acknowledge(link)?;
            }
            return Ok(());
        }
        let exchange = Exchange {
            attempt,
            target: binding,
        };
        let Some(p) = self.pending.as_ref().filter(|p| p.exchange == exchange) else {
            return Ok(());
        };
        let Some(proof) = accept(total, index, bytes) else {
            return Ok(());
        };
        if self.verifying.is_some() || self.next_check.is_some_and(|t| Instant::now() < t) {
            return Ok(());
        }
        let challenge = Challenge {
            id: active.id,
            current: Point {
                binding: active.binding.hash(),
                epoch: active.epoch,
            },
            target: binding.hash(),
            attempt,
            nonce: p.nonce,
        };
        let candidate = Commit {
            id: active.id,
            from: active.binding,
            epoch: active.epoch,
            to: binding,
            attempt,
            nonce: p.nonce,
            proof: proof.to_vec(),
        };
        // A queued task cannot keep the key alive after retirement. A
        // running verification can, but its result still needs the exact
        // live grant at commit time.
        let key = Arc::downgrade(active.key);
        let issued = p.issued;
        self.next_check = Some(Instant::now() + INTERVAL);
        if let Ok(task) = thread::Builder::new()
            .name("sgd-handover".into())
            .spawn(move || {
                let key = key.upgrade()?;
                challenge.verify(&key, &candidate.proof).ok()?;
                Some(candidate)
            })
        {
            // Consuming the challenge on dispatch would let a paired peer
            // detect a live attachment by retrying Hello after a bad proof.
            // Keep the original deadline and consume only on commit.
            self.verifying = Some(Verification { issued, task });
        }
        Ok(())
    }

    pub fn poll(&mut self, link: &mut ServerLink) -> Option<Commit> {
        self.expire();
        if !self
            .verifying
            .as_ref()
            .is_some_and(|v| v.task.is_finished())
        {
            return None;
        }
        let v = self.verifying.take()?;
        v.task
            .join()
            .ok()
            .flatten()
            .filter(|mv| v.issued.elapsed() < WINDOW && mv.to.is_current(link))
    }

    /// Called only after the listener committed. Store before sending so a
    /// dropped datagram cannot make the transition ambiguous on retransmit.
    pub fn confirm(&mut self, link: &mut ServerLink, commit: Commit) -> Result<()> {
        // A newer offer may have arrived while this proof was in flight.
        if self.pending.as_ref().is_some_and(|p| {
            p.exchange.attempt == commit.attempt
                && p.exchange.target == commit.to
                && p.nonce == commit.nonce
        }) {
            self.pending = None;
        }
        let receipt = self.last.insert(Receipt {
            commit,
            at: Instant::now(),
        });
        receipt.commit.acknowledge(link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_ack_requires_the_live_successor_and_the_complete_same_proof() -> Result<()> {
        let key = Arc::new(HandoverKey::generate()?);
        let proof = shellguard_protocol::handover::Claim {
            id: [2; 16],
            from: Point {
                binding: [1; 32],
                epoch: 5,
            },
            alternate: None,
        }
        .sign(&key, [4; 16], [5; 32], [2; 32])?;
        let saved = Receipt {
            commit: Commit {
                id: [2; 16],
                from: ReplyPath::fixture(1),
                epoch: 5,
                to: ReplyPath::fixture(2),
                attempt: [4; 16],
                nonce: [5; 32],
                proof: proof.clone(),
            },
            at: Instant::now(),
        };
        let mut active = Active {
            id: [2; 16],
            binding: ReplyPath::fixture(2),
            epoch: 6,
            key: &key,
        };
        assert!(saved.commit.current(&active));
        active.epoch = 7;
        assert!(!saved.commit.current(&active));
        active.epoch = 6;
        active.binding = ReplyPath::fixture(1);
        assert!(!saved.commit.current(&active));
        assert!(!saved.retry(121, 0, &proof));
        assert!(!saved.retry(89, 0, &proof[..88]));
        assert!(!saved.retry(89, 1, &proof));
        let mut other = proof.clone();
        other[88] ^= 1;
        assert!(!saved.retry(89, 0, &other));
        assert!(saved.retry(89, 0, &proof));
        let mut moves = Handover {
            last: Some(saved),
            ..Default::default()
        };
        moves.last.as_mut().unwrap().at -= WINDOW;
        moves.expire();
        assert!(moves.last.is_none());
        Ok(())
    }
}
