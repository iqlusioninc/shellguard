//! Handover offers, verification, and lost acknowledgement recovery.
//!
//! The host supplies a monotonic duration from a fixed origin, checks the
//! actual sending binding before processing and committing a move, and
//! rechecks its live grant before installing the successor. All responses
//! must use the authenticated target path.

use alloc::vec::Vec;
use anyhow::Result;
use core::time::Duration;
use shellguard_protocol::{
    Hash, Id, Msg,
    handover::{Challenge, HandoverKey, Point, accept},
};

const WINDOW: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_millis(100);

/// The current attachment with a live grant. The host retains its key.
#[derive(Clone, Copy)]
pub struct Active<B> {
    pub id: Id,
    pub binding: B,
    pub epoch: u64,
}

#[derive(Clone, Copy)]
struct Offer<B> {
    attempt: Id,
    target: B,
    nonce: Hash,
    issued: Duration,
}

/// A verified move within its deadline. The host must still check that
/// the same attachment is live at `(from, epoch)` and can reply on `to`.
pub struct Commit<B> {
    pub id: Id,
    pub from: B,
    pub epoch: u64,
    pub to: B,
    attempt: Id,
    nonce: Hash,
    proof: Vec<u8>,
}

impl<B> Commit<B> {
    fn acknowledgement(&self) -> Option<Msg<'static>> {
        Some(Msg::Moved(
            self.attempt,
            self.nonce,
            self.epoch.checked_add(1)?,
        ))
    }
}

/// A single complete proof bound to the observed target and predecessor.
/// The proof owns no key and can be verified asynchronously.
pub struct Proof<B>(Commit<B>);

/// A verified MAC still needs the original offer and deadline check.
/// Pass it to [Handover::finish] on the serving thread.
pub struct Verified<B>(Commit<B>);

impl<B: Copy> Proof<B> {
    /// Map local paths to their authenticated handshake hashes.
    pub fn verify(self, key: &HandoverKey, hash: impl Fn(B) -> Hash) -> Result<Verified<B>> {
        let candidate = self.0;
        Challenge {
            id: candidate.id,
            current: Point {
                binding: hash(candidate.from),
                epoch: candidate.epoch,
            },
            target: hash(candidate.to),
            attempt: candidate.attempt,
            nonce: candidate.nonce,
        }
        .verify(key, &candidate.proof)?;
        Ok(Verified(candidate))
    }
}

/// Work resulting from a complete proof on the target path.
pub enum Action<B> {
    /// Repeat the lost acknowledgement without performing another move.
    Retry(Msg<'static>),
    /// Call [Handover::finish] when the verifier returns or fails to start.
    Verify(Proof<B>),
}

/// One outstanding challenge, one in-flight proof, and the most recent
/// committed move. A newer offer can arrive during verification.
pub struct Handover<B> {
    pending: Option<Offer<B>>,
    verifying: Option<Offer<B>>,
    last: Option<(Duration, Commit<B>)>,
    next_check: Duration,
}

impl<B> Default for Handover<B> {
    fn default() -> Self {
        Self {
            pending: None,
            verifying: None,
            last: None,
            next_check: Duration::ZERO,
        }
    }
}

impl<B: Copy + Eq> Handover<B> {
    /// Retire timed-out offers and receipts even on an idle transport.
    pub fn expire(&mut self, now: Duration) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| now.saturating_sub(p.issued) >= WINDOW)
        {
            self.pending = None;
        }
        if self
            .last
            .as_ref()
            .is_some_and(|(at, _)| now.saturating_sub(*at) >= WINDOW)
        {
            self.last = None;
        }
    }

    /// Answer a MoveHello even without a live attachment. Supply fresh
    /// cryptographic randomness only when a new challenge is required.
    pub fn challenge(
        &mut self,
        now: Duration,
        attempt: Id,
        target: B,
        random: impl FnOnce() -> Result<Hash>,
    ) -> Result<Msg<'static>> {
        self.expire(now);
        if let Some(p) = &self.pending
            && p.attempt == attempt
            && p.target == target
        {
            return Ok(Msg::MoveChallenge(attempt, p.nonce));
        }
        let nonce = random()?;
        self.pending = Some(Offer {
            attempt,
            target,
            nonce,
            issued: now,
        });
        Ok(Msg::MoveChallenge(attempt, nonce))
    }

    /// Process a MovePart only with an independently checked live grant.
    pub fn proof(
        &mut self,
        now: Duration,
        target: B,
        msg: Msg<'_>,
        active: Active<B>,
    ) -> Option<Action<B>> {
        self.expire(now);
        let Msg::MovePart(attempt, total, index, bytes) = msg else {
            return None;
        };
        let proof = accept(total, index, bytes)?;
        if active.binding == target {
            // Only the exact proof on the still-live successor can recover
            // a lost ACK. Repeating the move would advance the epoch twice.
            let (_, last) = self.last.as_ref()?;
            if last.id == active.id
                && last.to == target
                && last.epoch.checked_add(1) == Some(active.epoch)
                && last.attempt == attempt
                && last.proof == proof
            {
                return last.acknowledgement().map(Action::Retry);
            }
            return None;
        }
        let p = self.pending.as_ref()?;
        if p.attempt != attempt
            || p.target != target
            || self.verifying.is_some()
            || now < self.next_check
        {
            return None;
        }
        // Consuming an offer on dispatch would reveal a live attachment
        // to a peer repeating MoveHello after an invalid proof.
        self.verifying = Some(*p);
        self.next_check = now.saturating_add(INTERVAL);
        Some(Action::Verify(Proof(Commit {
            id: active.id,
            from: active.binding,
            epoch: active.epoch,
            to: target,
            attempt,
            nonce: p.nonce,
            proof: proof.to_vec(),
        })))
    }

    /// Release the verifier slot and enforce the original challenge deadline.
    pub fn finish(&mut self, now: Duration, verified: Option<Verified<B>>) -> Option<Commit<B>> {
        let offer = self.verifying.take()?;
        let Verified(commit) = verified?;
        (offer.matches(&commit) && now.saturating_sub(offer.issued) < WINDOW).then_some(commit)
    }

    /// Record the move after the host commits it and before sending the ACK.
    /// Consume only the matching offer, preserving any newer challenge.
    pub fn confirm(&mut self, now: Duration, commit: Commit<B>) -> Option<Msg<'static>> {
        if self.pending.as_ref().is_some_and(|p| p.matches(&commit)) {
            self.pending = None;
        }
        let (_, receipt) = self.last.insert((now, commit));
        receipt.acknowledgement()
    }
}

impl<B: Eq> Offer<B> {
    fn matches(&self, commit: &Commit<B>) -> bool {
        self.attempt == commit.attempt && self.target == commit.to && self.nonce == commit.nonce
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_protocol::handover::Claim;

    const START: Duration = Duration::ZERO;
    const ATTEMPT: Id = [4; 16];
    const NONCE: Hash = [5; 32];
    const ORIGINAL: Active<u8> = Active {
        id: [2; 16],
        binding: 1,
        epoch: 5,
    };
    const MOVED: Active<u8> = Active {
        id: ORIGINAL.id,
        binding: 2,
        epoch: 6,
    };

    fn fixture() -> Result<(Handover<u8>, HandoverKey, Vec<u8>)> {
        let mut moves = Handover::default();
        moves.challenge(START, ATTEMPT, 2, || Ok(NONCE))?;
        let key = HandoverKey::from_welcome(&[1; 32])?;
        let proof = Claim {
            id: ORIGINAL.id,
            from: Point {
                binding: [1; 32],
                epoch: ORIGINAL.epoch,
            },
            alternate: None,
        }
        .sign(&key, ATTEMPT, NONCE, [2; 32])?;
        Ok((moves, key, proof))
    }

    fn part(bytes: &[u8]) -> Msg<'_> {
        Msg::MovePart(ATTEMPT, 89, 0, bytes)
    }

    #[test]
    fn repeated_ack_requires_the_live_successor_and_the_complete_same_proof() -> Result<()> {
        let (mut moves, key, mut bytes) = fixture()?;
        assert!(moves.proof(START, 3, part(&bytes), ORIGINAL).is_none());
        let Some(Action::Verify(proof)) = moves.proof(START, 2, part(&bytes), ORIGINAL) else {
            panic!("expected proof");
        };
        // Leave a newer offer intact when committing this one.
        moves.challenge(START, [7; 16], 3, || Ok([8; 32]))?;
        let verified = proof.verify(&key, |b| [b; 32])?;
        let commit = moves.finish(START, Some(verified)).unwrap();
        assert!(matches!(
            moves.confirm(START, commit),
            Some(Msg::Moved(ATTEMPT, NONCE, 6))
        ));
        moves.challenge(START, [7; 16], 3, || panic!("lost newer offer"))?;

        for stale in [
            ORIGINAL,
            Active { epoch: 7, ..MOVED },
            Active {
                id: [9; 16],
                ..MOVED
            },
        ] {
            assert!(moves.proof(START, 2, part(&bytes), stale).is_none());
        }
        for msg in [
            Msg::MovePart(ATTEMPT, 121, 0, &bytes),
            Msg::MovePart(ATTEMPT, 89, 1, &bytes),
            Msg::MovePart([7; 16], 89, 0, &bytes),
            part(&bytes[..88]),
        ] {
            assert!(moves.proof(START, 2, msg, MOVED).is_none());
        }
        assert!(matches!(
            moves.proof(START, 2, part(&bytes), MOVED),
            Some(Action::Retry(Msg::Moved(ATTEMPT, NONCE, 6)))
        ));
        bytes[88] ^= 1;
        assert!(moves.proof(START, 2, part(&bytes), MOVED).is_none());
        bytes[88] ^= 1;
        assert!(moves.proof(WINDOW, 2, part(&bytes), MOVED).is_none());
        Ok(())
    }

    #[test]
    fn failed_verification_preserves_the_offer_and_original_deadline() -> Result<()> {
        let (mut moves, key, bytes) = fixture()?;
        let Some(Action::Verify(proof)) = moves.proof(START, 2, part(&bytes), ORIGINAL) else {
            panic!("expected proof");
        };
        assert!(moves.proof(INTERVAL, 2, part(&bytes), ORIGINAL).is_none());
        let rejected = proof.verify(&key, |_| [9; 32]).ok();
        assert!(moves.finish(INTERVAL, rejected).is_none());
        let reply = moves.challenge(INTERVAL, ATTEMPT, 2, || panic!("lost challenge"))?;
        assert!(matches!(reply, Msg::MoveChallenge(ATTEMPT, NONCE)));
        let Some(Action::Verify(proof)) = moves.proof(INTERVAL, 2, part(&bytes), ORIGINAL) else {
            panic!("expected proof");
        };
        let verified = proof.verify(&key, |b| [b; 32])?;
        assert!(moves.finish(WINDOW, Some(verified)).is_none());
        assert!(moves.proof(WINDOW, 2, part(&bytes), ORIGINAL).is_none());
        Ok(())
    }
}
