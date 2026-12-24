//! Handover offers, verification, and lost acknowledgement recovery.
//!
//! The host supplies a monotonic duration from a fixed origin, checks the
//! actual sending binding before processing and committing a move, and
//! rechecks its live grant before installing the successor. All responses
//! must use the authenticated target path.
//!
//! # Moving a live attachment
//!
//! Roaming to a new address under the same transport keys needs no move.
//! A new handshake changes the binding. Preserve the shell or command,
//! pending writes, offsets, and deadlines while updating the attachment's
//! binding and epoch (its successive connection number).
//!
//! - Reply to `MoveHello` with [`Handover::challenge`]. The client needs
//!   a fresh challenge on the transport it plans to use.
//! - On `MovePart`, supply the **current** attachment to [`Handover::proof`].
//!   For [`Action::Verify`], run [`Proof::verify`] with its handover key.
//!   Pass the result to [`Handover::finish`] on the serving thread.
//! - Recheck the resulting [`Commit`] against live state, install the new
//!   binding at the next epoch, and reset any screen transfer. Record the
//!   move with [`Handover::confirm`] **before** sending `Moved`.
//!
//! Suppose the client last saw epoch 7 on A, tried B, then rekeyed to C
//! before hearing back. The client can authorize both possible predecessors
//! in one [handover proof][spec]. If the first proof was lost, the server
//! still has A and installs C at 8. If only the acknowledgement was lost,
//! it has B at 8 and installs C at 9. The server always increments its
//! own current epoch once.
//!
//! [spec]: https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#uncertain-handover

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
    /// Attachment identifier issued in the welcome.
    pub id: Id,
    /// Last binding installed by the listener.
    pub binding: B,
    /// Starts at zero and advances on each committed handover.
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
    /// Original attachment, which must still hold a valid grant.
    pub id: Id,
    /// Expected binding immediately before commit.
    pub from: B,
    /// Expected epoch **before** commit. Advance once with checked arithmetic.
    pub epoch: u64,
    /// Target selected from the authenticated receive path.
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
    /// Attachment ID named in the unverified claim header.
    pub fn id(&self) -> Id {
        self.0.id
    }

    /// Map local paths to their authenticated handshake hashes.
    /// These are the bindings captured when the proof arrived. Looking up
    /// the latest handshake here could select a different transport.
    ///
    /// # Errors
    /// Rejects a malformed claim, an unexpected predecessor, or a mismatched
    /// authentication tag. Check the successor epoch at commit time.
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

/// One outstanding challenge, one in-flight proof, and up to six recent
/// committed moves (primary, observer, and up to four shared viewers). A
/// newer offer can arrive during verification.
pub struct Handover<B> {
    pending: Option<Offer<B>>,
    verifying: Option<Offer<B>>,
    last: [Option<(Duration, Commit<B>)>; 6],
    next_check: Duration,
}

impl<B> Default for Handover<B> {
    fn default() -> Self {
        Self {
            pending: None,
            verifying: None,
            last: [const { None }; 6],
            next_check: Duration::ZERO,
        }
    }
}

impl<B: Copy + Eq> Handover<B> {
    /// Earliest offer or receipt expiry on the clock used by [Self::expire].
    /// An in-flight proof retains its own offer snapshot until [Self::finish].
    /// Only the current pending offer schedules a challenge timeout.
    pub fn deadline(&self) -> Option<Duration> {
        self.last
            .iter()
            .flatten()
            .map(|(at, _)| *at)
            .chain(self.pending.iter().map(|p| p.issued))
            .min()?
            .checked_add(WINDOW)
    }

    /// Retire timed-out offers and receipts even on an idle transport.
    pub fn expire(&mut self, now: Duration) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| now.saturating_sub(p.issued) >= WINDOW)
        {
            self.pending = None;
        }
        for slot in &mut self.last {
            if slot
                .as_ref()
                .is_some_and(|(at, _)| now.saturating_sub(*at) >= WINDOW)
            {
                *slot = None;
            }
        }
    }

    /// Answer a MoveHello even without a live attachment. Supply fresh
    /// cryptographic randomness only when a new challenge is required.
    /// Repeating the same pending request preserves its 30-second deadline.
    ///
    /// # Errors
    /// Propagates a nonce generation failure without replacing a live offer.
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
    /// Reject split proofs. A matching [`Action::Retry`] recovers the
    /// acknowledgement for up to 30 seconds after the previous commit.
    /// `None` means there is no work or response.
    pub fn proof(
        &mut self,
        now: Duration,
        target: B,
        msg: Msg<'_>,
        active: Active<B>,
    ) -> Option<Action<B>> {
        self.proof_any(now, target, msg, &[active])
    }

    /// Process a MovePart against one or more live attachments (e.g. owner
    /// and observer), matching by the claim's attachment ID. The caller still
    /// verifies the MAC with that exact attachment's key before committing.
    pub fn proof_any(
        &mut self,
        now: Duration,
        target: B,
        msg: Msg<'_>,
        active: &[Active<B>],
    ) -> Option<Action<B>> {
        self.expire(now);
        let Msg::MovePart(attempt, total, index, bytes) = msg else {
            return None;
        };
        let proof = accept(total, index, bytes)?;
        let (id, _) = proof.split_first_chunk::<16>()?;
        let active = active.iter().copied().find(|a| &a.id == id)?;
        if active.binding == target {
            // Only the exact proof on the still-live successor can recover
            // a lost ACK. Repeating the move would advance the epoch twice.
            let (_, last) = self
                .last
                .iter()
                .flatten()
                .find(|(_, c)| c.id == active.id)?;
            if last.to == target
                && last.epoch.checked_add(1) == Some(active.epoch)
                && last.attempt == attempt
                && last.proof == proof
            {
                return last.acknowledgement().map(Action::Retry);
            }
            return None;
        }

        // On a new target the challenge must still be open. Only one
        // verifier can own a candidate, with at least 100 ms between starts.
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
    /// Pass `None` on failure, including an inability to schedule verification.
    /// The verifier's snapshot and the latest pending offer can differ.
    pub fn finish(&mut self, now: Duration, verified: Option<Verified<B>>) -> Option<Commit<B>> {
        let offer = self.verifying.take()?;
        let Verified(commit) = verified?;
        (offer.matches(&commit) && now.saturating_sub(offer.issued) < WINDOW).then_some(commit)
    }

    /// Record the move after the host commits it and before sending the ACK.
    /// Consume only the matching offer, preserving any newer challenge.
    /// An unrepresentable successor epoch yields `None`. Reject overflow
    /// before installing a successor in the host.
    pub fn confirm(&mut self, now: Duration, commit: Commit<B>) -> Option<Msg<'static>> {
        if self.pending.as_ref().is_some_and(|p| p.matches(&commit)) {
            self.pending = None;
        }
        let slot = if let Some(pos) = self
            .last
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|(_, c)| c.id == commit.id))
        {
            pos
        } else if let Some(pos) = self.last.iter().position(Option::is_none) {
            pos
        } else {
            self.last
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.as_ref().map(|(at, _)| *at))
                .map_or(0, |(idx, _)| idx)
        };
        let (_, receipt) = self.last[slot].insert((now, commit));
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
    fn deadline_tracks_both_receipts_and_only_the_current_offer() -> Result<()> {
        let (mut moves, _, bytes) = fixture()?;
        assert!(matches!(
            moves.proof(START, 2, part(&bytes), ORIGINAL),
            Some(Action::Verify(_))
        ));
        assert_eq!(moves.deadline(), Some(WINDOW));
        moves.challenge(INTERVAL, [7; 16], 3, || Ok([8; 32]))?;
        assert_eq!(moves.deadline(), Some(WINDOW + INTERVAL));
        moves.expire(WINDOW + INTERVAL);
        assert_eq!(moves.deadline(), None);
        assert!(moves.finish(WINDOW + INTERVAL, None).is_none());

        let mut moves = Handover::default();
        for (id, at) in [(ORIGINAL.id, START), ([7; 16], INTERVAL)] {
            let commit = Commit {
                id,
                from: ORIGINAL.binding,
                epoch: ORIGINAL.epoch,
                to: MOVED.binding,
                attempt: ATTEMPT,
                nonce: NONCE,
                proof: bytes.clone(),
            };
            assert!(moves.confirm(at, commit).is_some());
        }
        assert_eq!(moves.deadline(), Some(WINDOW));
        moves.expire(WINDOW);
        assert_eq!(moves.deadline(), Some(WINDOW + INTERVAL));
        moves.expire(WINDOW + INTERVAL);
        assert_eq!(moves.deadline(), None);
        Ok(())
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

    #[test]
    fn confirms_six_attachments_and_evicts_oldest() -> Result<()> {
        let mut moves = Handover::default();
        for i in 0..7u8 {
            let commit = Commit {
                id: [i + 1; 16],
                from: ORIGINAL.binding,
                epoch: ORIGINAL.epoch,
                to: MOVED.binding,
                attempt: ATTEMPT,
                nonce: NONCE,
                proof: Vec::new(),
            };
            assert!(
                moves
                    .confirm(Duration::from_secs(u64::from(i)), commit)
                    .is_some()
            );
        }
        assert!(moves.last.iter().all(Option::is_some));
        assert!(moves.last.iter().flatten().all(|(_, c)| c.id != [1; 16]));
        for i in 1..7u8 {
            assert!(
                moves
                    .last
                    .iter()
                    .flatten()
                    .any(|(_, c)| c.id == [i + 1; 16])
            );
        }
        Ok(())
    }
}
