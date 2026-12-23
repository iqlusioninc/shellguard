//! Move a live attachment to a new, locally observed WireGuard handshake.
//!
//! A laptop might switch from Wi-Fi to a hotspot while keeping its
//! handshake. In that case the transport can update the return address
//! and the shell keeps going. Conversely, a periodic rekey can change
//! the handshake while the laptop stays put. A different sending
//! [binding](crate::protocol::Peer::sending_binding) triggers a handover.
//!
//! Pause application traffic and keep the last confirmed [`Point`], its
//! attachment key, and any pending input. Drive [`Handover::step`] until
//! it returns a new point. Resume polls immediately with the same
//! attachment ID and the new epoch. Keep stream offsets and terminal
//! sequence numbers intact. The move preserves the original grant and
//! its expiry.
//!
//! # What if the reply gets lost?
//!
//! Imagine we last confirmed handshake A at epoch 7. We prepared a proof
//! to move to B. By the time we can receive a reply, the transport has
//! already selected C. Which epoch should we expect on C?
//!
//! | What the server saw | Where it is now | After moving to C |
//! | --- | --- | --- |
//! | No proof for B | A, epoch 7 | Epoch 8 |
//! | Proof for B, reply lost | B, epoch 8 | Epoch 9 |
//!
//! The next proof authorizes exactly these two possibilities. Even a
//! correct reply for B arrives too late to authorize traffic on C.
//! See [uncertain handover](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#uncertain-handover).

use crate::RETRY;
use alloc::vec::Vec;
use anyhow::{Result, ensure};
use core::time::Duration;
use shellguard_protocol::{
    Delivery, Hash, Id, Msg,
    handover::{Claim, HandoverKey, Point, fragments},
};
use zeroize::Zeroizing;

// Leave room for WireGuard's 10 + 5 second no-reply rekey timer and
// handshake jitter. A second candidate never extends the overall budget.
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(30);

struct Transfer {
    claim: Claim,
    target: Hash,
    attempt: Id,
    // Retain the same proof through loss. Its existence also records that
    // the server may have committed this particular move.
    proof: Option<(Hash, Zeroizing<Vec<u8>>)>,
}

impl Transfer {
    fn new(claim: Claim, target: Hash, attempt: Id) -> Result<Self> {
        ensure!(
            claim.from.binding != target && claim.alternate != Some(target),
            "ambiguous rekey, check the original job before reconnecting"
        );
        Ok(Self {
            claim,
            target,
            attempt,
            proof: None,
        })
    }

    fn retarget(&self, target: Hash, attempt: Id) -> Result<Self> {
        let mut claim = self.claim;

        // A hello alone cannot move the attachment. Once we have made
        // a proof, conservatively allow for it having reached the server.
        if self.proof.is_some() {
            // The claim can describe only one intermediate handshake.
            // Replacing an existing alternate would lose an outcome that
            // may still be live. Stop before that ambiguity grows.
            ensure!(
                claim.alternate.is_none(),
                "too many unconfirmed rekeys, check the original job before reconnecting"
            );
            claim.alternate = Some(self.target);
        }

        Self::new(claim, target, attempt)
    }

    fn confirm(&self, received: Hash, attempt: Id, nonce: Hash, epoch: u64) -> Option<Point> {
        let (expected_nonce, _) = self.proof.as_ref()?;
        (received == self.target
            && attempt == self.attempt
            && nonce == *expected_nonce
            && self.claim.accepts(epoch))
        .then_some(Point {
            binding: received,
            epoch,
        })
    }
}

/// One move, including any retargeting within its original 30-second budget.
///
/// Borrows the key from [`Admission::Attached`](crate::login::Admission::Attached).
/// A new login has a different key and starts a new sequence space. Never
/// carry uncertain input over to that new attachment.
pub struct Handover<'a> {
    transfer: Transfer,
    key: &'a HandoverKey,
    start: Duration,
    next: Duration,
}

impl<'a> Handover<'a> {
    /// Start from the last confirmed point. Use a fresh random attempt ID
    /// and the target observed on the local transport to the pinned peer.
    pub fn new(
        id: Id,
        from: Point,
        target: Hash,
        attempt: Id,
        key: &'a HandoverKey,
        now: Duration,
    ) -> Result<Self> {
        let claim = Claim {
            id,
            from,
            alternate: None,
        };
        Ok(Self {
            transfer: Transfer::new(claim, target, attempt)?,
            key,
            start: now,
            next: now,
        })
    }

    /// Next retry or overall timeout, in the same elapsed time as [Self::step].
    /// Receiving a challenge can advance the retry, so sample this after each step.
    pub fn deadline(&self) -> Duration {
        self.next.min(self.start.saturating_add(HANDOVER_TIMEOUT))
    }

    /// Advance after receiving a packet or on a timer. Sample the local
    /// sending binding after receive and check each actual send batch against
    /// the requested binding. Supply fresh random IDs for probes and retries
    /// on a different target. Only a confirmed point releases job traffic.
    ///
    /// `Ok(None)` leaves the move pending. Stop driving this instance after
    /// `Ok(Some(point))` or an error. A timeout can leave the server on
    /// either side of the move.
    pub fn step(
        &mut self,
        now: Duration,
        local: Option<Hash>,
        incoming: Option<(Hash, Msg<'_>)>,
        mut random: impl FnMut() -> Result<Id>,
        mut send: impl FnMut(Hash, Msg<'_>) -> Result<Delivery>,
    ) -> Result<Option<Point>> {
        ensure!(
            now.saturating_sub(self.start) < HANDOVER_TIMEOUT,
            "rekey unconfirmed, check the original job before reconnecting"
        );

        // With no send channel, a ping gives the transport a chance to
        // start a handshake. It carries no session input or move proof.
        let tx = &mut self.transfer;
        let Some(local) = local else {
            if now >= self.next {
                send(tx.claim.from.binding, Msg::Ping(random()?))?;
                self.next = now.saturating_add(RETRY);
            }
            return Ok(None);
        };

        // Check the send path before interpreting the arrival. Otherwise
        // an ACK on B could release queued input after a switch to C.
        if local != tx.target {
            *tx = tx.retarget(local, random()?)?;
            self.next = now;
        }

        if let Some((received, message)) = incoming
            && received == local
        {
            match message {
                Msg::MoveChallenge(attempt, nonce)
                    if attempt == tx.attempt && tx.proof.is_none() =>
                {
                    // Bind both possible predecessors to the same target
                    // and challenge. Keep these exact bytes for retries.
                    let proof = tx.claim.sign(self.key, attempt, nonce, local)?;
                    tx.proof = Some((nonce, Zeroizing::new(proof)));
                    self.next = now;
                }
                Msg::Moved(attempt, nonce, epoch) => {
                    if let Some(confirmed) = tx.confirm(received, attempt, nonce, epoch) {
                        return Ok(Some(confirmed));
                    }
                }
                _ => {}
            }
        }

        // Only the first matching challenge advances us from hello to
        // proof. Until confirmation, repeat the current step on its timer.
        if now >= self.next {
            if let Some((_, proof)) = &tx.proof {
                for part in fragments(tx.attempt, proof) {
                    if send(tx.target, part)? == Delivery::BindingChanged {
                        break;
                    }
                }
            } else {
                send(tx.target, Msg::MoveHello(tx.attempt))?;
            }
            self.next = now.saturating_add(RETRY);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const A: Hash = [1; 32];
    const B: Hash = [2; 32];
    const C: Hash = [3; 32];
    const NONCE: Hash = [7; 32];

    fn initial() -> Result<Transfer> {
        Transfer::new(
            Claim {
                id: [4; 16],
                from: Point {
                    binding: A,
                    epoch: 8,
                },
                alternate: None,
            },
            B,
            [8; 16],
        )
    }

    #[test]
    fn only_the_pending_transition_can_be_confirmed() -> Result<()> {
        let mut tx = initial()?;
        let attempt = tx.attempt;
        assert!(tx.confirm(B, attempt, NONCE, 9).is_none());
        tx.proof = Some((NONCE, Zeroizing::new(vec![1])));
        for (received, id, nonce, epoch) in [
            (A, attempt, NONCE, 9),
            (C, attempt, NONCE, 9),
            (B, [0; 16], NONCE, 9),
            (B, attempt, [0; 32], 9),
            (B, attempt, NONCE, 8),
            (B, attempt, NONCE, 10),
        ] {
            assert!(tx.confirm(received, id, nonce, epoch).is_none());
        }
        assert!(tx.confirm(B, attempt, NONCE, 9).is_some());
        Ok(())
    }

    #[test]
    fn a_second_rekey_only_covers_the_two_locally_approved_outcomes() -> Result<()> {
        let mut tx = initial()?;
        assert!(tx.retarget(C, [9; 16])?.claim.alternate.is_none());
        tx.proof = Some((NONCE, Zeroizing::new(vec![1])));
        assert!(tx.retarget(A, [9; 16]).is_err());
        let mut next = tx.retarget(C, [9; 16])?;
        assert_eq!(next.claim.from, tx.claim.from);
        assert_eq!(next.claim.alternate, Some(B));
        assert!(next.proof.is_none());
        next.proof = Some((NONCE, Zeroizing::new(vec![2])));
        assert!(next.confirm(B, tx.attempt, NONCE, 9).is_none());
        for epoch in [9, 10] {
            assert!(next.confirm(C, next.attempt, NONCE, epoch).is_some());
        }
        assert!(next.confirm(C, next.attempt, NONCE, 11).is_none());
        assert!(next.retarget([5; 32], [9; 16]).is_err());
        Ok(())
    }

    #[test]
    fn proof_retries_and_new_targets_share_one_budget() -> Result<()> {
        let start = Duration::from_secs(5);
        let key = HandoverKey::from_welcome(&[6; 32])?;
        let attempt = [8; 16];
        let from = Point {
            binding: A,
            epoch: 8,
        };
        let mut tx = Handover::new([4; 16], from, B, attempt, &key, start)?;
        let mut proofs = Vec::new();
        let mut send = |binding, message: Msg<'_>| {
            assert_eq!(binding, B);
            let Msg::MovePart(id, _, 0, bytes) = message else {
                panic!("expected a handover proof");
            };
            assert_eq!(id, attempt);
            proofs.push(bytes.to_vec());
            Ok(Delivery::Sent(binding))
        };
        let challenge = Some((B, Msg::MoveChallenge(attempt, NONCE)));
        assert_eq!(tx.deadline(), start);
        tx.step(start, Some(B), challenge, || unreachable!(), &mut send)?;
        assert_eq!(tx.deadline(), start + RETRY);
        tx.step(start + RETRY, Some(B), None, || unreachable!(), send)?;
        assert_eq!(proofs.len(), 2);
        assert!(proofs[0] == proofs[1]);

        // Receipt B arrives exactly when the transport has moved to C.
        let late = Some((B, Msg::Moved(attempt, NONCE, 9)));
        let deadline = start + HANDOVER_TIMEOUT;
        let result = tx.step(
            deadline - RETRY / 2,
            Some(C),
            late,
            || Ok([9; 16]),
            |binding, msg| {
                assert_eq!(binding, C);
                assert!(matches!(msg, Msg::MoveHello(id) if id == [9; 16]));
                Ok(Delivery::Sent(binding))
            },
        )?;
        assert!(result.is_none());
        assert_eq!(tx.deadline(), deadline);
        assert!(
            tx.step(
                deadline,
                Some(C),
                None,
                || unreachable!(),
                |_, _| unreachable!()
            )
            .is_err()
        );
        Ok(())
    }
}
