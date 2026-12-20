//! Move a live attachment to a new, locally observed WireGuard handshake.
//! Hold all application traffic until that exact transition is confirmed.

use super::{RETRY, Shutdown, TURN};
use anyhow::{Result, bail, ensure};
use shellguard_protocol::{
    Delivery, Hash, Id, Link, Msg,
    handover::{Claim, HandoverKey, Point, fragments},
    keys::random,
    parse,
};
use std::{
    thread,
    time::{Duration, Instant},
};

// Leave room for WireGuard's 10 + 5 second no-reply rekey timer and
// handshake jitter. A second candidate never extends the overall budget.
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(30);

struct Transfer {
    claim: Claim,
    target: Hash,
    attempt: Id,
    // Retain the same proof through loss. Its existence also records that
    // the server may have committed this particular move.
    proof: Option<(Hash, Vec<u8>)>,
}

impl Transfer {
    fn new(claim: Claim, target: Hash) -> Result<Self> {
        ensure!(
            claim.from.binding != target && claim.alternate != Some(target),
            "ambiguous rekey, check the original job before reconnecting"
        );
        Ok(Self {
            claim,
            target,
            attempt: random()?,
            proof: None,
        })
    }

    fn retarget(&self, target: Hash) -> Result<Self> {
        let mut claim = self.claim;
        if self.proof.is_some() {
            // Either A is still live or the lost ACK was for A -> B.
            // Authorize both cases for C, without asking the peer which
            // predecessors to authorize. A third uncertain move needs a login.
            ensure!(
                claim.alternate.is_none(),
                "too many unconfirmed rekeys, check the original job before reconnecting"
            );
            claim.alternate = Some(self.target);
        }
        Self::new(claim, target)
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

    fn transmit(&self, link: &mut Link) -> Result<()> {
        if let Some((_, proof)) = &self.proof {
            for part in fragments(self.attempt, proof) {
                if part.send_on(link, self.target)? == Delivery::BindingChanged {
                    break;
                }
            }
        } else {
            Msg::MoveHello(self.attempt).send_on(link, self.target)?;
        }
        Ok(())
    }
}

pub(crate) fn handover(
    link: &mut Link,
    id: Id,
    from: Point,
    target: Hash,
    key: &HandoverKey,
    shutdown: &Shutdown,
) -> Result<Point> {
    let mut transfer = Transfer::new(
        Claim {
            id,
            from,
            alternate: None,
        },
        target,
    )?;
    let start = Instant::now();
    let mut next = start;
    while start.elapsed() < HANDOVER_TIMEOUT {
        shutdown.check()?;
        link.tick()?;
        let incoming = link.recv()?;
        let now = Instant::now();
        let Some(local) = link.sending_binding() else {
            if now >= next {
                Msg::Ping(random()?).send_on(link, from.binding)?;
                next = now + RETRY;
            }
            thread::sleep(TURN);
            continue;
        };
        if local != transfer.target {
            transfer = transfer.retarget(local)?;
            next = now;
        }
        if let Some((received, bytes)) = incoming
            && received == local
        {
            match parse(&bytes) {
                Some(Msg::MoveChallenge(attempt, nonce))
                    if attempt == transfer.attempt && transfer.proof.is_none() =>
                {
                    let proof = transfer.claim.sign(key, attempt, nonce, local)?;
                    transfer.proof = Some((nonce, proof));
                    next = now;
                }
                Some(Msg::Moved(attempt, nonce, epoch)) => {
                    if let Some(confirmed) = transfer.confirm(received, attempt, nonce, epoch) {
                        return Ok(confirmed);
                    }
                }
                _ => {}
            }
        }
        if now >= next {
            transfer.transmit(link)?;
            next = now + RETRY;
        }
        thread::sleep(TURN);
    }
    bail!("rekey unconfirmed, check the original job before reconnecting")
}

#[cfg(test)]
mod tests {
    use super::*;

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
        )
    }

    #[test]
    fn only_the_pending_transition_can_be_confirmed() -> Result<()> {
        let mut tx = initial()?;
        let attempt = tx.attempt;
        assert!(tx.confirm(B, attempt, NONCE, 9).is_none());
        tx.proof = Some((NONCE, vec![1]));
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
        assert!(tx.retarget(C)?.claim.alternate.is_none());
        tx.proof = Some((NONCE, vec![1]));
        assert!(tx.retarget(A).is_err());
        let mut next = tx.retarget(C)?;
        assert_eq!(next.claim.from, tx.claim.from);
        assert_eq!(next.claim.alternate, Some(B));
        assert!(next.proof.is_none());
        next.proof = Some((NONCE, vec![2]));
        assert!(next.confirm(B, tx.attempt, NONCE, 9).is_none());
        for epoch in [9, 10] {
            assert!(next.confirm(C, next.attempt, NONCE, epoch).is_some());
        }
        assert!(next.confirm(C, next.attempt, NONCE, 11).is_none());
        assert!(next.retarget([5; 32]).is_err());
        Ok(())
    }
}
