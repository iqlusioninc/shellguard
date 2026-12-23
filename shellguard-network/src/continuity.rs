//! Reciprocal attachment handover for a single mutually authorized service.
//! A Moved receipt acknowledges our own proof. The other side must also
//! prove its continuity before we let it read or write this TCP stack.
use super::{Clock, Run, State, UdpSocket, reactor, send, transient};
use anyhow::{Context, Result, ensure};
use shellguard_client::{RETRY, continuity::Handover as Prover};
use shellguard_protocol::{
    Hash, Id, MAX_DATAGRAM, Msg, Peer, Timestamp,
    handover::{HandoverKey, Point},
    keys, network, parse,
};
use shellguard_server::handover::{Action, Active, Handover as Verifier};
use std::{
    io::ErrorKind,
    time::{Duration, Instant},
};

const MOVE_LIMIT: Duration = Duration::from_secs(30);
const ENROLL_LIMIT: Duration = Duration::from_secs(15);

pub(super) struct Enrollment {
    issued: Id,
    received: Id,
    key: Option<HandoverKey>,
}

impl Enrollment {
    // The proof binds the two IDs in a fixed order.
    // Only accept the first matching Welcome on the original binding.
    pub(super) fn accept(&mut self, attempt: Id, id: Id, bytes: &[u8]) -> Result<()> {
        if attempt == self.issued && id == self.received && self.key.is_none() {
            self.key = Some(HandoverKey::from_welcome(bytes)?);
        }
        Ok(())
    }
}

impl Run {
    // The certified proof binds both IDs and the operation to the
    // pinned device handshake. Use the zeroizing V0.1 envelope for the keys so
    // they never pass through TCP buffers or the file transfer protocol.
    pub(super) async fn enroll(&mut self, issued: Id, received: Id) -> Result<()> {
        let key = HandoverKey::generate()?;
        let binding = self.stack.binding;
        let mut invite = Enrollment {
            issued,
            received,
            key: None,
        };
        let start = Instant::now();
        let mut next = Duration::ZERO;
        let mut acknowledged = false;
        self.stream().set_nagle_enabled(false);
        loop {
            self.check()?;
            let now = start.elapsed();
            ensure!(now < ENROLL_LIMIT, "service welcome timed out");
            if now >= next {
                let welcome = Msg::Welcome(received, issued, 0, key.welcome_bytes());
                self.peer
                    .transmit(&welcome, Some(binding), |p, d| send(&self.udp, p, d))?;
                next = now + RETRY;
            }
            self.progress(Some(&mut invite)).await?;
            ensure!(start.elapsed() < ENROLL_LIMIT, "service welcome timed out");
            ensure!(
                self.stream().state() != State::Closed,
                "service setup reset"
            );
            if invite.key.is_some() {
                if !acknowledged {
                    // TCP orders this byte before any file data or readiness.
                    acknowledged = self.stream().send_slice(&[1])? == 1;
                    if acknowledged {
                        // The peer's ACK may already be buffered.
                        continue;
                    }
                } else {
                    let mut ack = [0];
                    if self.stream().recv_slice(&mut ack)? == 1 {
                        ensure!(ack == [1], "invalid service welcome confirmation");
                        break;
                    }
                }
            }
            self.wait(Some(start + next.min(ENROLL_LIMIT))).await?;
        }
        self.stream().set_nagle_enabled(true);
        self.continuity = Some(Continuity {
            id: received,
            key: invite.key.context("missing service welcome")?,
            point: Point { binding, epoch: 0 },
            incoming: Incoming {
                active: Active {
                    id: issued,
                    binding,
                    epoch: 0,
                },
                key,
                verifier: Verifier::default(),
            },
        });
        Ok(())
    }
}

pub(super) struct Continuity {
    id: Id,
    key: HandoverKey,
    point: Point,
    incoming: Incoming,
}

struct Incoming {
    active: Active<Hash>,
    key: HandoverKey,
    verifier: Verifier<Hash>,
}

impl Incoming {
    // Execute verification synchronously. Nothing can replace this grant
    // while we own it. Recheck the clocks and outbound channel at commit.
    fn answer(
        &mut self,
        clock: &Clock,
        peer: &mut Peer,
        target: Hash,
        msg: Msg<'_>,
    ) -> Result<Option<Msg<'static>>> {
        clock.check()?;
        if !peer.can_reply_on(target) {
            return Ok(None);
        }
        let now = clock.start.elapsed();
        if let Msg::MoveHello(attempt) = msg {
            return Ok(Some(self.verifier.challenge(
                now,
                attempt,
                target,
                keys::random,
            )?));
        }
        match self.verifier.proof(now, target, msg, self.active) {
            None => Ok(None),
            Some(Action::Retry(receipt)) => Ok(Some(receipt)),
            Some(Action::Verify(proof)) => {
                let verified = proof.verify(&self.key, |h| h).ok();
                let now = clock.start.elapsed();
                let Some(commit) = self.verifier.finish(now, verified) else {
                    return Ok(None);
                };
                clock.check()?;
                ensure!(
                    commit.id == self.active.id
                        && commit.from == self.active.binding
                        && commit.epoch == self.active.epoch
                        && commit.to == target
                        && peer.can_reply_on(target),
                    "stale service handover"
                );
                let epoch = commit
                    .epoch
                    .checked_add(1)
                    .context("service epoch exhausted")?;
                self.active.epoch = epoch;
                self.active.binding = target;
                Ok(self.verifier.confirm(now, commit))
            }
        }
    }
}

impl Continuity {
    // Answer an initial hello immediately. Outside the pause a proof
    // can only recover the receipt of an already committed move.
    pub(super) fn control(
        &mut self,
        clock: &Clock,
        peer: &mut Peer,
        udp: &UdpSocket,
        target: Hash,
        msg: Msg<'_>,
    ) -> Result<()> {
        match msg {
            Msg::MoveHello(_) if target != self.incoming.active.binding => {}
            Msg::MovePart(..) if target == self.incoming.active.binding => {}
            _ => return Ok(()),
        }
        if let Some(reply) = self.incoming.answer(clock, peer, target, msg)? {
            clock.check()?;
            peer.transmit(&reply, Some(target), |p, d| send(udp, p, d))?;
        }
        Ok(())
    }

    // Drive only V0.1 control traffic. Private IP packets received here
    // are dropped. The same call owns the prover across a second rekey.
    pub(super) async fn resume(
        &mut self,
        clock: &Clock,
        peer: &mut Peer,
        udp: &UdpSocket,
    ) -> Result<Hash> {
        let start = Instant::now();
        let mut buf = [0; MAX_DATAGRAM + 1];
        let mut prover = None;
        let mut next_probe = Duration::ZERO;
        let emit = |p: &[u8], d| send(udp, p, d);
        loop {
            tokio::task::consume_budget().await;
            clock.check()?;
            ensure!(start.elapsed() < MOVE_LIMIT, "service handover timed out");
            peer.tick(Timestamp::now(), emit)?;
            let (packet, drained) = match udp.try_recv_from(&mut buf) {
                Ok((n, src)) => (peer.receive(src, &buf[..n], emit)?, false),
                Err(e) if transient(&e) => (None, e.kind() == ErrorKind::WouldBlock),
                Err(e) => return Err(e.into()),
            };
            let now = clock.start.elapsed();
            let local = peer.sending_binding();
            if prover.is_none() {
                let Some(target) = local else {
                    if now >= next_probe {
                        peer.connect(emit)?;
                        next_probe = now + RETRY;
                    }
                    if drained {
                        let until = (clock.start + next_probe).min(start + MOVE_LIMIT);
                        reactor::wait(clock, peer, udp, Some(until)).await?;
                    }
                    continue;
                };
                prover = Some(Prover::new(
                    self.id,
                    self.point,
                    target,
                    keys::random()?,
                    &self.key,
                    now,
                )?);
            }
            let mut response = None;
            if let Some((binding, bytes)) = &packet
                && Some(*binding) == local
                && let Some(msg) = parse(bytes)
            {
                match msg {
                    Msg::MovePart(..) | Msg::MoveHello(_) => {
                        if let Some(reply) = self.incoming.answer(clock, peer, *binding, msg)? {
                            clock.check()?;
                            peer.transmit(&reply, Some(*binding), emit)?;
                        }
                    }
                    Msg::MoveChallenge(..) => response = Some((*binding, msg)),
                    // A receipt alone is no evidence of peer authority.
                    // Ignore early receipts. Our retry recovers them.
                    Msg::Moved(..) if self.incoming.active.binding == *binding => {
                        response = Some((*binding, msg));
                    }
                    _ => {}
                }
            }
            let tx = prover.as_mut().context("missing service handover")?;
            if let Some(point) = tx.step(now, local, response, keys::random, |target, msg| {
                clock.check()?;
                peer.transmit(&msg, Some(target), emit)
            })? {
                clock.check()?;
                ensure!(
                    start.elapsed() < MOVE_LIMIT
                        && network::confirmed(
                            &point.binding,
                            &self.incoming.active.binding,
                            peer.sending_binding().as_ref()
                        ),
                    "unconfirmed service handover"
                );
                self.point = point;
                return Ok(point.binding);
            }
            if drained {
                // Leave private TCP entirely paused. Its transmit queue may
                // already be runnable, but no TCP work is authorized yet.
                let until = (clock.start + tx.deadline()).min(start + MOVE_LIMIT);
                reactor::wait(clock, peer, udp, Some(until)).await?;
            }
        }
    }
}

#[cfg(test)]
impl Continuity {
    pub(super) fn epochs(&self) -> (u64, u64) {
        (self.point.epoch, self.incoming.active.epoch)
    }
}
