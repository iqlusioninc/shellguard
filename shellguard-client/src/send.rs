//! Runtime-free state machine for delivering one exact signed `SendInput`
//! payload across retries and verified WireGuard handovers.

use crate::RETRY;
use alloc::vec::Vec;
use anyhow::{Result, bail, ensure};
use core::time::Duration;
use shellguard_protocol::{
    Delivery, Hash, Id, MAX_INPUT, Msg, Scope, handover::Point, send::SendMsg,
};
use zeroize::Zeroizing;

/// Total budget for delivering one signed payload and receiving its ACK.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// Action returned by [`SendInput::poll`] before sending more datagrams.
pub enum Action {
    /// Current sending binding matches; transmit when due.
    Ready,
    /// Wait for the transport to establish a binding.
    Wait,
    /// Send a fresh unscoped probe on this binding to restart the transport.
    Probe(Hash),
    /// Pause delivery until handover moves the attachment to `target`.
    Handover {
        /// Last confirmed handshake and epoch.
        from: Point,
        /// Newly observed sending handshake.
        target: Hash,
    },
}

/// Delivers one exact `Zeroizing<Vec<u8>>` payload on an authenticated scope.
pub struct SendInput {
    id: Id,
    point: Point,
    payload: Zeroizing<Vec<u8>>,
    start: Duration,
    next: Duration,
    probed: Option<Duration>,
}

impl SendInput {
    /// Create a fresh sender bound to the admitted `id` and `binding`.
    pub fn new(id: Id, binding: Hash, payload: Zeroizing<Vec<u8>>, now: Duration) -> Result<Self> {
        ensure!(
            (1..=MAX_INPUT).contains(&payload.len()),
            "send payload must be 1..={MAX_INPUT} bytes"
        );
        Ok(Self {
            id,
            point: Point { binding, epoch: 0 },
            payload,
            start: now,
            next: now,
            probed: None,
        })
    }

    /// Current scope for this delivery attempt.
    pub fn scope(&self) -> Scope {
        Scope {
            id: self.id,
            epoch: self.point.epoch,
        }
    }

    fn check_time(&self, now: Duration) -> Result<()> {
        ensure!(
            now.saturating_sub(self.start) < SEND_TIMEOUT,
            "send input timed out before acknowledgement"
        );
        Ok(())
    }

    /// Check the deadline and current sending binding.
    pub fn poll(&mut self, now: Duration, local: Option<Hash>) -> Result<Action> {
        self.check_time(now)?;
        let Some(binding) = local else {
            return Ok(Action::Wait);
        };
        if binding != self.point.binding {
            return Ok(Action::Handover {
                from: self.point,
                target: binding,
            });
        }
        if self
            .probed
            .is_some_and(|at| now.saturating_sub(at) >= Duration::from_secs(5))
        {
            self.probed = Some(now);
            return Ok(Action::Probe(binding));
        }
        Ok(Action::Ready)
    }

    /// Record a confirmed handover and schedule immediate retry on the new binding.
    pub fn moved(&mut self, point: Point, now: Duration) {
        self.point = point;
        self.next = now;
        self.probed = Some(now);
    }

    /// Retransmit the exact payload on the approved binding when due.
    pub fn transmit(
        &mut self,
        now: Duration,
        mut send: impl FnMut(Hash, Msg<'_>) -> Result<Delivery>,
    ) -> Result<()> {
        self.check_time(now)?;
        if now < self.next {
            return Ok(());
        }
        let msg = Msg::Send(self.scope(), SendMsg::Bytes(&self.payload));
        if matches!(send(self.point.binding, msg)?, Delivery::Sent(_)) {
            self.next = now.saturating_add(RETRY);
            self.probed = Some(now);
        }
        Ok(())
    }

    /// Accept one decrypted packet on `received`. Returns `Ok(true)` once
    /// the server confirms acceptance of the exact signed payload.
    pub fn accept(&mut self, now: Duration, received: Hash, msg: Msg<'_>) -> Result<bool> {
        self.check_time(now)?;
        if received != self.point.binding {
            return Ok(false);
        }
        let scope = self.scope();
        match msg {
            Msg::Send(s, SendMsg::Ack) if s == scope => Ok(true),
            Msg::Closed(s, _) if s == scope => {
                bail!("remote shell closed before accepting input")
            }
            Msg::Unavailable(s) if s == scope => {
                bail!("send permit unavailable")
            }
            _ => Ok(false),
        }
    }

    /// Earliest wakeup deadline for this sender.
    pub fn deadline(&self, ready: bool) -> Duration {
        let end = self.start.saturating_add(SEND_TIMEOUT);
        if ready { self.next.min(end) } else { end }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const ID: Id = [1; 16];
    const A: Hash = [2; 32];
    const B: Hash = [3; 32];

    #[test]
    fn send_retries_handles_handover_and_rejects_stale_ack() -> Result<()> {
        let mut sender = SendInput::new(ID, A, Zeroizing::new(vec![b'x', b'y']), Duration::ZERO)?;
        assert!(matches!(
            sender.poll(Duration::ZERO, Some(A))?,
            Action::Ready
        ));
        let mut sent = 0;
        sender.transmit(Duration::ZERO, |binding, msg| {
            assert_eq!(binding, A);
            assert!(matches!(msg, Msg::Send(s, SendMsg::Bytes(b"xy")) if s == Scope { id: ID, epoch: 0 }));
            sent += 1;
            Ok(Delivery::Sent(A))
        })?;
        assert_eq!(sent, 1);

        // Handover triggered by new binding B.
        assert!(matches!(
            sender.poll(RETRY, Some(B))?,
            Action::Handover { from, target } if from == Point { binding: A, epoch: 0 } && target == B
        ));
        sender.moved(
            Point {
                binding: B,
                epoch: 1,
            },
            RETRY,
        );

        // Stale ACK on old binding A or epoch 0 is ignored.
        assert!(!sender.accept(
            RETRY,
            A,
            Msg::Send(Scope { id: ID, epoch: 1 }, SendMsg::Ack)
        )?);
        assert!(!sender.accept(
            RETRY,
            B,
            Msg::Send(Scope { id: ID, epoch: 0 }, SendMsg::Ack)
        )?);
        assert!(sender.accept(
            RETRY,
            B,
            Msg::Send(Scope { id: ID, epoch: 1 }, SendMsg::Ack)
        )?);
        Ok(())
    }

    #[test]
    fn send_reports_closed_unavailable_and_timeout() -> Result<()> {
        let scope = Scope { id: ID, epoch: 0 };
        let mut s = SendInput::new(ID, A, Zeroizing::new(vec![b'a']), Duration::ZERO)?;
        assert!(s.accept(Duration::ZERO, A, Msg::Closed(scope, 0)).is_err());
        assert!(
            s.accept(Duration::ZERO, A, Msg::Unavailable(scope))
                .is_err()
        );
        assert!(s.poll(SEND_TIMEOUT, Some(A)).is_err());
        assert!(SendInput::new(ID, A, Zeroizing::new(vec![]), Duration::ZERO).is_err());
        Ok(())
    }
}
