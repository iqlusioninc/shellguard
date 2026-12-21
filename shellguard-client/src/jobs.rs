//! Stage the arguments of an experimental job before authorizing execution.
//!
//! With [`Exec`](crate::protocol::SessionRequest::Exec), sending the last
//! argument can start the command. Choose staging when the caller needs
//! a separate decision about when to run it. See [job operations](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#experimental-job-operations).
//!
//! 1. Reserve a job and inspect its generation. Sign a `Stage` request
//!    for that job, generation, argument length, and digest through
//!    [`Login`](crate::login::Login).
//! 2. Check the [upload reply](crate::protocol::jobs::Reply::Upload)
//!    and create an [`Upload`] with the exact argument bytes. Keep the
//!    original login binding and upload ID for this whole transfer.
//! 3. Call [`Upload::transmit`] each turn and [`Upload::accept`] for
//!    arrivals. A final acknowledgment means the arguments are staged.
//!    Inspect the ready value and sign a separate `Start` to dispatch.
//!
//! A timeout or rekey can hide the final acknowledgment. Inspect the
//! same job with a new login to find out whether the server has the
//! complete plan or which generation to use for another upload.

use crate::login::LOGIN_TIMEOUT;
use alloc::vec::Vec;
use anyhow::{Result, bail, ensure};
use core::time::Duration;
use shellguard_protocol::{Delivery, Hash, Id, MAX_INPUT, Msg, jobs::JobRef, pipe::MAX_ARGS};
use zeroize::Zeroizing;

// Go back to the oldest missing part on a stall. Keep the receiver
// contiguous, even on high-RTT paths. Never renew the upload lease.
const FLIGHT: usize = 4 * MAX_INPUT;
const RETRY: Duration = Duration::from_millis(750);

/// Keep the login binding, server-issued upload ID, and exact bytes through
/// retransmission. A fresh upload must use a new authenticated exchange.
pub struct Upload {
    job: JobRef,
    id: Id,
    binding: Hash,
    argv: Zeroizing<Vec<u8>>,
    acked: usize,
    next: usize,
    sent: usize,
    retry: Option<Duration>,
}

impl Upload {
    /// Check that the stage reply names the reserved job and advances its
    /// generation by exactly one before passing the returned upload ID here.
    /// The constructor checks the byte length. The server checks the signed
    /// digest against the assembled bytes.
    pub fn new(job: JobRef, id: Id, binding: Hash, argv: Zeroizing<Vec<u8>>) -> Result<Self> {
        ensure!(
            (2..=MAX_ARGS).contains(&argv.len()),
            "invalid staged argument length"
        );
        Ok(Self {
            job,
            id,
            binding,
            argv,
            acked: 0,
            next: 0,
            sent: 0,
            retry: None,
        })
    }

    /// Offer at most one part per turn and four outstanding parts.
    /// The caller must check the supplied binding at encryption.
    /// Pass elapsed time since the stage reply to both transmit and accept.
    /// Retries share the original 15-second upload budget.
    pub fn transmit(
        &mut self,
        elapsed: Duration,
        send: impl FnOnce(Hash, Msg<'_>) -> Result<Delivery>,
    ) -> Result<()> {
        ensure!(
            elapsed < LOGIN_TIMEOUT,
            "staging timed out, inspect the reservation"
        );

        // The receiver appends contiguous bytes only. After a stall,
        // repeat from the first gap. Preserve the highest offset sent
        // so that a late ACK can still acknowledge the original flight.
        if self.retry.is_some_and(|when| elapsed >= when) {
            self.next = self.acked;
            self.retry = None;
        }

        // next - acked counts outstanding bytes in this pass. Full
        // 960-byte parts make four slots span 3840 bytes. Only the
        // final part can be shorter.
        if self.next == self.argv.len() || self.next - self.acked >= FLIGHT {
            return Ok(());
        }
        let end = (self.next + MAX_INPUT).min(self.argv.len());
        let part = Msg::JobPart(
            self.job,
            self.id,
            self.next as u32,
            &self.argv[self.next..end],
        );

        match send(self.binding, part)? {
            Delivery::Sent(binding) if binding == self.binding => {
                // Start timing the oldest unacknowledged part. Sending
                // later parts cannot postpone repair of the first gap.
                self.next = end;
                self.sent = self.sent.max(end);
                self.retry.get_or_insert(elapsed + RETRY);
            }
            Delivery::Retry => (),
            _ => bail!("staging binding changed, inspect the reservation"),
        }
        Ok(())
    }

    /// Acknowledgments are cumulative because the receiver accepts only
    /// a contiguous prefix. A late ACK may cover a retransmission in progress,
    /// but can never extend beyond a part actually sent on this binding.
    /// Returns true once the server acknowledges the complete argument vector.
    pub fn accept(
        &mut self,
        elapsed: Duration,
        received: Hash,
        current: Option<Hash>,
        msg: Msg<'_>,
    ) -> Result<bool> {
        ensure!(
            elapsed < LOGIN_TIMEOUT,
            "staging timed out, inspect the reservation"
        );
        ensure!(
            current == Some(self.binding),
            "staging binding changed, inspect the reservation"
        );

        // Another Stage can replace a partial upload for the same job.
        // Require both IDs and the handshake of this particular upload.
        if received == self.binding
            && let Msg::JobAck(job, id, offset) = msg
            && job == self.job
            && id == self.id
        {
            // An ACK of 1920 releases the first two full parts. An ACK
            // of 1900 is only possible if that was the final length.
            let end = offset as usize;
            if end > self.acked
                && end <= self.sent
                && (end == self.argv.len() || end.is_multiple_of(MAX_INPUT))
            {
                // After a timeout, a delayed ACK can pass the new send
                // cursor. Skip bytes it just confirmed and keep a timer
                // only if earlier sends still await confirmation.
                self.acked = end;
                self.next = self.next.max(end);
                self.retry = (end < self.sent).then_some(elapsed + RETRY);
            }
        }

        Ok(self.acked == self.argv.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const A: Hash = [1; 32];
    const B: Hash = [2; 32];
    const JOB: JobRef = JobRef([3; 16]);
    const ID: Id = [4; 16];

    #[test]
    fn stage_accepts_only_the_exact_sent_prefix_on_the_original_binding() -> Result<()> {
        let mut upload = Upload::new(JOB, ID, A, Zeroizing::new(vec![5; FLIGHT + 1]))?;
        let first = MAX_INPUT as u32;
        let end = FLIGHT as u32 + 1;
        let ack = |n| Msg::JobAck(JOB, ID, n);
        let t = Duration::ZERO;
        upload.transmit(t, |_, _| Ok(Delivery::Retry))?;
        assert!(!upload.accept(t, A, Some(A), ack(first))?);
        assert_eq!(upload.acked, 0);
        for start in (0..FLIGHT).step_by(MAX_INPUT) {
            upload.transmit(t, |binding, msg| {
                assert_eq!(binding, A);
                assert!(matches!(msg, Msg::JobPart(JOB, ID, at, part) if at == start as u32 && part == [5; MAX_INPUT]));
                Ok(Delivery::Sent(binding))
            })?;
        }
        upload.transmit(t, |_, _| unreachable!())?;
        for (received, msg) in [
            (A, Msg::JobAck(JobRef([9; 16]), ID, first)),
            (A, Msg::JobAck(JOB, [9; 16], first)),
            (A, ack(first - 1)),
            (A, ack(first + 1)),
            (A, ack(end)),
            (B, ack(first)),
        ] {
            assert!(!upload.accept(t, received, Some(A), msg)?);
            assert_eq!(upload.acked, 0);
        }
        upload.transmit(RETRY, |_, msg| {
            assert!(matches!(msg, Msg::JobPart(JOB, ID, 0, _)));
            Ok(Delivery::Sent(A))
        })?;
        for n in [end - 1, first, end - 1] {
            assert!(!upload.accept(RETRY, A, Some(A), ack(n))?);
            assert_eq!(upload.acked, FLIGHT);
        }
        upload.transmit(RETRY, |_, msg| {
            assert!(matches!(msg, Msg::JobPart(JOB, ID, off, [5]) if off == end - 1));
            Ok(Delivery::Sent(A))
        })?;
        assert!(upload.accept(RETRY, A, Some(A), ack(end))?);
        Ok(())
    }

    #[test]
    fn rekey_or_timeout_never_advances_an_upload() -> Result<()> {
        let mut upload = Upload::new(JOB, ID, A, Zeroizing::new(vec![5, 0]))?;
        let t = Duration::ZERO;
        upload.transmit(t, |_, _| Ok(Delivery::Sent(A)))?;
        let ack = || Msg::JobAck(JOB, ID, 2);
        assert!(upload.accept(t, A, Some(B), ack()).is_err());
        assert!(upload.accept(LOGIN_TIMEOUT, A, Some(A), ack()).is_err());
        assert!(
            upload
                .transmit(RETRY, |_, _| Ok(Delivery::BindingChanged))
                .is_err()
        );
        assert!(
            upload
                .transmit(LOGIN_TIMEOUT, |_, _| unreachable!())
                .is_err()
        );
        assert_eq!(upload.acked, 0);
        Ok(())
    }
}
