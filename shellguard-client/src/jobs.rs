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

use crate::{RETRY as POLL_RETRY, login::LOGIN_TIMEOUT};
use alloc::vec::Vec;
use anyhow::{Result, bail, ensure};
use core::time::Duration;
use shellguard_protocol::{
    Delivery, Hash, Id, MAX_INPUT, Msg,
    jobs::{JobRef, ObserveMessage, ObserveStatus},
    pipe::{MAX_ARGS, Output, Receiver},
};
use zeroize::Zeroizing;

struct Destination {
    pending: Receiver,
    committed: u64,
    eof: Option<u64>,
    gap: Option<u64>,
}

impl Destination {
    fn starting_at(base: u64) -> Self {
        Self {
            pending: Receiver::starting_at(base),
            committed: base,
            eof: None,
            gap: None,
        }
    }

    fn flushed(&self) -> bool {
        self.pending.front().is_none() && self.committed == self.pending.offset()
    }
}

fn stream_index(stream: Output) -> usize {
    match stream {
        Output::Stdout => 0,
        Output::Stderr => 1,
    }
}

/// Read-only client cursor for an independent output observer attachment.
/// Contains no stdin sender, exit code, or owner completion authority.
pub struct Observer {
    requested: [Option<u64>; 2],
    outputs: Option<[Destination; 2]>,
    truncated: bool,
    sent: Option<[u64; 2]>,
    next: Duration,
}

impl Observer {
    /// Construct an observer expecting `offsets` (or the server's first
    /// available offsets when omitted).
    pub fn new(offsets: [Option<u64>; 2]) -> Self {
        Self {
            requested: offsets,
            outputs: None,
            truncated: false,
            sent: None,
            next: Duration::ZERO,
        }
    }

    /// Apply an authenticated observer message after checking scope and binding.
    pub fn receive(&mut self, msg: ObserveMessage<'_>) -> Result<()> {
        match msg {
            ObserveMessage::Status(ObserveStatus {
                base,
                eof,
                gap,
                truncated,
            }) => {
                if self.outputs.is_none() {
                    ensure!(
                        self.requested
                            .iter()
                            .zip(base)
                            .zip(gap)
                            .all(|((n, start), g)| g.is_some() || n.is_none_or(|n| n == start)),
                        "server changed requested observer offset"
                    );
                }
                // An initial gap can carry a different retention floor.
                // It does not commit a seek on the application's behalf.
                let outputs = self.outputs.get_or_insert_with(|| {
                    core::array::from_fn(|i| {
                        Destination::starting_at(self.requested[i].unwrap_or(base[i]))
                    })
                });
                for ((output, end), missing) in outputs.iter_mut().zip(eof).zip(gap) {
                    output.eof = output.eof.or(end);
                    // Delayed status must not lower a reported retention floor.
                    output.gap = output.gap.max(missing);
                }
                self.truncated |= truncated;
            }
            ObserveMessage::Output(stream, offset, bytes) => {
                // A gap ends this subscription. Freeze both prefixes so
                // an active sibling cannot keep extending the drain.
                if let Some(outputs) = &mut self.outputs
                    && outputs.iter().all(|o| o.gap.is_none())
                {
                    outputs[stream_index(stream)].pending.insert(offset, bytes);
                }
            }
            ObserveMessage::Poll(_) | ObserveMessage::Leave => {}
        }
        Ok(())
    }

    /// True once initial status established both starting offsets.
    pub fn outputs_ready(&self) -> bool {
        self.outputs.is_some()
    }

    /// Offer contiguous buffered bytes to a local writer without skipping.
    pub fn queue_output(
        &mut self,
        stream: Output,
        mut enqueue: impl FnMut(&[u8]) -> Result<bool>,
    ) -> Result<()> {
        if let Some(outputs) = &mut self.outputs {
            let output = &mut outputs[stream_index(stream)];
            while let Some(bytes) = output.pending.front() {
                if !enqueue(bytes)? {
                    break;
                }
                output.pending.advance();
            }
        }
        Ok(())
    }

    /// Advance local committed offset after a completed write.
    pub fn written(&mut self, stream: Output, count: usize) -> Result<()> {
        let Some(outputs) = &mut self.outputs else {
            bail!("observer output is not ready");
        };
        let output = &mut outputs[stream_index(stream)];
        ensure!(
            count as u64 <= output.pending.offset() - output.committed,
            "write exceeds queued observer output"
        );
        output.committed += count as u64;
        Ok(())
    }

    /// True once the stream reached EOF or flushed all contiguous pre-gap bytes.
    pub fn output_closed(&self, stream: Output) -> bool {
        self.outputs.as_ref().is_some_and(|outputs| {
            let output = &outputs[stream_index(stream)];
            output.eof == Some(output.committed) || (output.gap.is_some() && output.flushed())
        })
    }

    /// Both positions after local writes, independent of server retention
    /// floors. Before the first status neither position is established.
    pub fn committed(&self) -> Option<[u64; 2]> {
        Some(self.outputs.as_ref()?.each_ref().map(|o| o.committed))
    }

    /// Report a retention gap only after both local destinations have
    /// flushed their contiguous prefixes. Neither needs a remote EOF.
    pub fn gap(&self) -> Option<[Option<u64>; 2]> {
        let outputs = self.outputs.as_ref()?;
        if !outputs.iter().any(|o| o.gap.is_some()) {
            return None;
        }
        let all_flushed = outputs.iter().all(Destination::flushed);
        all_flushed.then(|| outputs.each_ref().map(|o| o.gap))
    }

    /// True once both streams reached EOF without hitting a gap.
    /// Returns `Some(truncated)` if the job ended early.
    pub fn finished(&self) -> Option<bool> {
        let outputs = self.outputs.as_ref()?;
        if outputs.iter().any(|o| o.gap.is_some()) {
            return None;
        }
        outputs
            .iter()
            .all(|o| o.eof == Some(o.committed))
            .then_some(self.truncated)
    }

    fn acks(&self) -> [u64; 2] {
        self.committed().unwrap_or([0; 2])
    }

    /// Poll immediately after a handover without rewinding local progress.
    pub fn resend(&mut self) {
        self.next = Duration::ZERO;
    }

    /// Next periodic poll or probe. Sample after [Self::pump] or
    /// [Self::ping_due] using the same clock throughout a handover.
    pub fn deadline(&self) -> Duration {
        self.next
    }

    /// True when a keepalive ping is due while waiting for a sending binding.
    pub fn ping_due(&mut self, now: Duration) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now.saturating_add(POLL_RETRY);
        true
    }

    /// Send cumulative observer acknowledgments on change and every `POLL_RETRY`.
    pub fn pump(
        &mut self,
        now: Duration,
        mut send: impl FnMut(ObserveMessage<'_>) -> Result<bool>,
    ) -> Result<()> {
        let acks = self.acks();
        if now >= self.next || self.sent != Some(acks) {
            send(ObserveMessage::Poll(acks))?;
            self.sent = Some(acks);
            self.next = now.saturating_add(POLL_RETRY);
        }
        Ok(())
    }
}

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

    /// Earliest retry or timeout since the stage reply. Zero means
    /// the current flight has room for another part. If a send was
    /// deferred, wait for transport progress within the original budget.
    pub fn deadline(&self) -> Duration {
        if self.next < self.argv.len() && self.next - self.acked < FLIGHT {
            Duration::ZERO
        } else {
            self.retry.unwrap_or(LOGIN_TIMEOUT).min(LOGIN_TIMEOUT)
        }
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
    fn observer_deadline_follows_polls_probes_and_moves() -> Result<()> {
        let mut reader = Observer::new([None; 2]);
        reader.pump(Duration::ZERO, |_| Ok(true))?;
        assert_eq!(reader.deadline(), POLL_RETRY);
        assert!(reader.ping_due(POLL_RETRY));
        assert_eq!(reader.deadline(), POLL_RETRY * 2);
        reader.resend();
        assert_eq!(reader.deadline(), Duration::ZERO);
        Ok(())
    }

    #[test]
    fn upload_wakes_for_free_slots_and_preserves_its_timeout() -> Result<()> {
        let mut upload = Upload::new(JOB, ID, A, Zeroizing::new(vec![5; FLIGHT + 1]))?;
        let now = Duration::from_secs(1);
        for _ in 0..FLIGHT / MAX_INPUT {
            assert_eq!(upload.deadline(), Duration::ZERO);
            upload.transmit(now, |_, _| Ok(Delivery::Sent(A)))?;
        }
        assert_eq!(upload.deadline(), now + RETRY);
        let later = LOGIN_TIMEOUT - RETRY / 2;
        let ack = Msg::JobAck(JOB, ID, MAX_INPUT as u32);
        assert!(!upload.accept(later, A, Some(A), ack)?);
        assert_eq!(upload.deadline(), Duration::ZERO);
        upload.transmit(later, |_, _| Ok(Delivery::Sent(A)))?;
        assert_eq!(upload.deadline(), LOGIN_TIMEOUT);
        Ok(())
    }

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

    #[test]
    fn one_gap_drains_both_queues_and_preserves_independent_offsets() -> Result<()> {
        for (lost, healthy) in [
            (Output::Stdout, Output::Stderr),
            (Output::Stderr, Output::Stdout),
        ] {
            let mut obs = Observer::new([Some(10); 2]);
            let mut status = ObserveStatus {
                base: [10; 2],
                ..ObserveStatus::default()
            };
            assert_eq!(obs.committed(), None);
            obs.receive(ObserveMessage::Status(status))?;
            obs.receive(ObserveMessage::Output(healthy, 10, b"abc"))?;
            obs.queue_output(healthy, |_| Ok(true))?;
            obs.written(healthy, 1)?;
            status.gap[stream_index(lost)] = Some(40);
            obs.receive(ObserveMessage::Status(status))?;
            assert_eq!(obs.gap(), None);
            obs.receive(ObserveMessage::Output(healthy, 13, b"late"))?;
            obs.queue_output(healthy, |_| panic!("extended a frozen prefix"))?;
            obs.resend();
            let mut offsets = [10; 2];
            offsets[stream_index(healthy)] = 11;
            assert_eq!(obs.committed(), Some(offsets));
            obs.written(healthy, 2)?;
            offsets[stream_index(healthy)] = 13;
            assert_eq!(obs.committed(), Some(offsets));
            assert_eq!(obs.gap(), Some(status.gap));
            assert_eq!(obs.finished(), None);
        }
        Ok(())
    }

    #[test]
    fn a_gap_never_seeks_to_the_servers_floor() -> Result<()> {
        let mut obs = Observer::new([Some(10), None]);
        for floor in [80, 65] {
            obs.receive(ObserveMessage::Status(ObserveStatus {
                base: [floor, 9],
                gap: [Some(floor), None],
                ..ObserveStatus::default()
            }))?;
            assert_eq!(obs.committed(), Some([10, 9]));
            assert_eq!(obs.gap(), Some([Some(80), None]));
        }
        Ok(())
    }

    #[test]
    fn observer_validates_offsets_reports_gaps_after_flush_and_resends() -> Result<()> {
        let mut obs = Observer::new([Some(50), None]);
        // Output before initial status is ignored.
        obs.receive(ObserveMessage::Output(Output::Stdout, 50, b"early"))?;
        assert!(!obs.outputs_ready());
        // Mismatched initial offset without a gap fails closed.
        assert!(
            obs.receive(ObserveMessage::Status(ObserveStatus {
                base: [49, 0],
                eof: [None; 2],
                gap: [None; 2],
                truncated: false,
            }))
            .is_err()
        );
        obs.receive(ObserveMessage::Status(ObserveStatus {
            base: [50, 10],
            eof: [None, Some(10)],
            gap: [None; 2],
            truncated: false,
        }))?;
        assert!(obs.outputs_ready());
        assert!(obs.output_closed(Output::Stderr));
        assert!(!obs.output_closed(Output::Stdout));

        obs.receive(ObserveMessage::Output(Output::Stdout, 50, b"abc"))?;
        obs.receive(ObserveMessage::Status(ObserveStatus {
            base: [50, 10],
            eof: [None, Some(10)],
            gap: [Some(100), None],
            truncated: false,
        }))?;
        // Output and a gap can arrive before the first writer poll.
        assert!(!obs.output_closed(Output::Stdout));
        assert!(obs.gap().is_none());
        let mut out = Vec::new();
        obs.queue_output(Output::Stdout, |b| {
            out.extend_from_slice(b);
            Ok(true)
        })?;
        assert_eq!(out, b"abc");
        assert!(obs.gap().is_none());
        assert!(!obs.output_closed(Output::Stdout));
        obs.written(Output::Stdout, 3)?;
        assert!(obs.output_closed(Output::Stdout));
        assert_eq!(obs.gap(), Some([Some(100), None]));
        assert!(obs.finished().is_none());

        let mut polled = Vec::new();
        obs.pump(Duration::ZERO, |m| {
            if let ObserveMessage::Poll(acks) = m {
                polled.push(acks);
            }
            Ok(true)
        })?;
        obs.resend();
        obs.pump(Duration::ZERO, |m| {
            if let ObserveMessage::Poll(acks) = m {
                polled.push(acks);
            }
            Ok(true)
        })?;
        assert_eq!(polled, vec![[53, 10], [53, 10]]);
        Ok(())
    }
}
