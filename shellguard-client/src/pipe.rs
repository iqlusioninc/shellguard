//! Deliver stdin, stdout, and stderr for a command without a terminal.
//!
//! Each stream counts its own bytes from zero. An acknowledgment of `n`
//! releases bytes in `[0, n)` and asks for byte `n` next. The server can
//! discard that prefix, so the distinction between queuing a write and
//! completing it matters if the connection breaks.
//!
//! # Follow three bytes through `cat`
//!
//! This example plays both sides of the exchange in memory after a
//! successful command login. In a real client, wrap outgoing messages in
//! [`Msg::Pipe`](crate::protocol::Msg::Pipe). Check the attachment scope
//! and both receive and send bindings before passing a reply to
//! [`Streams::receive`]. The inner messages below carry none of those checks.
//!
//! ```
//! use core::time::Duration;
//! use shellguard_client::{
//!     pipe::Streams,
//!     protocol::{SessionRequest, pipe::{Command, Exit, Message, Output::Stdout, Status}},
//! };
//!
//! // The first four bytes are arguments. Wait for their acknowledgment
//! // before reading the first three bytes of stdin.
//! let (spec, argv) = Command::encode_bytes("build".parse().unwrap(), &[b"cat"], 60)?;
//! let mut streams = Streams::new(SessionRequest::Exec(spec), argv)?;
//! let now = Duration::ZERO;
//! streams.pump(now, |_| Ok(true))?;
//! assert!(!streams.can_read());
//! streams.receive(Message::Status(Status { input: 4, ..Status::default() }))?;
//! assert!(streams.can_read());
//!
//! // Input ends at offset 4 + 3 = 7. A poll can announce EOF even
//! // before the final data frame arrives.
//! streams.input(b"abc")?;
//! streams.input(b"")?;
//! streams.pump(now, |message| {
//!     assert!(matches!(message, Message::Poll([0, 0], Some(7)) | Message::Input(4, b"abc")));
//!     Ok(true)
//! })?;
//!
//! // The program exited. The final lengths arrived before the data.
//! streams.receive(Message::Status(Status {
//!     input: 7, input_closed: true, base: [0, 0],
//!     eof: [Some(3), Some(0)], exit: Some(Exit::Code(0)),
//! }))?;
//! streams.receive(Message::Output(Stdout, 0, b"abc"))?;
//! let mut queued = Vec::new();
//! streams.queue_output(Stdout, |bytes| {
//!     queued.extend_from_slice(bytes);
//!     Ok(true)
//! })?;
//! assert_eq!(queued, b"abc");
//!
//! // A short write of "a" leaves "bc" with the local writer. Only
//! // after that suffix reaches the destination can we send Finish.
//! streams.written(Stdout, 1)?;
//! streams.pump(now, |msg| {
//!     assert!(matches!(msg, Message::Poll([1, 0], Some(7))));
//!     Ok(true)
//! })?;
//! assert_eq!(streams.finished(), None);
//! streams.written(Stdout, 2)?;
//! assert_eq!(streams.finished(), Some(([3, 0], Exit::Code(0))));
//! # Ok::<(), anyhow::Error>(())
//! ```
//!
//! The [in-memory integration test](https://github.com/iqlusioninc/shellguard/blob/main/shellguard-server/tests/streams.rs)
//! drives both endpoints and drops the first stdout packet. Watch which
//! bytes the server still holds after each client poll.
//!
//! # Getting back online
//!
//! - After a [handover](crate::continuity), keep these streams and call
//!   [`Streams::resend`] with the new scope installed in your event loop.
//! - For a fresh `Recover` login, construct new streams with no argument
//!   bytes. Stdin stays closed. An explicit starting offset for each
//!   destination lets the client skip bytes it wrote just before losing
//!   contact. An omitted offset can repeat bytes if a poll was lost.

use crate::RETRY;
use alloc::vec::Vec;
use anyhow::{Result, bail, ensure};
use core::time::Duration;
use shellguard_protocol::{
    MAX_INPUT, SessionRequest,
    jobs::Request,
    pipe::{Exit, Message, Output, Receiver, Sender, Status},
};
use zeroize::Zeroizing;

struct Destination {
    // The receiver gives contiguous data to the local writer. Its offset
    // can run ahead of the last completed write by the queued byte count.
    pending: Receiver,
    committed: u64,
    eof: Option<u64>,
}

impl Destination {
    fn starting_at(base: u64) -> Self {
        Self {
            pending: Receiver::starting_at(base),
            committed: base,
            eof: None,
        }
    }
}

fn index(stream: Output) -> usize {
    match stream {
        Output::Stdout => 0,
        Output::Stderr => 1,
    }
}

/// Input, output, and poll state for an `Exec` or `Recover` request.
pub struct Streams {
    header: Zeroizing<Vec<u8>>,
    input: Sender,
    fin: Option<u64>,
    closed: bool,
    requested: [Option<u64>; 2],
    outputs: Option<[Destination; 2]>,
    result: Option<([u64; 2], Exit)>,
    sent: Option<([u64; 2], Option<u64>)>,
    next: Duration,
}

impl Streams {
    /// Supply the exact encoded argument prefix for `Exec`, or an empty
    /// buffer for `Recover`. Wait for the welcome before sending any frames.
    /// The two recovery offsets are ordered stdout, then stderr.
    ///
    /// Rejects an unrelated login operation, arguments that disagree with
    /// the signed command, or new arguments in a recovery request.
    pub fn new(request: SessionRequest, header: Vec<u8>) -> Result<Self> {
        let header = Zeroizing::new(header);
        let requested = match request {
            SessionRequest::Exec(spec) => {
                let _ = spec.decode_bytes(&header)?;
                [Some(0); 2]
            }
            SessionRequest::Recover(_, offsets)
            | SessionRequest::Jobs(Request::Recover(_, offsets)) => {
                ensure!(header.is_empty(), "unexpected arguments on recovery");
                offsets
            }
            _ => bail!("expected a command operation"),
        };
        let mut streams = Self {
            header,
            input: Sender::default(),
            fin: None,
            closed: matches!(
                request,
                SessionRequest::Recover(..) | SessionRequest::Jobs(Request::Recover(..))
            ),
            requested,
            outputs: None,
            result: None,
            sent: None,
            next: Duration::ZERO,
        };
        streams.fill_header();
        Ok(streams)
    }

    // The argument vector can exceed one send window. Refill it after
    // acknowledgments and keep stdin on a separate frame boundary.
    fn fill_header(&mut self) {
        if self.header.is_empty() {
            return;
        }

        // end() counts all bytes queued so far, even when the sender has
        // already released an acknowledged prefix. It indexes the original
        // argument vector directly until stdin is allowed to begin.
        while !self.input.full() && self.input.end() < self.header.len() as u64 {
            let rest = &self.header[self.input.end() as usize..];
            self.input.push(&rest[..rest.len().min(MAX_INPUT)]);
        }

        // base() is the first byte still owed. Only an acknowledgment
        // through the last NUL lets can_read() admit stdin.
        if self.input.base() >= self.header.len() as u64 {
            self.header = Zeroizing::default();
        }
    }

    /// Apply a message after validating the attachment scope, receiving
    /// binding, and current sending binding. Ignore output before the first
    /// status because the recovery offsets may still be unknown.
    pub fn receive(&mut self, message: Message<'_>) -> Result<()> {
        match message {
            Message::Status(Status {
                input,
                input_closed,
                base,
                eof,
                exit,
            }) => {
                // Recovery can start in the middle of a frame. Pin any
                // explicit positions before creating either writer. If a
                // position was omitted, accept the first retained offset.
                if self.outputs.is_none() {
                    ensure!(
                        self.requested
                            .iter()
                            .zip(base)
                            .all(|(n, start)| n.is_none_or(|n| n == start)),
                        "server changed requested output position"
                    );
                }

                // Status packets can arrive out of order. Initialize both
                // cursors once and preserve a known EOF across older reports.
                let outputs = self
                    .outputs
                    .get_or_insert_with(|| base.map(Destination::starting_at));
                for (output, end) in outputs.iter_mut().zip(eof) {
                    output.eof = output.eof.or(end);
                }

                // A closed input supersedes outstanding writes. Otherwise
                // a cumulative ACK frees send space for the next arguments.
                if input_closed && !self.closed {
                    self.closed = true;
                    self.input = Sender::default();
                    self.header = Zeroizing::default();
                } else if !self.closed {
                    self.input.acknowledge(input);
                    self.fill_header();
                }

                // Remember the target lengths and result now. Only the
                // local writers can establish that both lengths were met.
                if let ([Some(out), Some(err)], Some(exit)) = (eof, exit) {
                    self.result = Some(([out, err], exit));
                }
            }
            Message::Output(stream, offset, bytes) => {
                if let Some(outputs) = &mut self.outputs {
                    outputs[index(stream)].pending.insert(offset, bytes);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// True once the peer closes input, and from the start for recovery.
    pub fn input_closed(&self) -> bool {
        self.closed
    }

    /// Read at most [`MAX_INPUT`] bytes of stdin only when this returns true.
    /// In particular, wait until the server acknowledges the entire prefix.
    pub fn can_read(&self) -> bool {
        !self.closed && self.fin.is_none() && self.header.is_empty() && !self.input.full()
    }

    /// Queue one read of stdin. An empty read marks permanent EOF.
    /// On a nonblocking read that would block, skip this call. Report
    /// EOF only when no further bytes can arrive.
    pub fn input(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(self.can_read(), "command input is not ready");
        ensure!(bytes.len() <= MAX_INPUT, "command input frame too large");
        if bytes.is_empty() {
            self.fin = Some(self.input.end());
        } else {
            self.input.push(bytes);
        }
        Ok(())
    }

    /// Both starting positions are known and local writers can be opened.
    pub fn outputs_ready(&self) -> bool {
        self.outputs.is_some()
    }

    /// Offer contiguous frames to a bounded writer queue in stream order.
    /// Return false to leave the current frame pending. Report completed
    /// writes separately with [`Self::written`], including for synchronous I/O.
    pub fn queue_output(
        &mut self,
        stream: Output,
        mut enqueue: impl FnMut(&[u8]) -> Result<bool>,
    ) -> Result<()> {
        if let Some(outputs) = &mut self.outputs {
            let output = &mut outputs[index(stream)];
            while let Some(bytes) = output.pending.front() {
                if !enqueue(bytes)? {
                    break;
                }
                output.pending.advance();
            }
        }
        Ok(())
    }

    /// Commit the next `count` original stream bytes in order. Exclude
    /// escaping applied locally, including any extra terminal bytes.
    /// Report just the written prefix after a short write and keep
    /// its unwritten suffix in the local writer.
    pub fn written(&mut self, stream: Output, count: usize) -> Result<()> {
        let Some(outputs) = &mut self.outputs else {
            bail!("command output is not ready");
        };
        let output = &mut outputs[index(stream)];

        // Both positions are absolute, even on recovery. Their difference
        // gives the only bytes that the writer can confirm on this stream.
        ensure!(
            count as u64 <= output.pending.offset() - output.committed,
            "write exceeds queued command output"
        );
        output.committed += count as u64;
        Ok(())
    }

    /// Close this destination once all its bytes have been written, even
    /// if stdin or the other output stream remains active.
    pub fn output_closed(&self, stream: Output) -> bool {
        self.outputs.as_ref().is_some_and(|outputs| {
            let output = &outputs[index(stream)];
            output.eof == Some(output.committed)
        })
    }

    fn acks(&self) -> [u64; 2] {
        self.outputs.as_ref().map_or([0; 2], |outputs| {
            outputs.each_ref().map(|output| output.committed)
        })
    }

    /// Return the offsets for `Finish` and the exit reason only after both
    /// outputs have reached their final lengths. The host sends
    /// [`Message::Finish`] with these offsets. Loss of that final receipt
    /// does not invalidate the result already held here.
    pub fn finished(&self) -> Option<([u64; 2], Exit)> {
        self.result.filter(|(ends, _)| *ends == self.acks())
    }

    /// After a confirmed handover, poll immediately and resend outstanding
    /// input at its original offsets under the new scope.
    pub fn resend(&mut self) {
        self.input.resend();
        self.next = Duration::ZERO;
    }

    /// Sample after [Self::pump] or [Self::ping_due] in the same clock.
    /// With the approved sending binding, also allow for input retries
    /// and unsent frames left over after a bounded turn. With no binding
    /// only the probe timer can make progress.
    pub fn deadline(&self, ready: bool) -> Duration {
        if ready && !self.closed {
            self.input
                .deadline()
                .map_or(self.next, |t| self.next.min(t))
        } else {
            self.next
        }
    }

    /// When the transport has no sending binding, use the next poll
    /// interval for a ping instead. Returns true when a ping is due.
    pub fn ping_due(&mut self, now: Duration) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now.saturating_add(RETRY);
        true
    }

    /// Send polls on changes and periodically, then offer eligible input
    /// frames. Use one monotonic clock origin across handovers. Return true
    /// when the transport sent the frame on the approved binding. A deferred
    /// input stops the batch and stays eligible for the next turn. A deferred
    /// poll is retried at the usual interval or when its contents change.
    pub fn pump(
        &mut self,
        now: Duration,
        mut send: impl FnMut(Message<'_>) -> Result<bool>,
    ) -> Result<()> {
        // A changed ACK or input length is useful immediately. Periodic
        // repeats repair a lost poll even when all three streams go quiet.
        let acks = self.acks();
        if now >= self.next || self.sent != Some((acks, self.fin)) {
            send(Message::Poll(acks, self.fin))?;
            self.sent = Some((acks, self.fin));
            self.next = now.saturating_add(RETRY);
        }

        // Each input frame has its own retransmission timer. An unchanged
        // poll and even an announced EOF can coexist with a missing frame.
        if !self.closed {
            self.input
                .pump_at(now, |offset, bytes| send(Message::Input(offset, bytes)))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use shellguard_protocol::pipe::{
        Command, MAX_ARGS,
        Output::{Stderr, Stdout},
        WINDOW,
    };

    #[test]
    fn an_input_retry_wakes_before_the_poll_only_when_ready() -> Result<()> {
        let (spec, header) = Command::encode_bytes("job".parse().unwrap(), &[b"cat"], 10)?;
        let mut streams = Streams::new(SessionRequest::Exec(spec), header)?;
        let now = Duration::from_secs(4);
        assert!(streams.ping_due(now));
        assert_eq!(streams.deadline(false), now + RETRY);
        assert_eq!(streams.deadline(true), Duration::ZERO);
        streams.pump(now, |_| Ok(true))?;
        assert_eq!(streams.deadline(true), now + Duration::from_millis(150));
        assert_eq!(streams.deadline(false), now + RETRY);
        streams.receive(Message::Status(Status {
            input: spec.length.into(),
            ..Status::default()
        }))?;
        assert_eq!(streams.deadline(true), now + RETRY);
        streams.resend();
        assert_eq!(streams.deadline(true), Duration::ZERO);
        Ok(())
    }

    #[test]
    fn deferred_prefix_cannot_release_stdin() -> Result<()> {
        let (spec, header) = Command::encode_bytes("job".parse().unwrap(), &[b"cat"], 10)?;
        let request = SessionRequest::Exec(spec);
        assert!(Streams::new(request, b"bat\0".to_vec()).is_err());
        let mut streams = Streams::new(request, header)?;
        streams.pump(Duration::ZERO, |_| Ok(false))?;
        streams.receive(Message::Status(Status {
            input: spec.length.into(),
            ..Status::default()
        }))?;
        assert!(!streams.can_read());
        let mut retries = 0;
        streams.pump(Duration::ZERO, |message| {
            assert!(matches!(message, Message::Input(0, b"cat\0")));
            retries += 1;
            Ok(true)
        })?;
        assert_eq!(retries, 1);
        Ok(())
    }

    #[test]
    fn wait_for_all_arguments_and_retry_only_outstanding_input() -> Result<()> {
        let program = vec![b'x'; MAX_ARGS - 1];
        let (spec, header) = Command::encode_bytes("job".parse().unwrap(), &[&program], 10)?;
        let mut streams = Streams::new(SessionRequest::Exec(spec), header.clone())?;
        assert!(streams.input(b"early").is_err());
        let mut received = Vec::new();
        while received.len() < MAX_ARGS {
            let before = received.len();
            streams.pump(Duration::ZERO, |message| {
                if let Message::Input(offset, bytes) = message {
                    assert_eq!(offset, received.len() as u64);
                    received.extend_from_slice(bytes);
                }
                Ok(true)
            })?;
            assert!(received.len() > before);
            assert!(!streams.can_read());
            streams.receive(Message::Status(Status {
                input: received.len() as u64,
                ..Status::default()
            }))?;
        }
        assert_eq!(received, header);
        assert!(streams.can_read());
        assert!(streams.input(&[0; MAX_INPUT + 1]).is_err());
        streams.input(b"abc")?;
        streams.input(b"")?;
        assert!(!streams.can_read());
        let start = MAX_ARGS as u64;
        let mut sent = Vec::new();
        let mut polls = Vec::new();
        for _ in 0..2 {
            streams.pump(Duration::ZERO, |message| {
                match message {
                    Message::Input(offset, bytes) => sent.push((offset, bytes.to_vec())),
                    Message::Poll(acks, fin) => polls.push((acks, fin)),
                    _ => panic!("unexpected message"),
                }
                Ok(true)
            })?;
            streams.pump(Duration::ZERO, |_| panic!("early retry"))?;
            streams.receive(Message::Status(Status {
                input: start + 1,
                ..Status::default()
            }))?;
            streams.resend();
        }
        assert_eq!(
            sent,
            [(start, b"abc".to_vec()), (start + 1, b"bc".to_vec())]
        );
        assert_eq!(polls, [([0, 0], Some(start + 3)); 2]);
        Ok(())
    }

    #[test]
    fn closed_input_stays_closed_with_a_full_window() -> Result<()> {
        let (spec, header) = Command::encode_bytes("job".parse().unwrap(), &[b"cat"], 10)?;
        let mut streams = Streams::new(SessionRequest::Exec(spec), header)?;
        streams.pump(Duration::ZERO, |_| Ok(true))?;
        let accepted = Status {
            input: spec.length.into(),
            ..Status::default()
        };
        streams.receive(Message::Status(accepted))?;
        for _ in 0..WINDOW {
            streams.input(b"x")?;
        }
        assert!(!streams.can_read());
        streams.receive(Message::Status(Status {
            input_closed: true,
            ..accepted
        }))?;
        streams.receive(Message::Status(accepted))?;
        assert!(streams.input_closed());
        assert!(!streams.can_read());
        streams.pump(Duration::ZERO, |_| panic!("sent input after close"))?;
        assert!(!streams.ping_due(Duration::ZERO));
        assert!(streams.ping_due(RETRY));
        assert!(!streams.ping_due(RETRY));
        let mut polls = 0;
        streams.pump(RETRY * 2, |message| {
            assert!(matches!(message, Message::Poll([0, 0], None)));
            polls += 1;
            Ok(true)
        })?;
        assert_eq!(polls, 1);
        Ok(())
    }

    #[test]
    fn recover_pins_offsets_and_waits_for_both_writes() -> Result<()> {
        let request = SessionRequest::Recover("job".parse().unwrap(), [Some(7), None]);
        let mut streams = Streams::new(request, Vec::new())?;
        assert!(!streams.can_read());
        streams.receive(Message::Output(Stdout, 7, b"early"))?;
        assert!(streams.receive(Message::Status(Status::default())).is_err());
        assert!(!streams.outputs_ready());
        streams.pump(Duration::ZERO, |message| {
            assert!(matches!(message, Message::Poll([0, 0], None)));
            Ok(true)
        })?;

        streams.receive(Message::Status(Status {
            base: [7, 18],
            eof: [Some(10), Some(19)],
            exit: Some(Exit::Code(42)),
            ..Status::default()
        }))?;
        streams.receive(Message::Output(Stdout, 8, b"bc"))?;
        streams.queue_output(Stdout, |_| panic!("missing prefix"))?;
        streams.receive(Message::Output(Stdout, 7, b"a"))?;
        streams.queue_output(Stdout, |_| Ok(false))?;
        assert!(streams.written(Stdout, 1).is_err());
        streams.receive(Message::Output(Stderr, 18, b"!"))?;
        streams.queue_output(Stderr, |bytes| {
            assert_eq!(bytes, b"!");
            Ok(true)
        })?;
        streams.written(Stderr, 1)?;
        assert!(streams.output_closed(Stderr));
        assert!(!streams.output_closed(Stdout));

        let mut queued = Vec::new();
        streams.queue_output(Stdout, |bytes| {
            queued.extend_from_slice(bytes);
            Ok(true)
        })?;
        assert_eq!(queued, b"abc");
        streams.written(Stdout, 1)?;
        streams.receive(Message::Status(Status::default()))?;
        streams.resend();
        let mut polls = Vec::new();
        streams.pump(Duration::ZERO, |message| {
            let Message::Poll(acks, None) = message else {
                panic!("unexpected recovery traffic");
            };
            polls.push(acks);
            Ok(true)
        })?;
        assert_eq!(polls, [[8, 19]]);
        assert!(streams.finished().is_none());
        streams.written(Stdout, 2)?;
        assert!(streams.output_closed(Stdout));
        assert_eq!(streams.finished(), Some(([10, 19], Exit::Code(42))));
        Ok(())
    }
}
