//! One authenticated non-PTY command, from reservation through recovery.
//!
//! The caller authorizes each attachment and supplies a monotonic clock,
//! nonblocking process I/O, and a checked launch operation. Keep the same
//! [`Job`] across handovers. Recovery requires fresh authorization and
//! discards pending stdin. Dropping a job initiates process cancellation.

use alloc::vec::Vec;
use anyhow::{Context, Result, ensure};
use core::time::Duration;
use shellguard_protocol::{
    MAX_INPUT, SessionName,
    pipe::{Command, Exit, Message, OUTPUTS, Output, Receiver, Sender, Status},
};
use zeroize::Zeroizing;

const RETENTION: Duration = Duration::from_secs(300);
const HEARTBEAT: Duration = Duration::from_millis(180);

/// Result of a nonblocking read or write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transfer {
    /// Retry later without changing any cursor.
    Pending,
    /// EOF on output, or the command stopped accepting input.
    Closed,
    /// Number of bytes transferred, from one through the buffer length.
    Progress(usize),
}

/// Launched process with independent stdin, stdout, and stderr.
/// Dropping this handle must initiate cancellation if still running.
pub trait Process {
    /// Write to the child's stdin.
    fn write(&mut self, bytes: &[u8]) -> Result<Transfer>;

    /// Close stdin. Repeated calls must be harmless.
    fn close_input(&mut self);

    /// Read from the selected output.
    fn read(&mut self, stream: Output, buf: &mut [u8]) -> Result<Transfer>;

    /// Collect the result when available, independently of output EOFs.
    fn try_wait(&mut self) -> Result<Option<Exit>>;
}

/// Effect of an authenticated inbound message on the attachment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Receipt {
    /// Input or a poll, including duplicates. Refresh the contact timer.
    Contact,
    /// An invalid finish or a message for the other direction.
    Ignored,
    /// A cancellation or complete receipt. Drop the job and acknowledge closure.
    Close,
}

/// Bounded stream windows and process state for one signed command.
pub struct Job<P> {
    spec: Command,
    header: Zeroizing<Vec<u8>>,
    input: Receiver,
    written: usize,
    fin: Option<u64>,
    input_closed: bool,
    child: Option<P>,
    deadline: Duration,
    output: [Sender; 2],
    eof: [Option<u64>; 2],
    exit: Option<Exit>,
    last: Option<(Status, Duration)>,
}

impl<P: Process> Job<P> {
    /// Reserve the command. Argument transfer consumes the same budget as
    /// execution and output collection.
    pub fn new(spec: Command, now: Duration) -> Result<Self> {
        ensure!(spec.valid(), "invalid command limits");
        let deadline = now
            .checked_add(Duration::from_secs(spec.seconds.into()))
            .context("command deadline overflow")?;
        Ok(Self {
            spec,
            header: Zeroizing::default(),
            input: Receiver::default(),
            written: 0,
            fin: None,
            input_closed: false,
            child: None,
            deadline,
            output: Default::default(),
            eof: [None; 2],
            exit: None,
            last: None,
        })
    }

    /// Absolute deadline for admission and dispatch, unchanged by recovery.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Borrow the process for platform-specific supervision.
    pub fn process_mut(&mut self) -> Option<&mut P> {
        self.child.as_mut()
    }

    /// Should the caller discard this job after `quiet` without contact?
    /// A timeout before the full argv can never make a reservation recoverable.
    pub fn abandoned(&self, quiet: Duration) -> bool {
        let limit = if self.input.offset() < u64::from(self.spec.length) {
            Duration::from_secs(15)
        } else {
            RETENTION
        };
        quiet >= limit
    }

    /// Retire stdin and discard any unwritten suffix without acknowledging it.
    pub fn close_input(&mut self) {
        if let Some(child) = &mut self.child {
            child.close_input();
        }
        self.input_closed = true;
        self.header = Zeroizing::default();
        self.input = Receiver::starting_at(self.input.offset());
        self.written = 0;
    }

    /// Apply an authorized recovery. Validate both cursors before releasing
    /// either prefix. The new client cannot replay a partial write safely.
    pub fn recover(&mut self, id: SessionName, offsets: [Option<u64>; 2]) -> bool {
        if self.spec.id != id
            || self.input.offset() < u64::from(self.spec.length)
            || self.child.is_none() && self.exit.is_none()
            || self
                .output
                .iter()
                .zip(offsets)
                .any(|(s, n)| n.is_some_and(|n| !s.can_resume(n)))
        {
            return false;
        }
        for (stream, offset) in self.output.iter_mut().zip(offsets) {
            if let Some(n) = offset {
                stream.acknowledge(n);
            }
            stream.resend();
        }
        self.close_input();
        self.last = None;
        true
    }

    /// Publish the result only when both output lengths are known.
    pub fn status(&self) -> Status {
        Status {
            input: self.input.offset(),
            input_closed: self.input_closed,
            base: self.output.each_ref().map(Sender::base),
            eof: self.eof,
            exit: self.exit.filter(|_| self.eof.iter().all(Option::is_some)),
        }
    }

    /// Accept a message on the current authorized attachment.
    pub fn receive(&mut self, msg: Message<'_>) -> Receipt {
        match msg {
            Message::Input(offset, bytes) => {
                if !self.input_closed {
                    self.input.insert(offset, bytes);
                }
            }
            Message::Poll(acks, fin) => {
                for (stream, ack) in self.output.iter_mut().zip(acks) {
                    stream.acknowledge(ack);
                }
                if let Some(end) = fin
                    && end >= self.input.offset().max(self.spec.length.into())
                {
                    self.fin.get_or_insert(end);
                }
            }
            Message::Finish(acks) => {
                return if self.exit.is_some()
                    && self.eof == acks.map(Some)
                    && self.output.iter().zip(acks).all(|(s, n)| s.can_resume(n))
                {
                    Receipt::Close
                } else {
                    Receipt::Ignored
                };
            }
            Message::Cancel => return Receipt::Close,
            Message::Status(_) | Message::Output(..) => return Receipt::Ignored,
        }
        Receipt::Contact
    }

    /// Advance the command, even when no attachment is live. Only a live
    /// grant permits consuming another input frame or launching a child.
    ///
    /// Supply the reservation clock and recheck the grant and deadline in
    /// `launch` at dispatch. Its arguments are the signed command, validated
    /// argv bytes, and absolute deadline. Return `Ok(None)` only for a definite
    /// refusal. An error leaves execution uncertain and never triggers a retry.
    pub fn poll(
        &mut self,
        mut now: impl FnMut() -> Result<Duration>,
        mut live: impl FnMut() -> bool,
        launch: impl FnMut(Command, &[u8], Duration) -> Result<Option<P>>,
    ) {
        if self.status().exit.is_some() {
            return;
        }
        if let Some(exit) = self.deadline_failure(now()) {
            self.stop(exit);
            return;
        }
        if !self.input_closed
            && let Err(failure) = self.write(&mut now, &mut live, launch)
        {
            self.stop(self.deadline_failure(now()).unwrap_or(failure));
            return;
        }
        if self.drain().is_err() {
            self.stop(Exit::IoError);
        }
    }

    fn deadline_failure(&self, now: Result<Duration>) -> Option<Exit> {
        match now {
            Ok(now) if now < self.deadline => None,
            Ok(_) => Some(Exit::TimedOut),
            Err(_) => Some(Exit::IoError),
        }
    }

    fn write(
        &mut self,
        now: &mut impl FnMut() -> Result<Duration>,
        live: &mut impl FnMut() -> bool,
        mut launch: impl FnMut(Command, &[u8], Duration) -> Result<Option<P>>,
    ) -> Result<(), Exit> {
        while let Some(bytes) = self.input.front() {
            if let Some(exit) = self.deadline_failure(now()) {
                return Err(exit);
            }
            if !live() {
                return Ok(());
            }
            let end = self.input.offset() + bytes.len() as u64;
            if self.fin.is_some_and(|n| end > n) {
                return Err(if self.child.is_some() {
                    Exit::IoError
                } else {
                    Exit::LaunchFailed
                });
            }
            let Some(child) = &mut self.child else {
                if end > self.spec.length.into() {
                    return Err(Exit::LaunchFailed);
                }
                self.header.extend_from_slice(bytes);
                self.input.advance();
                if end == self.spec.length.into() {
                    let argv = core::mem::take(&mut self.header);
                    let _ = self
                        .spec
                        .decode_bytes(&argv)
                        .map_err(|_| Exit::LaunchFailed)?;
                    let child = launch(self.spec, &argv, self.deadline)
                        .map_err(|_| Exit::IoError)?
                        .ok_or(Exit::LaunchFailed)?;
                    self.child = Some(child);
                }
                continue;
            };
            let pending = &bytes[self.written..];
            match child.write(pending).map_err(|_| Exit::IoError)? {
                Transfer::Pending => return Ok(()),
                Transfer::Closed => {
                    self.close_input();
                    return Ok(());
                }
                Transfer::Progress(n) if n > 0 && n <= pending.len() => self.written += n,
                Transfer::Progress(_) => return Err(Exit::IoError),
            }
            if self.written < bytes.len() {
                return Ok(());
            }
            self.input.advance();
            self.written = 0;
        }
        if self.fin == Some(self.input.offset()) && live() {
            self.close_input();
        }
        Ok(())
    }

    fn drain(&mut self) -> Result<()> {
        let Some(child) = &mut self.child else {
            return Ok(());
        };
        // The process and its two writers have independent lifetimes. Even
        // after wait reports exit there may be data in either pipe.
        for ((queue, eof), stream) in self.output.iter_mut().zip(&mut self.eof).zip(OUTPUTS) {
            let mut buf = Zeroizing::new([0; MAX_INPUT]);
            while eof.is_none() && !queue.full() {
                match child.read(stream, &mut buf[..])? {
                    Transfer::Pending => break,
                    Transfer::Closed => *eof = Some(queue.end()),
                    Transfer::Progress(n) => {
                        ensure!((1..=buf.len()).contains(&n), "invalid pipe read");
                        queue.push(&buf[..n]);
                    }
                }
            }
        }
        if self.exit.is_none()
            && let Some(status) = child.try_wait()?
        {
            self.close_input();
            self.exit = Some(status);
        }
        Ok(())
    }

    /// Offer status and eligible frames on a confirmed, live attachment.
    /// Use a monotonic clock for retries. Return true only for actual sends.
    pub fn send(
        &mut self,
        now: Duration,
        mut send: impl FnMut(Message<'_>) -> Result<bool>,
    ) -> Result<()> {
        let status = self.status();
        if self
            .last
            .is_none_or(|(prev, at)| status != prev || now.saturating_sub(at) >= HEARTBEAT)
            && send(Message::Status(status))?
        {
            self.last = Some((status, now));
        }
        for (stream, name) in self.output.iter_mut().zip(OUTPUTS) {
            stream.pump_at(now, |offset, bytes| {
                send(Message::Output(name, offset, bytes))
            })?;
        }
        Ok(())
    }

    fn stop(&mut self, reason: Exit) {
        self.child.take();
        self.close_input();
        self.exit = Some(reason);
        self.eof = self.output.each_ref().map(|s| Some(s.end()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_protocol::pipe::WINDOW;

    const START: Duration = Duration::from_secs(500);

    #[derive(Default)]
    struct Child {
        stdin: Vec<u8>,
        closed: bool,
        frames: [usize; 2],
        eof: [bool; 2],
        exit: Option<Exit>,
    }

    impl Process for Child {
        fn write(&mut self, bytes: &[u8]) -> Result<Transfer> {
            assert!(!self.closed);
            self.stdin.push(bytes[0]);
            Ok(Transfer::Progress(1))
        }

        fn close_input(&mut self) {
            self.closed = true;
        }

        fn read(&mut self, stream: Output, buf: &mut [u8]) -> Result<Transfer> {
            let i = stream as usize;
            if self.frames[i] > 0 {
                self.frames[i] -= 1;
                buf[..4].copy_from_slice(b"data");
                Ok(Transfer::Progress(4))
            } else if self.eof[i] {
                Ok(Transfer::Closed)
            } else {
                Ok(Transfer::Pending)
            }
        }

        fn try_wait(&mut self) -> Result<Option<Exit>> {
            Ok(self.exit.take())
        }
    }

    fn no_launch(_: Command, _: &[u8], _: Duration) -> Result<Option<Child>> {
        panic!("unexpected launch")
    }

    #[test]
    fn a_short_timeout_does_not_extend_an_incomplete_launch() -> Result<()> {
        let name = "missing".parse().unwrap();
        let (spec, _) = Command::encode_bytes(name, &[b"true"], 1)?;
        let mut job = Job::new(spec, START)?;
        // No confirmation or input arrived. The lost-Welcome limit still
        // applies once the one-second command budget has expired.
        job.poll(|| Ok(START + Duration::from_secs(1)), || false, no_launch);
        assert_eq!(job.status().exit, Some(Exit::TimedOut));
        assert!(!job.recover(name, [None; 2]));
        assert!(!job.abandoned(Duration::from_secs(14)));
        assert!(job.abandoned(Duration::from_secs(15)));
        Ok(())
    }

    #[test]
    fn argument_transfer_does_not_restart_the_runtime_budget() -> Result<()> {
        let name = "slow".parse().unwrap();
        let (spec, argv) = Command::encode_bytes(name, &[b"true"], 60)?;
        let mut job = Job::new(spec, START)?;
        assert_eq!(job.receive(Message::Input(0, &argv[..1])), Receipt::Contact);
        job.poll(|| Ok(START), || true, no_launch);
        assert_eq!(job.status().input, 1);

        // A suspended interval consumes the remaining budget before the
        // last fragment arrives. A fresh duration at dispatch would run it.
        assert_eq!(job.receive(Message::Input(1, &argv[1..])), Receipt::Contact);
        job.poll(|| Ok(START + Duration::from_secs(60)), || true, no_launch);
        assert_eq!(job.status().exit, Some(Exit::TimedOut));
        assert!(job.process_mut().is_none());
        assert_eq!(job.status().input, 1);
        assert!(!job.recover(name, [None; 2]));
        Ok(())
    }

    #[test]
    fn both_output_cursors_must_be_recoverable_before_either_moves() -> Result<()> {
        let name = "task".parse().unwrap();
        let (spec, argv) = Command::encode_bytes(name, &[b"true"], 10)?;
        let mut job = Job::new(spec, START)?;
        assert_eq!(job.receive(Message::Input(0, &argv)), Receipt::Contact);
        job.poll(
            || Ok(START),
            || true,
            |_, _, _| {
                Ok(Some(Child {
                    frames: [1; 2],
                    eof: [true; 2],
                    exit: Some(Exit::Code(7)),
                    ..Child::default()
                }))
            },
        );
        assert_eq!(job.receive(Message::Finish([4, 4])), Receipt::Ignored);
        job.send(START, |_| Ok(true))?;
        assert!(!job.recover(name, [Some(2), Some(5)]));
        assert_eq!(job.status().base, [0, 0]);
        let original_end = job.deadline();
        assert!(job.recover(name, [Some(2), Some(1)]));
        assert_eq!(job.deadline(), original_end);
        assert_eq!(job.status().base, [2, 1]);
        let mut sent = [false; 2];
        job.send(START, |msg| {
            if let Message::Output(stream, offset, data) = msg {
                assert_eq!(data, &b"data"[offset as usize..]);
                sent[stream as usize] = true;
            }
            Ok(true)
        })?;
        assert_eq!(sent, [true; 2]);
        assert_eq!(job.receive(Message::Finish([4, 3])), Receipt::Ignored);
        assert_eq!(job.receive(Message::Finish([4, 4])), Receipt::Close);
        assert!(!job.abandoned(Duration::from_secs(15)));
        assert!(job.abandoned(RETENTION));
        Ok(())
    }

    #[test]
    fn a_lost_launch_reply_is_never_retried_or_reported_as_refusal() -> Result<()> {
        let name = "task".parse().unwrap();
        let (spec, argv) = Command::encode_bytes(name, &[b"true"], 10)?;
        for outcome in [Exit::IoError, Exit::LaunchFailed] {
            let mut job = Job::new(spec, START)?;
            assert_eq!(job.receive(Message::Input(0, &argv)), Receipt::Contact);
            job.poll(
                || Ok(START),
                || true,
                |_, _, _| {
                    if outcome == Exit::IoError {
                        anyhow::bail!("lost reply");
                    }
                    Ok(None)
                },
            );
            assert_eq!(job.status().exit, Some(outcome));
            assert!(job.recover(name, [None; 2]));
            assert_eq!(job.receive(Message::Input(0, &argv)), Receipt::Contact);
            job.poll(|| Ok(START), || true, no_launch);
            assert_eq!(job.status().exit, Some(outcome));
        }
        Ok(())
    }

    #[test]
    fn short_writes_keep_the_suffix_until_recovery_retires_input() -> Result<()> {
        let name = "task".parse().unwrap();
        let (spec, argv) = Command::encode_bytes(name, &[b"cat"], 10)?;
        let mut job = Job::new(spec, START)?;
        let end = u64::from(spec.length);
        assert_eq!(job.receive(Message::Input(end, b"abc")), Receipt::Contact);
        assert_eq!(job.receive(Message::Input(0, &argv)), Receipt::Contact);
        job.poll(|| Ok(START), || false, no_launch);
        assert_eq!(job.status().input, 0);
        job.poll(
            || Ok(START),
            || true,
            |command, bytes, deadline| {
                assert_eq!(command, spec);
                assert_eq!(bytes, argv);
                assert_eq!(deadline, START + Duration::from_secs(10));
                Ok(Some(Child::default()))
            },
        );
        assert_eq!(job.status().input, end);
        assert_eq!(job.receive(Message::Input(end, b"xyz")), Receipt::Contact);
        job.poll(|| Ok(START), || true, no_launch);
        assert_eq!(job.process_mut().unwrap().stdin, b"ab");
        assert!(!job.recover(name, [None, Some(1)]));
        assert!(!job.process_mut().unwrap().closed);
        assert!(job.recover(name, [None; 2]));
        assert!(job.process_mut().unwrap().closed);
        job.poll(|| Ok(START), || true, no_launch);
        assert_eq!(job.process_mut().unwrap().stdin, b"ab");
        assert_eq!(job.status().input, end);
        assert!(job.status().input_closed);
        Ok(())
    }

    #[test]
    fn early_fin_waits_for_the_complete_local_write() -> Result<()> {
        let (spec, argv) = Command::encode_bytes("task".parse().unwrap(), &[b"cat"], 10)?;
        let mut job = Job::new(spec, START)?;
        let end = u64::from(spec.length);
        // Ignore the invalid length and latch the first valid one.
        for fin in [end - 1, end + 2, end] {
            assert_eq!(
                job.receive(Message::Poll([0; 2], Some(fin))),
                Receipt::Contact
            );
        }
        assert_eq!(job.receive(Message::Input(0, &argv)), Receipt::Contact);
        assert_eq!(job.receive(Message::Input(end, b"ab")), Receipt::Contact);
        job.poll(|| Ok(START), || true, |_, _, _| Ok(Some(Child::default())));
        assert_eq!(job.status().input, end);
        assert!(!job.status().input_closed);
        job.poll(|| Ok(START), || true, no_launch);
        assert_eq!(job.status().input, end + 2);
        assert!(job.status().input_closed);
        let child = job.process_mut().unwrap();
        assert_eq!(child.stdin, b"ab");
        assert!(child.closed);
        Ok(())
    }

    #[test]
    fn full_stdout_still_drains_stderr_and_waits_for_both_eofs() -> Result<()> {
        let (spec, argv) = Command::encode_bytes("task".parse().unwrap(), &[b"true"], 10)?;
        let mut job = Job::new(spec, START)?;
        assert_eq!(job.receive(Message::Input(0, &argv)), Receipt::Contact);
        job.poll(
            || Ok(START),
            || true,
            |_, _, _| {
                Ok(Some(Child {
                    frames: [WINDOW + 1, 1],
                    eof: [true; 2],
                    exit: Some(Exit::Code(0)),
                    ..Child::default()
                }))
            },
        );
        assert_eq!(job.process_mut().unwrap().frames, [1, 0]);
        assert_eq!(job.status().eof, [None, Some(4)]);
        assert_eq!(job.status().exit, None);
        assert!(job.status().input_closed);
        job.send(START, |_| Ok(true))?;
        assert_eq!(job.receive(Message::Poll([8, 4], None)), Receipt::Contact);
        job.poll(|| Ok(START), || false, no_launch);
        assert_eq!(job.status().eof, [Some((WINDOW + 1) as u64 * 4), Some(4)]);
        assert_eq!(job.status().exit, Some(Exit::Code(0)));
        Ok(())
    }
}
