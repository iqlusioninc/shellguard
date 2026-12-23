//! One authenticated non-PTY command, from reservation through recovery.
//!
//! The caller authorizes each attachment and supplies a monotonic clock,
//! nonblocking process I/O, and a checked launch operation. Keep the same
//! [`Job`] across handovers. Recovery requires fresh authorization and
//! discards pending stdin. Dropping a job initiates process cancellation.
//!
//! # Follow a command through the listener
//!
//! An interactive viewer wants the latest screen. A command that produces
//! a file needs every byte of stdout, even while stderr is busy. Keep three
//! independent byte positions. Each position names the **next** byte and
//! acknowledges the prefix before it. Output pairs always put stdout first.
//!
//! 1. After authorizing `Exec`, reserve a [`Job::new`]. Its welcome permits
//!    the client to upload the exact argument vector committed to by the
//!    signature. Only the host's launch callback can start a process.
//! 2. Route authorized [`Message`] values through [`Job::receive`]. Use its
//!    [`Receipt`] to update contact or close the attachment. Call [`Job::poll`]
//!    regularly, including between packets. This is where pending bytes
//!    reach the process and the deadline is enforced.
//! 3. On a confirmed, live attachment, call [`Job::send`] to report progress
//!    and transmit buffered output. A full output window pauses reads from
//!    that pipe. The other output and the deadline can still progress.
//! 4. Keep the job until completion is acknowledged, cancellation, or
//!    cleanup under the host's retention policy. A fresh [`Job::recover`]
//!    can collect output but closes stdin. A transport [handover](crate::handover)
//!    preserves the existing reader and writer instead.
//!
//! For example, `cat` takes four bytes of argument data including its NUL.
//! With one three-byte input frame and a child accepting one byte per write,
//! the server reports input offsets 4, 4, then 7. If the output datagram
//! is lost, the viewer may learn the exit code and both output lengths
//! before seeing any data. The [in-memory test][streams] drives both ends
//! of this exchange with a simulated process.
//!
//! [streams]: https://github.com/iqlusioninc/shellguard/blob/main/shellguard-server/tests/streams.rs

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use anyhow::{Context, Result, ensure};
use core::time::Duration;
use shellguard_protocol::{
    MAX_INPUT, SessionName,
    jobs::{ObserveMessage, ObserveStatus, Termination},
    pipe::{Command, Exit, Message, OUTPUTS, Output, Receiver, Sender, Status, WINDOW},
};
use zeroize::Zeroizing;

const RETENTION: Duration = Duration::from_secs(300);
const HEARTBEAT: Duration = Duration::from_millis(180);
const OBSERVER_RETRY: Duration = Duration::from_millis(150);

struct LogFrame {
    offset: u64,
    bytes: Zeroizing<Vec<u8>>,
}

/// Bounded FIFO output log retained exclusively for read-only observers.
/// Eviction advances `base` without ever applying backpressure to the child.
#[derive(Default)]
struct Log {
    limit: usize,
    base: u64,
    end: u64,
    bytes: usize,
    frames: VecDeque<LogFrame>,
}

impl Log {
    fn with_limit(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    fn base(&self) -> u64 {
        self.base
    }

    fn end(&self) -> u64 {
        self.end
    }

    fn push(&mut self, bytes: &[u8]) {
        let len = bytes.len();
        let end = self.end.saturating_add(len as u64);
        if self.limit == 0 || len > self.limit {
            self.frames.clear();
            self.bytes = 0;
            self.end = end;
            self.base = end;
            return;
        }
        self.frames.push_back(LogFrame {
            offset: self.end,
            bytes: Zeroizing::new(bytes.to_vec()),
        });
        self.end = end;
        self.bytes += len;
        while self.bytes > self.limit {
            let Some(old) = self.frames.pop_front() else {
                break;
            };
            self.bytes -= old.bytes.len();
            self.base = old.offset.saturating_add(old.bytes.len() as u64);
        }
    }

    fn chunk_at(&self, offset: u64) -> Option<&[u8]> {
        if offset < self.base || offset >= self.end {
            return None;
        }
        let idx = self
            .frames
            .binary_search_by(|f| {
                let end = f.offset + f.bytes.len() as u64;
                if offset < f.offset {
                    core::cmp::Ordering::Greater
                } else if offset >= end {
                    core::cmp::Ordering::Less
                } else {
                    core::cmp::Ordering::Equal
                }
            })
            .ok()?;
        let frame = &self.frames[idx];
        let start = (offset - frame.offset) as usize;
        Some(&frame.bytes[start..])
    }
}

/// Effect of an authenticated observer message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ObserveReceipt {
    Contact,
    Ignored,
    Leave,
}

/// Outcome of opening an observer attachment against a dispatched job.
pub enum ObserveOpen {
    Ready(Box<Observer>),
    Forbidden,
    Gap([u64; 2]),
    Unavailable,
}

struct StreamCursor {
    floor: u64,
    cursor: u64,
    sent: u64,
    next: u64,
    inflight: VecDeque<(u64, usize, Option<Duration>)>,
    gap: Option<u64>,
}

impl StreamCursor {
    fn starting_at(floor: u64, start: u64) -> Self {
        Self {
            floor,
            cursor: start,
            sent: start,
            next: start,
            inflight: VecDeque::new(),
            gap: None,
        }
    }

    fn acknowledge(&mut self, ack: u64) {
        if self.gap.is_some() || ack < self.cursor || ack > self.sent {
            return;
        }
        self.cursor = ack;
        while let Some((offset, len, sent_at)) = self.inflight.front().copied() {
            let end = offset + len as u64;
            if ack >= end {
                self.inflight.pop_front();
            } else {
                if ack > offset
                    && let Some(front) = self.inflight.front_mut()
                {
                    *front = (ack, (end - ack) as usize, sent_at);
                }
                break;
            }
        }
    }
}

/// Independent read-only cursor state for one observer attachment.
/// Advances without modifying the primary consumer or job execution.
pub struct Observer {
    streams: [StreamCursor; 2],
    last: Option<(ObserveStatus, Duration)>,
}

impl Observer {
    /// True once either stream has hit a retention gap.
    pub fn has_gap(&self) -> bool {
        self.streams.iter().any(|s| s.gap.is_some())
    }

    /// Trigger immediate status and frame retransmission after a handover.
    /// Never rewinds `cursor` or `floor`.
    pub fn resend(&mut self) {
        for stream in &mut self.streams {
            for (_, _, sent_at) in &mut stream.inflight {
                *sent_at = None;
            }
        }
        self.last = None;
    }
}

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
///
/// The listener services several streams in one turn. Use nonblocking I/O
/// and return [`Transfer::Pending`] when a descriptor would block. An error
/// ends collection on both outputs. Keep process cleanup in the host even
/// when no further packets arrive.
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
    /// End the attachment. A jobs-mode Cancel releases only the reader.
    /// V0.1 Cancel and a validated Finish also release the job.
    Close,
}

/// Only the V0.1 stream can consume argv and stdin through Pipe::Input.
/// Staged commands have a separate, single-use start gate and no stdin.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Input {
    Stream,
    Staged,
    Closed,
}

// A local decision can end collection independently of a worker report.
#[derive(Clone, Copy)]
enum Failure {
    LaunchFailed,
    TimedOut,
    IoError,
    Stopped,
}

/// Bounded stream windows and process state for one signed command.
///
/// Choose [`Self::new`] for ordinary commands or [`Self::staged`] for the
/// experimental [jobs listener](crate::jobs). Each output retains at most
/// 32 frames of up to 960 bytes each. A receiver can free some of a frame
/// by acknowledging an offset in its middle.
pub struct Job<P> {
    spec: Command,
    header: Zeroizing<Vec<u8>>,
    input: Receiver,
    written: usize,
    fin: Option<u64>,
    mode: Input,
    child: Option<P>,
    deadline: Duration,
    output: [Sender; 2],
    observer_log: [Log; 2],
    eof: [Option<u64>; 2],
    exit: Option<Exit>,
    stop_reason: Option<Failure>,
    last: Option<(Status, Duration)>,
}

impl<P: Process> Job<P> {
    /// Reserve the command. Argument transfer consumes the same budget as
    /// execution and output collection.
    ///
    /// # Errors
    /// Rejects a malformed argument length, an invalid time budget, or a
    /// deadline that cannot be represented on the host's clock.
    pub fn new(spec: Command, now: Duration) -> Result<Self> {
        Self::new_with_observer_log(spec, now, 0)
    }

    /// Reserve the command with a bounded FIFO log retained for read-only
    /// observers. The log never applies backpressure to the child process.
    pub fn new_with_observer_log(
        spec: Command,
        now: Duration,
        observe_bytes: usize,
    ) -> Result<Self> {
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
            mode: Input::Stream,
            child: None,
            deadline,
            output: Default::default(),
            observer_log: [
                Log::with_limit(observe_bytes),
                Log::with_limit(observe_bytes),
            ],
            eof: [None; 2],
            exit: None,
            stop_reason: None,
            last: None,
        })
    }

    /// Reserve a command for a separately authorized start. The caller
    /// stages the immutable argv outside this job. No pipe record can
    /// launch it, change the staged argv, or supply input to the child.
    /// Pass the deadline from [`Self::deadline`] to [`crate::jobs::Guard::claim`].
    ///
    /// # Errors
    /// Applies the same limit and overflow checks as [`Self::new`].
    pub fn staged(spec: Command, now: Duration) -> Result<Self> {
        Self::staged_with_observer_log(spec, now, 0)
    }

    /// Reserve a staged command with a bounded observer retention log.
    pub fn staged_with_observer_log(
        spec: Command,
        now: Duration,
        observe_bytes: usize,
    ) -> Result<Self> {
        let mut job = Self::new_with_observer_log(spec, now, observe_bytes)?;
        job.mode = Input::Staged;
        Ok(job)
    }

    /// Spend one staged launch right before dispatch. Check the original
    /// deadline and fresh start grant again in the host's launch callback.
    /// Return true if this call consumed the right, even on an uncertain
    /// outcome. Inspect the job for the result. A duplicate changes nothing.
    pub fn start_staged(
        &mut self,
        argv: &[u8],
        mut now: impl FnMut() -> Result<Duration>,
        live: impl FnOnce() -> bool,
        launch: impl FnOnce(Command, &[u8], Duration) -> Result<Option<P>>,
    ) -> bool {
        if self.mode != Input::Staged {
            return false;
        }

        // The guard has already consumed the signed Start. Close this
        // local gate too, before any failure or worker call. A lost reply
        // from a worker cannot tell us whether it began execution.
        self.mode = Input::Closed;
        if self.spec.decode_bytes(argv).is_err() {
            self.fail(Failure::LaunchFailed);
            return true;
        }

        // Use the same offsets as a stream command. Its first `length`
        // bytes would have carried the argv we just validated separately.
        self.input = Receiver::starting_at(self.spec.length.into());
        if let Some(exit) = self.deadline_failure(now()) {
            self.fail(exit);
        } else if !live() {
            self.fail(Failure::LaunchFailed);
        } else {
            match launch(self.spec, argv, self.deadline) {
                Ok(Some(mut child)) => {
                    child.close_input();
                    self.child = Some(child);
                }
                Ok(None) => self.fail(Failure::LaunchFailed),
                Err(_) => self.fail(self.deadline_failure(now()).unwrap_or(Failure::IoError)),
            }
        }
        true
    }

    /// Absolute deadline for admission and dispatch, unchanged by recovery.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Borrow the process for platform-specific supervision.
    pub fn process_mut(&mut self) -> Option<&mut P> {
        self.child.as_mut()
    }

    /// Watch the child's writable end only for contiguous stdin. Pending
    /// arguments require a poll before there is a child to watch. The host
    /// must also have a live grant before it can write.
    pub fn pending_input(&self) -> bool {
        self.child.is_some() && self.mode == Input::Stream && self.input.front().is_some()
    }

    /// Watch this pipe for output only while its own window has space.
    /// Exit alone leaves the child handle available to drain either pipe.
    pub fn can_read(&self, stream: Output) -> bool {
        let i = stream as usize;
        self.child.is_some() && self.eof[i].is_none() && !self.output[i].full()
    }

    /// Silence allowed before the host discards the job, or `None` while
    /// a separate reservation deadline controls staging.
    ///
    /// Ordinary commands get 15 seconds while awaiting the argument prefix
    /// and 300 seconds once it is complete. For a staged command, enforce
    /// the reservation deadline separately. After dispatch, `sgd` waits for
    /// completion and measures silence from the later of completion and
    /// the last reader contact.
    pub fn quiet_limit(&self) -> Option<Duration> {
        if self.mode == Input::Staged {
            None
        } else if self.input.offset() < u64::from(self.spec.length) {
            Some(Duration::from_secs(15))
        } else {
            Some(RETENTION)
        }
    }

    /// Should the caller discard this job after `quiet` without contact?
    /// A timeout before the full argv can never make a reservation recoverable.
    pub fn abandoned(&self, quiet: Duration) -> bool {
        self.quiet_limit().is_some_and(|limit| quiet >= limit)
    }

    /// Retire stdin and discard any unwritten suffix without acknowledging it.
    pub fn close_input(&mut self) {
        if let Some(child) = &mut self.child {
            child.close_input();
        }
        self.mode = Input::Closed;
        self.header = Zeroizing::default();
        self.input = Receiver::starting_at(self.input.offset());
        self.written = 0;
    }

    /// Apply an authorized recovery. Validate both cursors before releasing
    /// either prefix. The new client cannot replay a partial write safely.
    ///
    /// Supply the next desired byte for each output. `None` selects the
    /// retained base and can repeat a write whose acknowledgement was lost.
    /// For a stream buffered through 120, sent through 100, and acknowledged
    /// through 80, any cursor in `80..=100` is valid. Bytes below 80 are
    /// gone and the client could not yet have received bytes at 100 or later.
    /// A `false` return leaves both streams and stdin unchanged.
    pub fn recover(&mut self, id: SessionName, offsets: [Option<u64>; 2]) -> bool {
        if self.spec.id != id
            || self.input.offset() < u64::from(self.spec.length)
            || self.child.is_none() && self.status().exit.is_none()
            || self
                .output
                .iter()
                .zip(offsets)
                .any(|(s, n)| n.is_some_and(|n| !s.can_resume(n)))
        {
            return false;
        }

        // Both requested positions exist. Release only their confirmed
        // prefixes and make the suffixes eligible for immediate delivery.
        for (stream, offset) in self.output.iter_mut().zip(offsets) {
            if let Some(n) = offset {
                stream.acknowledge(n);
            }
            stream.resend();
        }

        // Let the new reader learn the starting offsets immediately,
        // even if the previous reader just received an identical status.
        self.close_input();
        self.last = None;
        true
    }

    /// The pipe protocol publishes a terminal result with two final lengths.
    /// On abort these lengths describe the retained prefix, even if the
    /// worker already reported an exit and unread bytes were lost.
    pub fn status(&self) -> Status {
        let mut status = self.observed();
        if let Some(reason) = self.stop_reason {
            status.exit = Some(match reason {
                Failure::LaunchFailed => Exit::LaunchFailed,
                Failure::TimedOut => Exit::TimedOut,
                // The existing pipe protocol has no operator-stop result.
                Failure::Stopped | Failure::IoError => Exit::IoError,
            });
            status.eof = self.output.each_ref().map(|s| Some(s.end()));
        } else if self.eof.contains(&None) {
            status.exit = None;
        }
        status
    }

    fn observed(&self) -> Status {
        Status {
            input: self.input.offset(),
            input_closed: self.mode != Input::Stream,
            base: self.output.each_ref().map(Sender::base),
            eof: self.eof,
            exit: self.exit.or_else(|| {
                matches!(self.stop_reason, Some(Failure::LaunchFailed))
                    .then_some(Exit::LaunchFailed)
            }),
        }
    }

    /// Keep the process result and observed EOFs independent of a local
    /// abort. Only offsets from base through sent are eligible for recovery.
    /// This snapshot cannot acknowledge bytes or authorize recovery.
    ///
    /// Returns the observations, highest sent offsets, buffered ends, and
    /// optional local termination reason, in that order. For example, a
    /// child may have exited successfully while the listener still held
    /// unread pipe data at timeout. [`Self::status`] reports the timeout to
    /// the reader. Inspection preserves both observations for the owner.
    pub fn inspection(&self) -> (Status, [u64; 2], [u64; 2], Option<Termination>) {
        let streams = self.output.each_ref();
        (
            self.observed(),
            streams.map(Sender::sent),
            streams.map(Sender::end),
            match self.stop_reason {
                None | Some(Failure::LaunchFailed) => None,
                Some(Failure::TimedOut) => Some(Termination::TimedOut),
                Some(Failure::IoError) => Some(Termination::IoError),
                Some(Failure::Stopped) => Some(Termination::Stopped),
            },
        )
    }

    /// Drop the process handle and freeze the retained prefixes. A prior
    /// terminal result (including an abort) wins over a late or repeated stop.
    /// This makes no claim that the process or its descendants have exited.
    pub fn request_stop(&mut self) {
        if self.status().exit.is_some() {
            // Release any remaining supervision handle even when the
            // worker already reported completion. Keep all observations.
            self.child.take();
        } else {
            self.fail(Failure::Stopped);
        }
    }

    /// Accept a message on the current authorized attachment.
    /// The host checks the scope, binding, and grant first. Keep the
    /// original message kind when acting on [`Receipt::Close`], since an
    /// experimental jobs reader can cancel collection independently of
    /// the command.
    pub fn receive(&mut self, msg: Message<'_>) -> Receipt {
        match msg {
            Message::Input(offset, bytes) => {
                if self.mode == Input::Stream {
                    self.input.insert(offset, bytes);
                }
            }
            Message::Poll(acks, fin) => {
                for (stream, ack) in self.output.iter_mut().zip(acks) {
                    stream.acknowledge(ack);
                }

                // The final length may outrun the last input frame.
                // Freeze the first plausible length. It must include
                // argv and every byte we have already acknowledged.
                if let Some(end) = fin
                    && end >= self.input.offset().max(self.spec.length.into())
                {
                    self.fin.get_or_insert(end);
                }
            }
            Message::Finish(acks) => {
                // An exit can overtake output. Require the exact ends
                // of both streams and evidence we sent that far before
                // allowing the host to release the result.
                let status = self.status();
                return if status.exit.is_some()
                    && status.eof == acks.map(Some)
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
            self.fail(exit);
            return;
        }

        // A live writer is required only for new input and dispatch.
        // Continue collecting output while the reader is away, or a
        // child could stall on a full pipe despite available buffer space.
        if self.mode == Input::Stream
            && let Err(failure) = self.write(&mut now, &mut live, launch)
        {
            self.fail(self.deadline_failure(now()).unwrap_or(failure));
            return;
        }
        if self.drain().is_err() {
            self.fail(Failure::IoError);
        }
    }

    fn deadline_failure(&self, now: Result<Duration>) -> Option<Failure> {
        match now {
            Ok(now) if now < self.deadline => None,
            Ok(_) => Some(Failure::TimedOut),
            Err(_) => Some(Failure::IoError),
        }
    }

    fn write(
        &mut self,
        now: &mut impl FnMut() -> Result<Duration>,
        live: &mut impl FnMut() -> bool,
        mut launch: impl FnMut(Command, &[u8], Duration) -> Result<Option<P>>,
    ) -> Result<(), Failure> {
        while let Some(bytes) = self.input.front() {
            if let Some(exit) = self.deadline_failure(now()) {
                return Err(exit);
            }
            if !live() {
                return Ok(());
            }

            // A frame represents [offset, end). Refuse a frame crossing
            // the declared end before writing any of it to the child.
            let end = self.input.offset() + bytes.len() as u64;
            if self.fin.is_some_and(|n| end > n) {
                return Err(if self.child.is_some() {
                    Failure::IoError
                } else {
                    Failure::LaunchFailed
                });
            }

            // Before launch the receiver is assembling argv. A frame
            // must end at or before the signed boundary so no input can
            // slip through in the same frame that creates the process.
            let Some(child) = &mut self.child else {
                if end > self.spec.length.into() {
                    return Err(Failure::LaunchFailed);
                }
                self.header.extend_from_slice(bytes);
                self.input.advance();
                if end == self.spec.length.into() {
                    let argv = core::mem::take(&mut self.header);
                    let _ = self
                        .spec
                        .decode_bytes(&argv)
                        .map_err(|_| Failure::LaunchFailed)?;
                    let child = launch(self.spec, &argv, self.deadline)
                        .map_err(|_| Failure::IoError)?
                        .ok_or(Failure::LaunchFailed)?;
                    self.child = Some(child);
                }
                continue;
            };

            // After launch, keep a private byte cursor within this frame.
            // A partial write advances only that cursor. The public input
            // offset advances once the child has accepted the whole frame.
            let pending = &bytes[self.written..];
            match child.write(pending).map_err(|_| Failure::IoError)? {
                Transfer::Pending => return Ok(()),
                Transfer::Closed => {
                    self.close_input();
                    return Ok(());
                }
                Transfer::Progress(n) if n > 0 && n <= pending.len() => self.written += n,
                Transfer::Progress(_) => return Err(Failure::IoError),
            }
            if self.written < bytes.len() {
                return Ok(());
            }
            self.input.advance();
            self.written = 0;
        }

        // A gap leaves the child's stdin open even after a final length
        // arrived. Many programs flush their output only when stdin closes.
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
        for ((queue, log), (eof, stream)) in self
            .output
            .iter_mut()
            .zip(&mut self.observer_log)
            .zip(self.eof.iter_mut().zip(OUTPUTS))
        {
            let mut buf = Zeroizing::new([0; MAX_INPUT]);
            while eof.is_none() && !queue.full() {
                match child.read(stream, &mut buf[..])? {
                    Transfer::Pending => break,
                    Transfer::Closed => *eof = Some(queue.end()),
                    Transfer::Progress(n) => {
                        ensure!((1..=buf.len()).contains(&n), "invalid pipe read");
                        queue.push(&buf[..n]);
                        log.push(&buf[..n]);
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

    /// Earliest status or output retry on the clock used by [Self::send].
    /// Zero means a changed status or unsent frame. A deferred send can
    /// stay due until the host has a usable transport again.
    pub fn send_deadline(&self) -> Duration {
        let Some((status, at)) = self.last else {
            return Duration::ZERO;
        };
        if status != self.status() {
            return Duration::ZERO;
        }
        self.output
            .iter()
            .filter_map(Sender::deadline)
            .fold(at.saturating_add(HEARTBEAT), Duration::min)
    }

    /// Offer status and eligible frames on a confirmed, live attachment.
    /// Use a monotonic clock for retries. Return true only for actual sends.
    /// Status changes are eligible immediately. An unchanged status becomes
    /// eligible again after 180 ms. Each output frame has its own retry timer.
    ///
    /// # Errors
    /// Propagates the first send error. Earlier successful sends still count.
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

    /// Current exclusive end offsets of both output streams.
    pub fn observe_ends(&self) -> [u64; 2] {
        [self.observer_log[0].end(), self.observer_log[1].end()]
    }

    /// Open a read-only observer cursor against a dispatched command.
    /// Validates both requested offsets and any live-only floor before returning.
    pub fn observe_open(&self, floor: [u64; 2], offsets: [Option<u64>; 2]) -> ObserveOpen {
        if self.input.offset() < u64::from(self.spec.length)
            || (self.child.is_none() && self.status().exit.is_none())
        {
            return ObserveOpen::Unavailable;
        }
        let avail = [
            self.observer_log[0].base().max(floor[0]),
            self.observer_log[1].base().max(floor[1]),
        ];
        for i in 0..2 {
            if let Some(n) = offsets[i] {
                if n < floor[i] {
                    return ObserveOpen::Forbidden;
                }
                if n > self.observer_log[i].end() {
                    return ObserveOpen::Unavailable;
                }
            }
        }
        for i in 0..2 {
            if offsets[i].is_some_and(|n| n < self.observer_log[i].base()) {
                return ObserveOpen::Gap(avail);
            }
        }
        let start = [
            offsets[0].unwrap_or(avail[0]),
            offsets[1].unwrap_or(avail[1]),
        ];
        ObserveOpen::Ready(Box::new(Observer {
            streams: [
                StreamCursor::starting_at(floor[0], start[0]),
                StreamCursor::starting_at(floor[1], start[1]),
            ],
            last: None,
        }))
    }

    /// Handle an observer message. Takes `&self` so an observer can never
    /// mutate primary consumer acknowledgments, stdin, child, or exit state.
    pub fn observe_receive(
        &self,
        observer: &mut Observer,
        msg: ObserveMessage<'_>,
    ) -> ObserveReceipt {
        match msg {
            ObserveMessage::Poll(acks) => {
                for (stream, ack) in observer.streams.iter_mut().zip(acks) {
                    stream.acknowledge(ack);
                }
                ObserveReceipt::Contact
            }
            ObserveMessage::Leave => ObserveReceipt::Leave,
            ObserveMessage::Output(..) | ObserveMessage::Status(_) => ObserveReceipt::Ignored,
        }
    }

    fn observer_status(&self, observer: &Observer) -> ObserveStatus {
        let truncated = self.stop_reason.is_some();
        let eof = if truncated {
            self.output.each_ref().map(|s| Some(s.end()))
        } else {
            self.eof
        };
        let gap = core::array::from_fn(|i| {
            let stream = &observer.streams[i];
            let first = self.observer_log[i].base();
            (first > stream.cursor || stream.gap.is_some()).then_some(first.max(stream.floor))
        });
        ObserveStatus {
            base: observer.streams.each_ref().map(|s| s.cursor),
            eof,
            gap,
            truncated,
        }
    }

    /// Earliest eligible observer status or frame on the clock used by
    /// [Self::observe_send]. Logging, eviction, and a fresh acknowledgment
    /// can all make work runnable before the next retransmission.
    pub fn observer_deadline(&self, observer: &Observer) -> Duration {
        let Some((status, at)) = observer.last else {
            return Duration::ZERO;
        };
        if status != self.observer_status(observer) {
            return Duration::ZERO;
        }
        let mut next = at.saturating_add(HEARTBEAT);
        for (stream, log) in observer.streams.iter().zip(&self.observer_log) {
            if stream.gap.is_some() {
                continue;
            }
            if stream.inflight.len() < WINDOW && stream.next < log.end() {
                return Duration::ZERO;
            }
            for (_, _, sent) in &stream.inflight {
                let Some(sent) = sent else {
                    return Duration::ZERO;
                };
                next = next.min(sent.saturating_add(OBSERVER_RETRY));
            }
        }
        next
    }

    /// Emit status and eligible frames from the bounded observer log.
    /// Takes `&self` so observer backpressure or eviction never affects the job.
    pub fn observe_send(
        &self,
        observer: &mut Observer,
        now: Duration,
        mut send: impl FnMut(ObserveMessage<'_>) -> Result<bool>,
    ) -> Result<()> {
        let status = self.observer_status(observer);
        for (stream, gap) in observer.streams.iter_mut().zip(status.gap) {
            if gap.is_some() {
                stream.gap = gap;
                stream.inflight.clear();
            }
        }
        if observer
            .last
            .is_none_or(|(prev, at)| status != prev || now.saturating_sub(at) >= HEARTBEAT)
            && send(ObserveMessage::Status(status))?
        {
            observer.last = Some((status, now));
        }
        for i in 0..2 {
            let log = &self.observer_log[i];
            let stream = &mut observer.streams[i];
            if stream.gap.is_some() {
                continue;
            }
            while stream.inflight.len() < WINDOW && stream.next < log.end() {
                let Some(chunk) = log.chunk_at(stream.next) else {
                    stream.gap = Some(log.base().max(stream.floor));
                    stream.inflight.clear();
                    break;
                };
                let len = chunk.len().min(MAX_INPUT);
                stream.inflight.push_back((stream.next, len, None));
                stream.next += len as u64;
            }
            if stream.gap.is_some() {
                continue;
            }
            let name = OUTPUTS[i];
            let mut hit_gap = false;
            for frame in stream
                .inflight
                .iter_mut()
                .filter(|(_, _, at)| {
                    at.is_none_or(|sent| now.saturating_sub(sent) >= OBSERVER_RETRY)
                })
                .take(12)
            {
                let Some(chunk) = log.chunk_at(frame.0) else {
                    hit_gap = true;
                    break;
                };
                if chunk.len() < frame.1 {
                    hit_gap = true;
                    break;
                }
                if !send(ObserveMessage::Output(name, frame.0, &chunk[..frame.1]))? {
                    break;
                }
                frame.2 = Some(now);
                stream.sent = stream.sent.max(frame.0 + frame.1 as u64);
            }
            if hit_gap {
                stream.gap = Some(log.base().max(stream.floor));
                stream.inflight.clear();
            }
        }
        Ok(())
    }

    fn fail(&mut self, reason: Failure) {
        self.child.take();
        self.close_input();
        self.stop_reason = Some(reason);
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
    fn readiness_tracks_contiguous_input_and_each_output_window() -> Result<()> {
        let (spec, argv) = Command::encode_bytes("task".parse().unwrap(), &[b"cat"], 10)?;
        let mut job = Job::new(spec, START)?;
        let end = u64::from(spec.length);
        assert_eq!(job.receive(Message::Input(0, &argv)), Receipt::Contact);
        assert!(!job.pending_input());
        assert_eq!(OUTPUTS.map(|s| job.can_read(s)), [false; 2]);
        job.poll(
            || Ok(START),
            || true,
            |_, _, _| {
                Ok(Some(Child {
                    frames: [WINDOW, 0],
                    ..Child::default()
                }))
            },
        );
        assert_eq!(OUTPUTS.map(|s| job.can_read(s)), [false, true]);
        job.send(START, |_| Ok(true))?;
        assert_eq!(job.receive(Message::Poll([4, 0], None)), Receipt::Contact);
        assert_eq!(OUTPUTS.map(|s| job.can_read(s)), [true; 2]);
        assert_eq!(job.receive(Message::Input(end + 2, b"c")), Receipt::Contact);
        assert!(!job.pending_input()); // Missing the first frame.
        assert_eq!(job.receive(Message::Input(end, b"ab")), Receipt::Contact);
        assert!(job.pending_input());
        job.poll(|| Ok(START), || true, no_launch);
        assert!(job.pending_input()); // Only one byte was written.
        job.poll(|| Ok(START), || true, no_launch);
        assert!(!job.pending_input());
        assert_eq!(job.process_mut().unwrap().stdin, b"abc");
        job.process_mut().unwrap().eof[1] = true;
        job.poll(|| Ok(START), || true, no_launch);
        assert_eq!(OUTPUTS.map(|s| job.can_read(s)), [true, false]);
        job.request_stop();
        assert_eq!(OUTPUTS.map(|s| job.can_read(s)), [false; 2]);
        Ok(())
    }

    #[test]
    fn owner_and_observer_wake_independently_for_bursts_retries_and_gaps() -> Result<()> {
        let (spec, argv) = Command::encode_bytes("task".parse().unwrap(), &[b"cat"], 10)?;
        let mut job = Job::new_with_observer_log(spec, START, 13 * 4)?;
        assert_eq!(job.receive(Message::Input(0, &argv)), Receipt::Contact);
        job.poll(
            || Ok(START),
            || true,
            |_, _, _| {
                Ok(Some(Child {
                    frames: [13, 0],
                    ..Child::default()
                }))
            },
        );
        let ObserveOpen::Ready(mut reader) = job.observe_open([0; 2], [None; 2]) else {
            panic!("expected a live observer");
        };
        // The first burst leaves one unsent frame in each window.
        job.send(START, |_| Ok(true))?;
        job.observe_send(&mut reader, START, |_| Ok(true))?;
        assert_eq!(job.send_deadline(), Duration::ZERO);
        assert_eq!(job.observer_deadline(&reader), Duration::ZERO);
        job.send(START, |_| Ok(true))?;
        let retry = START + Duration::from_millis(150);
        assert_eq!(job.send_deadline(), retry);
        job.observe_send(&mut reader, START, |_| Ok(false))?;
        assert_eq!(job.observer_deadline(&reader), Duration::ZERO);
        job.observe_send(&mut reader, START, |_| Ok(true))?;
        assert_eq!(job.observer_deadline(&reader), START + OBSERVER_RETRY);
        // Only the owner acknowledges the bytes. The observer can still
        // retry at its own deadline, without holding up the writer.
        assert_eq!(job.receive(Message::Poll([52, 0], None)), Receipt::Contact);
        assert_eq!(job.send_deadline(), Duration::ZERO);
        job.send(START, |_| Ok(true))?;
        assert_eq!(job.send_deadline(), START + HEARTBEAT);
        assert_eq!(job.observer_deadline(&reader), START + OBSERVER_RETRY);
        // Eviction makes a gap immediately reportable. Asking for its
        // deadline cannot itself commit that change to the reader.
        job.process_mut().unwrap().frames[0] = 1;
        job.poll(|| Ok(START), || true, no_launch);
        assert_eq!(job.observer_deadline(&reader), Duration::ZERO);
        assert!(!reader.has_gap());
        job.observe_send(&mut reader, START, |_| Ok(true))?;
        assert!(reader.has_gap());
        assert_eq!(job.observer_deadline(&reader), START + HEARTBEAT);
        assert_eq!(job.send_deadline(), Duration::ZERO);
        Ok(())
    }

    #[test]
    fn staged_start_is_explicit_and_has_no_stdin() -> Result<()> {
        let name = "staged".parse().unwrap();
        let (spec, argv) = Command::encode_bytes(name, &[b"cat"], 10)?;
        let mut job = Job::staged(spec, START)?;
        assert_eq!(job.quiet_limit(), None);
        // Neither the V0.1 input prefix nor any later input may launch
        // or feed a job reserved for the separate Start operation.
        for (at, bytes) in [(0, argv.as_slice()), (u64::from(spec.length), b"bad")] {
            assert_eq!(job.receive(Message::Input(at, bytes)), Receipt::Contact);
        }
        job.poll(|| Ok(START), || true, no_launch);
        assert_eq!(job.status().input, 0);
        assert!(!job.recover(name, [None; 2]));
        assert!(job.start_staged(
            &argv,
            || Ok(START + Duration::from_secs(8)),
            || true,
            |command, bytes, deadline| {
                assert_eq!((command, bytes), (spec, argv.as_slice()));
                assert_eq!(deadline, START + Duration::from_secs(10));
                Ok(Some(Child {
                    frames: [1; 2],
                    eof: [false, true],
                    exit: Some(Exit::Code(7)),
                    ..Child::default()
                }))
            },
        ));
        assert!(!job.start_staged(&argv, || Ok(START), || true, no_launch));
        assert!(job.process_mut().unwrap().closed);
        assert!(job.process_mut().unwrap().stdin.is_empty());
        job.poll(|| Ok(START + Duration::from_secs(9)), || false, no_launch);
        let before = job.status();
        assert_eq!(before.exit, None);
        assert_eq!(before.input, spec.length.into());
        assert!(before.input_closed);
        let (snapshot, sent, ends, termination) = job.inspection();
        assert_eq!(termination, None);
        assert_eq!(sent, [0; 2]);
        assert_eq!(snapshot.exit, Some(Exit::Code(7)));
        assert_eq!(snapshot.eof, [None, Some(4)]);
        assert_eq!(ends, [4; 2]);
        assert_eq!(before, job.status());
        // Inspection did not send these bytes. Recovery cannot release
        // even a single byte of unsent output on either stream.
        assert!(!job.recover(name, [Some(1), None]));
        assert!(job.recover(name, [None; 2]));
        assert_eq!(job.inspection(), (snapshot, sent, ends, None));
        job.send(START, |_| Ok(true))?;
        assert_eq!(job.inspection(), (snapshot, [4; 2], ends, None));
        // Exit arrived before stdout EOF. Preserve both facts even as
        // collection ends and the reader gets the buffered suffix.
        for _ in 0..2 {
            job.request_stop();
            assert!(job.process_mut().is_none());
            assert_eq!(
                job.inspection(),
                (snapshot, [4; 2], ends, Some(Termination::Stopped))
            );
            assert_eq!(job.status().exit, Some(Exit::IoError));
            assert_eq!(job.status().eof, ends.map(Some));
        }
        assert!(!job.recover(name, [Some(4), Some(5)]));
        assert_eq!(job.status().base, [0; 2]);
        assert!(job.recover(name, [Some(4), None]));
        assert_eq!(job.status().base, [4, 0]);
        Ok(())
    }

    #[test]
    fn stalled_unattached_output_still_expires_at_the_reserved_deadline() -> Result<()> {
        let (spec, argv) = Command::encode_bytes("build".parse().unwrap(), &[b"build"], 60)?;
        for report in [None, Some(Exit::Code(0))] {
            let mut job = Job::staged(spec, START)?;
            assert!(job.start_staged(
                &argv,
                || Ok(START),
                || true,
                |_, _, _| Ok(Some(Child {
                    frames: [WINDOW + 1, 1],
                    eof: [true; 2],
                    exit: report,
                    ..Child::default()
                }))
            ));
            job.poll(|| Ok(START), || false, no_launch);
            let (status, sent, ends, termination) = job.inspection();
            assert_eq!(status.exit, report);
            assert_eq!(status.eof, [None, Some(4)]);
            assert_eq!(termination, None);
            assert_eq!(sent, [0; 2]);
            assert_eq!(ends, [(WINDOW * 4) as u64, 4]);
            use shellguard_client::workflow::{Completion, Phase, Run};
            use shellguard_protocol::jobs::State;
            assert!(
                Completion::from_owner(State::Command(status, sent, ends, termination)).is_none()
            );
            let end = job.deadline();
            job.poll(|| Ok(end), || false, no_launch);
            assert_eq!(
                job.inspection(),
                (status, sent, ends, Some(Termination::TimedOut))
            );
            // The process can exit zero before its stdout pipe times out.
            // A later inspection must preserve that exit without promoting
            // the command to a successful prerequisite for the next step.
            let (final_status, sent, ends, reason) = job.inspection();
            let result =
                Completion::from_owner(State::Command(final_status, sent, ends, reason)).unwrap();
            let mut run = Run::start("CI", &["build", "publish"], 4)?;
            run.finish(1, result)?;
            run.finish(1, result)?;
            assert_eq!(
                run.current().phase,
                Phase::Interrupted(report, Termination::TimedOut)
            );
            assert_eq!(run.steps().last().unwrap().phase, Phase::Skipped);
            assert_eq!(job.status().exit, Some(Exit::TimedOut));
            assert_eq!(job.status().eof, ends.map(Some));
            assert!(job.recover(spec.id, [None; 2]));
            assert_eq!(
                job.inspection(),
                (status, sent, ends, Some(Termination::TimedOut))
            );
        }
        Ok(())
    }

    #[test]
    fn staged_failure_and_uncertain_dispatch_never_reopen_start() -> Result<()> {
        let name = "staged".parse().unwrap();
        let (spec, argv) = Command::encode_bytes(name, &[b"cat"], 10)?;
        let end = START + Duration::from_secs(10);
        for (bytes, time, live, expected) in [
            (b"bad\0".as_slice(), START, true, Exit::LaunchFailed),
            (&argv, START, false, Exit::LaunchFailed),
            (&argv, end, true, Exit::TimedOut),
        ] {
            let mut job = Job::staged(spec, START)?;
            assert!(job.start_staged(bytes, || Ok(time), || live, no_launch));
            assert_eq!(job.status().exit, Some(expected));
            assert!(!job.start_staged(&argv, || Ok(START), || true, no_launch));
        }
        for expected in [Exit::IoError, Exit::LaunchFailed] {
            let mut job = Job::staged(spec, START)?;
            assert!(job.start_staged(
                &argv,
                || Ok(START),
                || true,
                |_, _, _| {
                    if expected == Exit::IoError {
                        anyhow::bail!("lost worker reply");
                    }
                    Ok(None)
                }
            ));
            assert!(!job.start_staged(&argv, || Ok(START), || true, no_launch));
            assert_eq!(job.status().exit, Some(expected));
            let (status, _, _, termination) = job.inspection();
            assert_eq!(
                status.exit,
                (expected == Exit::LaunchFailed).then_some(expected)
            );
            assert_eq!(status.eof, [None; 2]);
            assert_eq!(
                termination,
                (expected == Exit::IoError).then_some(Termination::IoError)
            );
            assert!(job.recover(name, [None; 2]));
            assert_eq!(job.receive(Message::Finish([0; 2])), Receipt::Close);
        }
        Ok(())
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
        assert_eq!(job.quiet_limit(), Some(Duration::from_secs(15)));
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
        assert_eq!(job.quiet_limit(), Some(RETENTION));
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
            // Inspect what the owner actually receives. A refused launch
            // has no child pipes, so waiting for EOF would never finish.
            use shellguard_client::activity::Activity;
            let (status, sent, ends, abort) = job.inspection();
            let view = Activity::owner(shellguard_protocol::jobs::State::Command(
                status, sent, ends, abort,
            ));
            assert_eq!(
                view,
                if outcome == Exit::LaunchFailed {
                    Activity::Finished(Exit::LaunchFailed)
                } else {
                    Activity::Interrupted(Termination::IoError)
                }
            );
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
