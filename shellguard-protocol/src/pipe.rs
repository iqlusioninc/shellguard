//! Deliver every byte of a remote command, in order within each stream.
//!
//! A screen can skip intermediate repaints. A file redirected from stdout
//! must retain even one missing byte. Keep separate [`Sender`] and
//! [`Receiver`] pairs for stdin, stdout, and stderr. The client sends stdin
//! and receives the two outputs. Each direction has its own byte offsets
//! and bounded window. A handover changes the enclosing [`Scope`](crate::Scope)
//! while preserving the streams.
//!
//! # Repair a gap
//!
//! Split `abcd` into two frames and lose the first. The receiver saves
//! `cd` but cannot pass it to the destination until `ab` arrives. A retry
//! must preserve the original frame boundaries. Sending the entire string
//! as one replacement frame would overlap the buffered `cd`.
//!
//! ```
//! use core::time::Duration;
//! use shellguard_protocol::pipe::{Receiver, Sender};
//!
//! let mut tx = Sender::default();
//! let mut rx = Receiver::default();
//! tx.push(b"ab");
//! tx.push(b"cd");
//! tx.pump_at(Duration::ZERO, |offset, bytes| {
//!     if offset == 2 {
//!         rx.insert(offset, bytes);
//!     }
//!     Ok(true) // Both local sends succeeded, but one packet got lost.
//! })?;
//! assert!(rx.front().is_none());
//! assert_eq!((tx.sent(), rx.offset()), (4, 0));
//!
//! // Both frames are due. The duplicate at offset 2 does no harm.
//! tx.pump_at(Duration::from_millis(150), |offset, bytes| {
//!     rx.insert(offset, bytes);
//!     Ok(true)
//! })?;
//! let mut file = Vec::new();
//! while let Some(frame) = rx.front() {
//!     file.extend_from_slice(frame);
//!     rx.advance();
//! }
//! tx.acknowledge(rx.offset());
//! assert_eq!(file, b"abcd");
//! assert_eq!(tx.base(), 4);
//! # Ok::<(), anyhow::Error>(())
//! ```
//!
//! In a real transfer the acknowledgment travels in [`Message::Poll`] for
//! output or [`Message::Status`] for input. Report only completed writes
//! or consumed argument bytes. If a host queues asynchronous writes,
//! track their completion separately from the receiver's queue position.

use crate::{Hash, MAX_INPUT, SessionName};
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use anyhow::{Result, ensure};
use blake2::{Blake2s256, Digest};
use core::time::Duration;
use serde::{Deserialize, Serialize};
#[cfg(all(feature = "std", unix))]
use std::os::unix::ffi::OsStrExt;
#[cfg(feature = "std")]
use std::{
    ffi::{OsStr, OsString},
    time::Instant,
};
use zeroize::Zeroizing;

/// Maximum encoded argument vector size in bytes, including NULs.
pub const MAX_ARGS: usize = 32 * 1024;
/// Largest command budget, in seconds, measured from reservation.
pub const MAX_SECONDS: u32 = 24 * 60 * 60;
/// Frames per stream. At [`MAX_INPUT`] bytes each, a full window holds
/// at most 30,720 bytes, so even one legal argument vector may need
/// multiple rounds of acknowledgments.
pub const WINDOW: usize = 32;
const RETRY: Duration = Duration::from_millis(150);

/// Commit to a program and its argument boundaries in a signed login.
///
/// A login carries the length and digest of the argument vector. For
/// [`Exec`](crate::SessionRequest::Exec), send the vector as the first
/// `length` bytes of the input stream. Start the child's stdin in a separate
/// frame at offset `length`. Experimental [jobs](crate::jobs) stage the
/// vector separately and run with stdin closed.
///
/// ```
/// use shellguard_protocol::pipe::Command;
///
/// let id = "build".parse().unwrap();
/// let args: &[&[u8]] = &[b"printf", b"%s", b"a b", b""];
/// let (command, prefix) = Command::encode_bytes(id, args, 30)?;
/// assert_eq!(prefix, b"printf\0%s\0a b\0\0");
/// assert!(command.decode_bytes(&prefix)?.eq(args.iter().copied()));
///
/// // Removing the final empty argument changes the signed plan.
/// assert!(command.decode_bytes(&prefix[..prefix.len() - 1]).is_err());
/// # Ok::<(), anyhow::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    /// User-supplied command label. Choose a unique one for each invocation.
    pub id: SessionName,
    /// BLAKE2s-256 of the entire encoded vector, including separators.
    pub digest: Hash,
    /// Encoded argument size in bytes.
    pub length: u32,
    /// Original runtime budget. Time spent uploading arguments counts.
    pub seconds: u32,
}

impl Command {
    /// Prepare a command and input prefix from local arguments, preserving
    /// spaces, empty arguments, and on Unix non-UTF-8 bytes. Windows sends
    /// UTF-8 and refuses an argument with an unpaired surrogate.
    #[cfg(feature = "std")]
    pub fn encode(id: SessionName, args: &[OsString], seconds: u32) -> Result<(Self, Vec<u8>)> {
        Self::from_argv(id, Self::argv(args)?, seconds)
    }

    /// Encode the exact argument bytes for a separately reserved job.
    #[cfg(feature = "std")]
    pub fn argv(args: &[OsString]) -> Result<Vec<u8>> {
        #[cfg(unix)]
        return Self::argv_iter(args.iter().map(|arg| arg.as_bytes()));
        #[cfg(windows)]
        {
            let args = args
                .iter()
                .map(|arg| arg.to_str().map(str::as_bytes))
                .collect::<Option<Vec<_>>>();
            Self::argv_iter(
                args.ok_or_else(|| anyhow::anyhow!("argument is not valid Unicode"))?
                    .into_iter(),
            )
        }
    }

    /// Construct the signed command and the exact prefix to send on stdin.
    /// Supply a nonempty program followed by zero or more literal arguments.
    /// Rejects embedded NULs, oversized vectors, and out-of-range budgets.
    pub fn encode_bytes(id: SessionName, args: &[&[u8]], seconds: u32) -> Result<(Self, Vec<u8>)> {
        Self::from_argv(id, Self::argv_iter(args.iter().copied())?, seconds)
    }

    fn argv_iter<'a>(args: impl Iterator<Item = &'a [u8]>) -> Result<Vec<u8>> {
        // One NUL terminates each argument. The strict length comparison
        // reserves its byte even when the argument itself is empty.
        let mut bytes = Vec::new();
        for arg in args {
            ensure!(!arg.contains(&0), "NUL in argument");
            ensure!(arg.len() < MAX_ARGS - bytes.len(), "argv exceeds 32 KiB");
            bytes.extend_from_slice(arg);
            bytes.push(0);
        }

        // The first field is the executable. Subsequent fields may be empty.
        ensure!(bytes.first().is_some_and(|&b| b != 0), "empty program");
        Ok(bytes)
    }

    /// Bind an encoded argument vector, including every NUL separator.
    pub fn digest(argv: &[u8]) -> Hash {
        Blake2s256::digest(argv).into()
    }

    fn from_argv(id: SessionName, bytes: Vec<u8>, seconds: u32) -> Result<(Self, Vec<u8>)> {
        let command = Self {
            id,
            digest: Self::digest(&bytes),
            length: bytes.len() as u32,
            seconds,
        };
        ensure!(command.valid(), "invalid command limits");
        Ok((command, bytes))
    }

    /// Check the declared limits before receiving the vector. The shortest
    /// valid encoding is one program byte and its terminator. Check the
    /// actual bytes with [`Self::decode_bytes`] before launch.
    pub fn valid(self) -> bool {
        (2..=MAX_ARGS as u32).contains(&self.length) && (1..=MAX_SECONDS).contains(&self.seconds)
    }

    /// Verify the complete prefix and borrow the original arguments. On
    /// Windows they must also be valid UTF-8.
    #[cfg(feature = "std")]
    pub fn decode(self, bytes: &[u8]) -> Result<impl Iterator<Item = &OsStr>> {
        let args = self.decode_bytes(bytes)?;
        #[cfg(unix)]
        return Ok(args.map(OsStr::from_bytes));
        #[cfg(windows)]
        {
            // NUL never splits a UTF-8 sequence, so each part is valid too.
            core::str::from_utf8(bytes)?;
            Ok(args.map(|arg| OsStr::new(core::str::from_utf8(arg).unwrap_or_default())))
        }
    }

    /// Unix arguments may contain arbitrary bytes except NUL. Include the
    /// trailing separator in the digest to distinguish trailing empty args.
    /// Returns an error if the framing, limits, length, or digest disagree.
    pub fn decode_bytes(self, bytes: &[u8]) -> Result<impl Iterator<Item = &[u8]>> {
        ensure!(
            self.valid()
                && bytes.len() == self.length as usize
                && bytes.first() != Some(&0)
                && bytes.last() == Some(&0)
                && Self::digest(bytes) == self.digest,
            "argument vector does not match login"
        );

        // Remove exactly one terminator. Splitting the remainder now
        // preserves every empty argument without inventing an extra one.
        Ok(bytes[..bytes.len() - 1].split(|b| *b == 0))
    }
}

/// One of the two independently ordered streams from a command.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Output {
    /// Program output.
    Stdout,
    /// Diagnostic output.
    Stderr,
}

/// Index order for all pairs of output offsets and lengths.
pub const OUTPUTS: [Output; 2] = [Output::Stdout, Output::Stderr];

/// The wire distinguishes outcomes even when a CLI maps two to the same
/// numeric exit code. For example, a program may itself return 127.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Exit {
    /// The program returned an exit code.
    Code(u8),
    /// The program terminated on this signal number.
    Signal(u8),
    /// The budget expired. Collected output may be a prefix.
    TimedOut,
    /// The requested program could not be launched.
    LaunchFailed,
    /// Collection failed or a jobs operator stopped it.
    IoError,
}

/// A final offset may arrive before its data. Completion requires both
/// stream lengths and the exit reason, independent of arrival order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// Cumulative consumed input, including argument bytes.
    pub input: u64,
    /// Stop sending stdin, even when some bytes remain unacknowledged.
    pub input_closed: bool,
    /// First retained positions in [`OUTPUTS`] order.
    pub base: [u64; 2],
    /// Final lengths in [`OUTPUTS`] order. `Some(0)` is an empty stream.
    pub eof: [Option<u64>; 2],
    /// Pipe delivery publishes the result with both final lengths. A
    /// [job inspection](crate::jobs::State::Command) can report an observed
    /// process exit while output is still arriving.
    pub exit: Option<Exit>,
}

/// One [`Msg::Pipe`](crate::Msg::Pipe) payload. Offsets count bytes from
/// the beginning of one stream, even after a handover or recovery.
#[derive(Serialize, Deserialize)]
pub enum Message<'a> {
    /// Client to server, starting byte offset and input data.
    Input(u64, &'a [u8]),
    /// Server to client, output stream, starting offset, and data.
    Output(Output, u64, &'a [u8]),
    /// Cumulative local writes and optional final input offset.
    Poll([u64; 2], Option<u64>),
    /// Server acknowledgment and output progress.
    Status(Status),
    /// Cancel the command in V0.1. On an experimental jobs recovery
    /// attachment this only releases the reader, preserving unread output.
    Cancel,
    /// The client has consumed both streams and the final status.
    Finish([u64; 2]),
}

/// One frame remains immutable until acknowledged. Timers apply to individual
/// frames so a gap can be repaired even when later frames already arrived.
struct Frame {
    offset: u64,
    bytes: Zeroizing<Vec<u8>>,
    sent: Option<Duration>,
}

/// Retain one stream's unacknowledged bytes. Three exclusive positions
/// describe its progress, with `base <= sent <= end`. The receiver can
/// release bytes in `[base, sent)`. The bytes in `[sent, end)` are queued
/// for their first send. See the [gap example](crate::pipe#repair-a-gap).
#[derive(Default)]
pub struct Sender {
    #[cfg(feature = "std")]
    origin: Option<Instant>,
    queue: VecDeque<Frame>,
    end: u64,
    sent: u64,
}

impl Sender {
    /// First retained byte, or [`Self::end`] after the last acknowledgment.
    pub fn base(&self) -> u64 {
        self.queue.front().map_or(self.end, |f| f.offset)
    }

    /// Highest offset a consumer can acknowledge, even after a resend.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// Offset the next call to [`Self::push`] will use.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Pause reading the source while all [`WINDOW`] frame slots are in use.
    pub fn full(&self) -> bool {
        self.queue.len() >= WINDOW
    }

    /// Queue one frame and preserve its boundaries for retransmission.
    ///
    /// # Panics
    ///
    /// Panics for a full window or a frame outside `1..=MAX_INPUT` bytes.
    pub fn push(&mut self, bytes: &[u8]) {
        assert!(!self.full() && (1..=MAX_INPUT).contains(&bytes.len()));
        self.queue.push_back(Frame {
            offset: self.end,
            bytes: Zeroizing::new(bytes.to_vec()),
            sent: None,
        });
        self.end += bytes.len() as u64;
    }

    /// Can the receiver resume at this byte without asking for discarded
    /// data or skipping data that never left the sender?
    pub fn can_resume(&self, offset: u64) -> bool {
        (self.base()..=self.sent).contains(&offset)
    }

    /// Recovery may supply a durable file length in the middle of a frame.
    /// Discard only the prefix the receiver explicitly confirmed.
    pub fn acknowledge(&mut self, offset: u64) {
        if !self.can_resume(offset) {
            return;
        }

        // An ACK covers [0, offset). Relative to the first retained
        // frame, n = offset - f.offset bytes are covered. Pop whole
        // frames until n falls short of a frame length, then retain
        // that frame's suffix beginning at the acknowledged offset.
        while let Some(f) = self.queue.front_mut() {
            let n = offset - f.offset;
            if n < f.bytes.len() as u64 {
                if n != 0 {
                    f.bytes.drain(..n as usize);
                    f.offset = offset;
                }
                break;
            }
            self.queue.pop_front();
        }
    }

    /// Make all retained frames immediately eligible after a move or
    /// recovery. Their absolute offsets and acknowledgment ceiling survive.
    pub fn resend(&mut self) {
        for frame in &mut self.queue {
            frame.sent = None;
        }
    }

    /// Use the same clock interface for the lifetime of this sender.
    #[cfg(feature = "std")]
    pub fn pump(
        &mut self,
        now: Instant,
        send: impl FnMut(u64, &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let elapsed = now.saturating_duration_since(*self.origin.get_or_insert(now));
        self.pump_at(elapsed, send)
    }

    /// Earliest send time in the clock used by [Self::pump_at], or `None`
    /// for an empty window. An unsent frame is immediately runnable,
    /// including one left for the next turn by the per-turn burst limit.
    pub fn deadline(&self) -> Option<Duration> {
        self.queue
            .iter()
            .map(|f| f.sent.map_or(Duration::ZERO, |at| at.saturating_add(RETRY)))
            .min()
    }

    /// Bound each send turn so a second stream and control packets progress.
    /// Supply monotonic time measured from a fixed origin.
    ///
    /// Offer at most 12 new or overdue frames per turn. Return `Ok(true)`
    /// after a local send, `Ok(false)` to pause this turn, or an error to
    /// propagate it to the caller. A successful send starts a 150 ms timer
    /// for that frame. Only [`Self::acknowledge`] releases its bytes.
    pub fn pump_at(
        &mut self,
        now: Duration,
        mut send: impl FnMut(u64, &[u8]) -> Result<bool>,
    ) -> Result<()> {
        for frame in self
            .queue
            .iter_mut()
            .filter(|f| f.sent.is_none_or(|at| now.saturating_sub(at) >= RETRY))
            .take(12)
        {
            if !send(frame.offset, &frame.bytes)? {
                break;
            }

            // Retransmission may revisit an earlier frame. Keep the
            // highest end ever sent so a later cumulative ACK stays valid.
            frame.sent = Some(now);
            self.sent = self.sent.max(frame.offset + frame.bytes.len() as u64);
        }
        Ok(())
    }
}

/// Out-of-order data waits for the first missing byte. A duplicate never
/// replaces bytes already queued for a short write.
#[derive(Default)]
pub struct Receiver {
    next: u64,
    pending: BTreeMap<u64, Zeroizing<Vec<u8>>>,
}

impl Receiver {
    /// Resume a sink at its confirmed position. Use `default()` for a
    /// new stream starting at zero.
    pub fn starting_at(next: u64) -> Self {
        Self {
            next,
            ..Self::default()
        }
    }

    /// First byte still needed by this queue. A sink with its own write
    /// queue must acknowledge its actual completed writes separately.
    pub fn offset(&self) -> u64 {
        self.next
    }

    /// Queue a frame at its original stream position. Ignore malformed,
    /// overlapping, consumed, or out-of-window frames in their entirety.
    pub fn insert(&mut self, offset: u64, bytes: &[u8]) {
        // Compute the exclusive end without wrapping. Bound the distance
        // from the next byte as well as the count, since frames vary in size.
        let Some(end) = offset.checked_add(bytes.len() as u64) else {
            return;
        };
        if bytes.is_empty()
            || bytes.len() > MAX_INPUT
            || offset < self.next
            || end - self.next > (WINDOW * MAX_INPUT) as u64
            || self.pending.len() >= WINDOW
        {
            return;
        }

        // Pending intervals never overlap. The rightmost one beginning
        // before end is therefore the only candidate we need to test.
        // If it ends at offset or earlier, so do all its predecessors.
        if let Some((&start, prev)) = self.pending.range(..end).next_back()
            && start + prev.len() as u64 > offset
        {
            return;
        }

        self.pending.insert(offset, Zeroizing::new(bytes.to_vec()));
    }

    /// Borrow the next contiguous frame. A gap returns `None` even if later
    /// bytes are waiting. On a short write, track the written prefix and
    /// retry only the remaining bytes before advancing.
    pub fn front(&self) -> Option<&[u8]> {
        self.pending.get(&self.next).map(|v| v.as_slice())
    }

    /// Consume the entire front frame and expose any contiguous successor.
    ///
    /// # Panics
    ///
    /// Panics when [`Self::front`] is `None`.
    pub fn advance(&mut self) {
        let frame = self.pending.remove(&self.next).expect("front frame");
        self.next += frame.len() as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_PAYLOAD, Msg, Scope, protocol::MAGIC};

    #[test]
    #[cfg(feature = "std")]
    fn argument_boundaries_and_bytes_are_authenticated() -> Result<()> {
        let id = "task".parse().unwrap();
        let args = [
            "printf".into(),
            #[cfg(unix)]
            OsStr::from_bytes(b"a \xff").to_owned(),
            #[cfg(windows)]
            "a \u{e9}".into(),
            "".into(),
        ];
        let (spec, mut bytes) = Command::encode(id, &args, 1)?;
        #[cfg(unix)]
        assert_eq!(Command::argv(&args)?, b"printf\0a \xff\0\0");
        #[cfg(windows)]
        assert_eq!(Command::argv(&args)?, "printf\0a \u{e9}\0\0".as_bytes());
        assert!(spec.decode(&bytes)?.eq(args.iter()));
        bytes[2] ^= 1;
        assert!(spec.decode(&bytes).is_err());
        assert!(Command::encode(id, &[], 1).is_err());
        assert!(Command::encode(id, &["a\0b".into()], 1).is_err());
        assert!(Command::encode(id, &["x".repeat(MAX_ARGS).into()], 1).is_err());
        assert!(Command::encode(id, &args, 0).is_err());
        Ok(())
    }

    #[test]
    fn maximum_frames_fit_one_datagram() {
        let mut packet = [0; MAX_PAYLOAD];
        let scope = Scope {
            id: [255; 16],
            epoch: u64::MAX,
        };
        packet[..MAGIC.len()].copy_from_slice(MAGIC);
        let data = [0xff; MAX_INPUT];
        for message in [
            Message::Input(u64::MAX, &data),
            Message::Output(Output::Stderr, u64::MAX, &data),
            Message::Status(Status {
                input: u64::MAX,
                input_closed: true,
                base: [u64::MAX; 2],
                eof: [Some(u64::MAX); 2],
                exit: Some(Exit::Code(255)),
            }),
        ] {
            let len = postcard::to_slice(&Msg::Pipe(scope, message), &mut packet[MAGIC.len()..])
                .unwrap()
                .len();
            assert!(
                matches!(crate::parse(&packet[..MAGIC.len()+len]), Some(Msg::Pipe(s, _)) if s == scope)
            );
        }
    }

    #[test]
    fn deadline_tracks_the_entire_window_after_a_bounded_send() -> Result<()> {
        let mut sender = Sender::default();
        assert_eq!(sender.deadline(), None);
        for _ in 0..13 {
            sender.push(b"x");
        }
        let start = Duration::from_secs(3);
        sender.pump_at(start, |_, _| Ok(true))?;
        assert_eq!(sender.deadline(), Some(Duration::ZERO));
        let later = start + RETRY / 2;
        sender.pump_at(later, |_, _| Ok(true))?;
        assert_eq!(sender.deadline(), Some(start + RETRY));
        sender.pump_at(start + RETRY, |_, _| Ok(true))?;
        assert_eq!(sender.deadline(), Some(later + RETRY));
        sender.resend();
        assert_eq!(sender.deadline(), Some(Duration::ZERO));
        sender.acknowledge(12);
        sender.pump_at(Duration::MAX, |_, _| Ok(true))?;
        assert_eq!(sender.deadline(), Some(Duration::MAX));
        sender.acknowledge(13);
        assert_eq!(sender.deadline(), None);
        Ok(())
    }

    #[test]
    fn loss_reorder_duplicates_and_short_recovery() -> Result<()> {
        let mut tx = Sender::default();
        let mut rx = Receiver::default();
        let now = Duration::ZERO;
        tx.push(b"first");
        tx.push(b"second");
        assert_eq!((tx.sent(), tx.end()), (0, 11));
        tx.acknowledge(5);
        assert_eq!(tx.base(), 0);
        tx.pump_at(now, |offset, bytes| {
            if offset != 0 {
                rx.insert(offset, bytes);
            }
            Ok(true)
        })?;
        assert_eq!((tx.sent(), tx.end()), (11, 11));
        rx.insert(5, b"change");
        rx.insert(4, b"overlap");
        rx.insert(u64::MAX, b"x");
        assert!(rx.front().is_none());
        tx.pump_at(now, |_, _| panic!("premature retry"))?;
        tx.pump_at(now + RETRY, |offset, bytes| {
            rx.insert(offset, bytes);
            Ok(true)
        })?;
        assert_eq!(rx.front(), Some(&b"first"[..]));
        rx.advance();
        rx.insert(0, b"first");
        assert_eq!(rx.front(), Some(&b"second"[..]));
        tx.acknowledge(rx.offset());
        tx.acknowledge(0);
        tx.acknowledge(12);
        assert_eq!(tx.base(), 5);
        assert!(!tx.can_resume(4));
        tx.acknowledge(8);
        tx.resend();
        let mut resumed = Receiver::starting_at(8);
        tx.pump_at(now + RETRY, |offset, bytes| {
            resumed.insert(offset, bytes);
            Ok(true)
        })?;
        assert_eq!(resumed.front(), Some(&b"second"[3..]));
        resumed.advance();
        tx.acknowledge(resumed.offset());
        assert_eq!(tx.base(), tx.end());
        Ok(())
    }

    #[test]
    fn receiver_is_bounded_even_with_a_missing_prefix() {
        let mut rx = Receiver::default();
        for i in 1..=WINDOW {
            rx.insert((i * MAX_INPUT) as u64, &[1; MAX_INPUT]);
        }
        assert_eq!(rx.pending.len(), WINDOW - 1);
        rx.insert(0, &[0; MAX_INPUT]);
        assert_eq!(rx.pending.len(), WINDOW);
        for _ in 0..WINDOW {
            rx.advance();
        }
        assert_eq!(rx.offset(), (WINDOW * MAX_INPUT) as u64);
    }
}
