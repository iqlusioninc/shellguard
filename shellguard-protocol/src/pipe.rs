//! Ordered byte streams for remote processes. Each direction keeps a bounded
//! window of original bytes until the receiver has written them locally.
//! Offsets count bytes, never datagrams. A rekey changes the enclosing scope
//! without resetting any of the three streams.

use crate::{Hash, MAX_INPUT, SessionName};
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use anyhow::{Result, ensure};
use blake2::{Blake2s256, Digest};
use core::time::Duration;
use serde::{Deserialize, Serialize};
#[cfg(feature = "std")]
use std::{
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    time::Instant,
};
use zeroize::Zeroizing;

pub const MAX_ARGS: usize = 32 * 1024;
pub const MAX_SECONDS: u32 = 24 * 60 * 60;
pub const WINDOW: usize = 32;
const RETRY: Duration = Duration::from_millis(150);

/// Bind argv to the signed login without making a login datagram carry
/// the arguments. The first `length` bytes of stdin encode the vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub id: SessionName,
    pub digest: Hash,
    pub length: u32,
    pub seconds: u32,
}

impl Command {
    #[cfg(feature = "std")]
    pub fn encode(id: SessionName, args: &[OsString], seconds: u32) -> Result<(Self, Vec<u8>)> {
        Self::from_argv(id, Self::argv(args)?, seconds)
    }

    /// Encode the exact argument bytes for a separately reserved job.
    #[cfg(feature = "std")]
    pub fn argv(args: &[OsString]) -> Result<Vec<u8>> {
        Self::argv_iter(args.iter().map(|arg| arg.as_bytes()))
    }

    /// Construct the signed command and the exact prefix to send on stdin.
    pub fn encode_bytes(id: SessionName, args: &[&[u8]], seconds: u32) -> Result<(Self, Vec<u8>)> {
        Self::from_argv(id, Self::argv_iter(args.iter().copied())?, seconds)
    }

    fn argv_iter<'a>(args: impl Iterator<Item = &'a [u8]>) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for arg in args {
            ensure!(!arg.contains(&0), "NUL in argument");
            ensure!(arg.len() < MAX_ARGS - bytes.len(), "argv exceeds 32 KiB");
            bytes.extend_from_slice(arg);
            bytes.push(0);
        }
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

    pub fn valid(self) -> bool {
        (2..=MAX_ARGS as u32).contains(&self.length) && (1..=MAX_SECONDS).contains(&self.seconds)
    }

    #[cfg(feature = "std")]
    pub fn decode(self, bytes: &[u8]) -> Result<impl Iterator<Item = &OsStr>> {
        Ok(self.decode_bytes(bytes)?.map(OsStr::from_bytes))
    }

    /// Unix arguments may contain arbitrary bytes except NUL. Include the
    /// trailing separator in the digest to distinguish trailing empty args.
    pub fn decode_bytes(self, bytes: &[u8]) -> Result<impl Iterator<Item = &[u8]>> {
        ensure!(
            self.valid()
                && bytes.len() == self.length as usize
                && bytes.first() != Some(&0)
                && bytes.last() == Some(&0)
                && Self::digest(bytes) == self.digest,
            "argument vector does not match login"
        );
        Ok(bytes[..bytes.len() - 1].split(|b| *b == 0))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Output {
    Stdout,
    Stderr,
}

pub const OUTPUTS: [Output; 2] = [Output::Stdout, Output::Stderr];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Exit {
    Code(u8),
    Signal(u8),
    TimedOut,
    LaunchFailed,
    IoError,
}

/// A final offset may arrive before its data. Completion requires both
/// stream lengths and the exit reason, independent of arrival order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub input: u64,
    pub input_closed: bool,
    pub base: [u64; 2],
    pub eof: [Option<u64>; 2],
    pub exit: Option<Exit>,
}

#[derive(Serialize, Deserialize)]
pub enum Message<'a> {
    Input(u64, &'a [u8]),
    Output(Output, u64, &'a [u8]),
    /// Cumulative local writes and optional final input offset.
    Poll([u64; 2], Option<u64>),
    Status(Status),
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

#[derive(Default)]
pub struct Sender {
    #[cfg(feature = "std")]
    origin: Option<Instant>,
    queue: VecDeque<Frame>,
    end: u64,
    sent: u64,
}

impl Sender {
    pub fn base(&self) -> u64 {
        self.queue.front().map_or(self.end, |f| f.offset)
    }

    /// Highest offset a consumer can acknowledge, even after a resend.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    pub fn full(&self) -> bool {
        self.queue.len() >= WINDOW
    }

    pub fn push(&mut self, bytes: &[u8]) {
        assert!(!self.full() && (1..=MAX_INPUT).contains(&bytes.len()));
        self.queue.push_back(Frame {
            offset: self.end,
            bytes: Zeroizing::new(bytes.to_vec()),
            sent: None,
        });
        self.end += bytes.len() as u64;
    }

    pub fn can_resume(&self, offset: u64) -> bool {
        (self.base()..=self.sent).contains(&offset)
    }

    /// Recovery may supply a durable file length in the middle of a frame.
    /// Discard only the prefix the receiver explicitly confirmed.
    pub fn acknowledge(&mut self, offset: u64) {
        if !self.can_resume(offset) {
            return;
        }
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

    /// Bound each send turn so a second stream and control packets progress.
    /// Supply monotonic time measured from a fixed origin.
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
    pub fn starting_at(next: u64) -> Self {
        Self {
            next,
            ..Self::default()
        }
    }

    pub fn offset(&self) -> u64 {
        self.next
    }

    pub fn insert(&mut self, offset: u64, bytes: &[u8]) {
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
        if let Some((&start, prev)) = self.pending.range(..end).next_back()
            && start + prev.len() as u64 > offset
        {
            return;
        }
        self.pending.insert(offset, Zeroizing::new(bytes.to_vec()));
    }

    pub fn front(&self) -> Option<&[u8]> {
        self.pending.get(&self.next).map(|v| v.as_slice())
    }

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
            OsStr::from_bytes(b"a \xff").to_owned(),
            "".into(),
        ];
        let (spec, mut bytes) = Command::encode(id, &args, 1)?;
        assert_eq!(Command::argv(&args)?, b"printf\0a \xff\0\0");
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
