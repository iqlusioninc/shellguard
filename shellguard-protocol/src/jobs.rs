//! Experimental job operations for an opt-in `sgd --jobs` listener.
//!
//! Suppose a build request gets through but its reply disappears. Sending a
//! new submission could start a second build. Before submitting, the client
//! saves an [`OperationId`]. A fresh signed [`Request::Lookup`] can then
//! find the original [`JobRef`], even when the first reply never arrived.
//! Both identifiers select records. Every action requires authorization.
//!
//! # Follow a build
//!
//! 1. Obtain a [window](Request::Window), add a fresh client nonce, and
//!    [reserve](Request::Reserve) a command. Keep its exact arguments.
//! 2. Ask to [stage](Request::Stage) them at the current upload generation.
//!    Send the argument bytes as [`JobPart`](crate::Msg::JobPart) records
//!    using the returned upload ID. Uploading the last byte only freezes
//!    the plan. The server still needs a separate start decision.
//! 3. [Inspect](Request::Inspect) the job for its [ready value](State::Ready).
//!    Sign [`Request::Start`] for this exact reference and value. The server
//!    consumes the dispatch decision before asking the host to launch.
//!    [`Reply::Known`] alone cannot tell you whether the build succeeded.
//! 4. [Recover](Request::Recover) the outputs by byte offset. The program
//!    starts with stdin closed. A lost reader can return for retained
//!    output without repeating a launch.
//!
//! A shell takes the shorter [`Request::Shell`] path. It spends the dispatch
//! decision immediately. Use [`Request::Attach`] to become its viewer.
//!
//! # Distinguish a lookup from a status query
//!
//! A lookup names a submission. Once the owner has a job reference,
//! [`Request::Inspect`] returns detailed [`State`]. A separately authorized
//! reader can only use [`Request::Status`] for a coarse [`Summary`]. These
//! are snapshots. A retry can recover the old answer, so start a fresh
//! login to learn what changed.
//!
//! ```
//! use shellguard_protocol::{LoginReply, MAX_PAYLOAD, Msg, parse, parse_jobs};
//! use shellguard_protocol::jobs::{Reply, Summary};
//!
//! let job = "00000000000000000000000000000001".parse().unwrap();
//! let reply = Reply::Summary(job, Summary::Complete);
//! let mut buffer = [0; MAX_PAYLOAD];
//! let packet = Msg::Login([7; 16], LoginReply::Jobs(reply)).encode(&mut buffer)?;
//!
//! // An ordinary listener ignores the experimental envelope.
//! assert!(parse(packet).is_none());
//! assert!(matches!(parse_jobs(packet),
//!     Some(Msg::Login(_, LoginReply::Jobs(value))) if value == reply));
//! # Ok::<(), anyhow::Error>(())
//! ```
//!
//! See the [experimental wire tables](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#experimental-job-operations)
//! for the precise envelope and signed request fields.

use crate::{Hash, Id, SessionName, pipe};
use core::{fmt, str::FromStr};
use serde::{Deserialize, Serialize};

/// Server-issued admission window followed by an independent client nonce.
/// The CLI prints both halves as 64 lowercase hexadecimal digits in total,
/// including leading zeroes. Reuse both halves when retrying a submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationId {
    /// Names one server admission window. A restart invalidates old windows.
    pub window: Id,
    /// Chosen by the client before the first submission attempt.
    pub nonce: Id,
}

/// Server-issued reference to one reservation or execution.
/// The CLI prints this as 32 lowercase hexadecimal digits. Keep it for
/// all later actions even if the human-readable label is reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JobRef(pub Id);

/// Parse an exact 16-byte jobs identifier from lowercase hexadecimal.
pub fn parse_id(s: &str) -> Result<Id, &'static str> {
    const ERROR: &str = "expected 32 lowercase hexadecimal digits";
    if s.len() != 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(ERROR);
    }

    // Big-endian bytes put the first pair of hex digits at index zero.
    // Display reverses this mapping with a fixed width so a leading 00
    // can never shift the boundary between a window and a nonce.
    u128::from_str_radix(s, 16)
        .map(u128::to_be_bytes)
        .map_err(|_| ERROR)
}

impl FromStr for OperationId {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const ERROR: &str = "expected 64 lowercase hexadecimal digits";
        let (window, nonce) = s.split_at_checked(32).ok_or(ERROR)?;
        Ok(Self {
            window: parse_id(window).map_err(|_| ERROR)?,
            nonce: parse_id(nonce).map_err(|_| ERROR)?,
        })
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:032x}{:032x}",
            u128::from_be_bytes(self.window),
            u128::from_be_bytes(self.nonce)
        )
    }
}

impl FromStr for JobRef {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_id(s).map(Self)
    }
}

impl fmt::Display for JobRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", u128::from_be_bytes(self.0))
    }
}

/// Reserved welcome slot for read-only output observer attachments.
/// Disjoint from owner command slot `0` and interactive PTY slots `1..=4`.
pub const OBSERVE_SLOT: u8 = u8::MAX;

/// Every operation is part of the signed, domain-separated login request.
/// Use [`SessionRequest::Jobs`](crate::SessionRequest::Jobs) to include
/// one in a login. [`Self::Attach`], [`Self::Recover`] and [`Self::Observe`]
/// can return a [`Welcome`](crate::Msg::Welcome).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// Ask for the current admission window. Repeating this request
    /// during its 60-second lifetime leaves its deadline unchanged.
    Window,
    /// Create a shell with this optional name, width, and height.
    Shell(OperationId, Option<SessionName>, u16, u16),
    /// Bind an operation to its command and start the runtime budget.
    Reserve(OperationId, pipe::Command),
    /// Ask whether a submission was recorded, using the original ID.
    Lookup(OperationId),
    /// Request the owner's detailed snapshot in [`Reply::Status`].
    Inspect(JobRef),
    /// Exact reservation, expected generation, encoded argv length and digest.
    Stage(JobRef, u32, u32, Hash),
    /// Authorize dispatch of a frozen plan using the ready value.
    Start(JobRef, Id),
    /// Acquire a viewer for an existing shell.
    Attach(JobRef),
    /// Read retained output from optional stdout and stderr positions.
    Recover(JobRef, [Option<u64>; 2]),
    /// Prevent a pending start, retire a shell, or stop collecting
    /// command output while preserving unread bytes.
    Stop(JobRef),
    /// Relinquish a command's retained result without stopping live work.
    Discard(JobRef),
    /// A separate credential and grant for coarse lifecycle queries only.
    Status(JobRef),
    /// A separate credential and grant for read-only output observation.
    Observe(JobRef, [Option<u64>; 2]),
}

/// Decisions without an attachment. Only a welcome carries a handover key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    /// Window ID to pair with the client's nonce.
    Window(Id),
    /// The server recorded the operation. After Start this confirms the
    /// dispatch decision even if the outcome of the launch is uncertain.
    Known(JobRef),
    /// No record in the open window yet. A delayed submission could arrive.
    Unseen,
    /// Insufficient history to decide. Execution is still possible.
    Unknown,
    /// The operation ID was already used for a different signed plan.
    Conflict,
    /// Job reference, fresh upload ID, and new upload generation.
    Upload(JobRef, Id, u32),
    /// Detailed owner answer to [`Request::Inspect`].
    Status(JobRef, State),
    /// Restricted reader answer to [`Request::Status`].
    Summary(JobRef, Summary),
    /// The reservation was refused before claim because its deadline cannot fit.
    DeadlineRefused,
    /// Requested observer offset was evicted. Reports the first available
    /// offset for each stream (stdout first), respecting any live-only floor.
    ObserveGap(JobRef, [u64; 2]),
}

/// Read-only stream status for an output observer attachment.
/// Contains no stdin offsets, exit details, or owner recovery metadata.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObserveStatus {
    pub base: [u64; 2],
    pub eof: [Option<u64>; 2],
    pub gap: [Option<u64>; 2],
    pub truncated: bool,
}

/// Scoped messages for an independent read-only output observer.
#[derive(Serialize, Deserialize)]
pub enum ObserveMessage<'a> {
    Poll([u64; 2]),
    Output(pipe::Output, u64, &'a [u8]),
    Status(ObserveStatus),
    Leave,
}

/// The entire disclosure to a status reader. This omits arguments,
/// challenges, attachment state, exit details, offsets, and output.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Summary {
    /// A command is reserved, uploading, or ready.
    Pending,
    /// The dispatch decision was spent. Launch and liveness remain uncertain.
    DispatchPossible,
    /// Output lengths are final. This includes failed and truncated results.
    Complete,
    /// Dispatch was prevented.
    Cancelled,
    /// The record survives after work and results became unavailable.
    Retired,
}

/// Local end of collection, independent of the worker's exit report.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Termination {
    /// The original budget elapsed.
    TimedOut,
    /// Local I/O failed.
    IoError,
    /// The owner requested a stop before collection finished.
    Stopped,
}

/// Read-only view. Budgets count remaining milliseconds at observation time.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum State {
    /// One-based shell slot and attachment flag.
    Shell(u8, bool),
    /// Current upload generation and remaining budget in milliseconds.
    Reserved(u32, u64),
    /// Start challenge for the verified plan and remaining milliseconds.
    Ready(Id, u64),
    /// Dispatch was consumed but its outcome is uncertain.
    DispatchPossible,
    /// Observed status, highest sent offsets, buffered ends (stdout first),
    /// and any local abort. Recover each stream between its retained base
    /// and highest sent offset inclusive. Buffered bytes beyond that offset
    /// have yet to be sent. A process exit can precede either output EOF.
    Command(pipe::Status, [u64; 2], [u64; 2], Option<Termination>),
    /// Dispatch is permanently prevented.
    Cancelled,
    /// Work and results are unavailable. Past execution may remain uncertain.
    Retired,
    /// A previous viewer left a partial PTY write. Further attachment is blocked.
    InputBlocked,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        LoginReply, MAX_INPUT, MAX_PAYLOAD, Msg, SessionRequest, parse, parse_jobs, proof,
    };
    use alloc::string::ToString;
    use anyhow::Result;

    const JOB: JobRef = JobRef([0x22; 16]);
    const OP: OperationId = OperationId {
        window: [0; 16],
        nonce: [0xab; 16],
    };

    #[test]
    fn exact_lowercase_hex_preserves_leading_zeroes() {
        let id = "00000000000000000000000000000000abababababababababababababababab";
        assert_eq!(OP.to_string(), id);
        assert_eq!(id.parse(), Ok(OP));
        assert_eq!(JOB.to_string().parse(), Ok(JOB));
        assert!(id.to_uppercase().parse::<OperationId>().is_err());
        assert!(id[..32].parse::<OperationId>().is_err());
        assert!(id.parse::<JobRef>().is_err());
        assert!(
            "+0000000000000000000000000000000"
                .parse::<JobRef>()
                .is_err()
        );
        assert!(
            "0000000000000000000000000000000é0000000000000000000000000000000"
                .parse::<OperationId>()
                .is_err()
        );
    }

    #[test]
    fn wire_vectors_and_marker_separation() -> Result<()> {
        let attempt = [0x11; 16];
        let upload = [0x44; 16];
        let mut buf = [0; MAX_PAYLOAD];
        let stopped = State::Command(
            pipe::Status {
                input: 4,
                input_closed: true,
                ..pipe::Status::default()
            },
            [0, 0],
            [5, 6],
            Some(Termination::Stopped),
        );
        let vectors: [(Msg<'_>, &[&[u8]]); 8] = [
            (
                Msg::Hello(attempt, 0, 0, SessionRequest::Jobs(Request::Window)),
                &[b"SGK\x02", &attempt, &[0, 0, 5, 0]],
            ),
            (
                Msg::Login(attempt, LoginReply::Jobs(Reply::Known(JOB))),
                &[b"SGK\x05", &attempt, &[6, 1], &JOB.0],
            ),
            (
                Msg::Login(attempt, LoginReply::Jobs(Reply::Status(JOB, stopped))),
                &[
                    b"SGK\x05",
                    &attempt,
                    &[6, 6],
                    &JOB.0,
                    &[4, 4, 1, 0, 0, 0, 0, 0, 0, 0, 5, 6, 1, 2],
                ],
            ),
            (
                Msg::Hello(attempt, 0, 0, SessionRequest::Jobs(Request::Status(JOB))),
                &[b"SGK\x02", &attempt, &[0, 0, 5, 11], &JOB.0],
            ),
            (
                Msg::Login(
                    attempt,
                    LoginReply::Jobs(Reply::Summary(JOB, Summary::Pending)),
                ),
                &[b"SGK\x05", &attempt, &[6, 7], &JOB.0, &[0]],
            ),
            (
                Msg::Login(attempt, LoginReply::Jobs(Reply::DeadlineRefused)),
                &[b"SGK\x05", &attempt, &[6, 8]],
            ),
            (
                Msg::JobPart(JOB, upload, 960, b"a\0"),
                &[b"SGK\x19", &JOB.0, &upload, &[0xc0, 7, 2, 0x61, 0]],
            ),
            (
                Msg::JobAck(JOB, upload, 962),
                &[b"SGK\x1a", &JOB.0, &upload, &[0xc2, 7]],
            ),
        ];
        for (msg, parts) in vectors {
            let mut bytes = msg.encode(&mut buf)?.to_vec();
            assert_eq!(bytes, parts.concat());
            assert!(parse(&bytes).is_none());
            assert!(parse_jobs(&bytes).is_some());
            assert!(parse_jobs(&bytes[..bytes.len() - 1]).is_none());
            bytes.push(0);
            assert!(parse_jobs(&bytes).is_none());
            bytes.pop();
            for marker in [5, b'J'] {
                bytes[2] = marker;
                assert!(parse(&bytes).is_none() && parse_jobs(&bytes).is_none());
            }
        }
        let mut common = Msg::Hello(attempt, 0, 0, SessionRequest::List)
            .encode(&mut buf)?
            .to_vec();
        assert!(parse(&common).is_some() && parse_jobs(&common).is_some());
        common[2] = b'K';
        assert!(parse(&common).is_none() && parse_jobs(&common).is_none());

        for (request, tag) in [
            (Request::Stop(JOB), 9),
            (Request::Discard(JOB), 10),
            (Request::Status(JOB), 11),
        ] {
            let selection = SessionRequest::Jobs(request);
            let hello = Msg::Hello(attempt, 0, 0, selection);
            let mut old = hello.encode(&mut buf)?.to_vec();
            assert_eq!(&old[..3], b"SGK");
            old[2] = b'J';
            assert!(parse_jobs(&old).is_none());
            let data = proof::message(&[1; 32], &[2; 32], "u", &[3], selection)?;
            assert_eq!(&data[..4], &[0, 0, 0, 0x4b]);
            assert_eq!(&data[78..], [&[0, 0, 0, 0x12, 5, tag][..], &JOB.0].concat());
        }
        let stage = SessionRequest::Jobs(Request::Stage(JOB, 1, 4, [0x55; 32]));
        let data = proof::message(&[1; 32], &[2; 32], "u", &[3], stage)?;
        assert_eq!(
            &data[78..],
            [&[0, 0, 0, 0x34, 5, 5][..], &JOB.0, &[1, 4], &[0x55; 32]].concat()
        );

        let ready = [0x33; 16];
        let start = SessionRequest::Jobs(Request::Start(JOB, ready));
        let data = proof::message(&[1; 32], &[2; 32], "u", &[3], start)?;
        assert_eq!(&data[..4], &[0, 0, 0, 0x4b]);
        // Two raw hashes and two one-byte SSH strings precede the selection.
        assert_eq!(
            &data[78..],
            [&[0, 0, 0, 0x22, 5, 6][..], &JOB.0, &ready].concat()
        );
        Ok(())
    }

    #[test]
    fn requests_and_results_round_trip_in_a_single_packet() -> Result<()> {
        let mut buf = [0; MAX_PAYLOAD];
        let id = [0xff; 16];
        let (spec, _) = pipe::Command::encode_bytes("build".parse().unwrap(), &[b"true"], 60)?;
        for request in [
            Request::Window,
            Request::Shell(OP, Some(spec.id), 80, 24),
            Request::Reserve(OP, spec),
            Request::Lookup(OP),
            Request::Inspect(JOB),
            Request::Stage(JOB, u32::MAX, spec.length, spec.digest),
            Request::Start(JOB, id),
            Request::Attach(JOB),
            Request::Recover(JOB, [Some(u64::MAX), None]),
            Request::Stop(JOB),
            Request::Discard(JOB),
            Request::Status(JOB),
        ] {
            let (cols, rows) = if matches!(request, Request::Attach(_)) {
                (80, 24)
            } else {
                (0, 0)
            };
            let bytes =
                Msg::Hello(id, cols, rows, SessionRequest::Jobs(request)).encode(&mut buf)?;
            assert!(
                matches!(parse_jobs(bytes), Some(Msg::Hello(_, _, _, SessionRequest::Jobs(r))) if r == request)
            );
        }
        let status = pipe::Status {
            input: u64::MAX,
            input_closed: true,
            base: [u64::MAX; 2],
            eof: [Some(u64::MAX); 2],
            exit: Some(pipe::Exit::Code(127)),
        };
        let states = [
            State::Shell(1, false),
            State::Reserved(u32::MAX, u64::MAX),
            State::Ready(id, u64::MAX),
            State::DispatchPossible,
            State::Command(status, [u64::MAX; 2], [u64::MAX; 2], None),
            State::Command(
                status,
                [u64::MAX; 2],
                [u64::MAX; 2],
                Some(Termination::Stopped),
            ),
            State::Cancelled,
            State::Retired,
            State::InputBlocked,
        ];
        let results = [
            Reply::Window(id),
            Reply::Known(JOB),
            Reply::Unseen,
            Reply::Unknown,
            Reply::Conflict,
            Reply::Upload(JOB, id, u32::MAX),
            Reply::DeadlineRefused,
            Reply::Summary(JOB, Summary::Pending),
            Reply::Summary(JOB, Summary::DispatchPossible),
            Reply::Summary(JOB, Summary::Complete),
            Reply::Summary(JOB, Summary::Cancelled),
            Reply::Summary(JOB, Summary::Retired),
        ];
        for reply in results
            .into_iter()
            .chain(states.map(|state| Reply::Status(JOB, state)))
        {
            let bytes = Msg::Login(id, LoginReply::Jobs(reply)).encode(&mut buf)?;
            assert!(
                matches!(parse_jobs(bytes), Some(Msg::Login(_, LoginReply::Jobs(r))) if r == reply)
            );
        }
        let bytes = Msg::JobPart(JOB, id, u32::MAX, &[0; MAX_INPUT]).encode(&mut buf)?;
        assert!(
            matches!(parse_jobs(bytes), Some(Msg::JobPart(JOB, _, u32::MAX, data)) if data.len() == MAX_INPUT)
        );
        Ok(())
    }

    #[test]
    fn observe_messages_and_vectors_round_trip() -> Result<()> {
        use crate::Scope;
        let mut buf = [0; MAX_PAYLOAD];
        let attempt = [0x11; 16];
        let scope = Scope {
            id: [0xff; 16],
            epoch: u64::MAX,
        };
        let observe_req = Request::Observe(JOB, [Some(50), None]);
        let hello = Msg::Hello(attempt, 0, 0, SessionRequest::Jobs(observe_req));
        let encoded = hello.encode(&mut buf)?;
        assert_eq!(
            encoded,
            [
                &b"SGK\x02"[..],
                &attempt,
                &[0, 0, 5, 12],
                &JOB.0,
                &[1, 50, 0]
            ]
            .concat()
        );
        assert!(parse(encoded).is_none());
        assert!(
            matches!(parse_jobs(encoded), Some(Msg::Hello(_, 0, 0, SessionRequest::Jobs(r))) if r == observe_req)
        );

        let gap_reply = Reply::ObserveGap(JOB, [64, 0]);
        let login = Msg::Login(attempt, LoginReply::Jobs(gap_reply));
        let encoded = login.encode(&mut buf)?;
        assert_eq!(
            encoded,
            [&b"SGK\x05"[..], &attempt, &[6, 9], &JOB.0, &[64, 0]].concat()
        );
        assert!(parse(encoded).is_none());
        assert!(
            matches!(parse_jobs(encoded), Some(Msg::Login(_, LoginReply::Jobs(r))) if r == gap_reply)
        );

        let data = [0xff; MAX_INPUT];
        for msg in [
            Msg::Observe(scope, ObserveMessage::Poll([u64::MAX; 2])),
            Msg::Observe(
                scope,
                ObserveMessage::Output(pipe::Output::Stderr, u64::MAX, &data),
            ),
            Msg::Observe(
                scope,
                ObserveMessage::Status(ObserveStatus {
                    base: [u64::MAX; 2],
                    eof: [Some(u64::MAX); 2],
                    gap: [Some(u64::MAX); 2],
                    truncated: true,
                }),
            ),
            Msg::Observe(scope, ObserveMessage::Leave),
        ] {
            let encoded = msg.encode(&mut buf)?;
            assert_eq!(&encoded[..4], b"SGK\x1b");
            assert!(parse(encoded).is_none());
            assert!(matches!(parse_jobs(encoded), Some(Msg::Observe(s, _)) if s == scope));
        }

        let leave = Msg::Observe(
            Scope {
                id: JOB.0,
                epoch: 0,
            },
            ObserveMessage::Leave,
        );
        assert_eq!(
            leave.encode(&mut buf)?,
            [&b"SGK\x1b"[..], &JOB.0, &[0, 3]].concat()
        );
        Ok(())
    }
}
