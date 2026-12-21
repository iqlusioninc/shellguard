//! Experimental job operations. An operation ID identifies a submission
//! before the client learns the immutable job reference. Neither grants access.

use crate::{Hash, Id, SessionName, pipe};
use core::{fmt, str::FromStr};
use serde::{Deserialize, Serialize};

/// Server-issued admission window followed by an independent client nonce.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationId {
    pub window: Id,
    pub nonce: Id,
}

/// Server-issued reference to one reservation or execution.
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

/// Every operation is part of the signed, domain-separated login request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Request {
    Window,
    Shell(OperationId, Option<SessionName>, u16, u16),
    Reserve(OperationId, pipe::Command),
    Lookup(OperationId),
    Inspect(JobRef),
    /// Exact reservation, expected generation, encoded argv length and digest.
    Stage(JobRef, u32, u32, Hash),
    Start(JobRef, Id),
    Attach(JobRef),
    Recover(JobRef, [Option<u64>; 2]),
    Stop(JobRef),
    /// Relinquish a command's retained result without stopping live work.
    Discard(JobRef),
    /// A separate credential and grant for coarse lifecycle queries only.
    Status(JobRef),
}

/// Decisions without an attachment. Only a welcome carries a handover key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    Window(Id),
    Known(JobRef),
    Unseen,
    Unknown,
    Conflict,
    Upload(JobRef, Id, u32),
    Status(JobRef, State),
    Summary(JobRef, Summary),
    /// The reservation was refused before claim because its deadline cannot fit.
    DeadlineRefused,
}

/// The entire disclosure to a status reader. No arguments, challenges,
/// attachment state, exit details, offsets or output.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Summary {
    Pending,
    DispatchPossible,
    Complete,
    Cancelled,
    Retired,
}

/// Local end of collection, independent of the worker's exit report.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Termination {
    TimedOut,
    IoError,
    Stopped,
}

/// Read-only view. Budgets count remaining milliseconds at observation time.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum State {
    Shell(u8, bool),
    Reserved(u32, u64),
    Ready(Id, u64),
    DispatchPossible,
    /// Observed status, recovery ceilings, buffered ends (stdout first),
    /// and any local abort. A process exit or a
    /// confirmed launch failure does not imply EOF on either stream.
    Command(pipe::Status, [u64; 2], [u64; 2], Option<Termination>),
    Cancelled,
    Retired,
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
}
