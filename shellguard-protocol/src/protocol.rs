//! ShellGuard Protocol V0.1. Each message occupies one WireGuard data packet.
//! The wire format fixes both the enum order and the field order.
//! Variable-sized fields borrow the datagram until the handler returns.

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

#[cfg(feature = "std")]
use crate::Link;
use crate::{LoginReply, SessionRequest, jobs::JobRef};

pub type Id = [u8; 16];
pub type Hash = [u8; 32];

/// Maximum encoded message length, including the V0.1 marker.
pub const MAX_PAYLOAD: usize = 1100;

/// Outcome of a send constrained to one authenticated WireGuard batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Sent([u8; 32]),
    Retry,
    BindingChanged,
}

// V0.1 encodes this marker as one byte in the header and as a big-endian
// u32 in both the signed login and authenticated handover transcripts.
pub(crate) const MARKER: u8 = 0x05;
pub(crate) const MAGIC: &[u8; 3] = &[b'S', b'G', MARKER];

// Keep both the envelope and signed domain distinct from the first
// experiment (SGJ), whose Stop and reader Cancel destroyed output.
pub(crate) const JOBS_MAGIC: &[u8; 3] = b"SGK";

pub const MAX_INPUT: usize = 960;
pub const MAX_COLS: u16 = 200;
pub const MAX_ROWS: u16 = 80;

/// A locator and a handover generation. Authorization also requires the
/// exact approved WireGuard batch, checked independently on both sides.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    pub id: Id,
    pub epoch: u64,
}

#[derive(Serialize, Deserialize)]
pub enum Msg<'a> {
    Ping(Id),
    Pong(Id),
    Hello(Id, u16, u16, SessionRequest),
    Challenge(Id, [u8; 32]),
    Proof(Id, &'a [u8]),
    Login(Id, LoginReply),
    Input(Scope, u64, &'a [u8]),
    Resize(Scope, u64, u16, u16),
    Ack(Scope, u64),
    Pull(Scope, Request),
    Frame(Scope, #[serde(borrow)] Chunk<'a>),
    Current(Scope),
    Close(Scope),
    /// Carry the last input sequence the PTY accepted in case its ACK was lost.
    Closed(Scope, u64),
    ProofPart(Id, u16, u8, &'a [u8]),
    ProofAck(Id, u32),
    Detach(Scope),
    Detached(Scope),
    // These IDs name handover attempts, never attachments.
    MoveHello(Id),
    MoveChallenge(Id, Hash),
    MovePart(Id, u16, u8, &'a [u8]),
    Moved(Id, Hash, u64),
    Unavailable(Scope),
    /// Only a live attachment can supply the final field. Borrow it for the
    /// duration of this datagram instead of copying it into a receipt.
    Welcome(Id, Id, u8, &'a [u8]),
    /// Independent byte streams use the same live attachment checks as PTYs.
    Pipe(Scope, #[serde(borrow)] crate::pipe::Message<'a>),
    JobPart(JobRef, Id, u32, &'a [u8]),
    JobAck(JobRef, Id, u32),
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub struct Request {
    /// Last completely reconstructed frame.
    pub seen: u64,
    /// Incomplete transfer and the first byte still missing, or both zero.
    pub partial: u64,
    pub offset: u32,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Chunk<'a> {
    pub id: u64,
    pub base: u64,
    pub prefix: u32,
    pub suffix: u32,
    pub length: u32,
    pub offset: u32,
    pub bytes: &'a [u8],
}

impl Msg<'_> {
    fn magic(&self) -> &'static [u8; 3] {
        match self {
            Self::Hello(_, _, _, SessionRequest::Jobs(_))
            | Self::Login(_, LoginReply::Jobs(_))
            | Self::JobPart(..)
            | Self::JobAck(..) => JOBS_MAGIC,
            _ => MAGIC,
        }
    }

    /// Encode one message in caller-owned storage. The resulting plaintext
    /// may contain a handover key. Wipe the buffer after use, including on error.
    pub fn encode<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8]> {
        let limit = out.len().min(MAX_PAYLOAD);
        let (prefix, body) = out[..limit]
            .split_at_mut_checked(MAGIC.len())
            .ok_or_else(|| anyhow!("buffer too small for ShellGuard marker"))?;
        prefix.copy_from_slice(self.magic());
        let len = postcard::to_slice(self, body)
            .map_err(|e| anyhow!("encode ShellGuard message: {e}"))?
            .len();
        Ok(&out[..MAGIC.len() + len])
    }
}

#[cfg(feature = "std")]
impl Msg<'_> {
    pub fn send(&self, link: &mut Link) -> Result<Option<Hash>> {
        Ok(match link.transmit(self, None)? {
            Delivery::Sent(hash) => Some(hash),
            _ => None,
        })
    }

    /// Send only if the outbound batch matches the authenticated request.
    pub fn send_on(&self, link: &mut Link, binding: Hash) -> Result<Delivery> {
        link.transmit(self, Some(binding))
    }
}

/// Decode only ShellGuard Protocol V0.1 datagrams.
pub fn parse(packet: &[u8]) -> Option<Msg<'_>> {
    decode(packet, false)
}

/// Also accept the opt-in jobs envelopes. Require the exact marker for
/// each message, including the nested request or result of a login.
pub fn parse_jobs(packet: &[u8]) -> Option<Msg<'_>> {
    decode(packet, true)
}

fn decode(packet: &[u8], jobs: bool) -> Option<Msg<'_>> {
    if packet.len() > MAX_PAYLOAD {
        return None;
    }
    let (prefix, body) = packet.split_at_checked(MAGIC.len())?;
    if prefix != MAGIC && !(jobs && prefix == JOBS_MAGIC) {
        return None;
    }
    let (msg, trailing) = postcard::take_from_bytes::<Msg<'_>>(body).ok()?;
    if prefix != msg.magic() {
        return None;
    }
    if matches!(&msg, Msg::Welcome(_, _, _, key) if key.len() != 32) {
        return None;
    }
    trailing.is_empty().then_some(msg)
}

pub fn valid_size(cols: u16, rows: u16) -> bool {
    (1..=MAX_COLS).contains(&cols) && (1..=MAX_ROWS).contains(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_respects_both_limits_and_preserves_v01() -> Result<()> {
        let mut buf = [0; MAX_PAYLOAD + 32];
        let ping = Msg::Ping([42; 16]);
        for len in 0..20 {
            assert!(ping.encode(&mut buf[..len]).is_err());
        }
        let packet = ping.encode(&mut buf[..20])?;
        assert_eq!(&packet[..4], b"SG\x05\x00");
        assert_eq!(&packet[4..], &[42; 16]);
        assert!(matches!(parse(packet), Some(Msg::Ping(id)) if id == [42; 16]));
        assert!(
            Msg::Proof([0; 16], &[0; MAX_PAYLOAD])
                .encode(&mut buf)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn session_selection_round_trips() {
        let mut buf = [0; MAX_PAYLOAD];
        for choice in [
            SessionRequest::New(None),
            SessionRequest::New(Some("build".parse().unwrap())),
            SessionRequest::Resume(None),
            SessionRequest::Resume(Some("build".parse().unwrap())),
            SessionRequest::Resume(Some("2".parse().unwrap())),
            SessionRequest::List,
        ] {
            let hello = Msg::Hello([3; 16], 80, 24, choice);
            let bytes = postcard::to_slice(&hello, &mut buf).unwrap();
            assert!(
                matches!(postcard::from_bytes(bytes), Ok(Msg::Hello(_, 80, 24, decoded)) if decoded == choice)
            );
        }
    }

    #[test]
    fn maximum_scope_and_counters_fit_a_single_session_datagram() {
        let scope = Scope {
            id: [255; 16],
            epoch: u64::MAX,
        };
        let data = [0; MAX_INPUT];
        let mut packet = [0; MAX_PAYLOAD];
        for msg in [
            Msg::Input(scope, u64::MAX, &data),
            Msg::Frame(
                scope,
                Chunk {
                    id: u64::MAX,
                    base: u64::MAX,
                    prefix: u32::MAX,
                    suffix: u32::MAX,
                    length: u32::MAX,
                    offset: u32::MAX,
                    bytes: &data,
                },
            ),
        ] {
            packet[..3].copy_from_slice(MAGIC);
            let n = postcard::to_slice(&msg, &mut packet[3..]).unwrap().len();
            assert!(
                matches!(parse(&packet[..n+3]), Some(Msg::Input(s, ..) | Msg::Frame(s, ..)) if s == scope)
            );
        }
    }

    #[test]
    fn reject_wrong_markers_and_trailing_bytes() {
        let mut wire = [0; MAX_PAYLOAD];
        wire[..3].copy_from_slice(MAGIC);
        let len = 3 + postcard::to_slice(&Msg::Proof([0; 16], &[3; 1050]), &mut wire[3..])
            .unwrap()
            .len();
        assert!(matches!(parse(&wire[..len]), Some(Msg::Proof(..))));
        assert!(parse(&wire[..len - 1]).is_none());
        assert!(parse(&wire[..len + 1]).is_none());
        for marker in [0x03, 0x04, 0x06] {
            wire[2] = marker;
            assert!(parse(&wire[..len]).is_none());
        }
    }

    #[test]
    fn login_results_without_an_attachment_round_trip() {
        let mut wire = [0; MAX_PAYLOAD];
        wire[..3].copy_from_slice(MAGIC);
        for result in [
            LoginReply::Sessions(Default::default()),
            LoginReply::Denied,
            LoginReply::Full,
            LoginReply::Unavailable,
            LoginReply::Exists,
            LoginReply::Busy,
        ] {
            let msg = Msg::Login([1; 16], result);
            let len = 3 + postcard::to_slice(&msg, &mut wire[3..]).unwrap().len();
            assert!(matches!(parse(&wire[..len]), Some(Msg::Login(_, reply)) if reply == result));
        }
    }

    #[test]
    fn welcome_needs_a_full_key_on_the_wire() {
        let mut wire = [0; MAX_PAYLOAD];
        wire[..3].copy_from_slice(MAGIC);
        for size in [0, 31, 32, 33] {
            let msg = Msg::Welcome([1; 16], [2; 16], 3, &[0; 33][..size]);
            let len = 3 + postcard::to_slice(&msg, &mut wire[3..]).unwrap().len();
            assert_eq!(
                matches!(parse(&wire[..len]), Some(Msg::Welcome(_, _, 3, _))),
                size == 32
            );
        }
    }
}
