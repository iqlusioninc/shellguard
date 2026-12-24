//! ShellGuard Protocol V0.1. Each message occupies one WireGuard data packet.
//! The wire format fixes both the enum order and the field order.
//! Large byte strings borrow the datagram. Terminal metadata owns its text.

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

#[cfg(feature = "std")]
use crate::Link;
use crate::{LoginReply, SessionRequest, jobs::JobRef};

/// An opaque identifier. Probes, login attempts, and attachments each
/// get their own random value. Retries reuse the original ID.
pub type Id = [u8; 16];

/// A 32-byte field. Its purpose depends on the message, for example a
/// challenge nonce, a digest, or a handshake binding.
pub type Hash = [u8; 32];

/// Maximum encoded message length, including the V0.1 marker.
pub const MAX_PAYLOAD: usize = 1100;

/// Outcome of a send constrained to one authenticated WireGuard batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    /// The local send succeeded on this binding. Only the corresponding
    /// protocol reply can establish acceptance by the peer.
    Sent([u8; 32]),
    /// Drive the transport and retry within the original deadline.
    Retry,
    /// The sending keys differ from the requested binding. Suppress
    /// the reply or pause the attachment for handover.
    BindingChanged,
}

// V0.1 encodes this marker as one byte in the header and as a big-endian
// u32 in both the signed login and authenticated handover transcripts.
pub(crate) const MARKER: u8 = 0x05;
pub(crate) const MAGIC: &[u8; 3] = &[b'S', b'G', MARKER];

// Keep both the envelope and signed domain distinct from the first
// experiment (SGJ), whose Stop and reader Cancel destroyed output.
pub(crate) const JOBS_MAGIC: &[u8; 3] = b"SGK";

/// Largest terminal input record or pipe data frame in bytes. Even the
/// widest counters must fit alongside it in [`MAX_PAYLOAD`].
pub const MAX_INPUT: usize = 960;

/// Maximum terminal width in character cells.
pub const MAX_COLS: u16 = 200;

/// Maximum terminal height in character cells.
pub const MAX_ROWS: u16 = 80;

/// A locator and a handover generation. Both endpoints also check the
/// binding of the actual WireGuard batch against the approved handshake.
/// The server checks that the certificate still authorizes this attachment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    /// Fresh attachment ID from [`Msg::Welcome`]. A resumed shell gets
    /// a new ID even if its slot and name stay the same.
    pub id: Id,
    /// Starts at zero and advances once per committed handover.
    pub epoch: u64,
}

/// One application datagram, before WireGuard encryption or after decryption.
///
/// Follow a login through [`Hello`](Self::Hello), [`Challenge`](Self::Challenge),
/// and [`Proof`](Self::Proof). Each carries the same attempt ID. A
/// [`Welcome`](Self::Welcome) adds a **different** ID for the attachment.
/// Subsequent traffic carries its [`Scope`], so the endpoint can distinguish
/// delayed input from input to a newly resumed shell.
///
/// # Read a packet by hand
///
/// Three bytes select the format. Postcard writes the enum variant number
/// next, then the fields in declaration order. [`Ping`](Self::Ping) is
/// variant zero. Its fixed-size ID needs no length field, so the packet
/// occupies exactly `3 + 1 + 16 = 20` bytes.
///
/// ```
/// use shellguard_protocol::{MAX_PAYLOAD, Msg, parse};
///
/// let id = [42; 16]; // A fixed test value for this local round trip.
/// let mut buffer = [0; MAX_PAYLOAD];
/// let packet = Msg::Ping(id).encode(&mut buffer)?;
/// assert_eq!(&packet[..4], b"SG\x05\x00");
/// assert_eq!(&packet[4..], &id);
/// assert!(matches!(parse(packet), Some(Msg::Ping(value)) if value == id));
/// # Ok::<(), anyhow::Error>(())
/// ```
///
/// [`parse`] borrows variable-length data from the packet. Finish consuming
/// it before reusing the buffer. Keep the receive binding with any work
/// that outlives the handler.
///
/// See the [wire tables](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#wire-format)
/// for every field and its direction. Reordering variants changes those tags.
#[derive(Serialize, Deserialize)]
pub enum Msg<'a> {
    /// Probe the paired device with a fresh ID.
    Ping(Id),
    /// Echo that ID. A successful probe says nothing about user access.
    Pong(Id),
    /// Begin a login with an attempt ID, columns, rows, and requested action.
    Hello(Id, u16, u16, SessionRequest),
    /// Pair the attempt with a server nonce for the signed login.
    Challenge(Id, [u8; 32]),
    /// Deliver a complete login proof that fits in one packet.
    Proof(Id, &'a [u8]),
    /// A decision without an attachment, including a successful listing.
    Login(Id, LoginReply),

    /// Write bytes to the terminal. Sequence numbers start at one and
    /// count whole records, including resizes.
    Input(Scope, u64, &'a [u8]),
    /// Change columns and rows in the same order as keyboard input.
    Resize(Scope, u64, u16, u16),
    /// Highest sequence fully accepted by the pseudo-terminal (PTY).
    /// The program inside the PTY may still be waiting to read it.
    Ack(Scope, u64),
    /// Ask for the latest screen or continue a partial transfer.
    Pull(Scope, Request),
    /// Return one contiguous piece of a screen update.
    Frame(Scope, #[serde(borrow)] Chunk<'a>),
    /// The image named in the pull still matches the screen.
    Current(Scope),
    /// Request removal of the shell.
    Close(Scope),
    /// Carry the last sequence the PTY accepted in case its ACK was
    /// lost. A pipe close uses zero.
    Closed(Scope, u64),

    /// One piece of a large login proof, with total byte length and
    /// zero-based index. Piece `i` begins at byte `1024 * i`.
    ProofPart(Id, u16, u8, &'a [u8]),
    /// Bit `i` acknowledges proof piece `i`. A decision replaces the last
    /// bitmap when the server assembles the whole proof.
    ProofAck(Id, u32),
    /// Release this attachment while leaving its shell running.
    Detach(Scope),
    /// Confirm the detach. A lost reply leaves the outcome uncertain.
    Detached(Scope),

    /// Begin a handover on a new binding with a fresh attempt ID.
    MoveHello(Id),
    /// Pair the move attempt with a nonce on that binding.
    MoveChallenge(Id, Hash),
    /// Carry the entire handover proof. The length covers all bytes and
    /// the index must be zero even though the login format allows splitting.
    MovePart(Id, u16, u8, &'a [u8]),
    /// Confirm the move with its attempt ID, challenge nonce, and new epoch.
    Moved(Id, Hash, u64),
    /// This scope cannot be served here. The job may still exist.
    Unavailable(Scope),
    /// A successful login supplies the attempt ID, attachment ID, shell
    /// slot (zero for commands), and 32-byte handover key. Borrow the key
    /// from the live attachment for this send. Keep it out of retry receipts.
    Welcome(Id, Id, u8, &'a [u8]),
    /// Independent byte streams use the same live attachment checks as PTYs.
    Pipe(Scope, #[serde(borrow)] crate::pipe::Message<'a>),
    /// Upload argument bytes for one experimental job and upload ID,
    /// starting at the given absolute byte offset.
    JobPart(JobRef, Id, u32, &'a [u8]),
    /// Acknowledge the exclusive end of an accepted upload fragment.
    JobAck(JobRef, Id, u32),
    /// Independent read-only output observer traffic for an enrolled grant.
    Observe(Scope, #[serde(borrow)] crate::jobs::ObserveMessage<'a>),
    /// A snapshot of untrusted display and resume hints from the PTY.
    Signals(Scope, crate::signals::TerminalSignals),
    /// Acknowledge the most recent terminal signal revision.
    SignalsAck(Scope, u64),
    /// Subscribe to scrolled rows for this attachment and pull from a byte offset.
    /// Fields after the scope are a client sync generation and byte offset.
    ScrollPull(Scope, u64, u64),
    /// A contiguous part of the attachment's primary-screen scrollback.
    /// Echo the pull generation before the chunk.
    Scroll(Scope, u64, #[serde(borrow)] ScrollChunk<'a>),
}

/// Maximum encoded row including the terminating newline.
pub const MAX_SCROLL_ROW: usize = 8192;

/// Plain UTF-8 with one newline per physical row. Offsets count bytes from
/// subscription, independently of screen images and input acknowledgments.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct ScrollChunk<'a> {
    /// Start of the oldest complete row still available.
    pub base: u64,
    /// First byte in this packet. Never precedes the base.
    pub offset: u64,
    /// More bytes were available at the server when it sent this chunk.
    pub more: bool,
    /// At most 960 bytes. A row may span packets, a Unicode scalar may not.
    pub text: &'a str,
}

/// A viewer's progress on a screen transfer. Start with [`Request::default`]
/// and send a [`Msg::Pull`]. A fresh pull retains `seen` and clears the
/// two fields that describe an unfinished image.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub struct Request {
    /// Last completely reconstructed frame.
    pub seen: u64,
    /// Incomplete image ID, or zero to request a fresh image.
    pub partial: u64,
    /// First missing byte within the changed middle of that image.
    pub offset: u32,
}

/// A piece of a screen update. Lengths count bytes of the encoded repaint,
/// even when a boundary falls inside a character. Rebuild the image from
/// the old prefix, the entire changed middle, and the old suffix before
/// validating the terminal controls.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Chunk<'a> {
    /// New image ID. Every chunk of this transfer has the same ID.
    pub id: u64,
    /// Image to copy the ends from, or zero for a complete replacement.
    pub base: u64,
    /// Bytes to keep at the beginning of the base.
    pub prefix: u32,
    /// Bytes to keep at the end of the base.
    pub suffix: u32,
    /// Total length of the changed middle, possibly zero for a deletion.
    pub length: u32,
    /// First byte in this chunk relative to the start of that middle.
    pub offset: u32,
    /// Bytes to append once all earlier offsets have arrived.
    pub bytes: &'a [u8],
}

impl Msg<'_> {
    fn magic(&self) -> &'static [u8; 3] {
        // SGK covers job selections, job replies, uploads and observer
        // traffic. Both modes share the challenge, proof delivery and
        // ordinary terminal and pipe messages.
        match self {
            Self::Hello(_, _, _, SessionRequest::Jobs(_))
            | Self::Login(_, LoginReply::Jobs(_))
            | Self::JobPart(..)
            | Self::JobAck(..)
            | Self::Observe(..) => JOBS_MAGIC,
            _ => MAGIC,
        }
    }

    /// Encode one message in caller-owned storage. The resulting plaintext
    /// may contain a handover key. Wipe the buffer after use, including on error.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails or the marker and body
    /// together exceed the smaller of `out.len()` and [`MAX_PAYLOAD`].
    pub fn encode<'a>(&self, out: &'a mut [u8]) -> Result<&'a [u8]> {
        let limit = out.len().min(MAX_PAYLOAD);
        let (prefix, body) = out[..limit]
            .split_at_mut_checked(MAGIC.len())
            .ok_or_else(|| anyhow!("buffer too small for ShellGuard marker"))?;
        prefix.copy_from_slice(self.magic());

        // Return only the initialized prefix. Extra bytes from an earlier
        // use of this buffer would make this a malformed datagram.
        let len = postcard::to_slice(self, body)
            .map_err(|e| anyhow!("encode ShellGuard message: {e}"))?
            .len();
        Ok(&out[..MAGIC.len() + len])
    }
}

#[cfg(feature = "std")]
impl Msg<'_> {
    /// Send an initial message such as a probe before selecting a binding.
    /// Returns the binding used, or `None` if the transport needs a retry.
    /// For a reply or active attachment, use [`Self::send_on`].
    pub fn send(&self, link: &mut Link) -> Result<Option<Hash>> {
        Ok(match link.transmit(self, None)? {
            Delivery::Sent(hash) => Some(hash),
            _ => None,
        })
    }

    /// Send only if the outbound batch matches the authenticated request.
    /// Check [`Delivery`] for each chunk and retry, since a rekey can occur
    /// between two sends to the same UDP address.
    pub fn send_on(&self, link: &mut Link, binding: Hash) -> Result<Delivery> {
        link.transmit(self, Some(binding))
    }
}

/// Decode one ShellGuard Protocol V0.1 datagram after transport decryption.
/// Returns `None` for a malformed envelope or trailing bytes. The endpoint
/// still checks direction, field values, and authority in the current
/// state. See [`Msg`] for a local round trip.
pub fn parse(packet: &[u8]) -> Option<Msg<'_>> {
    decode(packet, false)
}

/// Also accept the opt-in jobs envelopes. Require the exact marker for
/// each message, including the nested request or result of a login.
/// A jobs listener still has to reject ordinary login selections.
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

    // Knowing that the prefix is allowed only selects a set of formats.
    // The decoded variant determines which single prefix was required.
    let (msg, trailing) = postcard::take_from_bytes::<Msg<'_>>(body).ok()?;
    if prefix != msg.magic() {
        return None;
    }

    // Postcard represents the borrowed key as a variable-length byte
    // string. Check the protocol's fixed key size before exposing it.
    if matches!(&msg, Msg::Welcome(_, _, _, key) if key.len() != 32) {
        return None;
    }
    if matches!(&msg, Msg::Signals(_, sigs) if !sigs.valid()) {
        return None;
    }
    trailing.is_empty().then_some(msg)
}

/// Check a terminal's cell dimensions. A command's zero-by-zero login
/// geometry is handled separately by the endpoint.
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

    #[test]
    fn signals_and_ack_round_trip_and_enforce_bounds() {
        use crate::signals::{
            BlockedKind, ProgramState, ProgramStatus, ResumeDescriptor, TerminalSignals,
        };

        let scope = Scope {
            id: [7; 16],
            epoch: 3,
        };
        let sigs = TerminalSignals {
            rev: 5,
            status: Some(ProgramStatus {
                state: ProgramState::Blocked,
                kind: Some(BlockedKind::Permission),
                app: Some("demo".into()),
                msg: Some("ok".into()),
                ..ProgramStatus::default()
            }),
            ..TerminalSignals::default()
        };
        let mut wire = [0; MAX_PAYLOAD];
        let encoded = Msg::Signals(scope, sigs.clone()).encode(&mut wire).unwrap();
        assert_eq!(&encoded[..4], b"SG\x05\x1c");
        assert_eq!(&encoded[4..20], &[7; 16]);
        assert_eq!(
            &encoded[20..],
            b"\x03\x05\x01\x02\x01\x00\x01\x04demo\x00\x01\x02ok\x00\x00\x00\x00"
        );
        assert!(
            matches!(parse(encoded), Some(Msg::Signals(s, decoded)) if s == scope && decoded == sigs)
        );

        let profile = |program: &str, time, seq| TerminalSignals {
            rev: 6,
            resume: Some(ResumeDescriptor {
                program: program.into(),
                time,
                seq,
            }),
            ..TerminalSignals::default()
        };
        let resume = profile("demo", 100, 1);
        let encoded = Msg::Signals(scope, resume.clone())
            .encode(&mut wire)
            .unwrap();
        assert_eq!(&encoded[..4], b"SG\x05\x1c");
        assert_eq!(&encoded[4..20], &[7; 16]);
        assert_eq!(&encoded[20..], b"\x03\x06\x00\x00\x01\x04demo\x64\x01");
        assert!(
            matches!(parse(encoded), Some(Msg::Signals(s, decoded)) if s == scope && decoded == resume)
        );

        let ack = Msg::SignalsAck(scope, 5).encode(&mut wire).unwrap();
        assert_eq!(&ack[..4], b"SG\x05\x1d");
        assert_eq!(&ack[4..20], &[7; 16]);
        assert_eq!(&ack[20..], b"\x03\x05");
        assert!(matches!(parse(ack), Some(Msg::SignalsAck(s, 5)) if s == scope));

        // No signals under the jobs marker or with the observer tag.
        let len = Msg::Signals(scope, sigs.clone())
            .encode(&mut wire)
            .unwrap()
            .len();
        wire[..3].copy_from_slice(JOBS_MAGIC);
        assert!(parse_jobs(&wire[..len]).is_none());
        wire[..3].copy_from_slice(MAGIC);
        wire[3] = 27;
        assert!(parse(&wire[..len]).is_none());

        let mut bad_progress = sigs.clone();
        bad_progress.status.as_mut().unwrap().progress = Some(101);
        let mut bad_text = sigs;
        bad_text.status.as_mut().unwrap().msg = Some("\x1b[2J".into());
        for bad in [
            bad_progress,
            bad_text,
            TerminalSignals::default(),
            profile("demo", 0, 2),
            profile("demo", 100, 0),
            profile("", 100, 1),
            profile("/tmp/untrusted/demo", 100, 1),
            profile("demo --help", 100, 1),
            profile(&"a".repeat(65), 100, 1),
        ] {
            let len = 3 + postcard::to_slice(&Msg::Signals(scope, bad), &mut wire[3..])
                .unwrap()
                .len();
            assert!(parse(&wire[..len]).is_none());
        }
    }
}

#[cfg(test)]
#[test]
fn scrollback_wire_vectors() {
    let scope = Scope {
        id: [4; 16],
        epoch: 0,
    };
    let mut wire = [0; MAX_PAYLOAD];
    let pull = Msg::ScrollPull(scope, 3, 128).encode(&mut wire).unwrap();
    assert_eq!(
        pull,
        [b"SG\x05\x1e".as_slice(), &[4; 16], &[0, 3, 0x80, 1]].concat()
    );
    assert!(matches!(parse(pull), Some(Msg::ScrollPull(s,3,128)) if s == scope));
    let part = ScrollChunk {
        base: 2,
        offset: 128,
        more: false,
        text: "x\n",
    };
    let reply = Msg::Scroll(scope, 3, part).encode(&mut wire).unwrap();
    assert_eq!(
        reply,
        [
            b"SG\x05\x1f".as_slice(),
            &[4; 16],
            &[0, 3, 2, 0x80, 1, 0, 2, 120, 10]
        ]
        .concat()
    );
    assert!(
        matches!(parse(reply), Some(Msg::Scroll(s, 3, chunk)) if s == scope && chunk.text == "x\n" && chunk.offset == 128 && chunk.base == 2 && !chunk.more)
    );
    let max = ScrollChunk {
        base: u64::MAX,
        offset: u64::MAX,
        more: true,
        text: &"a".repeat(MAX_INPUT),
    };
    Msg::Scroll(
        Scope {
            epoch: u64::MAX,
            ..scope
        },
        u64::MAX,
        max,
    )
    .encode(&mut wire)
    .unwrap();
}
