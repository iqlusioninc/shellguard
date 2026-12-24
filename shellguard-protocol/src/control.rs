//! Bounded read-only PTY automation (`sg -d`, `sg capture`, `sg wait`) under
//! a dedicated `SGC` envelope.
//!
//! Control attachments use welcome slots `136..=139`, disjoint from command
//! slot `0`, PTY slots `1..=4`, and observer slot `255`. They never displace
//! an active interactive driver and never mutate a shell after admission.

use crate::{Selector, SessionInfo, SessionName};
use serde::{Deserialize, Serialize};

/// Envelope magic prefix for PTY automation (`SGC`).
pub const CONTROL_MAGIC: &[u8; 3] = b"SGC";

/// First reserved welcome slot for control attachments (`136..=139`).
pub const CONTROL_SLOT_BASE: u8 = 136;

/// Maximum concurrent control attachments per listener.
pub const MAX_CONTROL_ATTACHMENTS: usize = 4;

/// Maximum bytes in one captured screen snapshot.
pub const MAX_CAPTURE_BYTES: usize = 256 * 1024;

/// Maximum total captured bytes retained across all live captures on a listener.
pub const MAX_TOTAL_CAPTURE_BYTES: usize = 512 * 1024;

/// Maximum raw byte payload in a single [`ControlMsg::CaptureData`] frame.
pub const MAX_CAPTURE_CHUNK: usize = 900;

/// Maximum scrollback lines retained by the server emulator and selectable by capture.
pub const MAX_SCROLLBACK_LINES: u16 = 500;

/// Maximum signed wait timeout in seconds (24 hours).
pub const MAX_WAIT_SECONDS: u32 = 86_400;

/// True when `slot` falls within the reserved control welcome slot range.
pub fn is_control_slot(slot: u8) -> bool {
    (CONTROL_SLOT_BASE..CONTROL_SLOT_BASE + MAX_CONTROL_ATTACHMENTS as u8).contains(&slot)
}

/// Condition monitored by [`ControlRequest::Wait`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WaitKind {
    /// Wait until the selected shell exits.
    Exit,
    /// Wait until a new `OSC 133;A` prompt marker arrives on the selected shell.
    Prompt,
    /// Wait until a new `Blocked` or `Error` program status arrives.
    Attention,
}

/// Outcome returned by [`ControlMsg::WaitStatus`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WaitOutcome {
    /// Condition has not occurred and the deadline has not elapsed.
    Pending,
    /// The selected shell exited.
    Exited,
    /// A new prompt marker arrived after admission.
    PromptReady,
    /// A new attention status arrived after admission.
    Attention,
    /// The wait deadline elapsed before the condition occurred.
    TimedOut,
}

/// Signed request carried inside `Msg::Hello` under [`CONTROL_MAGIC`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ControlRequest {
    /// Start a new PTY shell without attaching a viewer.
    StartDetached(Option<SessionName>),
    /// Capture a bounded read-only snapshot of the selected shell.
    Capture {
        /// Exact shell selector resolved once at admission.
        target: Selector,
        /// `true` for sanitized plain text (with optional scrollback), `false` for VT repaint.
        plain: bool,
        /// Scrollback rows above the visible screen (`0..=MAX_SCROLLBACK_LINES`; plain only).
        scrollback: u16,
    },
    /// Wait for one condition on the selected shell up to `timeout_secs`.
    Wait {
        /// Exact shell selector resolved once at admission.
        target: Selector,
        /// Condition to monitor.
        kind: WaitKind,
        /// Wait budget in seconds (`1..=MAX_WAIT_SECONDS`).
        timeout_secs: u32,
    },
}

impl ControlRequest {
    /// Validate request bounds before issuing a challenge or admitting work.
    pub fn valid(self) -> bool {
        match self {
            Self::StartDetached(_) => true,
            Self::Capture {
                plain, scrollback, ..
            } => scrollback <= MAX_SCROLLBACK_LINES && (plain || scrollback == 0),
            Self::Wait { timeout_secs, .. } => (1..=MAX_WAIT_SECONDS).contains(&timeout_secs),
        }
    }
}

/// Non-attaching reply carried inside `Msg::Login` under [`CONTROL_MAGIC`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ControlReply {
    /// A detached shell was created and confirmed running.
    Started(SessionInfo),
}

/// Scoped control message carried inside `Msg::Control` under [`CONTROL_MAGIC`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ControlMsg<'a> {
    /// Pull the capture snapshot starting at byte `offset`.
    CapturePull {
        /// Byte offset already received by the client.
        offset: u32,
    },
    /// Deliver one contiguous slice of the immutable capture snapshot.
    CaptureData {
        /// Total byte length of the snapshot (`<= MAX_CAPTURE_BYTES`).
        total: u32,
        /// Starting byte offset of this slice.
        offset: u32,
        /// Slice payload (`<= MAX_CAPTURE_CHUNK`).
        bytes: &'a [u8],
    },
    /// Poll the status of an admitted wait.
    WaitPoll,
    /// Current wait outcome.
    WaitStatus(WaitOutcome),
    /// Release the control attachment early after completion or cancellation.
    Close,
}

impl ControlMsg<'_> {
    /// Validate control message bounds before exposing a decoded packet.
    pub fn valid(&self) -> bool {
        match *self {
            Self::CapturePull { offset } => usize::try_from(offset)
                .ok()
                .is_some_and(|off| off <= MAX_CAPTURE_BYTES),
            Self::CaptureData {
                total,
                offset,
                bytes,
            } => {
                let (Ok(total), Ok(offset)) = (usize::try_from(total), usize::try_from(offset))
                else {
                    return false;
                };
                total <= MAX_CAPTURE_BYTES
                    && bytes.len() <= MAX_CAPTURE_CHUNK
                    && offset
                        .checked_add(bytes.len())
                        .is_some_and(|end| end <= total)
                    && (!bytes.is_empty() || total == 0 || offset == total)
            }
            Self::WaitPoll | Self::WaitStatus(_) | Self::Close => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        LoginReply, MAX_PAYLOAD, Msg, Scope, SessionRequest, parse, parse_control, parse_jobs,
        proof,
    };

    #[test]
    fn wire_vectors_and_marker_separation() {
        let scope = Scope {
            id: [0x22; 16],
            epoch: 1,
        };
        let mut wire = [0u8; MAX_PAYLOAD];

        let hello = Msg::Hello(
            [1; 16],
            80,
            24,
            SessionRequest::Control(ControlRequest::StartDetached(Some("work".parse().unwrap()))),
        );
        let encoded = hello.encode(&mut wire).unwrap();
        assert_eq!(&encoded[..4], b"SGC\x02");
        assert!(parse(encoded).is_none());
        assert!(parse_jobs(encoded).is_none());
        assert!(matches!(
            parse_control(encoded),
            Some(Msg::Hello(
                _,
                80,
                24,
                SessionRequest::Control(ControlRequest::StartDetached(Some(_)))
            ))
        ));

        let started = Msg::Login(
            [1; 16],
            LoginReply::Control(ControlReply::Started(SessionInfo {
                number: 1,
                name: Some("work".parse().unwrap()),
                attached: false,
            })),
        );
        let encoded = started.encode(&mut wire).unwrap();
        assert_eq!(&encoded[..4], b"SGC\x05");
        assert!(parse(encoded).is_none());
        assert!(parse_jobs(encoded).is_none());
        assert!(parse_control(encoded).is_some());

        for msg in [
            Msg::Control(scope, ControlMsg::CapturePull { offset: 0 }),
            Msg::Control(
                scope,
                ControlMsg::CaptureData {
                    total: 5,
                    offset: 0,
                    bytes: b"hello",
                },
            ),
            Msg::Control(scope, ControlMsg::WaitPoll),
            Msg::Control(scope, ControlMsg::WaitStatus(WaitOutcome::PromptReady)),
            Msg::Control(scope, ControlMsg::Close),
        ] {
            let encoded = msg.encode(&mut wire).unwrap();
            assert_eq!(&encoded[..4], b"SGC\x1e");
            assert!(parse(encoded).is_none());
            assert!(parse_jobs(encoded).is_none());
            assert!(parse_control(encoded).is_some());
        }

        // Ordinary V0.1 packet forged with SGC marker must be rejected.
        let ping_len = Msg::Ping([7; 16]).encode(&mut wire).unwrap().len();
        wire[..3].copy_from_slice(CONTROL_MAGIC);
        assert!(parse_control(&wire[..ping_len]).is_none());

        // SGK jobs packet must be rejected by parse_control.
        wire[..3].copy_from_slice(b"SGK");
        assert!(parse_control(&wire[..ping_len]).is_none());

        // Maximum CaptureData fits in one datagram.
        let max_scope = Scope {
            id: [0xff; 16],
            epoch: u64::MAX,
        };
        let chunk = [b'x'; MAX_CAPTURE_CHUNK];
        let max_data = Msg::Control(
            max_scope,
            ControlMsg::CaptureData {
                total: MAX_CAPTURE_BYTES as u32,
                offset: (MAX_CAPTURE_BYTES - MAX_CAPTURE_CHUNK) as u32,
                bytes: &chunk,
            },
        );
        let encoded = max_data.encode(&mut wire).unwrap();
        assert!(parse_control(encoded).is_some());
    }

    #[test]
    fn signing_domain_uses_control_marker() {
        let req = SessionRequest::Control(ControlRequest::StartDetached(None));
        let signed = proof::message(&[4; 32], &[5; 32], "alice", b"cert", req).unwrap();
        assert_eq!(&signed[..4], &(u32::from(b'C')).to_be_bytes());
    }

    #[test]
    fn bounds_and_slot_helpers() {
        let target: Selector = "work".parse().unwrap();
        assert!(
            ControlRequest::Capture {
                target,
                plain: true,
                scrollback: MAX_SCROLLBACK_LINES
            }
            .valid()
        );
        assert!(
            !ControlRequest::Capture {
                target,
                plain: false,
                scrollback: 1
            }
            .valid()
        );
        assert!(
            !ControlRequest::Capture {
                target,
                plain: true,
                scrollback: MAX_SCROLLBACK_LINES + 1
            }
            .valid()
        );
        assert!(
            !ControlRequest::Wait {
                target,
                kind: WaitKind::Exit,
                timeout_secs: 0
            }
            .valid()
        );
        assert!(
            !ControlRequest::Wait {
                target,
                kind: WaitKind::Exit,
                timeout_secs: MAX_WAIT_SECONDS + 1
            }
            .valid()
        );
        assert!(
            !ControlMsg::CaptureData {
                total: 5,
                offset: 3,
                bytes: b"xyz"
            }
            .valid()
        );
        assert!(
            !ControlMsg::CaptureData {
                total: 5,
                offset: 0,
                bytes: b""
            }
            .valid()
        );
        assert!(is_control_slot(136));
        assert!(is_control_slot(139));
        assert!(!is_control_slot(0));
        assert!(!is_control_slot(1));
        assert!(!is_control_slot(135));
        assert!(!is_control_slot(140));
        assert!(!is_control_slot(255));
    }
}
