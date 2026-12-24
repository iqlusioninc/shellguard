//! Control-plane protocol for PTY automation, shared viewers, write-only
//! clipboard updates, and validated URL open notifications (`SGC` envelope).
//!
//! All types are `no_std + alloc` and bounded so every wire frame fits in a
//! single [`MAX_PAYLOAD`](crate::MAX_PAYLOAD) datagram. Existing V0.1
//! (`SG\x05`), `SGK`, `SGT`, and `TerminalSignals` encodings are untouched.

use crate::{Hash, MAX_INPUT, Selector, SessionInfo, SessionName};
use serde::{Deserialize, Serialize};

/// Envelope magic for control and shared-viewer traffic (`BE32(67)` in the
/// signed login transcript).
pub const CONTROL_MAGIC: &[u8; 3] = b"SGC";
/// First welcome slot reserved for shared PTY viewers (`132..=135`).
pub const SHARED_SLOT_BASE: u8 = 132;
/// Maximum concurrent shared PTY viewers per ordinary listener.
pub const MAX_SHARED_VIEWERS: usize = 4;
/// First welcome slot reserved for ephemeral control operations (`136..=139`).
pub const CONTROL_SLOT_BASE: u8 = 136;
/// Maximum concurrent control operations per ordinary listener.
pub const MAX_CONTROL_ATTACHMENTS: usize = 4;

/// Maximum bytes returned by a single `Capture` operation (256 KiB).
pub const MAX_CAPTURE_BYTES: usize = 256 * 1024;
/// Maximum byte slice carried in one `CaptureData` frame.
pub const MAX_CAPTURE_CHUNK: usize = 928;
/// Maximum scrollback lines retained per PTY and eligible for `Capture`.
pub const MAX_SCROLLBACK_LINES: u16 = 500;
/// Maximum decoded UTF-8 bytes accepted for a write-only `OSC 52` update.
pub const MAX_CLIPBOARD_BYTES: usize = 4096;
/// Maximum byte slice carried in one `Clipboard` frame.
pub const MAX_CLIPBOARD_CHUNK: usize = 900;
/// Maximum URL bytes accepted for an `OSC 7578` open-url notification.
pub const MAX_OPEN_URL_BYTES: usize = 512;

/// Compute the BLAKE2s-256 digest used to authenticate `SendInput` bytes.
pub fn digest(bytes: &[u8]) -> Hash {
    use blake2::Digest as _;
    blake2::Blake2s256::digest(bytes).into()
}

/// Validate a write-only clipboard payload (UTF-8 text without control chars
/// other than tab, LF, and CR).
pub fn valid_clipboard_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_CLIPBOARD_BYTES
        && text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
}

/// Validate an untrusted URL emitted by a remote process for client-side open.
/// Only `http://` and `https://` with a nonzero host and safe printable ASCII
/// (no whitespace, control chars, or shell metacharacters) are accepted.
pub fn valid_open_url(url: &str) -> bool {
    if !(1..=MAX_OPEN_URL_BYTES).contains(&url.len()) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return false;
    }
    url.bytes().all(|b| {
        (0x21..=0x7e).contains(&b)
            && !matches!(
                b,
                b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&' | b'<' | b'>' | b'\\' | b'(' | b')'
            )
    })
}

/// Condition monitored by [`ControlRequest::Wait`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WaitKind {
    /// Wait until the target shell exits.
    Exit,
    /// Wait until the target shell emits an `OSC 133;A` prompt return.
    Prompt,
    /// Wait until the target shell signals `blocked` or `error` attention.
    Attention,
}

/// Outcome returned by [`ControlMsg::WaitStatus`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WaitOutcome {
    /// Still waiting.
    Pending,
    /// Target shell exited.
    Exited,
    /// Target shell returned to a prompt.
    PromptReady,
    /// Target shell signaled attention (`blocked` or `error`).
    Attention,
    /// The signed wait timeout expired.
    TimedOut,
}

/// Signed control operation carried in `SessionRequest::Control`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ControlRequest {
    /// Spawn a new PTY shell without attaching a viewer (tag 0).
    StartDetached(Option<SessionName>),
    /// Snapshot a PTY's screen (and optional scrollback when `plain`) (tag 1).
    Capture {
        /// Target shell selector.
        target: Selector,
        /// `true` for stripped plain text, `false` for validated VT repaint.
        plain: bool,
        /// Scrollback lines to include when `plain` is true (`0..=500`).
        scrollback: u16,
    },
    /// Inject exact input bytes into a PTY without attaching (tag 2).
    SendInput {
        /// Target shell selector.
        target: Selector,
        /// Exact byte count (`1..=MAX_INPUT`).
        len: u16,
        /// BLAKE2s-256 digest of the input bytes.
        digest: Hash,
    },
    /// Block until a shell condition fires or `timeout_secs` elapses (tag 3).
    Wait {
        /// Target shell selector.
        target: Selector,
        /// Condition to wait for.
        kind: WaitKind,
        /// Maximum seconds to wait (`1..=86400`).
        timeout_secs: u32,
    },
    /// Attach as a shared viewer alongside any existing viewer (tag 4).
    AttachShared {
        /// Target shell selector (`None` selects the sole shell).
        target: Option<Selector>,
        /// When `true`, keyboard input and resize are rejected server-side.
        read_only: bool,
    },
}

impl ControlRequest {
    /// Structural validation independent of live session state.
    pub fn valid(self) -> bool {
        match self {
            Self::StartDetached(_) | Self::AttachShared { .. } => true,
            Self::Capture { scrollback, .. } => scrollback <= MAX_SCROLLBACK_LINES,
            Self::SendInput { len, .. } => (1..=MAX_INPUT as u16).contains(&len),
            Self::Wait { timeout_secs, .. } => (1..=86_400).contains(&timeout_secs),
        }
    }
}

/// Non-attachment decision reply carried in `LoginReply::Control`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ControlReply {
    /// A detached shell was created cleanly.
    Started(SessionInfo),
}

/// One [`Msg::Control`](crate::Msg::Control) payload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ControlMsg<'a> {
    /// Pull the next capture slice starting at `offset` (tag 0).
    CapturePull { offset: u32 },
    /// Deliver one capture slice (`total == 0` for empty output) (tag 1).
    CaptureData {
        total: u32,
        offset: u32,
        bytes: &'a [u8],
    },
    /// Acknowledge and release a capture operation (tag 2).
    CaptureClose,
    /// Deliver the complete signed input bytes for `SendInput` (tag 3).
    SendBytes { bytes: &'a [u8] },
    /// Confirm the PTY accepted the `SendBytes` payload (tag 4).
    SendAck,
    /// Poll the status of an active `Wait` operation (tag 5).
    WaitPoll,
    /// Current or terminal outcome of a `Wait` operation (tag 6).
    WaitStatus(WaitOutcome),
    /// One chunk of a write-only `OSC 52` clipboard update (tag 7).
    Clipboard {
        seq: u64,
        offset: u16,
        total: u16,
        bytes: &'a [u8],
    },
    /// Acknowledge receipt of clipboard update `seq` (tag 8).
    ClipboardAck(u64),
    /// Deliver a validated `http(s)://` URL open notification (tag 9).
    OpenUrl { seq: u64, url: &'a str },
    /// Acknowledge receipt of URL notification `seq` (tag 10).
    OpenUrlAck(u64),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_PAYLOAD, Msg, Scope, SessionRequest, parse, parse_control, parse_jobs};

    #[test]
    fn validators_accept_safe_inputs_and_reject_unsafe() {
        assert!(valid_clipboard_text("hello\nworld\t!"));
        assert!(!valid_clipboard_text(""));
        assert!(!valid_clipboard_text("bad\x07bell"));
        assert!(!valid_clipboard_text(&"a".repeat(MAX_CLIPBOARD_BYTES + 1)));

        assert!(valid_open_url("https://example.com/path?a=1#frag"));
        assert!(valid_open_url("http://127.0.0.1:3000/"));
        assert!(!valid_open_url("file:///etc/passwd"));
        assert!(!valid_open_url("javascript:alert(1)"));
        assert!(!valid_open_url("https://"));
        assert!(!valid_open_url("https://example.com/$(whoami)"));
        assert!(!valid_open_url("https://example.com/a b"));
        assert!(!valid_open_url(&format!(
            "https://example.com/{}",
            "a".repeat(MAX_OPEN_URL_BYTES)
        )));
    }

    #[test]
    fn open_url_rejects_non_ascii_at_scheme_boundaries() {
        // Byte 7 or 8 can fall inside a UTF-8 character in untrusted PTY output.
        for url in ["http:/é", "https:/界", "http://é", "https://example.com/é"] {
            assert!(!valid_open_url(url));
        }
        assert!(valid_open_url("HtTpS://example.com/"));
    }

    #[test]
    fn control_requests_and_max_frames_fit_one_datagram() {
        let target: Selector = "work".parse().unwrap();
        assert!(ControlRequest::StartDetached(None).valid());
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
                plain: true,
                scrollback: MAX_SCROLLBACK_LINES + 1
            }
            .valid()
        );
        assert!(
            !ControlRequest::SendInput {
                target,
                len: 0,
                digest: [0; 32]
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

        let scope = Scope {
            id: [0x55; 16],
            epoch: u64::MAX,
        };
        let mut buf = [0u8; MAX_PAYLOAD];
        let chunk = [0xaa; MAX_CAPTURE_CHUNK];
        let w = Msg::Control(
            scope,
            ControlMsg::CaptureData {
                total: MAX_CAPTURE_BYTES as u32,
                offset: 0,
                bytes: &chunk,
            },
        )
        .encode(&mut buf)
        .unwrap();
        assert_eq!(&w[..3], b"SGC");
        assert!(parse_control(w).is_some());
        assert!(parse(w).is_none());
        assert!(parse_jobs(w).is_none());

        let send = [b'x'; MAX_INPUT];
        let w = Msg::Control(scope, ControlMsg::SendBytes { bytes: &send })
            .encode(&mut buf)
            .unwrap();
        assert!(parse_control(w).is_some());

        let clip = [b'c'; MAX_CLIPBOARD_CHUNK];
        let w = Msg::Control(
            scope,
            ControlMsg::Clipboard {
                seq: u64::MAX,
                offset: 0,
                total: MAX_CLIPBOARD_BYTES as u16,
                bytes: &clip,
            },
        )
        .encode(&mut buf)
        .unwrap();
        assert!(parse_control(w).is_some());

        let url = format!("https://e.co/{}", "a".repeat(MAX_OPEN_URL_BYTES - 13));
        let w = Msg::Control(
            scope,
            ControlMsg::OpenUrl {
                seq: u64::MAX,
                url: &url,
            },
        )
        .encode(&mut buf)
        .unwrap();
        assert!(parse_control(w).is_some());
    }

    #[test]
    fn wire_vectors_and_marker_separation() {
        let attempt = [0x11; 16];
        let scope = Scope {
            id: [0x55; 16],
            epoch: 0,
        };
        let mut buf = [0u8; MAX_PAYLOAD];

        let req = SessionRequest::Control(ControlRequest::StartDetached(None));
        let hello = Msg::Hello(attempt, 80, 24, req).encode(&mut buf).unwrap();
        let expected_hello: &[u8] = &[
            0x53, 0x47, 0x43, 0x02, // SGC, Msg::Hello
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, // attempt A
            0x50, 0x18, // cols=80, rows=24
            0x07, // SessionRequest::Control
            0x00, // ControlRequest::StartDetached
            0x00, // None
        ];
        assert_eq!(hello, expected_hello);
        assert!(parse_control(hello).is_some());
        assert!(parse(hello).is_none());
        assert!(parse_jobs(hello).is_none());

        let transcript =
            crate::proof::message(&[0x04; 32], &[0x05; 32], "alice", b"cert", req).unwrap();
        assert_eq!(&transcript[..4], b"\x00\x00\x00\x43"); // BE32('C' == 67)

        let wait_poll = Msg::Control(scope, ControlMsg::WaitPoll)
            .encode(&mut buf)
            .unwrap();
        let expected_wait_poll: &[u8] = &[
            0x53, 0x47, 0x43, 0x1f, // SGC, Msg::Control (tag 31)
            0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
            0x55, 0x55, // scope id S
            0x00, // epoch 0
            0x05, // ControlMsg::WaitPoll
        ];
        assert_eq!(wait_poll, expected_wait_poll);
        assert!(parse_control(wait_poll).is_some());
        assert!(parse(wait_poll).is_none());
        assert!(parse_jobs(wait_poll).is_none());
    }
}
