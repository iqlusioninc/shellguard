//! Opt-in local terminal effects (`OSC 52` write-only clipboard and validated
//! `http(s)://` `OSC 7578` URL open) carried under a dedicated `SGE` envelope.
//!
//! Both endpoints must opt in explicitly. Terminal output is treated as
//! untrusted: `OSC 52` read queries (`?`) are dropped, clipboard text is
//! bounded UTF-8 without control characters, and URLs are restricted to
//! `http://` or `https://` with no whitespace, controls, or shell metacharacters.
//! Never invoke a shell when opening a URL.

use alloc::{string::String, vec::Vec};
#[cfg(feature = "terminal")]
use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};

/// Envelope magic prefix for opt-in local terminal effect messages.
pub const EFFECTS_MAGIC: &[u8; 3] = b"SGE";

/// Maximum UTF-8 byte length for a write-only `OSC 52` clipboard update.
pub const MAX_CLIPBOARD_BYTES: usize = 4096;

/// Maximum raw byte payload in a single [`EffectMsg::Clipboard`] chunk.
pub const MAX_CLIPBOARD_CHUNK: usize = 900;

/// Maximum byte length for an `OSC 7578;open;<url>` payload.
pub const MAX_OPEN_URL_BYTES: usize = 512;

/// Maximum buffered byte length for one OSC sequence in [`EffectsParser`].
pub const MAX_EFFECT_OSC_BYTES: usize = 8192;

/// One local terminal effect message carried under [`EFFECTS_MAGIC`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EffectMsg<'a> {
    /// One contiguous chunk of a write-only clipboard update.
    Clipboard {
        /// Strictly increasing per-terminal clipboard revision (`>= 1`).
        seq: u64,
        /// Byte offset within the UTF-8 clipboard payload.
        offset: u16,
        /// Total UTF-8 byte length (`1..=MAX_CLIPBOARD_BYTES`).
        total: u16,
        /// Chunk bytes (`1..=MAX_CLIPBOARD_CHUNK`).
        bytes: &'a [u8],
    },
    /// Acknowledge receipt (or intentional discard) of clipboard revision `seq`.
    ClipboardAck(u64),
    /// Request opening a validated `http://` or `https://` URL locally.
    OpenUrl {
        /// Strictly increasing per-terminal URL revision (`>= 1`).
        seq: u64,
        /// Validated URL string (`1..=MAX_OPEN_URL_BYTES`).
        url: &'a str,
    },
    /// Acknowledge receipt (or intentional discard) of URL revision `seq`.
    OpenUrlAck(u64),
}

impl EffectMsg<'_> {
    /// Validate message invariants before exposing a decoded packet.
    pub fn valid(&self) -> bool {
        match *self {
            Self::Clipboard {
                seq,
                offset,
                total,
                bytes,
            } => {
                seq > 0
                    && (1..=MAX_CLIPBOARD_BYTES).contains(&usize::from(total))
                    && !bytes.is_empty()
                    && bytes.len() <= MAX_CLIPBOARD_CHUNK
                    && usize::from(offset)
                        .checked_add(bytes.len())
                        .is_some_and(|end| end <= usize::from(total))
            }
            Self::ClipboardAck(seq) | Self::OpenUrlAck(seq) => seq > 0,
            Self::OpenUrl { seq, url } => seq > 0 && valid_open_url(url),
        }
    }
}

/// Validate UTF-8 text for a write-only `OSC 52` clipboard update.
/// Rejects empty payloads, oversized payloads, and control characters other
/// than `\n`, `\r`, and `\t`.
pub fn valid_clipboard_text(text: &str) -> bool {
    (1..=MAX_CLIPBOARD_BYTES).contains(&text.len())
        && text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

/// Validate an untrusted URL for `OSC 7578;open;<url>`.
/// Permits only `http://` or `https://` URLs with a non-empty host, printable
/// ASCII characters, and no whitespace, controls, or shell metacharacters.
/// Uses no byte-index slicing so arbitrary UTF-8 input cannot panic.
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
        b.is_ascii_graphic()
            && !matches!(
                b,
                b'\''
                    | b'"'
                    | b'`'
                    | b'$'
                    | b'\\'
                    | b'<'
                    | b'>'
                    | b'|'
                    | b';'
                    | b'&'
                    | b'('
                    | b')'
                    | b'{'
                    | b'}'
                    | b'['
                    | b']'
            )
    })
}

/// Encode a validated write-only `OSC 52;c;<base64>` sequence for local display.
pub fn encode_osc52_clipboard(text: &str) -> Option<String> {
    if !valid_clipboard_text(text) {
        return None;
    }
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = text.as_bytes();
    let mut out = String::with_capacity(8 + input.len().div_ceil(3) * 4);
    out.push_str("\x1b]52;c;");
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out.push('\x07');
    Some(out)
}

/// Reassemble chunked write-only clipboard updates on the client side.
#[derive(Default)]
pub struct ClipboardAssembler {
    seq: u64,
    total: usize,
    buf: Vec<u8>,
}

impl ClipboardAssembler {
    /// Append one contiguous chunk. Returns `Some(text)` once all bytes for
    /// `seq` have arrived and passed UTF-8 and control-character validation.
    pub fn push(&mut self, seq: u64, offset: u16, total: u16, bytes: &[u8]) -> Option<String> {
        let total_usize = usize::from(total);
        if seq == 0 || total_usize == 0 || total_usize > MAX_CLIPBOARD_BYTES || bytes.is_empty() {
            return None;
        }
        if seq != self.seq || total_usize != self.total {
            self.seq = seq;
            self.total = total_usize;
            self.buf.clear();
        }
        if usize::from(offset) != self.buf.len() {
            return None;
        }
        let end = self.buf.len().checked_add(bytes.len())?;
        if end > total_usize {
            return None;
        }
        self.buf.extend_from_slice(bytes);
        if self.buf.len() == total_usize {
            let text = String::from_utf8(core::mem::take(&mut self.buf)).ok()?;
            self.total = 0;
            if valid_clipboard_text(&text) {
                return Some(text);
            }
        }
        None
    }
}

#[cfg(feature = "terminal")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OscState {
    Ground,
    Escape,
    Osc,
    OscEsc,
    Overflow,
    OverflowEsc,
}

/// Bounded streaming parser for opt-in `OSC 52` (write-only) and
/// `OSC 7578;open;<url>` sequences emitted by a PTY.
#[cfg(feature = "terminal")]
pub struct EffectsParser {
    allow_clipboard: bool,
    allow_open_url: bool,
    state: OscState,
    buf: Vec<u8>,
    clipboard_seq: u64,
    clipboard_text: Option<String>,
    open_url_seq: u64,
    open_url: Option<String>,
}

#[cfg(feature = "terminal")]
impl EffectsParser {
    /// Create a parser for one PTY with explicit per-effect opt-in flags.
    pub fn new(allow_clipboard: bool, allow_open_url: bool) -> Self {
        Self {
            allow_clipboard,
            allow_open_url,
            state: OscState::Ground,
            buf: Vec::new(),
            clipboard_seq: 0,
            clipboard_text: None,
            open_url_seq: 0,
            open_url: None,
        }
    }

    /// True when at least one local effect is enabled for this PTY.
    pub fn enabled(&self) -> bool {
        self.allow_clipboard || self.allow_open_url
    }

    /// Latest validated write-only clipboard payload and its revision.
    pub fn clipboard(&self) -> Option<(u64, &str)> {
        self.clipboard_text
            .as_deref()
            .map(|text| (self.clipboard_seq, text))
    }

    /// Latest validated `http(s)://` URL request and its revision.
    pub fn open_url(&self) -> Option<(u64, &str)> {
        self.open_url.as_deref().map(|url| (self.open_url_seq, url))
    }

    /// Feed one raw byte from PTY output. Returns immediately when disabled.
    pub fn feed_byte(&mut self, b: u8) {
        if !self.enabled() {
            return;
        }
        match self.state {
            OscState::Ground => {
                if b == 0x1b {
                    self.state = OscState::Escape;
                }
            }
            OscState::Escape => {
                if b == b']' {
                    self.buf.clear();
                    self.state = OscState::Osc;
                } else if b != 0x1b {
                    self.state = OscState::Ground;
                }
            }
            OscState::Osc => {
                if b == 0x07 {
                    self.state = OscState::Ground;
                    self.finish_osc();
                } else if b == 0x1b {
                    self.state = OscState::OscEsc;
                } else if self.buf.len() < MAX_EFFECT_OSC_BYTES {
                    self.buf.push(b);
                } else {
                    self.buf.clear();
                    self.state = OscState::Overflow;
                }
            }
            OscState::OscEsc => {
                if b == b'\\' {
                    self.state = OscState::Ground;
                    self.finish_osc();
                } else if b == b']' {
                    self.buf.clear();
                    self.state = OscState::Osc;
                } else {
                    self.state = OscState::Ground;
                }
            }
            OscState::Overflow => {
                if b == 0x07 {
                    self.state = OscState::Ground;
                } else if b == 0x1b {
                    self.state = OscState::OverflowEsc;
                }
            }
            OscState::OverflowEsc => {
                if b == b'\\' {
                    self.state = OscState::Ground;
                } else if b == b']' {
                    self.buf.clear();
                    self.state = OscState::Osc;
                } else {
                    self.state = OscState::Overflow;
                }
            }
        }
    }

    fn finish_osc(&mut self) {
        let raw = core::mem::take(&mut self.buf);
        if self.allow_clipboard
            && let Some(rest) = raw.strip_prefix(b"52;")
            && let Some(sep) = rest.iter().position(|&b| b == b';')
        {
            let sel = &rest[..sep];
            let payload = &rest[sep + 1..];
            // Strictly write-only: reject read queries (`?`) and unknown targets.
            let valid_sel = sel.is_empty()
                || sel
                    .iter()
                    .all(|&b| matches!(b, b'c' | b'p' | b's' | b'0'..=b'7'));
            if valid_sel
                && payload != b"?"
                && let Ok(decoded) = Base64::decode_vec(core::str::from_utf8(payload).unwrap_or(""))
                && let Ok(text) = String::from_utf8(decoded)
                && valid_clipboard_text(&text)
            {
                self.clipboard_seq = self.clipboard_seq.saturating_add(1);
                self.clipboard_text = Some(text);
            }
        } else if self.allow_open_url
            && let Some(rest) = raw.strip_prefix(b"7578;open;")
            && let Ok(url) = core::str::from_utf8(rest)
            && valid_open_url(url)
        {
            self.open_url_seq = self.open_url_seq.saturating_add(1);
            self.open_url = Some(String::from(url));
        }
        self.buf = raw;
        self.buf.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_PAYLOAD, Msg, Scope, parse, parse_effects, parse_jobs};

    #[test]
    fn wire_vectors_and_marker_separation() {
        let scope = Scope {
            id: [0x11; 16],
            epoch: 2,
        };
        let mut wire = [0u8; MAX_PAYLOAD];

        let clip = Msg::LocalEffect(
            scope,
            EffectMsg::Clipboard {
                seq: 3,
                offset: 0,
                total: 5,
                bytes: b"hello",
            },
        );
        let encoded = clip.encode(&mut wire).unwrap();
        assert_eq!(&encoded[..4], b"SGE\x1e");
        assert!(parse(encoded).is_none());
        assert!(parse_jobs(encoded).is_none());
        assert!(matches!(
            parse_effects(encoded),
            Some(Msg::LocalEffect(s, EffectMsg::Clipboard { seq: 3, offset: 0, total: 5, bytes: b"hello" }))
                if s == scope
        ));

        for (msg, expected_tag) in [
            (
                Msg::LocalEffect(scope, EffectMsg::ClipboardAck(3)),
                b"SGE\x1e",
            ),
            (
                Msg::LocalEffect(
                    scope,
                    EffectMsg::OpenUrl {
                        seq: 4,
                        url: "https://example.com/ok",
                    },
                ),
                b"SGE\x1e",
            ),
            (
                Msg::LocalEffect(scope, EffectMsg::OpenUrlAck(4)),
                b"SGE\x1e",
            ),
        ] {
            let encoded = msg.encode(&mut wire).unwrap();
            assert_eq!(&encoded[..4], expected_tag);
            assert!(parse(encoded).is_none());
            assert!(parse_jobs(encoded).is_none());
            assert!(parse_effects(encoded).is_some());
        }

        // Ordinary V0.1 packet forged with SGE marker must be rejected.
        let ping_len = Msg::Ping([7; 16]).encode(&mut wire).unwrap().len();
        wire[..3].copy_from_slice(EFFECTS_MAGIC);
        assert!(parse_effects(&wire[..ping_len]).is_none());

        // SGK jobs packet must be rejected by parse_effects.
        wire[..3].copy_from_slice(b"SGK");
        assert!(parse_effects(&wire[..ping_len]).is_none());

        // Maximum clipboard chunk and maximum open-url fit in one datagram.
        let max_scope = Scope {
            id: [0xff; 16],
            epoch: u64::MAX,
        };
        let chunk = [b'a'; MAX_CLIPBOARD_CHUNK];
        let max_clip = Msg::LocalEffect(
            max_scope,
            EffectMsg::Clipboard {
                seq: u64::MAX,
                offset: (MAX_CLIPBOARD_BYTES - MAX_CLIPBOARD_CHUNK) as u16,
                total: MAX_CLIPBOARD_BYTES as u16,
                bytes: &chunk,
            },
        );
        let encoded = max_clip.encode(&mut wire).unwrap();
        assert!(parse_effects(encoded).is_some());

        let mut max_url = String::from("https://example.com/");
        while max_url.len() < MAX_OPEN_URL_BYTES {
            max_url.push('a');
        }
        let max_open = Msg::LocalEffect(
            max_scope,
            EffectMsg::OpenUrl {
                seq: u64::MAX,
                url: &max_url,
            },
        );
        let encoded = max_open.encode(&mut wire).unwrap();
        assert!(parse_effects(encoded).is_some());
    }

    #[test]
    fn validators_reject_unsafe_inputs_and_utf8_boundaries() {
        assert!(valid_clipboard_text("hello\nworld\t!"));
        assert!(!valid_clipboard_text(""));
        assert!(!valid_clipboard_text("bad\x00nul"));
        assert!(!valid_clipboard_text("bad\x1b[2J"));
        assert!(!valid_clipboard_text(&"a".repeat(MAX_CLIPBOARD_BYTES + 1)));

        assert!(valid_open_url("https://example.com/path?a=1#frag"));
        assert!(valid_open_url("HtTpS://example.com/"));
        for bad in [
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://",
            "https:///nohost",
            "https://example.com/a b",
            "https://example.com/$(id)",
            "https://example.com/a;b",
            "https://example.com/a\nb",
            "http:/é",
            "https:/界",
            "http://é",
            "https://example.com/é",
        ] {
            assert!(!valid_open_url(bad), "should reject {bad:?}");
        }
        assert_eq!(
            encode_osc52_clipboard("hello").as_deref(),
            Some("\x1b]52;c;aGVsbG8=\x07")
        );
        assert!(encode_osc52_clipboard("\x1b").is_none());
    }

    #[test]
    fn effect_msg_valid_checks_bounds() {
        assert!(
            !EffectMsg::Clipboard {
                seq: 0,
                offset: 0,
                total: 1,
                bytes: b"a"
            }
            .valid()
        );
        assert!(
            !EffectMsg::Clipboard {
                seq: 1,
                offset: 4,
                total: 5,
                bytes: b"ab"
            }
            .valid()
        );
        assert!(!EffectMsg::ClipboardAck(0).valid());
        assert!(!EffectMsg::OpenUrlAck(0).valid());
        assert!(
            !EffectMsg::OpenUrl {
                seq: 1,
                url: "file:///etc/passwd"
            }
            .valid()
        );
    }

    #[test]
    fn clipboard_assembler_reassembles_and_rejects_bad_chunks() {
        let mut asm = ClipboardAssembler::default();
        assert_eq!(asm.push(1, 0, 5, b"he"), None);
        assert_eq!(asm.push(1, 3, 5, b"lo"), None); // out of order ignored
        assert_eq!(asm.push(1, 2, 5, b"llo").as_deref(), Some("hello"));
        // Invalid control character rejected on completion.
        assert_eq!(asm.push(2, 0, 2, b"a\x1b"), None);
        // Zero seq rejected.
        assert_eq!(asm.push(0, 0, 1, b"a"), None);
    }

    #[cfg(feature = "terminal")]
    #[test]
    fn effects_parser_gates_clipboard_and_open_url_and_survives_overflow() {
        let mut disabled = EffectsParser::new(false, false);
        for &b in b"\x1b]52;c;aGVsbG8=\x07\x1b]7578;open;https://example.com/ok\x07" {
            disabled.feed_byte(b);
        }
        assert!(disabled.clipboard().is_none());
        assert!(disabled.open_url().is_none());

        let mut parser = EffectsParser::new(true, true);
        let sequences: &[&[u8]] = &[
            b"\x1b]52;c;?\x07",                              // read query dropped
            b"\x1b]52;c;aGVsbG8=\x07",                       // valid write-only
            b"\x1b]52;x;aGVsbG8=\x07",                       // invalid selection dropped
            b"\x1b]7578;open;file:///etc/passwd\x07",        // rejected
            b"\x1b]7578;open;https://example.com/$(id)\x07", // rejected
            "\x1b]7578;open;http:/é\x1b\\".as_bytes(),       // UTF-8 boundary rejected
            b"\x1b]7578;open;https://example.com/ok\x1b\\",  // valid ST terminator
        ];
        for seq in sequences {
            for &b in *seq {
                parser.feed_byte(b);
            }
        }
        assert_eq!(parser.clipboard(), Some((1, "hello")));
        assert_eq!(parser.open_url(), Some((1, "https://example.com/ok")));

        // Overflow recovery leaves subsequent valid sequence intact.
        parser.feed_byte(0x1b);
        parser.feed_byte(b']');
        for _ in 0..=MAX_EFFECT_OSC_BYTES + 16 {
            parser.feed_byte(b'x');
        }
        parser.feed_byte(0x07);
        for &b in b"\x1b]52;c;d29ybGQ=\x07" {
            parser.feed_byte(b);
        }
        assert_eq!(parser.clipboard(), Some((2, "world")));
    }
}
