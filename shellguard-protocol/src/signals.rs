//! Bounded `no_std + alloc` parser and wire types for terminal attention,
//! notification, and program-resume escape protocols:
//!
//! - `BEL` (`\x07`) outside OSC sequences
//! - `OSC 9` (plain notifications and ConEmu/Ghostty `9;4` progress)
//! - `OSC 99` (Kitty notifications with optional base64 / multi-part payloads)
//! - `OSC 777;notify;<title>;<body>` (urxvt / WezTerm notifications)
//! - `OSC 133;A` (shell integration prompt return clearing transient states)
//! - `OSC 7501` (Rex Program Status Protocol)
//! - `OSC 7577` (Rex Program Resume Protocol, strictly token-MAC + policy gated)

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use base64ct::{Base64, Encoding};
use ctutils::CtEq;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_OSC_BYTES: usize = 2048;
pub const MAX_TEXT: usize = 160;
pub const MAX_APP: usize = 48;
pub const MAX_ID: usize = 64;
pub const MAX_ARGV: usize = 16;
pub const MAX_ARG_BYTES: usize = 128;
pub const MAX_CWD_BYTES: usize = 160;
pub const MAX_RESUME_TOTAL: usize = 384;
pub const MAX_ENCODED_SIGNALS: usize = 960;
pub const OSC7577_WINDOW_SECS: u64 = 60;

/// Program lifecycle state reported via `OSC 7501` or `OSC 9;4`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProgramState {
    #[default]
    Idle,
    Working,
    Blocked,
    Done,
    Error,
}

/// Optional reason category when [`ProgramState::Blocked`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BlockedKind {
    Permission,
    Question,
    Auth,
}

/// Structured program status extracted from `OSC 7501` (or `OSC 9;4`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProgramStatus {
    pub state: ProgramState,
    pub kind: Option<BlockedKind>,
    pub app: Option<String>,
    pub title: Option<String>,
    pub msg: Option<String>,
    pub id: Option<String>,
    pub progress: Option<u8>,
}

impl ProgramStatus {
    /// True when the program requires user attention (`blocked` or `error`).
    pub fn needs_attention(&self) -> bool {
        matches!(self.state, ProgramState::Blocked | ProgramState::Error)
    }

    pub fn valid(&self) -> bool {
        if self.kind.is_some() && self.state != ProgramState::Blocked {
            return false;
        }
        if self.progress.is_some_and(|p| p > 100) {
            return false;
        }
        if !valid_opt_str(&self.app, MAX_APP)
            || !valid_opt_str(&self.id, MAX_ID)
            || !valid_opt_str(&self.title, MAX_TEXT)
            || !valid_opt_str(&self.msg, MAX_TEXT)
        {
            return false;
        }
        true
    }
}

/// Origin protocol for a [`Notification`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NotificationSource {
    Bell,
    Osc9,
    Osc99,
    Osc777,
    Osc7501,
}

/// Latest bounded attention notification emitted by a pane or observer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    pub seq: u64,
    pub source: NotificationSource,
    pub title: Option<String>,
    pub body: Option<String>,
}

impl Notification {
    pub fn valid(&self) -> bool {
        valid_opt_str(&self.title, MAX_TEXT) && valid_opt_str(&self.body, MAX_TEXT)
    }
}

/// MAC-verified, policy-approved `OSC 7577` resume descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResumeDescriptor {
    pub pid: u32,
    pub time: u64,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
}

impl ResumeDescriptor {
    pub fn valid(&self) -> bool {
        if self.pid == 0 || self.argv.is_empty() || self.argv.len() > MAX_ARGV {
            return false;
        }
        let mut total = 0usize;
        for arg in &self.argv {
            if arg.is_empty() || arg.len() > MAX_ARG_BYTES || has_control_chars(arg) {
                return false;
            }
            total = total.saturating_add(arg.len());
        }
        if let Some(cwd) = &self.cwd {
            if cwd.is_empty() || cwd.len() > MAX_CWD_BYTES || has_control_chars(cwd) {
                return false;
            }
            total = total.saturating_add(cwd.len());
        }
        total <= MAX_RESUME_TOTAL
    }
}

/// Coalesced latest terminal signals carried alongside ShellGuard screen frames.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TerminalSignals {
    pub rev: u64,
    pub status: Option<ProgramStatus>,
    pub notification: Option<Notification>,
    pub resume: Option<ResumeDescriptor>,
}

impl TerminalSignals {
    /// Validate every length, control-character, range, and wire-size bound.
    pub fn valid(&self) -> bool {
        if self.status.as_ref().is_some_and(|s| !s.valid()) {
            return false;
        }
        if self.notification.as_ref().is_some_and(|n| !n.valid()) {
            return false;
        }
        if self.resume.as_ref().is_some_and(|r| !r.valid()) {
            return false;
        }
        let mut buf = [0u8; MAX_ENCODED_SIGNALS + 1];
        postcard::to_slice(self, &mut buf).is_ok_and(|s| s.len() <= MAX_ENCODED_SIGNALS)
    }
}

/// Server-side trust context authorizing `OSC 7577` resume reports.
/// Pass `None` on clients and observer streams so `OSC 7577` is always ignored.
pub struct ResumeContext<'a> {
    pub token: &'a str,
    pub allow: &'a dyn Fn(&[String], Option<&str>) -> bool,
}

/// Compute `SHA-256(body_before_mac || ":" || token)` per the `OSC 7577` spec.
pub fn osc7577_mac(body_before_mac: &str, token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(body_before_mac.as_bytes());
    hasher.update(b":");
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lowercase 64-character hex encoding of [`osc7577_mac`].
pub fn osc7577_mac_hex(body_before_mac: &str, token: &str) -> String {
    let bytes = osc7577_mac(body_before_mac, token);
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(nibble_hex(b >> 4));
        out.push(nibble_hex(b & 0x0f));
    }
    out
}

fn nibble_hex(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = from_hex(bytes[i * 2])?;
        let lo = from_hex(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParserState {
    Ground,
    Escape,
    Osc,
    OscEsc,
    OscOverflow,
    OscOverflowEsc,
}

#[derive(Default)]
struct KittyPending {
    title: String,
    body: String,
}

/// Streaming, allocation-bounded parser extracting Rex attention, notification,
/// shell integration, and token-gated resume sequences from raw PTY/log bytes.
pub struct SignalParser {
    state: ParserState,
    buf: Vec<u8>,
    signals: TerminalSignals,
    notif_seq: u64,
    last_resume_time: u64,
    kitty: KittyPending,
}

impl Default for SignalParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalParser {
    pub fn new() -> Self {
        Self {
            state: ParserState::Ground,
            buf: Vec::with_capacity(256),
            signals: TerminalSignals::default(),
            notif_seq: 0,
            last_resume_time: 0,
            kitty: KittyPending::default(),
        }
    }

    pub fn signals(&self) -> &TerminalSignals {
        &self.signals
    }

    /// Replace signals state (used when resetting a surface).
    pub fn reset(&mut self) {
        self.state = ParserState::Ground;
        self.buf.clear();
        self.signals = TerminalSignals::default();
        self.notif_seq = 0;
        self.last_resume_time = 0;
        self.kitty = KittyPending::default();
    }

    /// Feed a slice of bytes. Returns `true` if `self.signals()` changed.
    pub fn feed(
        &mut self,
        bytes: &[u8],
        now_unix: u64,
        resume: Option<&ResumeContext<'_>>,
    ) -> bool {
        let mut changed = false;
        for &b in bytes {
            changed |= self.feed_byte(b, now_unix, resume);
        }
        changed
    }

    /// Feed one byte in O(1) time (bounded by `MAX_OSC_BYTES`).
    pub fn feed_byte(&mut self, b: u8, now_unix: u64, resume: Option<&ResumeContext<'_>>) -> bool {
        match self.state {
            ParserState::Ground => {
                if b == 0x1b {
                    self.state = ParserState::Escape;
                } else if b == 0x07 {
                    return self.record_notification(NotificationSource::Bell, None, None);
                }
                false
            }
            ParserState::Escape => {
                if b == b']' {
                    self.buf.clear();
                    self.state = ParserState::Osc;
                } else if b != 0x1b {
                    self.state = ParserState::Ground;
                }
                false
            }
            ParserState::Osc => {
                if b == 0x07 {
                    self.state = ParserState::Ground;
                    return self.finish_osc(now_unix, resume);
                } else if b == 0x1b {
                    self.state = ParserState::OscEsc;
                } else if self.buf.len() < MAX_OSC_BYTES {
                    self.buf.push(b);
                } else {
                    self.buf.clear();
                    self.state = ParserState::OscOverflow;
                }
                false
            }
            ParserState::OscEsc => {
                if b == b'\\' {
                    self.state = ParserState::Ground;
                    return self.finish_osc(now_unix, resume);
                } else if b == b']' {
                    self.buf.clear();
                    self.state = ParserState::Osc;
                } else {
                    self.state = ParserState::Ground;
                }
                false
            }
            ParserState::OscOverflow => {
                if b == 0x07 {
                    self.state = ParserState::Ground;
                } else if b == 0x1b {
                    self.state = ParserState::OscOverflowEsc;
                }
                false
            }
            ParserState::OscOverflowEsc => {
                if b == b'\\' {
                    self.state = ParserState::Ground;
                } else if b != 0x1b {
                    self.state = ParserState::OscOverflow;
                }
                false
            }
        }
    }

    fn bump_rev(&mut self) {
        self.signals.rev = self.signals.rev.saturating_add(1);
    }

    fn record_notification(
        &mut self,
        source: NotificationSource,
        title: Option<String>,
        body: Option<String>,
    ) -> bool {
        let title = title.and_then(|s| sanitize_truncate(&s, MAX_TEXT));
        let body = body.and_then(|s| sanitize_truncate(&s, MAX_TEXT));
        self.notif_seq = self.notif_seq.saturating_add(1);
        self.signals.notification = Some(Notification {
            seq: self.notif_seq,
            source,
            title,
            body,
        });
        self.bump_rev();
        true
    }

    fn finish_osc(&mut self, now_unix: u64, resume: Option<&ResumeContext<'_>>) -> bool {
        let raw = core::mem::take(&mut self.buf);
        let Ok(text) = core::str::from_utf8(&raw) else {
            return false;
        };
        let Some((code, payload)) = text.split_once(';') else {
            return false;
        };
        match code {
            "9" => self.handle_osc9(payload),
            "99" => self.handle_osc99(payload),
            "777" => self.handle_osc777(payload),
            "133" => self.handle_osc133(payload),
            "7501" => self.handle_osc7501(payload),
            "7577" => self.handle_osc7577(payload, now_unix, resume),
            _ => false,
        }
    }

    fn handle_osc9(&mut self, payload: &str) -> bool {
        if let Some(rest) = payload.strip_prefix("4;") {
            let mut parts = rest.split(';');
            let Some(st_str) = parts.next() else {
                return false;
            };
            let pr = parts
                .next()
                .and_then(|p| p.parse::<u8>().ok())
                .map(|p| p.min(100));
            return match st_str {
                "0" => {
                    if self.signals.status.take().is_some() {
                        self.bump_rev();
                        true
                    } else {
                        false
                    }
                }
                "1" | "3" => {
                    let progress = if st_str == "1" { pr } else { None };
                    self.signals.status = Some(ProgramStatus {
                        state: ProgramState::Working,
                        progress,
                        ..ProgramStatus::default()
                    });
                    self.bump_rev();
                    true
                }
                "2" => {
                    self.signals.status = Some(ProgramStatus {
                        state: ProgramState::Error,
                        progress: pr,
                        ..ProgramStatus::default()
                    });
                    self.bump_rev();
                    true
                }
                "4" => {
                    self.signals.status = Some(ProgramStatus {
                        state: ProgramState::Blocked,
                        progress: pr,
                        ..ProgramStatus::default()
                    });
                    self.bump_rev();
                    true
                }
                _ => false,
            };
        }
        if payload.is_empty() {
            return false;
        }
        self.record_notification(NotificationSource::Osc9, None, Some(payload.to_string()))
    }

    fn handle_osc777(&mut self, payload: &str) -> bool {
        let Some(rest) = payload.strip_prefix("notify;") else {
            return false;
        };
        let (title, body) = match rest.split_once(';') {
            Some((t, b)) => (Some(t.to_string()), Some(b.to_string())),
            None => (None, Some(rest.to_string())),
        };
        self.record_notification(NotificationSource::Osc777, title, body)
    }

    fn handle_osc99(&mut self, payload: &str) -> bool {
        let Some((params, data)) = payload.split_once(';') else {
            return false;
        };
        let mut part = "title";
        let mut encoded = false;
        let mut done = true;
        for item in params.split(':') {
            if item.is_empty() {
                continue;
            }
            if let Some((k, v)) = item.split_once('=') {
                match k {
                    "p" => part = v,
                    "e" => encoded = v == "1",
                    "d" => done = v != "0",
                    _ => {}
                }
            }
        }
        let decoded = if encoded {
            let Some(s) = decode_b64_utf8(data, MAX_TEXT) else {
                return false;
            };
            s
        } else {
            data.to_string()
        };
        let clean = sanitize_truncate(&decoded, MAX_TEXT).unwrap_or_default();
        match part {
            "body" => push_bounded(&mut self.kitty.body, &clean, MAX_TEXT),
            _ => push_bounded(&mut self.kitty.title, &clean, MAX_TEXT),
        }
        if done {
            let pending = core::mem::take(&mut self.kitty);
            let title = (!pending.title.is_empty()).then_some(pending.title);
            let body = (!pending.body.is_empty()).then_some(pending.body);
            if title.is_none() && body.is_none() {
                return false;
            }
            return self.record_notification(NotificationSource::Osc99, title, body);
        }
        false
    }

    fn handle_osc133(&mut self, payload: &str) -> bool {
        // Prompt return clears transient Working / Blocked states; Done / Error persist.
        if (payload == "A" || payload.starts_with("A;"))
            && self
                .signals
                .status
                .as_ref()
                .is_some_and(|s| matches!(s.state, ProgramState::Working | ProgramState::Blocked))
        {
            self.signals.status = None;
            self.bump_rev();
            return true;
        }
        false
    }

    fn handle_osc7501(&mut self, payload: &str) -> bool {
        if payload.trim() == "?" {
            return false;
        }
        let mut state: Option<ProgramState> = None;
        let mut clear = false;
        let mut kind: Option<BlockedKind> = None;
        let mut app: Option<String> = None;
        let mut title: Option<String> = None;
        let mut msg: Option<String> = None;
        let mut id: Option<String> = None;
        let mut progress: Option<u8> = None;

        for pair in payload.split(':') {
            if pair.is_empty() {
                continue;
            }
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k {
                "state" => match v {
                    "idle" => state = Some(ProgramState::Idle),
                    "working" => state = Some(ProgramState::Working),
                    "blocked" => state = Some(ProgramState::Blocked),
                    "done" | "finished" => state = Some(ProgramState::Done),
                    "error" | "failed" => state = Some(ProgramState::Error),
                    "clear" => clear = true,
                    _ => return false,
                },
                "kind" => {
                    kind = match v {
                        "permission" => Some(BlockedKind::Permission),
                        "question" => Some(BlockedKind::Question),
                        "auth" => Some(BlockedKind::Auth),
                        _ => None,
                    };
                }
                "app" => app = sanitize_truncate(v, MAX_APP),
                "id" => id = sanitize_truncate(v, MAX_ID),
                "progress" => {
                    if let Ok(n) = v.parse::<u8>() {
                        progress = Some(n.min(100));
                    }
                }
                "msg" => {
                    msg = decode_b64_utf8(v, MAX_TEXT).and_then(|s| sanitize_truncate(&s, MAX_TEXT))
                }
                "title" => {
                    title =
                        decode_b64_utf8(v, MAX_TEXT).and_then(|s| sanitize_truncate(&s, MAX_TEXT));
                }
                _ => {}
            }
        }

        if clear {
            if self.signals.status.take().is_some() {
                self.bump_rev();
                return true;
            }
            return false;
        }
        let Some(state) = state else {
            return false;
        };
        let status = ProgramStatus {
            state,
            kind: if state == ProgramState::Blocked {
                kind
            } else {
                None
            },
            app,
            title: title.clone(),
            msg: msg.clone(),
            id,
            progress,
        };
        if !status.valid() {
            return false;
        }
        let is_blocked = status.state == ProgramState::Blocked;
        self.signals.status = Some(status);
        if is_blocked {
            self.notif_seq = self.notif_seq.saturating_add(1);
            self.signals.notification = Some(Notification {
                seq: self.notif_seq,
                source: NotificationSource::Osc7501,
                title,
                body: msg,
            });
        }
        self.bump_rev();
        true
    }

    fn handle_osc7577(
        &mut self,
        payload: &str,
        now_unix: u64,
        resume: Option<&ResumeContext<'_>>,
    ) -> bool {
        let Some(ctx) = resume else {
            return false;
        };
        if ctx.token.is_empty() {
            return false;
        }
        let Some((body_before_mac, mac_hex)) = payload.rsplit_once(":mac=") else {
            return false;
        };
        let Some(provided) = decode_hex_32(mac_hex) else {
            return false;
        };
        let expected = osc7577_mac(body_before_mac, ctx.token);
        if expected.ct_ne(&provided).into() {
            return false;
        }

        if body_before_mac == "clear=1" {
            if self.signals.resume.take().is_some() {
                self.bump_rev();
                return true;
            }
            return false;
        }

        let mut pid: Option<u32> = None;
        let mut time: Option<u64> = None;
        let mut argv: Option<Vec<String>> = None;
        let mut cwd: Option<String> = None;

        for pair in body_before_mac.split(':') {
            let Some((k, v)) = pair.split_once('=') else {
                return false;
            };
            match k {
                "pid" => pid = v.parse::<u32>().ok().filter(|&p| p > 0),
                "time" => time = v.parse::<u64>().ok(),
                "argv" => {
                    let mut out = Vec::new();
                    for part in v.split(',') {
                        if part.is_empty() || out.len() >= MAX_ARGV {
                            return false;
                        }
                        let Some(decoded) = decode_b64_utf8(part, MAX_ARG_BYTES) else {
                            return false;
                        };
                        if decoded.is_empty() || has_control_chars(&decoded) {
                            return false;
                        }
                        out.push(decoded);
                    }
                    argv = Some(out);
                }
                "cwd" => {
                    let Some(decoded) = decode_b64_utf8(v, MAX_CWD_BYTES) else {
                        return false;
                    };
                    if decoded.is_empty() || has_control_chars(&decoded) {
                        return false;
                    }
                    cwd = Some(decoded);
                }
                _ => {}
            }
        }

        let (Some(pid), Some(time), Some(argv)) = (pid, time, argv) else {
            return false;
        };
        if now_unix.abs_diff(time) > OSC7577_WINDOW_SECS || time < self.last_resume_time {
            return false;
        }
        let desc = ResumeDescriptor {
            pid,
            time,
            argv,
            cwd,
        };
        if !desc.valid() || !(ctx.allow)(&desc.argv, desc.cwd.as_deref()) {
            return false;
        }
        self.last_resume_time = time;
        self.signals.resume = Some(desc);
        self.bump_rev();
        true
    }
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn valid_opt_str(opt: &Option<String>, max_bytes: usize) -> bool {
    opt.as_ref()
        .is_none_or(|s| s.len() <= max_bytes && !has_control_chars(s))
}

fn sanitize_truncate(s: &str, max_bytes: usize) -> Option<String> {
    let mut out = String::new();
    for ch in s.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    let trimmed = out.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn push_bounded(dst: &mut String, src: &str, max_bytes: usize) {
    for ch in src.chars() {
        if dst.len() + ch.len_utf8() > max_bytes {
            break;
        }
        dst.push(ch);
    }
}

/// Decode standard Base64 (with or without `=` padding) into bounded UTF-8.
fn decode_b64_utf8(input: &str, max_bytes: usize) -> Option<String> {
    let mut padded;
    let src = match input.len() % 4 {
        0 => input,
        2 => {
            padded = String::with_capacity(input.len() + 2);
            padded.push_str(input);
            padded.push_str("==");
            padded.as_str()
        }
        3 => {
            padded = String::with_capacity(input.len() + 1);
            padded.push_str(input);
            padded.push('=');
            padded.as_str()
        }
        _ => return None,
    };
    let max_in = (max_bytes.div_ceil(3)) * 4 + 4;
    if src.len() > max_in {
        return None;
    }
    let bytes = Base64::decode_vec(src).ok()?;
    if bytes.len() > max_bytes {
        return None;
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> String {
        Base64::encode_string(s.as_bytes())
    }

    #[test]
    fn parses_bell_osc9_osc99_and_osc777() {
        let mut p = SignalParser::new();
        assert!(p.feed(b"hi\x07", 100, None));
        assert_eq!(
            p.signals().notification.as_ref().unwrap().source,
            NotificationSource::Bell
        );

        assert!(p.feed(b"\x1b]9;build finished\x07", 100, None));
        let n = p.signals().notification.as_ref().unwrap();
        assert_eq!(n.source, NotificationSource::Osc9);
        assert_eq!(n.body.as_deref(), Some("build finished"));

        assert!(p.feed(b"\x1b]9;4;1;42\x1b\\", 100, None));
        let st = p.signals().status.as_ref().unwrap();
        assert_eq!(st.state, ProgramState::Working);
        assert_eq!(st.progress, Some(42));

        assert!(p.feed(b"\x1b]777;notify;Tests;All green\x07", 100, None));
        let n = p.signals().notification.as_ref().unwrap();
        assert_eq!(n.source, NotificationSource::Osc777);
        assert_eq!(n.title.as_deref(), Some("Tests"));
        assert_eq!(n.body.as_deref(), Some("All green"));

        let t_b64 = b64("Deploy");
        let b_b64 = b64("Ready?");
        let seq =
            format!("\x1b]99;p=title:e=1:d=0;{t_b64}\x1b\\\x1b]99;p=body:e=1:d=1;{b_b64}\x1b\\");
        assert!(p.feed(seq.as_bytes(), 100, None));
        let n = p.signals().notification.as_ref().unwrap();
        assert_eq!(n.source, NotificationSource::Osc99);
        assert_eq!(n.title.as_deref(), Some("Deploy"));
        assert_eq!(n.body.as_deref(), Some("Ready?"));
    }

    #[test]
    fn parses_osc7501_and_osc133_prompt_return() {
        let mut p = SignalParser::new();
        let msg = b64("Approve terraform apply?");
        let seq = format!("\x1b]7501;state=blocked:kind=permission:app=terraform:msg={msg}\x1b\\");
        assert!(p.feed(seq.as_bytes(), 100, None));
        let st = p.signals().status.as_ref().unwrap();
        assert_eq!(st.state, ProgramState::Blocked);
        assert_eq!(st.kind, Some(BlockedKind::Permission));
        assert_eq!(st.app.as_deref(), Some("terraform"));
        assert_eq!(st.msg.as_deref(), Some("Approve terraform apply?"));
        assert!(st.needs_attention());
        assert_eq!(
            p.signals().notification.as_ref().unwrap().source,
            NotificationSource::Osc7501
        );

        // Prompt return clears transient Blocked state.
        assert!(p.feed(b"\x1b]133;A\x07", 100, None));
        assert!(p.signals().status.is_none());

        // Done persists across prompt return.
        assert!(p.feed(b"\x1b]7501;state=done:app=cargo\x07", 100, None));
        assert!(!p.feed(b"\x1b]133;A\x07", 100, None));
        assert_eq!(
            p.signals().status.as_ref().unwrap().state,
            ProgramState::Done
        );

        // Explicit clear removes Done.
        assert!(p.feed(b"\x1b]7501;state=clear\x07", 100, None));
        assert!(p.signals().status.is_none());
    }

    #[test]
    fn enforces_osc7577_token_mac_window_replay_and_policy() {
        let mut p = SignalParser::new();
        let token = "secret-token-123";
        let allow = |argv: &[String], _cwd: Option<&str>| argv[0] == "claude";
        let ctx = ResumeContext {
            token,
            allow: &allow,
        };

        let body = format!(
            "pid=42:time=1000:argv={},{}:cwd={}",
            b64("claude"),
            b64("--resume"),
            b64("/home/zaki/work")
        );
        let mac = osc7577_mac_hex(&body, token);
        let frame = format!("\x1b]7577;{body}:mac={mac}\x1b\\");

        // Ignored when no ResumeContext is supplied (client / observer mode).
        assert!(!p.feed(frame.as_bytes(), 1000, None));
        assert!(p.signals().resume.is_none());

        // Rejected with wrong MAC.
        let bad = format!("\x1b]7577;{body}:mac={}\x1b\\", "0".repeat(64));
        assert!(!p.feed(bad.as_bytes(), 1000, Some(&ctx)));

        // Rejected outside freshness window.
        assert!(!p.feed(frame.as_bytes(), 1200, Some(&ctx)));

        // Accepted when valid.
        assert!(p.feed(frame.as_bytes(), 1005, Some(&ctx)));
        let r = p.signals().resume.as_ref().unwrap();
        assert_eq!(r.pid, 42);
        assert_eq!(r.argv, ["claude", "--resume"]);
        assert_eq!(r.cwd.as_deref(), Some("/home/zaki/work"));

        // Rejected on time regression.
        let older = format!("pid=42:time=999:argv={}", b64("claude"));
        let older_mac = osc7577_mac_hex(&older, token);
        let older_frame = format!("\x1b]7577;{older}:mac={older_mac}\x1b\\");
        assert!(!p.feed(older_frame.as_bytes(), 1005, Some(&ctx)));

        // Rejected by allowlist policy even with valid MAC.
        let denied = format!("pid=42:time=1010:argv={}", b64("sh"));
        let denied_mac = osc7577_mac_hex(&denied, token);
        let denied_frame = format!("\x1b]7577;{denied}:mac={denied_mac}\x1b\\");
        assert!(!p.feed(denied_frame.as_bytes(), 1010, Some(&ctx)));

        // Valid clear=1 clears resume descriptor.
        let clear_mac = osc7577_mac_hex("clear=1", token);
        let clear_frame = format!("\x1b]7577;clear=1:mac={clear_mac}\x1b\\");
        assert!(p.feed(clear_frame.as_bytes(), 1010, Some(&ctx)));
        assert!(p.signals().resume.is_none());
    }

    #[test]
    fn drops_oversized_osc_sequences_without_affecting_following_text() {
        let mut p = SignalParser::new();
        let mut data = b"\x1b]9;".to_vec();
        data.extend(core::iter::repeat_n(b'A', MAX_OSC_BYTES + 200));
        data.extend_from_slice(b"\x07\x1b]9;ok\x07");
        assert!(p.feed(&data, 100, None));
        assert_eq!(
            p.signals().notification.as_ref().unwrap().body.as_deref(),
            Some("ok")
        );
    }
}
