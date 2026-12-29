use super::{
    BlockedKind, MAX_APP, MAX_ID, MAX_TEXT, Notification, NotificationSource, ProgramState,
    ProgramStatus, ResumeContext, TerminalSignals, resume,
};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use base64ct::{Base64, Encoding};

pub const MAX_OSC_BYTES: usize = 2048;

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

/// One streaming parser per PTY. The latest hints survive viewer changes.
pub struct SignalParser {
    state: ParserState,
    buf: Vec<u8>,
    signals: TerminalSignals,
    notif_seq: u64,
    resume_order: resume::Ordering,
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
            resume_order: resume::Ordering::default(),
            kitty: KittyPending::default(),
        }
    }

    pub fn signals(&self) -> &TerminalSignals {
        &self.signals
    }

    /// Feed a slice of bytes. Returns `true` if `self.signals()` changed.
    pub fn feed(&mut self, bytes: &[u8]) -> bool {
        let mut changed = false;
        for &b in bytes {
            changed |= self.feed_byte(b);
        }
        changed
    }

    /// Feed one byte in O(1) time (bounded by `MAX_OSC_BYTES`).
    pub fn feed_byte(&mut self, b: u8) -> bool {
        self.process(b, None)
    }

    /// Feed bytes from an opted-in PTY. Use the same policy and token on
    /// every call. Time is sampled in Unix seconds by the host.
    pub fn feed_byte_with_resume(&mut self, b: u8, now_unix: u64, ctx: &ResumeContext<'_>) -> bool {
        self.process(b, Some((now_unix, ctx)))
    }

    fn process(&mut self, b: u8, resume: Option<(u64, &ResumeContext<'_>)>) -> bool {
        // Match the emulator's CAN/SUB transition. A later BEL or ST
        // cannot complete an OSC that the writer has already canceled.
        if matches!(b, 0x18 | 0x1a) {
            self.buf.clear();
            self.state = ParserState::Ground;
            return false;
        }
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
                    return self.finish_osc(resume);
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
                    return self.finish_osc(resume);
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

    fn finish_osc(&mut self, resume: Option<(u64, &ResumeContext<'_>)>) -> bool {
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
            "7577" => {
                let Some((now, ctx)) = resume else {
                    return false;
                };
                if !self
                    .resume_order
                    .accept(payload, now, ctx, &mut self.signals.resume)
                {
                    return false;
                }
                self.bump_rev();
                true
            }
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
        assert!(p.feed(b"hi\x07"));
        assert_eq!(
            p.signals().notification.as_ref().unwrap().source,
            NotificationSource::Bell
        );

        assert!(p.feed(b"\x1b]9;build finished\x07"));
        let n = p.signals().notification.as_ref().unwrap();
        assert_eq!(n.source, NotificationSource::Osc9);
        assert_eq!(n.body.as_deref(), Some("build finished"));

        assert!(p.feed(b"\x1b]9;4;1;42\x1b\\"));
        let st = p.signals().status.as_ref().unwrap();
        assert_eq!(st.state, ProgramState::Working);
        assert_eq!(st.progress, Some(42));

        assert!(p.feed(b"\x1b]777;notify;Tests;All green\x07"));
        let n = p.signals().notification.as_ref().unwrap();
        assert_eq!(n.source, NotificationSource::Osc777);
        assert_eq!(n.title.as_deref(), Some("Tests"));
        assert_eq!(n.body.as_deref(), Some("All green"));

        let t_b64 = b64("Deploy");
        let b_b64 = b64("Ready?");
        let seq =
            format!("\x1b]99;p=title:e=1:d=0;{t_b64}\x1b\\\x1b]99;p=body:e=1:d=1;{b_b64}\x1b\\");
        assert!(p.feed(seq.as_bytes()));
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
        assert!(p.feed(seq.as_bytes()));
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
        assert!(p.feed(b"\x1b]133;A\x07"));
        assert!(p.signals().status.is_none());

        // Done persists across prompt return.
        assert!(p.feed(b"\x1b]7501;state=done:app=cargo\x07"));
        assert!(!p.feed(b"\x1b]133;A\x07"));
        assert_eq!(
            p.signals().status.as_ref().unwrap().state,
            ProgramState::Done
        );

        // Explicit clear removes Done.
        assert!(p.feed(b"\x1b]7501;state=clear\x07"));
        assert!(p.signals().status.is_none());
    }

    #[test]
    fn encoded_controls_stay_out_of_status_and_notification_text() {
        let mut parser = SignalParser::new();
        let msg = b64("hi\x1b[2J\u{9b}31m\nthere");
        let frame = format!("\x1b]7501;state=blocked:msg={msg}\x07");
        assert!(parser.feed(frame.as_bytes()));
        let hints = parser.signals();
        let expected = Some("hi [2J 31m there");
        assert_eq!(hints.status.as_ref().unwrap().msg.as_deref(), expected);
        assert_eq!(
            hints.notification.as_ref().unwrap().body.as_deref(),
            expected
        );
        assert!(hints.valid());
    }

    #[test]
    fn resume_reports_and_clears_never_affect_display_state() {
        let mut p = SignalParser::new();
        assert!(p.feed(b"\x1b]7501;state=working\x07"));
        let original = p.signals().clone();
        for payload in [
            "pid=10:time=100:argv=ZGVtbw==",
            "clear=1",
            "pid=10:time=100:argv=ZGVtbw==",
        ] {
            let frame = format!("\x1b]7577;{payload}:mac={}\x07", "a".repeat(64));
            assert!(!p.feed(frame.as_bytes()));
            assert_eq!(p.signals(), &original);
        }
    }

    #[test]
    fn maximum_status_notification_and_resume_fit_even_after_counter_growth() {
        use crate::{MAX_PAYLOAD, Msg, Scope, parse, signals::MAX_ENCODED_SIGNALS};

        let mut p = SignalParser::new();
        p.signals.rev = u64::MAX - 3;
        let token = "a".repeat(64);
        let ctx = ResumeContext {
            token: &token,
            allow: &|_| true,
        };
        let body = format!("time={0}:seq={0}:program={1}", u64::MAX, "A".repeat(MAX_ID));
        let tag = resume::osc7577_mac_hex(&body, &token);
        for b in format!("\x1b]7577;{body}:mac={tag}\x07").bytes() {
            p.feed_byte_with_resume(b, u64::MAX, &ctx);
        }
        assert!(p.signals().resume.is_some());
        p.notif_seq = u64::MAX - 2;
        let text = b64(&"x".repeat(MAX_TEXT));
        let full = format!(
            "\x1b]7501;state=blocked:kind=auth:app={}:id={}:title={text}:msg={text}:progress=100\x07",
            "A".repeat(MAX_APP),
            "B".repeat(MAX_ID)
        );
        let scope = Scope {
            id: [7; 16],
            epoch: u64::MAX,
        };
        for (sequence, blocked) in [
            (full.as_bytes(), true),
            (b"\x1b]7501;state=clear\x07", false),
        ] {
            assert!(p.feed(sequence));
            let signals = p.signals();
            assert_eq!(signals.status.is_some(), blocked);
            assert_eq!(
                signals
                    .notification
                    .as_ref()
                    .unwrap()
                    .body
                    .as_ref()
                    .unwrap()
                    .len(),
                MAX_TEXT
            );
            let mut buf = [0; MAX_ENCODED_SIGNALS];
            let len = postcard::to_slice(signals, &mut buf).unwrap().len();
            if blocked {
                assert_eq!(len, 882);
            }
            let mut wire = [0; MAX_PAYLOAD];
            let encoded = Msg::Signals(scope, signals.clone())
                .encode(&mut wire)
                .unwrap();
            assert!(
                matches!(parse(encoded), Some(Msg::Signals(s, decoded)) if s == scope && decoded == *signals)
            );
        }
    }

    #[test]
    fn canceled_control_strings_cannot_set_status() {
        for cancel in [0x18, 0x1a] {
            let mut p = SignalParser::new();
            assert!(!p.feed(b"\x1b]7501;state=blocked:"));
            assert!(!p.feed_byte(cancel));
            assert!(!p.feed(b"visible\x1b\\"));
            assert_eq!(p.signals().rev, 0);
            assert!(p.feed(b"\x1b]7501;state=working\x07"));
            assert_eq!(
                p.signals().status.as_ref().unwrap().state,
                ProgramState::Working
            );

            // BEL in ground is a separate notification after cancellation.
            assert!(!p.feed(b"\x1b]7501;state=blocked:"));
            assert!(!p.feed_byte(cancel));
            assert!(p.feed(b"visible\x07"));
            assert_eq!(
                p.signals().status.as_ref().unwrap().state,
                ProgramState::Working
            );
            assert_eq!(
                p.signals().notification.as_ref().unwrap().source,
                NotificationSource::Bell
            );
        }
    }

    #[test]
    fn drops_oversized_osc_sequences_without_affecting_following_text() {
        let mut p = SignalParser::new();
        let mut data = b"\x1b]9;".to_vec();
        data.extend(core::iter::repeat_n(b'A', MAX_OSC_BYTES + 200));
        data.extend_from_slice(b"\x07\x1b]9;ok\x07");
        assert!(p.feed(&data));
        assert_eq!(
            p.signals().notification.as_ref().unwrap().body.as_deref(),
            Some("ok")
        );
    }
}
