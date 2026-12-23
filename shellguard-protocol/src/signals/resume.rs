//! ShellGuard's opt-in OSC 7577 profile. A PTY token filters output from
//! sources outside the shell. All descendants can forge these hints.

use super::{ResumeDescriptor, valid_program_id};
use alloc::string::String;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

const PURPOSE: &[u8] = b"shellguard-osc7577-v1\0";
const MAX_AGE: u64 = 60;

/// Supply the same fresh token and local policy for the lifetime of one PTY.
/// A token is 32 random bytes encoded as 64 lowercase hexadecimal characters.
pub struct ResumeContext<'a> {
    pub token: &'a str,
    pub allow: &'a dyn Fn(&str) -> bool,
}

fn mac(body: &str, token: &str) -> Hmac<Sha256> {
    let mut tag =
        Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC accepts any key length");
    tag.update(PURPOSE);
    tag.update(body.as_bytes());
    tag
}

/// Produce the lowercase hexadecimal HMAC for the exact OSC 7577 body
/// (from `time=` up to, but excluding, `:mac=`). The key is the ASCII token.
pub fn osc7577_mac_hex(body: &str, token: &str) -> String {
    base16ct::lower::encode_string(&mac(body, token).finalize().into_bytes())
}

fn valid_token(input: &str) -> bool {
    input.len() == 64
        && input
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decimal(input: &str) -> Option<u64> {
    if input == "0" {
        return Some(0);
    }
    if !matches!(input.as_bytes().first(), Some(b'1'..=b'9')) {
        return None;
    }
    input.parse().ok()
}

/// Independent of the visible descriptor, so a clear cannot erase the
/// evidence needed to reject a delayed set.
#[derive(Default)]
pub(super) struct Ordering {
    time: u64,
    seq: u64,
}

impl Ordering {
    pub(super) fn accept(
        &mut self,
        payload: &str,
        now: u64,
        ctx: &ResumeContext<'_>,
        current: &mut Option<ResumeDescriptor>,
    ) -> bool {
        let Some((body, tag)) = payload.rsplit_once(":mac=") else {
            return false;
        };
        if !valid_token(ctx.token) {
            return false;
        }
        let mut bytes = [0; 32];
        let Ok(tag) = base16ct::lower::decode(tag, &mut bytes) else {
            return false;
        };
        if mac(body, ctx.token).verify_slice(tag).is_err() {
            return false;
        }

        let mut fields = body.split(':');
        let Some(time) = fields
            .next()
            .and_then(|f| f.strip_prefix("time="))
            .and_then(decimal)
        else {
            return false;
        };
        let Some(seq) = fields
            .next()
            .and_then(|f| f.strip_prefix("seq="))
            .and_then(decimal)
        else {
            return false;
        };
        let Some(action) = fields.next() else {
            return false;
        };
        if fields.next().is_some() {
            return false;
        }
        let program = if action == "clear=1" {
            None
        } else if let Some(id) = action.strip_prefix("program=")
            && valid_program_id(id)
        {
            Some(id)
        } else {
            return false;
        };
        if !self.advance(now, time, seq, program, ctx.allow) {
            return false;
        }
        *current = program.map(|id| ResumeDescriptor {
            program: id.into(),
            time,
            seq,
        });
        true
    }

    /// Only a verified report reaches this step. An explicit clear has no
    /// profile to enroll, but it must advance the same history as a set.
    fn advance(
        &mut self,
        now: u64,
        time: u64,
        seq: u64,
        program: Option<&str>,
        allow: &dyn Fn(&str) -> bool,
    ) -> bool {
        if time == 0 || time > now || now - time > MAX_AGE || time < self.time || seq <= self.seq {
            return false;
        }
        if program.is_some_and(|id| !allow(id)) {
            return false;
        }
        *self = Self { time, seq };
        true
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::SignalParser;
    use alloc::format;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SET: &str = "time=100:seq=1:program=demo";
    const CLEAR: &str = "time=100:seq=2:clear=1";

    fn feed(p: &mut SignalParser, now: u64, body: &str, tag: &str) -> bool {
        let ctx = ResumeContext {
            token: TOKEN,
            allow: &|id| id == "demo",
        };
        let mut changed = false;
        for b in format!("\x1b]7577;{body}:mac={tag}\x1b\\").bytes() {
            changed |= p.feed_byte_with_resume(b, now, &ctx);
        }
        changed
    }

    fn report(p: &mut SignalParser, now: u64, body: &str) -> bool {
        feed(p, now, body, &osc7577_mac_hex(body, TOKEN))
    }

    #[test]
    fn fixed_hmac_vectors_and_explicit_opt_in() {
        // Generated independently with Python hmac.digest.
        let set_tag = "6809e7748fb9025393d2480183835126dfe84b705d764ac2d4125eff4a741938";
        let clear_tag = "b8de0230e694d9e089af9e1cadb939077980f349a755e3e656d72e4c305ab8b4";
        assert_eq!(osc7577_mac_hex(SET, TOKEN), set_tag);
        assert_eq!(osc7577_mac_hex(CLEAR, TOKEN), clear_tag);
        let mut p = SignalParser::new();
        assert!(!p.feed(format!("\x1b]7577;{SET}:mac={set_tag}\x07").as_bytes()));
        assert!(!feed(&mut p, 100, SET, clear_tag));
        assert!(!feed(&mut p, 100, SET, &set_tag.to_ascii_uppercase()));
        assert!(!feed(&mut p, 100, SET, &set_tag[..62]));
        assert!(!feed(
            &mut p,
            100,
            SET,
            &osc7577_mac_hex(SET, &"a".repeat(64))
        ));
        assert_eq!(p.signals().rev, 0);
        assert!(feed(&mut p, 100, SET, set_tag));
        assert_eq!(
            p.signals().resume,
            Some(ResumeDescriptor {
                program: "demo".into(),
                time: 100,
                seq: 1,
            })
        );
        assert!(!feed(&mut p, 100, CLEAR, set_tag));
        assert!(feed(&mut p, 100, CLEAR, clear_tag));
        assert_eq!(p.signals().resume, None);
        assert_eq!(p.signals().rev, 2);
    }

    #[test]
    fn set_and_clear_share_freshness_and_order_even_when_empty() {
        let mut p = SignalParser::new();
        assert!(p.feed(b"\x1b]7501;state=working\x07"));
        let status = p.signals().status.clone();
        for body in [SET, CLEAR] {
            assert!(!report(&mut p, 99, body));
            assert!(!report(&mut p, 161, body));
        }
        assert!(report(&mut p, 160, SET));
        assert!(!report(&mut p, 160, SET));
        assert!(report(&mut p, 160, CLEAR));
        assert!(!report(&mut p, 160, CLEAR));
        assert!(!report(&mut p, 160, SET));
        assert_eq!(p.signals().rev, 3);
        assert_eq!(p.signals().resume, None);
        assert!(report(&mut p, 160, "time=101:seq=3:program=demo"));
        let before = p.signals().clone();
        assert!(!report(&mut p, 160, "time=100:seq=4:clear=1"));
        assert!(!report(&mut p, 160, "time=102:seq=3:clear=1"));
        assert!(!report(&mut p, 900, CLEAR));
        assert_eq!(p.signals(), &before);
        assert!(report(&mut p, 160, "time=101:seq=4:clear=1"));
        assert_eq!(p.signals().status, status);
        let mut p = SignalParser::new();
        assert!(report(&mut p, 100, CLEAR));
        assert!(!report(&mut p, 100, SET));
        assert_eq!(p.signals().resume, None);
    }

    #[test]
    fn signed_but_invalid_reports_cannot_consume_a_sequence() {
        let mut p = SignalParser::new();
        for body in [
            "clear=1",
            "time=100:clear=1",
            "time=100:seq=2:clear=0",
            "time=100:seq=02:clear=1",
            "time=+100:seq=2:clear=1",
            "time=100:seq=0:program=demo",
            "time=100:seq=2:program=Demo",
            "time=100:seq=2:program=demo:clear=1",
            "time=100:seq=2:program=demo:program=demo",
            "time=100:seq=2:program=demo:argv=ZGVtbw==",
            "time=100:seq=2:program=demo:cwd=/tmp",
            "time=100:seq=2:program=demo:pid=10",
            "pid=10:time=100:argv=ZGVtbw==",
        ] {
            assert!(!report(&mut p, 100, body), "{body}");
        }
        assert!(report(&mut p, 100, SET));
        for id in [
            "",
            "-demo",
            ".",
            "..",
            "a/b",
            "demo --arg",
            "a\n",
            "é",
            &"a".repeat(65),
        ] {
            assert!(!valid_program_id(id));
        }
        assert!(valid_program_id("app_1.2-test"));
    }
}
