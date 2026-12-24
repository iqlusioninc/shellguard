//! Compare signed OSC 7577 reports with an independent policy. Build the
//! expected history entirely from the input schedule and Shikaku decisions.
#![cfg(feature = "terminal")]

use shellguard_protocol::signals::{
    ResumeContext, ResumeDescriptor, SignalParser, TerminalSignals, osc7577_mac_hex,
};
use shikaku::{Facts, Program};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn resume_sets_and_clears_follow_one_history() {
    let policy = Program::validate(include_bytes!("shikaku/resume.shkc")).unwrap();
    let ctx = ResumeContext {
        token: TOKEN,
        allow: &|id| id == "demo",
    };
    for action in [Some("demo"), Some("Demo"), None] {
        for (time, now) in [
            (0, 0),
            (99, 100),
            (100, 100),
            (101, 100),
            (101, 161),
            (101, 162),
            (u64::MAX - 60, u64::MAX),
            (u64::MAX, u64::MAX),
        ] {
            for seq in [0, 4, 5, 6, u64::MAX] {
                let mut parser = SignalParser::new();
                let mut expected = TerminalSignals::default();
                let (mut last_time, mut last_seq) = (0, 0);
                for (time, now, seq, profile) in [
                    (100, 100, 5, Some("demo")),
                    (time, now, seq, action),
                    (time, now, seq, action),    // exact retry
                    (101, 101, 6, None),         // a rejected report cannot spend 6
                    (101, 101, 6, Some("demo")), // a clear cannot reset the sequence
                    (101, 101, 7, Some("demo")),
                ] {
                    let facts = Facts {
                        flags: &[profile.is_none(), profile == Some("demo")],
                        words: &[time, now, last_time, last_seq, seq],
                        ids: &[],
                    };
                    let permit = policy.evaluate(facts, 20).unwrap();
                    if permit {
                        (last_time, last_seq) = (time, seq);
                        expected.rev += 1;
                        expected.resume = profile.map(|id| ResumeDescriptor {
                            program: id.into(),
                            time,
                            seq,
                        });
                    }

                    let field = match profile {
                        None => "clear=1".to_owned(),
                        Some(id) => format!("program={id}"),
                    };
                    let body = format!("time={time}:seq={seq}:{field}");
                    let tag = osc7577_mac_hex(&body, TOKEN);
                    let mut changed = false;
                    for byte in format!("\x1b]7577;{body}:mac={tag}\x07").bytes() {
                        changed |= parser.feed_byte_with_resume(byte, now, &ctx);
                    }
                    assert_eq!(changed, permit, "{body} at {now}");
                    assert_eq!(parser.signals(), &expected, "{body} at {now}");
                }
            }
        }
    }
}
