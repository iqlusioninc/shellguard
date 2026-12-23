//! Compare the two production decisions with the independent Shikaku VM.
//! The reported process exit and termination of collection can coexist.
use super::*;
use shellguard_protocol::pipe::Status;
use shikaku::{Facts, Program};

fn check(
    kind: u8,
    code: u8,
    stop: u8,
    eof: [bool; 2],
    positions: [u64; 8],
    input: u64,
    input_closed: bool,
) -> bool {
    let [a, b, c, d, e, f, g, h] = positions;
    let exit = match kind {
        0 => Some(Exit::Code(code)),
        1 => Some(Exit::Signal(code)),
        2 => Some(Exit::LaunchFailed),
        3 => Some(Exit::TimedOut),
        4 => Some(Exit::IoError),
        _ => None,
    };
    let termination = match stop {
        0 => None,
        1 => Some(Termination::Stopped),
        2 => Some(Termination::TimedOut),
        _ => Some(Termination::IoError),
    };
    let status = Status {
        input,
        input_closed,
        base: [a, e],
        eof: [eof[0].then_some(d), eof[1].then_some(h)],
        exit,
    };
    let state = State::Command(status, [b, f], [c, g], termination);
    let bytes: &[u8; 112] = include_bytes!("../../tests/shikaku/success.shkc");
    let expected = Program::validate(bytes)
        .unwrap()
        .evaluate(
            Facts {
                flags: &[kind == 0, stop != 0, eof[0], eof[1], input_closed],
                words: &[
                    u64::from(code),
                    a,
                    b,
                    c,
                    d,
                    e,
                    f,
                    g,
                    h,
                    input,
                    32768,
                    c.wrapping_sub(a),
                    g.wrapping_sub(e),
                    30720,
                ],
                ids: &[],
            },
            54,
        )
        .unwrap();

    let view = Activity::owner(state);
    let result = Completion::from_owner(state);
    assert!(matches!(view, Activity::Finished(Exit::Code(0))) == expected);
    assert!(result.is_some_and(Completion::succeeded) == expected);
    assert!(!matches!(view, Activity::Draining(Exit::LaunchFailed)));
    if kind == 2 {
        let refusal = input_closed
            && (input == 0 || (2..=32768).contains(&input))
            && stop == 0
            && eof == [false; 2]
            && [a, b, c, e, f, g] == [0; 6];
        assert!(matches!(view, Activity::Finished(Exit::LaunchFailed)) == refusal);
        assert!(result.is_some() == refusal);
    }
    if let Some(result) = result {
        assert!(result.ends == [c, g]);
        if let Some(reason) = termination {
            assert!(result.phase == Phase::Interrupted(exit, reason));
        }
    }
    #[cfg(test)]
    {
        // Exercise the actual multi-step history in the concrete matrix.
        let mut run = Run::start("CI", &["check", "test"], 0).unwrap();
        if let Some(result) = result {
            run.finish(1, result).unwrap();
            run.finish(1, result).unwrap();
        }
        assert_eq!(run.current().number == 2, expected);
    }
    expected
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(55)]
fn success_matches_shikaku() {
    let [kind, code, stop] = kani::any();
    let eof = kani::any();
    let positions = kani::any();
    let input = kani::any();
    let input_closed = kani::any();
    let success = check(kind, code, stop, eof, positions, input, input_closed);
    kani::cover!(
        input_closed && input == 2 && success && positions[2] - positions[0] == 30720,
        "full retained window"
    );
    let zero = kind == 0 && code == 0;
    kani::cover!(
        success && positions[1] < positions[2],
        "unread successful output"
    );
    kani::cover!(success && positions[7] == u64::MAX, "maximum final length");
    kani::cover!(
        zero && stop == 2 && eof == [true; 2] && matches!(positions, [0, 0, 0, 0, 0, 0, 0, 0]),
        "abort despite exit zero"
    );
    kani::cover!(
        zero && stop == 0 && eof == [true, false] && matches!(positions, [0, 0, 0, 0, 0, 0, 0, 0]),
        "draining stderr"
    );
    kani::cover!(
        zero && stop == 0 && eof == [true; 2] && matches!(positions, [0, 0, 1, 0, 0, 0, 0, 0]),
        "wrong stdout EOF"
    );
    kani::cover!(
        kind == 2
            && input_closed
            && input == 0
            && stop == 0
            && eof == [false; 2]
            && matches!(positions, [0, 0, 0, 0, 0, 0, 0, 0]),
        "no child pipes"
    );
}

#[test]
fn compare_collection_reports() {
    let mut passed = 0;
    for kind in 0..=5 {
        for code in [0, 1, 127, 255] {
            for stop in 0..=3 {
                for mask in 0..4 {
                    let eof = [mask & 1 != 0, mask & 2 != 0];
                    for positions in [
                        [0; 8],
                        [0, 1, 3, 3, 0, 0, 1, 1],
                        [0, 1, 3, 2, 0, 0, 1, 1],
                        [1, 0, 3, 3, 0, 0, 1, 1],
                        [0, 1, 3, 3, 0, 2, 1, 1],
                        [u64::MAX; 8],
                        [0, 0, 30721, 30721, 0, 0, 0, 0],
                        [0, 0, 0, 0, 0, 0, 30721, 30721],
                    ] {
                        for (input, closed) in [
                            (0, true),
                            (1, true),
                            (2, true),
                            (32768, true),
                            (32769, true),
                            (2, false),
                        ] {
                            passed +=
                                usize::from(check(kind, code, stop, eof, positions, input, closed));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(passed, 6);
}
