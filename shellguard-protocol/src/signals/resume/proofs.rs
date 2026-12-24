//! Compare the actual set/clear transition with the compiled policy.
//! All inputs to the policy, including the two retained counters, vary
//! independently. Parsing, authentication and enrollment lookup are external.

use super::Ordering;
use shikaku::{Facts, Program};

#[kani::proof]
#[kani::unwind(21)]
fn shikaku_matches_resume_transition() {
    let flags = kani::any::<[bool; 2]>();
    let [clear, enrolled] = flags;
    let words = kani::any::<[u64; 5]>();
    let [time, now, last_time, last_seq, seq] = words;
    let bytes: &[u8; 44] = include_bytes!("../../../tests/shikaku/resume.shkc");
    let policy = Program::validate(bytes).unwrap();
    let expected = policy
        .evaluate(
            Facts {
                flags: &flags,
                words: &words,
                ids: &[],
            },
            20,
        )
        .unwrap();

    let mut history = Ordering {
        time: last_time,
        seq: last_seq,
    };
    let program = if clear { None } else { Some("demo") };
    let accepted = history.advance(now, time, seq, program, &|_| enrolled);
    assert!(accepted == expected);
    let after = if expected {
        (time, seq)
    } else {
        (last_time, last_seq)
    };
    assert!((history.time, history.seq) == after);

    kani::cover!(accepted && clear && !enrolled, "clear without a profile");
    kani::cover!(accepted && !clear && time == last_time, "same second set");
    kani::cover!(
        accepted && now == u64::MAX && now - time == 60,
        "last fresh second"
    );
    kani::cover!(
        !accepted
            && clear
            && time > 0
            && now >= time
            && now - time == 61
            && time >= last_time
            && seq > last_seq,
        "expired clear"
    );
    kani::cover!(
        !accepted && enrolled && !clear && seq == last_seq && time == now && time > last_time,
        "repeated sequence"
    );
}
