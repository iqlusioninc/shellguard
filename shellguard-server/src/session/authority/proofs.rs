use super::*;
use shikaku::{Facts, Program};

fn compare(flags: [bool; 2], words: [u64; 7]) -> bool {
    let [occupied, clock] = flags;
    let [serial, approved, generation, driver, from, now, until] = words;
    let target = Instance {
        serial,
        generation,
        occupied,
    };
    let tenure = Tenure {
        serial: approved,
        generation: driver,
    };
    let result = target.permits(&tenure, &(from..until), clock.then_some(now));
    let bytes: &[u8; 42] = include_bytes!("../../../tests/shikaku/terminal.shkc");
    let policy = Program::validate(bytes).unwrap();
    assert!(
        policy.evaluate(
            Facts {
                flags: &flags,
                words: &words,
                ids: &[]
            },
            19
        ) == Ok(result)
    );
    result
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(20)]
fn effects_match_shikaku() {
    let flags = kani::any();
    let words = kani::any();
    let yes = compare(flags, words);
    let [occupied, clock] = flags;
    let [serial, approved, generation, driver, from, now, until] = words;
    let live = occupied && clock && from <= now && now < until;
    kani::cover!(yes && now == from, "first authorized second");
    kani::cover!(
        !yes && live && serial != approved && generation == driver,
        "replacement PTY"
    );
    kani::cover!(
        !yes && live && serial == approved && generation != driver,
        "replacement driver"
    );
    kani::cover!(
        !yes && occupied
            && clock
            && serial == approved
            && generation == driver
            && from < until
            && now == until,
        "expired"
    );
}

// Check the actual allocator and acquisition transitions independently of
// the table. The earlier issue can be arbitrarily far in the past.
#[cfg(kani)]
#[kani::proof]
fn replacement_never_recovers_authority() {
    let last: u64 = kani::any();
    let previous: u64 = kani::any();
    let issued: u64 = kani::any();
    let mut source = Instances(last);
    let mut job = Instance {
        serial: previous,
        generation: issued,
        occupied: kani::any(),
    };
    let old = Tenure {
        serial: previous,
        generation: kani::any(),
    };
    kani::assume(previous <= last && old.generation <= issued);
    let valid = 0..10;
    if job.occupied {
        assert!(job.acquire().is_none());
    }
    job.retire();
    assert!(!job.permits(&old, &valid, Some(1)));
    let can = job.has_capacity();
    let next = job.acquire();
    assert!(can == (issued < u64::MAX) && next.is_some() == can);
    if let Some(next) = next {
        assert!(job.serial == previous && job.generation == issued + 1);
        assert!(job.permits(&next, &valid, Some(1)));
        assert!(!job.permits(&old, &valid, Some(1)));
    } else {
        assert!(!job.occupied && job.generation == issued);
        assert!(job.acquire().is_none());
    }
    let replacement = source.allocate();
    assert!(replacement.is_some() == (last < u64::MAX));
    if let Some(mut target) = replacement {
        assert!(source.0 == last + 1 && target.serial == source.0);
        assert!(!target.occupied && target.generation == 0);
        let fresh = target.acquire().unwrap();
        assert!(target.permits(&fresh, &valid, Some(1)));
        assert!(!target.permits(&old, &valid, Some(1)));
        kani::cover!(
            issued == 1 && old.generation == 1,
            "same driver number on another PTY"
        );
    } else {
        assert!(source.0 == last && source.allocate().is_none());
    }
    kani::cover!(last == u64::MAX, "instance exhaustion");
    kani::cover!(!can, "driver exhaustion");
    kani::cover!(
        can && old.generation == issued,
        "reacquire after retirement"
    );
}

#[test]
fn terminal_policy_boundaries() {
    for flags in [[true, true], [true, false], [false, true], [false, false]] {
        for serial in [1, 2] {
            for driver in [1, 2] {
                for now in [0, 1, 2, 3, u64::MAX] {
                    let allowed = compare(flags, [serial, 1, driver, 1, 1, now, 3]);
                    assert_eq!(
                        allowed,
                        flags == [true, true] && serial == 1 && driver == 1 && matches!(now, 1 | 2)
                    );
                }
            }
        }
    }
}
