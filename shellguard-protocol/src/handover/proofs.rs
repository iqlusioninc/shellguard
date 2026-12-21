//! Check the two histories of a move from A toward C after an uncertain
//! move to B. Authentication and the host's live-scope check are separate.

use super::*;

#[kani::proof]
#[kani::unwind(33)]
fn a_lost_reply_allows_only_the_two_adjacent_histories() {
    const A: Hash = [1; 32];
    const B: Hash = [2; 32];
    let epoch: u64 = kani::any();
    let uncertain: bool = kani::any();
    let claim = Claim {
        id: [3; 16],
        from: Point { binding: A, epoch },
        alternate: uncertain.then_some(B),
    };
    let current = Point {
        binding: kani::any(),
        epoch: kani::any(),
    };
    let ack: u64 = kani::any();

    // Specify history in a wider type so even MAX + 2 has an exact value.
    let base = u128::from(epoch);
    let before = u128::from(current.epoch);
    let after = u128::from(ack);
    let original = current.binding == A && before == base;
    let moved = uncertain && current.binding == B && before == base + 1;
    assert!(claim.permits(current) == (original || moved));
    assert!(claim.accepts(ack) == (after == base + 1 || (uncertain && after == base + 2)));
    if claim.permits(current)
        && let Some(next) = current.epoch.checked_add(1)
    {
        assert!(claim.accepts(next));
    }
    kani::cover!(
        original && uncertain && after == before + 1,
        "proof was lost"
    );
    kani::cover!(moved && after == before + 1, "ACK was lost");
    kani::cover!(
        moved && current.epoch == u64::MAX && ack == 0,
        "no wrapping successor"
    );
}
