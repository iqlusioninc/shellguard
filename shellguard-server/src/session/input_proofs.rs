//! A confirmed handover retains this session. The host checks the binding
//! and attachment before offering a retry to the same input queue.
//! Check each result before the caller drops it. `ManuallyDrop` excludes
//! the indirect destructor of `anyhow::Error` from this harness.

use super::*;
use core::mem::ManuallyDrop;

// See docs/KANI.md for the portable zeroize barrier.
#[allow(dead_code, reason = "called by Kani through the stub attribute")]
fn observe<T: ?Sized>(value: &T) {
    core::hint::black_box(value);
}

fn expect_ignored_resize(session: &mut Session, seq: u64) {
    let mut applied = false;
    let resize = session.resize(seq, 80, 24, |_, _| {
        applied = true;
        Ok(())
    });
    assert!(ManuallyDrop::new(resize).is_ok() && !applied);
}

#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, observe)]
#[kani::unwind(5)]
fn only_a_complete_record_advances_the_pty_ack() {
    // Start at an arbitrary completed record, including the last possible one.
    let mut session = Session::new(Duration::ZERO);
    let base: u64 = kani::any();
    session.accepted = base;
    let seq: u64 = kani::any();
    let keys: [u8; 3] = kani::any();
    // Keep the mathematical successor representable even at exhaustion.
    let next = u128::from(base) + 1;
    if u128::from(seq) != next {
        assert!(!session.queue(seq, &keys));
        expect_ignored_resize(&mut session, seq);
        assert!(session.accepted() == base);
        assert!(session.pending().is_none() && !session.partial_input());
        kani::cover!(base == u64::MAX && seq == 0, "no wrap to zero");
        kani::cover!(u128::from(seq) > next, "skipped sequence");
        return;
    }
    let now = Duration::from_secs(1);
    assert!(session.queue(seq, &keys));
    assert!(!session.partial_input());
    assert!(session.pending() == Some(keys.as_slice()));

    // Check one step from every possible pending cursor. Offset zero is
    // the fresh queue above. A short write must return to this same set
    // of states, so a later write needs no additional retry bound.
    let offset: usize = kani::any();
    kani::assume(offset < keys.len());
    session.written = offset;

    let count: usize = kani::any();
    let valid = count <= keys.len() - offset;
    let result = ManuallyDrop::new(session.written(count, now));
    assert!(result.is_ok() == valid);
    let done = if valid { offset + count } else { offset };
    if done < keys.len() {
        assert!(session.accepted() == base);
        assert!(session.written == done);
        assert!(session.pending() == Some(&keys[done..]));

        // The first queued bytes own this sequence. A retry cannot replace
        // them, and a resize cannot pass them in the shared sequence space.
        assert!(session.queue(seq, b"retry"));
        expect_ignored_resize(&mut session, seq);
        assert!(session.accepted() == base);
        assert!(session.input == Duration::ZERO);
        assert!(session.written == done);
        assert!(session.partial_input() == (done != 0));
        assert!(session.pending() == Some(&keys[done..]));
        kani::cover!(offset > 0 && count == 0, "backpressure after progress");
        kani::cover!(offset > 0 && !valid, "excessive write after progress");
        kani::cover!(offset > 0 && valid && count > 0, "two partial writes");

        // Exiting with a partial write must not turn it into a final ACK.
        assert!(!session.poll_exit(now, true));
        assert!(session.ended() && session.pending().is_none() && !session.partial_input());
        assert!(!session.queue(seq, &keys));
        expect_ignored_resize(&mut session, seq);
        assert!(session.accepted() == base);
        kani::cover!(valid && done > 0, "exit with an unwritten suffix");
        return;
    }

    // A lost ACK may prompt another retry after completion.
    assert!(session.accepted() == seq);
    assert!(session.input == now);
    assert!(!session.partial_input());
    assert!(!session.queue(seq, &keys));
    assert!(session.pending().is_none());
    assert!(!session.poll_exit(now, true));
    assert!(session.accepted() == seq);
    kani::cover!(seq == u64::MAX && done == keys.len(), "last legal ACK");
}
