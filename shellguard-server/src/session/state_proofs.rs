//! Induction over the public operations of one session. Construction
//! establishes the invariant. Each step starts from an arbitrary state
//! satisfying it, including states with no input and shells that exited.
//! See docs/KANI.md for the model of destruction at this boundary.

use super::*;
use core::mem::ManuallyDrop;
use shellguard_protocol::{MAX_COLS, MAX_ROWS};

// Omit only the retired record's destructor. The three-byte input proof
// still runs the wipe. Neither proof establishes compiled-code erasure.
#[allow(dead_code, reason = "called by Kani through the stub attribute")]
fn omit_wipe(record: Option<Zeroizing<Vec<u8>>>) {
    core::mem::forget(record);
}

// Clocks are independent. Even a backwards sample must be safe. Only
// a live shell with a representable successor can own pending bytes.
fn session() -> ManuallyDrop<Session> {
    let mut s = Session {
        input: kani::any(),
        contact: kani::any(),
        probe: kani::any(),
        ended: kani::any(),
        accepted: kani::any(),
        writing: None,
        written: 0,
    };
    if kani::any() {
        let len: usize = kani::any();
        kani::assume(s.ended.is_none() && s.accepted < u64::MAX);
        kani::assume((1..=MAX_INPUT).contains(&len));
        let bytes: [u8; MAX_INPUT] = kani::any();
        s.writing = Some(Zeroizing::new(bytes[..len].to_vec()));
        s.written = kani::any();
        kani::assume(s.written < len);
    }
    invariant(&s);
    ManuallyDrop::new(s)
}

// Check the private cursor before calling the public accessor that
// slices at that cursor. Always check the empty case as well.
fn invariant(s: &Session) {
    assert!(s.ended() == s.ended.is_some());
    assert!(s.accepted() == s.accepted && s.last_contact() == s.contact);
    let remaining = s.writing.as_ref().map(|bytes| {
        assert!(!s.ended() && s.accepted() < u64::MAX);
        assert!(s.written < bytes.len() && bytes.len() <= MAX_INPUT);
        bytes.len() - s.written
    });
    assert!(s.writing.is_some() || s.written == 0);
    assert!(s.pending().map(<[u8]>::len) == remaining);
    assert!(s.partial_input() == (s.written != 0));
}

// A symbolic index checks every position without unrolling a slice
// comparison. The old byte must survive retries, even after a short write.
fn position() -> usize {
    let i = kani::any();
    kani::assume(i < MAX_INPUT);
    i
}

fn byte(s: &Session, i: usize) -> Option<u8> {
    s.pending()?.get(i).copied()
}

#[kani::proof]
#[kani::unwind(3)]
fn construction_starts_empty() {
    let now = kani::any();
    let s = ManuallyDrop::new(Session::new(now));
    invariant(&s);
    assert!(s.accepted() == 0 && !s.ended() && s.pending().is_none());
    assert!(s.input == now && s.last_contact() == now && s.probe == now);
    kani::cover!(now == Duration::MAX, "latest possible starting clock");
}

// Use absolute deadlines for the oracle. A deadline past the end of
// the clock cannot be reached, even by a sample at Duration::MAX.
fn elapsed(start: Duration, delay: Duration, now: Duration) -> bool {
    start.checked_add(delay).is_some_and(|end| end <= now)
}

#[kani::proof]
#[kani::unwind(3)]
fn contact_and_expiry_preserve_input() {
    let mut s = session();
    let now = kani::any();
    let input = s.input;
    let (contact, ended, offset) = (s.contact, s.ended, s.written);
    let i = position();
    let original = byte(&s, i);
    let base = s.accepted;
    let pending = s.pending().map(<[u8]>::len);
    let probe = s.probe;
    if kani::any() {
        s.contact(now);
        assert!(s.last_contact() == now && s.probe == probe);
        kani::cover!(s.partial_input(), "contact during a short write");
    } else {
        let foreground: Option<bool> = kani::any();
        let abandoned = elapsed(s.last_contact(), ABANDONED, now);
        let idle = elapsed(input, IDLE, now);
        let due = !abandoned && idle && probe <= now;
        let mut called = false;
        let expired = s.expired(now, || {
            called = true;
            foreground
        });
        assert!(called == due);
        assert!(s.contact == contact);
        assert!(expired == (abandoned || (due && foreground == Some(true))));
        let next = now
            .checked_add(Duration::from_secs(1))
            .unwrap_or(Duration::MAX);
        assert!(s.probe == if due { next } else { probe });
        kani::cover!(abandoned, "abandonment overrides foreground");
        kani::cover!(idle && !abandoned && now < probe, "probe throttled");
        kani::cover!(due && expired, "idle shell expires");
        kani::cover!(due && now == Duration::MAX && !expired, "saturated probe");
    }
    invariant(&s);
    assert!(s.ended == ended && s.written == offset && byte(&s, i) == original);
    assert!(s.input == input && s.accepted() == base);
    assert!(s.pending().map(<[u8]>::len) == pending);
}

#[kani::proof]
#[kani::unwind(3)]
fn queue_admits_only_a_live_successor() {
    let mut s = session();
    let clocks = (s.input, s.contact, s.probe, s.ended);
    let accepted = s.accepted();
    let offset = s.written;
    let pending = s.pending().map(<[u8]>::len);
    let i = position();
    let original = byte(&s, i);
    let seq: u64 = kani::any();
    // Use the pinned verifier's slice generator so rejected input lengths
    // are symbolic too. Only an admitted slice can reach the allocation.
    let data = kani::arbitrary::any_slice_ref_unbounded::<u8>();
    let next = !s.ended() && u128::from(seq) == u128::from(accepted) + 1;
    let admit = next && !data.is_empty() && data.len() <= MAX_INPUT;
    assert!(s.queue(seq, data) == admit);
    invariant(&s);
    assert!((s.input, s.contact, s.probe, s.ended) == clocks);

    let expected = pending.or(admit.then_some(data.len()));
    assert!(s.accepted() == accepted && s.written == offset);
    assert!(s.pending().map(<[u8]>::len) == expected);
    if admit && pending.is_none() {
        assert!(byte(&s, i) == data.get(i).copied());
    } else {
        assert!(byte(&s, i) == original);
    }
    kani::cover!(next && data.is_empty(), "empty input");
    kani::cover!(next && data.len() > MAX_INPUT, "oversized input");
    kani::cover!(
        admit && pending.is_none() && data.len() == MAX_INPUT,
        "full input"
    );
    kani::cover!(admit && offset > 0, "retry during a short write");
    kani::cover!(
        admit
            && offset > 0
            && pending.is_some_and(|n| n + offset == data.len())
            && original.is_some_and(|b| data[offset + i] != b),
        "conflicting equal-length retry after a short write"
    );
}

#[kani::proof]
#[kani::stub(Session::wipe_record, omit_wipe)]
#[kani::unwind(3)]
fn write_preserves_the_cursor_or_completes_the_record() {
    let mut s = session();
    let clocks = (s.contact, s.probe, s.ended);
    let base = s.accepted();
    let before = s.input;
    let offset = s.written;
    let remaining = s.pending().map(<[u8]>::len);
    let count: usize = kani::any();
    let now = kani::any();
    let valid = remaining.is_some_and(|n| count <= n);
    let advance = if valid { count } else { 0 };
    let i = position();
    let original = byte(&s, i + advance);
    let result = ManuallyDrop::new(s.written(count, now));
    invariant(&s);
    assert!((s.contact, s.probe, s.ended) == clocks);
    assert!(byte(&s, i) == original);
    assert!(result.is_ok() == valid);
    if remaining == Some(count) {
        assert!(s.pending().is_none() && s.input == now);
        assert!(u128::from(s.accepted()) == u128::from(base) + 1);
        kani::cover!(
            count == MAX_INPUT && s.accepted() == u64::MAX,
            "last full record"
        );
        kani::cover!(offset == MAX_INPUT - 1, "last byte of a full record");
    } else {
        assert!(s.accepted() == base && s.input == before);
        assert!(s.written == offset + advance);
        assert!(s.pending().map(<[u8]>::len) == remaining.map(|n| n - advance));
        kani::cover!(remaining.is_none(), "nothing queued");
        kani::cover!(
            remaining.is_some() && count == usize::MAX,
            "excessive count"
        );
        kani::cover!(advance > 0, "short write");
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn only_an_applied_resize_spends_a_sequence() {
    let mut s = session();
    let clocks = (s.input, s.contact, s.probe, s.ended);
    let offset = s.written;
    let i = position();
    let original = byte(&s, i);
    let base = s.accepted();
    let pending = s.pending().map(<[u8]>::len);
    let seq: u64 = kani::any();
    let cols: u16 = kani::any();
    let rows: u16 = kani::any();
    let valid = cols > 0 && cols <= MAX_COLS && rows > 0 && rows <= MAX_ROWS;
    let next = !s.ended() && u128::from(seq) == u128::from(base) + 1;
    let allowed = valid && next && pending.is_none();

    let fail: bool = kani::any();
    let mut called = false;
    let result = s.resize(seq, cols, rows, |width, height| {
        called = true;
        assert!(width == cols && height == rows);
        ensure!(!fail, "resize failed");
        Ok(())
    });
    assert!(ManuallyDrop::new(result).is_err() == (allowed && fail));
    invariant(&s);
    assert!((s.input, s.contact, s.probe, s.ended) == clocks);
    assert!(s.written == offset && byte(&s, i) == original);
    assert!(called == allowed);
    assert!(s.accepted() == if allowed && !fail { seq } else { base });
    assert!(s.pending().map(<[u8]>::len) == pending);
    kani::cover!(allowed && !fail && seq == u64::MAX, "last legal resize");
    kani::cover!(allowed && fail, "host rejected resize");
    kani::cover!(next && valid && pending.is_some(), "keys take precedence");
    kani::cover!(next && !valid && pending.is_none(), "invalid geometry");
}

#[kani::proof]
#[kani::stub(Session::wipe_record, omit_wipe)]
#[kani::unwind(3)]
fn discard_and_exit_retire_the_cursor() {
    let mut s = session();
    let clocks = (s.input, s.contact, s.probe);
    let base = s.accepted();
    let ended = s.ended;
    let partial = s.partial_input();
    if kani::any() {
        s.discard_input();
        assert!(s.ended == ended);
        kani::cover!(partial, "discard a partial record");
    } else {
        let now = kani::any();
        let attached = kani::any();
        let end = ended.unwrap_or(now);
        let done = s.poll_exit(now, attached);
        assert!(done == (!attached || elapsed(end, FINAL_SCREEN, now)));
        assert!(s.ended == Some(end));
        kani::cover!(partial && !attached, "immediate exit");
        kani::cover!(attached && !done && partial, "wait for the final screen");
        kani::cover!(attached && done, "final screen expired");
    }
    invariant(&s);
    assert!((s.input, s.contact, s.probe) == clocks);
    assert!(s.pending().is_none() && s.accepted() == base);
}
