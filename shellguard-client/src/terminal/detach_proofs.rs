//! Detach keeps the last approved scope and binding for the entire retry
//! window. As in the input proofs, inspect results before the caller drops
//! them to exclude the indirect destructor of `anyhow::Error`.

use super::*;
use core::mem::ManuallyDrop;

fn scope() -> Scope {
    Scope {
        id: kani::any(),
        epoch: kani::any(),
    }
}

// See docs/KANI.md for the portable zeroize barrier.
#[allow(dead_code, reason = "called by Kani through the stub attribute")]
fn observe<T: ?Sized>(value: &T) {
    core::hint::black_box(value);
}

#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, observe)]
#[kani::unwind(3)]
fn detach_requires_an_empty_input_slot() {
    let approved = scope();
    let binding = kani::any();
    let now = kani::any();
    let mut terminal = Terminal::new(approved.id, binding, Duration::ZERO);
    terminal.approved.epoch = approved.epoch;

    // Detach inspects only slot occupancy. Exercise both record kinds
    // with an empty viewer, including the drop of a pending key.
    let pending: Option<bool> = kani::any();
    terminal.pending = pending.map(|keys| {
        if keys {
            Record::Keys(Zeroizing::new(b"x".to_vec()))
        } else {
            Record::Resize(80, 24)
        }
    });
    let result = ManuallyDrop::new(terminal.detach(now));
    assert!(result.is_err() == pending.is_some());
    if let Ok(request) = &*result {
        // Check each copy at an arbitrary byte. This keeps the unwind
        // bound for the pending record's destructor small.
        let i: usize = kani::any();
        let j: usize = kani::any();
        kani::assume(i < approved.id.len() && j < binding.len());
        assert!(request.scope.epoch == approved.epoch);
        assert!(request.scope.id[i] == approved.id[i]);
        assert!(request.binding[j] == binding[j]);
        assert!(request.start == now && request.next == now);
        kani::cover!(approved.epoch > 0, "detach after handover");
    }
    kani::cover!(pending == Some(true), "pending key");
    kani::cover!(pending == Some(false), "pending resize");
}

// Construction establishes start == next. Every send preserves start
// and either leaves next alone or moves it forward.
fn request() -> Detach {
    let start = kani::any();
    let next = kani::any();
    kani::assume(start <= next);
    Detach {
        scope: scope(),
        binding: kani::any(),
        start,
        next,
    }
}

#[kani::proof]
#[kani::unwind(33)]
fn detach_retries_preserve_the_original_deadline() {
    let mut request = request();
    let Detach {
        scope,
        binding,
        start,
        next,
    } = request;
    let now = kani::any();

    // A deadline beyond Duration::MAX cannot be reached by the clock.
    let deadline = start.checked_add(Duration::from_secs(3));
    let expired = deadline.is_some_and(|end| now >= end);
    let due = !expired && now >= next;
    let outcome: u8 = kani::any();
    let mut called = false;
    let result = request.transmit(now, |channel, msg| {
        called = true;
        assert!(channel == binding && matches!(msg, Msg::Detach(s) if s == scope));
        match outcome {
            0 => Ok(Delivery::Sent(channel)),
            1 => Ok(Delivery::Retry),
            2 => Ok(Delivery::BindingChanged),
            _ => bail!("send failed"),
        }
    });
    let scheduled = due && outcome <= 1;
    assert!(called == due);
    assert!(ManuallyDrop::new(result).is_err() == (expired || (due && !scheduled)));
    let expected = if scheduled {
        now.checked_add(RETRY).unwrap_or(Duration::MAX)
    } else {
        next
    };
    assert!(request.next == expected && request.next >= next);
    assert!(request.start == start && request.binding == binding && request.scope == scope);
    kani::cover!(deadline == Some(now) && now >= next, "deadline beats retry");
    kani::cover!(!expired && start <= now && now < next, "retry not due");
    kani::cover!(
        due && outcome == 0 && next > start,
        "successful retransmission"
    );
    kani::cover!(
        due && outcome == 1 && now == Duration::MAX,
        "saturated retry"
    );
    kani::cover!(due && outcome == 2, "sending binding changed");
    kani::cover!(due && outcome > 2, "send error");
}

#[kani::proof]
#[kani::unwind(33)]
fn only_a_matching_detached_receipt_confirms_detach() {
    let request = request();
    let received = kani::any();
    let reply = scope();
    let kind: u8 = kani::any();
    let message = match kind {
        0 => Msg::Detached(reply),
        1 => Msg::Closed(reply, kani::any()),
        2 => Msg::Unavailable(reply),
        // An in-flight pull can still produce a reply after we ask
        // to detach. Neither that reply nor our own request confirms it.
        3 => Msg::Current(reply),
        4 => Msg::Frame(
            reply,
            shellguard_protocol::Chunk {
                id: 1,
                base: 0,
                prefix: 0,
                suffix: 0,
                length: 1,
                offset: 0,
                bytes: b"x",
            },
        ),
        5 => Msg::Detach(reply),
        _ => Msg::Ack(reply, kani::any()),
    };
    let result = ManuallyDrop::new(request.accept(received, message));
    let same_path = received == request.binding;
    let same_scope = reply.id == request.scope.id && reply.epoch == request.scope.epoch;
    let current = same_path && same_scope;
    if current && matches!(kind, 1 | 2) {
        assert!(result.is_err());
    } else {
        assert!(matches!(&*result, Ok(value) if *value == (current && kind == 0)));
    }
    kani::cover!(current && kind == 0, "confirmed detach");
    kani::cover!(current && kind == 1, "close is not a detach receipt");
    kani::cover!(current && kind == 2, "attachment unavailable");
    kani::cover!(current && kind == 3, "current screen ignored");
    kani::cover!(current && kind == 4, "screen chunk ignored");
    kani::cover!(current && kind == 5, "detach request ignored");
    kani::cover!(current && kind > 5, "input ACK ignored");
    kani::cover!(!same_path && same_scope && kind == 0, "wrong binding");
    kani::cover!(same_path && !same_scope && kind == 0, "wrong scope");
}
