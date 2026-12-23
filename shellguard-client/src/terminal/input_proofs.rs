//! Start with one outstanding record. The host confirms the move from A
//! to B and supplies both the receive and local sending bindings for a reply.
//! Check each result before the caller drops it. `ManuallyDrop` excludes
//! the indirect destructor of `anyhow::Error` from these harnesses.

use super::*;
use core::mem::ManuallyDrop;

const ID: Id = [1; 16];
const A: Hash = [2; 32];
const B: Hash = [3; 32];

// See docs/KANI.md for the portable zeroize barrier.
#[allow(dead_code, reason = "called by Kani through the stub attribute")]
fn observe<T: ?Sized>(value: &T) {
    core::hint::black_box(value);
}

// These harnesses only deliver Ack, Closed and Unavailable. Require
// Kani to fail if they ever reach the unrelated signal parser.
#[allow(dead_code, reason = "called by Kani through the stub attribute")]
fn unexpected_signals(_: &TerminalSignals) -> bool {
    unreachable!("no terminal signal in the input proof")
}

fn expect_input(terminal: &mut Terminal, now: Duration, binding: Hash, epoch: u64, seq: u64) {
    let mut sent = false;
    let result = terminal.transmit(now, |channel, msg| {
        assert!(channel == binding);
        if let Msg::Input(scope, number, bytes) = msg {
            assert!(!sent && scope.id == ID && scope.epoch == epoch);
            assert!(number == seq && bytes == b"pwd");
            sent = true;
        }
        Ok(Delivery::Sent(channel))
    });
    assert!(ManuallyDrop::new(result).is_ok() && sent);
}

fn moved_with_input(seq: u64) -> Terminal {
    let mut terminal = Terminal::new(ID, A, Duration::ZERO);
    terminal.seq = seq;
    let keys = Record::Keys(Zeroizing::new(b"pwd".to_vec()));
    assert!(ManuallyDrop::new(terminal.queue(keys)).is_ok());
    expect_input(&mut terminal, Duration::ZERO, A, 0, seq);

    // No time passes. The confirmed move must make the same record due
    // immediately, even though the retry timer on A has not fired.
    terminal.moved(
        Point {
            binding: B,
            epoch: 1,
        },
        Duration::ZERO,
    );
    expect_input(&mut terminal, Duration::ZERO, B, 1, seq);
    terminal
}

#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, observe)]
#[kani::stub(TerminalSignals::valid, unexpected_signals)]
#[kani::unwind(33)]
fn handover_retries_input_until_the_matching_ack() {
    let seq = kani::any();
    kani::assume(seq != 0);
    let mut terminal = moved_with_input(seq);
    let received: Hash = kani::any();
    let local: Option<Hash> = kani::any();
    let scope = Scope {
        id: kani::any(),
        epoch: kani::any(),
    };
    let ack = kani::any();
    let current = Scope { id: ID, epoch: 1 };
    let matches =
        received == B && local == Some(B) && scope.id == ID && scope.epoch == 1 && ack == seq;
    let result = terminal.accept(RETRY, received, local, Msg::Ack(scope, ack));
    // sg exits successfully on Ok(Event::Closed), even with input pending.
    // An ACK must never report a close or a repaint.
    let result = ManuallyDrop::new(result);
    if matches && seq == u64::MAX {
        assert!(result.is_err());
    } else {
        assert!(matches!(&*result, Ok(Event::None)));
    }
    assert!(terminal.pending() != matches);
    if !matches {
        assert!(terminal.seq == seq && terminal.last_reply == Duration::ZERO);
        kani::cover!(
            received == A && local == Some(A) && scope == current && ack == seq,
            "old binding with current scope"
        );
        kani::cover!(
            received == B && local == Some(B) && scope.id == ID && scope.epoch == 0 && ack == seq,
            "old epoch on new binding"
        );
        kani::cover!(
            received == B && local.is_none() && scope == current && ack == seq,
            "sending binding unavailable"
        );
        expect_input(&mut terminal, RETRY, B, 1, seq);
    } else if seq == u64::MAX {
        // The host discards the terminal on error.
        assert!(terminal.seq == seq);
        kani::cover!(true, "sequence exhausted");
    } else {
        assert!(terminal.seq == seq + 1 && terminal.last_reply == RETRY);
        let again = terminal.accept(RETRY + RETRY, B, Some(B), Msg::Ack(current, seq));
        assert!(matches!(&*ManuallyDrop::new(again), Ok(Event::None)));
        assert!(!terminal.pending() && terminal.seq == seq + 1 && terminal.last_reply == RETRY);
        kani::cover!(true, "duplicate ACK after a successful move");
    }
}

#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, observe)]
#[kani::stub(TerminalSignals::valid, unexpected_signals)]
#[kani::unwind(33)]
fn only_an_exact_final_receipt_confirms_pending_input() {
    let seq = kani::any();
    kani::assume(seq != 0);
    let mut terminal = moved_with_input(seq);
    let received = kani::any();
    let local = kani::any();
    let scope = Scope {
        id: kani::any(),
        epoch: kani::any(),
    };
    let accepted = kani::any();
    let closed = kani::any();
    let msg = if closed {
        Msg::Closed(scope, accepted)
    } else {
        Msg::Unavailable(scope)
    };
    let current = received == B && local == Some(B) && scope.id == ID && scope.epoch == 1;
    let result = ManuallyDrop::new(terminal.accept(RETRY, received, local, msg));
    if !current {
        assert!(matches!(&*result, Ok(Event::None)));
        assert!(terminal.pending() && terminal.seq == seq && terminal.last_reply == Duration::ZERO);
        expect_input(&mut terminal, RETRY, B, 1, seq);
        kani::cover!(
            closed
                && accepted == seq
                && received == A
                && local == Some(B)
                && scope.id == ID
                && scope.epoch == 0,
            "late close from the preceding epoch"
        );
    } else if closed && accepted == seq {
        assert!(matches!(&*result, Ok(Event::Closed)));
        kani::cover!(true, "final receipt recovers a lost ACK");
    } else {
        assert!(result.is_err());
        kani::cover!(closed && accepted == seq - 1, "unconfirmed last record");
        kani::cover!(closed && accepted > seq, "future sequence");
        kani::cover!(!closed, "unavailable cannot confirm input");
    }
}
