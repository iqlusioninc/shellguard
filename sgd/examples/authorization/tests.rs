use super::*;
use model::{Binding, Effect, Event, Grant, Key, Proof};

fn run(s: &mut State, event: Event) -> Effect {
    s.step(Policy::Delegated, event)
}

fn prepare(s: &mut State, to: Binding) -> Proof {
    if s.local != to {
        run(s, Rekey);
    }
    assert_eq!(s.local, to);
    assert!(!s.client_channel_ready());
    run(s, Select(to));
    assert_eq!(run(s, Offer(to)), Offered);
    assert_eq!(run(s, Sign), Buffered);
    s.packet.unwrap()
}

fn complete(s: &mut State, to: Binding) {
    prepare(s, to);
    assert_eq!(run(s, Deliver(to)), Moved);
    run(s, Confirm(to));
    assert!(s.client_channel_ready());
    assert_eq!(s.active, Some(s.client));
}

#[test]
fn bounded_search_catches_the_negative_control_and_checks_the_proposal() {
    // Run the same entry point in CI, including the progress witness.
    main();
}

#[test]
fn the_new_path_can_take_over_without_an_old_channel_round_trip() {
    let mut s = State::initial();
    let original = s.client;
    run(&mut s, Roam);
    assert_eq!(run(&mut s, Record(A, First, Pull)), Queued);
    assert_eq!(run(&mut s, Release), Frame(original.scope));
    assert_eq!(run(&mut s, Record(A, First, Resize(1))), Applied);
    let first = prepare(&mut s, B);
    assert_eq!(run(&mut s, Record(B, First, Input(2))), Silent);
    // A racing write commits before the handover. Its retry on B must
    // recover the ACK without writing the input twice.
    assert_eq!(run(&mut s, Record(A, First, Input(2))), Applied);
    assert_eq!(run(&mut s, Deliver(B)), Moved);
    run(&mut s, Confirm(B));
    assert_eq!(run(&mut s, Record(B, First, Input(2))), Duplicate);
    complete(&mut s, C);
    assert_eq!(s.client.scope.epoch, 2);
    assert_eq!(s.client.until, original.until);
    run(&mut s, Select(B));
    assert_eq!(s.handover(B, first), Silent);
    run(&mut s, Select(C));
    assert_eq!(run(&mut s, Record(C, First, Input(3))), Applied);
}

#[test]
fn changing_route_or_send_slot_cannot_transfer_a_grant() {
    let mut s = State::initial();
    for path in [B, X] {
        run(&mut s, Select(path));
        run(&mut s, Roam);
        for op in [Pull, Input(1), Resize(1), Detach, Close] {
            let before = s;
            assert_eq!(run(&mut s, Record(path, First, op)), Silent);
            assert_eq!(s, before);
        }
        assert_eq!(run(&mut s, Offer(path)), Offered);
        run(&mut s, WrongKey);
        assert_eq!(run(&mut s, Deliver(path)), Silent);
    }
    // A valid pairing does not let the outsider tell the client which
    // channel to sign. Even with the correct ID, no I/O can move to X.
    assert_eq!(run(&mut s, Sign), Silent);
    run(&mut s, Rekey);
    assert_eq!(run(&mut s, Sign), Silent);
    assert_eq!(s.active.unwrap().scope.path, A);
}

#[test]
fn proof_is_scoped_to_the_pending_operation_and_deadline() {
    let mut s = State::initial();
    let p = prepare(&mut s, B);
    assert_eq!(s.handover(X, p), Silent);
    run(&mut s, Select(X));
    assert_eq!(s.handover(B, p), Silent);
    run(&mut s, Select(B));
    run(&mut s, Tick);
    run(&mut s, Offer(B));
    assert_eq!(s.pending, Some(p.signed));
    run(&mut s, Tick);
    assert_eq!(s.handover(B, p), Silent);
    let fresh = prepare(&mut s, B);
    assert_ne!(fresh.signed.nonce, p.signed.nonce);
    assert_eq!(s.handover(B, p), Silent);
    assert_eq!(s.handover(B, fresh), Moved);
    assert_eq!(s.handover(B, fresh), Repeated);
    assert_eq!(s.active.unwrap().until, 4);
    run(&mut s, Tick);
    run(&mut s, Tick);
    assert_eq!(s.handover(B, fresh), Silent);
    assert!(s.retained && s.active.is_none());
    assert_eq!(run(&mut s, Resume), Attached);
    run(&mut s, Tick);
    run(&mut s, Tick);
    assert!(!s.retained && s.active.is_none());
}

#[test]
fn delayed_frames_recheck_authority_and_the_actual_outbound_batch() {
    let mut initial = State::initial();
    run(&mut initial, Record(A, First, Pull));
    for event in [
        Revoke,
        ExpireCertificate,
        Exit,
        Restart,
        Select(X),
        Record(A, First, Detach),
        Record(A, First, Close),
    ] {
        let mut s = initial;
        run(&mut s, event);
        assert_eq!(run(&mut s, Release), Silent);
    }
    let mut s = initial;
    complete(&mut s, B);
    run(&mut s, Select(A));
    assert_eq!(run(&mut s, Release), Silent);
    assert_eq!(run(&mut s, Record(A, First, Close)), Silent);
}

#[test]
fn fresh_resume_changes_generation_and_key_and_resets_input() {
    let mut s = State::initial();
    run(&mut s, Record(A, First, Input(1)));
    let stale = prepare(&mut s, B);
    assert_eq!(run(&mut s, Record(A, First, Detach)), Ended);
    assert_eq!(run(&mut s, RetryEnd(B, First)), Silent);
    assert!(s.retained);
    assert_eq!(run(&mut s, Resume), Attached);
    assert_eq!(run(&mut s, Resume), Silent);
    assert_eq!(s.accepted, 0);
    assert_eq!(s.handover(B, stale), Silent);
    for op in [Close, Pull, Input(1)] {
        assert_eq!(run(&mut s, Record(B, First, op)), Silent);
    }
    let p = prepare(&mut s, C);
    assert_eq!(
        s.handover(
            C,
            Proof {
                signer: Key::Initial,
                ..p
            }
        ),
        Silent
    );
    assert_eq!(s.handover(C, p), Moved);
    assert_eq!(run(&mut s, Record(C, Second, Input(1))), Applied);
}

#[test]
fn retirement_suppresses_late_proofs_and_final_receipts() {
    let mut s = State::initial();
    let p = prepare(&mut s, B);
    for event in [Revoke, ExpireCertificate, Exit, Restart] {
        let mut revoked = s;
        run(&mut revoked, event);
        assert_eq!(revoked.handover(B, p), Silent);
        assert_eq!(run(&mut revoked, Resume), Silent);
    }
    run(&mut s, Select(A));
    run(&mut s, Record(A, First, Resize(1)));
    let scope = s.client.scope;
    assert_eq!(run(&mut s, Record(A, First, Close)), Ended);
    assert_eq!(run(&mut s, RetryEnd(A, First)), EndReceipt(scope));
    let end = s.last_end.unwrap();
    assert!(end.closed && end.accepted == 1);
    run(&mut s, Select(B));
    assert_eq!(run(&mut s, RetryEnd(B, First)), Silent);
    assert_eq!(run(&mut s, Resume), Silent);
    run(&mut s, Select(A));
    run(&mut s, Tick);
    run(&mut s, Tick);
    assert_eq!(run(&mut s, RetryEnd(A, First)), Silent);
    assert!(!s.retained);
}

#[test]
fn rekey_cannot_upgrade_a_viewer() {
    let mut s = State::initial();
    s.client = Grant {
        writable: false,
        ..s.client
    };
    s.active = Some(s.client);
    complete(&mut s, B);
    assert_eq!(run(&mut s, Record(B, First, Resize(1))), Silent);
    assert_eq!(run(&mut s, Record(B, First, Input(1))), Silent);
    assert_eq!(run(&mut s, Record(B, First, Close)), Silent);
    assert_eq!(run(&mut s, Record(B, First, Pull)), Queued);
    assert_eq!(run(&mut s, Release), Frame(s.client.scope));
}

#[test]
fn the_ack_confirms_client_intent_even_after_the_network_queue_is_empty() {
    let mut s = State::initial();
    prepare(&mut s, B);
    run(&mut s, Deliver(B));
    run(&mut s, DropProof);
    run(&mut s, Confirm(X));
    assert!(!s.client_channel_ready());
    run(&mut s, Confirm(B));
    assert!(s.client_channel_ready());
    assert_eq!(s.active, Some(s.client));
    assert!(s.intent.is_none());
}

#[test]
fn delayed_ack_cannot_open_the_client_input_gate_on_a_third_channel() {
    let mut s = State::initial();
    prepare(&mut s, B);
    assert_eq!(run(&mut s, Deliver(B)), Moved);
    run(&mut s, Rekey);
    assert_eq!(s.local, C);
    run(&mut s, Confirm(B));
    assert_eq!(s.client.scope.path, B);
    assert!(!s.client_channel_ready());
    complete(&mut s, C);
    assert!(s.client_channel_ready());
}

#[test]
fn another_rekey_can_recover_when_the_intermediate_channel_disappears() {
    for committed in [false, true] {
        let mut s = State::initial();
        run(&mut s, Record(A, First, Input(1)));
        let old = prepare(&mut s, B);
        if committed {
            assert_eq!(run(&mut s, Deliver(B)), Moved);
            run(&mut s, DropAck);
        }
        run(&mut s, DropProof);
        assert_eq!(s.client.scope.path, A);
        complete(&mut s, C);
        assert_eq!(s.client.scope.epoch, if committed { 2 } else { 1 });
        assert_eq!(run(&mut s, Record(C, First, Input(1))), Duplicate);
        assert_eq!(run(&mut s, Record(C, First, Input(2))), Applied);
        run(&mut s, Select(B));
        assert_eq!(s.handover(B, old), Silent);
        assert_eq!(run(&mut s, Record(B, First, Close)), Silent);
    }
}

#[test]
fn verifier_custody_determines_who_can_move_a_live_grant() {
    for policy in [Policy::Delegated, Policy::IsolatedMac, Policy::SharedMac] {
        let mut s = State::initial();
        // Both endpoints still enforce the binding, epoch and replay rules.
        // Only the verification material is exposed to the paired outsider.
        s.step(policy, CopyVerifier);
        s.step(policy, Select(X));
        assert_eq!(s.step(policy, Offer(X)), Offered);
        s.step(policy, UseCopy);
        assert!(s.intent.is_none());
        assert_eq!(s.step(policy, Deliver(A)), Silent);
        let moved = s.step(policy, Deliver(X));
        if policy == Policy::SharedMac {
            assert_eq!(moved, Moved);
            assert_eq!(s.active.unwrap().scope.path, X);
            assert_eq!(s.step(policy, Deliver(X)), Repeated);
            assert_eq!(s.active.unwrap().scope.epoch, 1);
        } else {
            assert_eq!(moved, Silent);
            assert_eq!(s.active, Some(s.client));
        }
    }
}

#[test]
fn a_mac_key_snapshot_expires_with_its_attachment() {
    let mut s = State::initial();
    let mut step = |event| s.step(Policy::SharedMac, event);
    step(CopyVerifier);
    assert_eq!(step(Record(A, First, Detach)), Ended);
    step(Rekey);
    step(Select(B));
    assert_eq!(step(Resume), Attached);
    step(Select(X));
    assert_eq!(step(Offer(X)), Offered);
    // Even a fresh proof over the correct challenge is insufficient when
    // the copied key belongs to the previous generation.
    assert_eq!(step(UseCopy), Buffered);
    assert_eq!(step(Deliver(X)), Silent);
    assert_eq!(s.active, Some(s.client));
    assert_eq!(s.client.scope.id, Second);
}
