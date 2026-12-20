//! Bounded authorization checker. See DESIGN.md for the trust assumptions.
//! Run with cargo run --locked -p sgd --example authorization.

mod explore;
mod model;
#[cfg(test)]
mod tests;

use model::{Binding::*, Effect::*, Event::*, Id::*, Operation::*, Policy, State};

fn recovery() {
    // Liveness witness under loss followed by stable delivery. The old route
    // is gone. Both the input ACK and the first handover ACK are lost.
    let mut state = State::initial();
    let mut mac = State::initial();
    println!("Shared recovery trace for delegated signatures and isolated MACs");
    let mut step = |event| {
        let effect = state.step(Policy::Delegated, event);
        assert_eq!(mac.step(Policy::IsolatedMac, event), effect);
        assert_eq!(state, mac);
        let scope = state.active.expect("attachment must survive").scope;
        let input_gate = if state.client_channel_ready() {
            "ready"
        } else {
            "paused"
        };
        println!(
            "  {event:?} -> {effect:?}   [authorized {:?}, local {:?}, epoch {}, input {} {input_gate}]",
            scope.path, state.local, scope.epoch, state.accepted
        );
        effect
    };
    assert_eq!(step(Record(A, First, Input(1))), Applied);
    step(Roam);
    assert_eq!(step(Record(A, First, Input(1))), Duplicate);
    step(Rekey);
    step(Select(B));
    assert_eq!(step(Offer(B)), Offered);
    assert_eq!(step(Sign), Buffered);
    step(DropProof);
    assert_eq!(step(Retransmit), Buffered);
    assert_eq!(step(Deliver(B)), Moved);
    step(DropAck);
    step(DropProof);
    step(Select(X));
    assert_eq!(step(Record(X, First, Pull)), Silent);
    assert_eq!(step(Record(A, First, Close)), Silent);
    assert_eq!(step(Retransmit), Buffered);
    assert_eq!(step(Deliver(B)), Silent);
    step(Select(B));
    assert_eq!(step(Deliver(B)), Repeated);
    step(Confirm(B));
    assert_eq!(step(Record(B, First, Input(1))), Duplicate);
    assert_eq!(step(Record(B, First, Input(2))), Applied);
    assert_eq!(step(Record(B, First, Pull)), Queued);
    assert!(matches!(step(Release), Frame(s) if s.path == B));
    assert_eq!(state.active, Some(state.client));
    assert!(state.client_channel_ready());
    assert_eq!(state.accepted, 2);
    assert_eq!(state.client.scope.epoch, 1);
}

fn main() {
    let failure = explore::search(Policy::IdOnly).expect_err("negative control must fail");
    println!("Historical v3 ID-only admission (expected counterexample)\n{failure}");
    for policy in [Policy::Delegated, Policy::IsolatedMac] {
        let stats = explore::search(policy)
            .unwrap_or_else(|failure| panic!("{policy:?} continuity violation\n{failure}"));
        println!(
            "{policy:?}, depth {}, {} states, {} transitions checked",
            explore::DEPTH,
            stats.states,
            stats.transitions
        );
    }
    let failure = explore::search(Policy::SharedMac)
        .expect_err("a copied MAC verification key can also issue proofs");
    assert!(failure.contains("without the client's approval"));
    println!("MAC key copied from a frontend verifier (expected counterexample)\n{failure}");
    recovery();
    println!("Recovery passed with roaming, lost proof, lost ACK and interrupted rekey");
}
