//! Breadth-first enumeration. Each accepted state is expanded at its shortest
//! distance. The first violation includes an executable sequence of events.

use crate::model::{Binding::*, Effect::*, Event::*, Id::*, Operation::*, *};
use std::collections::HashSet;

pub const DEPTH: usize = 8;
const LIMIT: usize = 200_000;

// A and B can both deliver authenticated datagrams during overlap. X has
// the same device credential and knows the IDs, but lacks user authority.
// Longer traces, including two complete successive rekeys, run separately.
const EVENTS: &[Event] = &[
    Record(X, First, Resize(1)),
    Record(X, First, Pull),
    Record(X, First, Close),
    Record(X, Second, Input(1)),
    Record(A, First, Input(1)),
    Record(B, First, Input(1)),
    Record(A, First, Pull),
    Record(B, First, Pull),
    Record(A, First, Detach),
    Record(A, First, Close),
    Record(B, Second, Pull),
    Record(B, Second, Input(1)),
    RetryEnd(A, First),
    RetryEnd(X, First),
    Roam,
    Rekey,
    Select(B),
    Select(X),
    Select(A),
    Select(C),
    Offer(B),
    Offer(X),
    Offer(C),
    Sign,
    WrongKey,
    CopyVerifier,
    UseCopy,
    Deliver(X),
    Deliver(B),
    Deliver(A),
    Deliver(C),
    DropProof,
    Retransmit,
    DropAck,
    Confirm(A),
    Confirm(B),
    Confirm(C),
    Confirm(X),
    Release,
    Tick,
    Revoke,
    ExpireCertificate,
    Resume,
    Exit,
    Restart,
];

#[derive(Debug)]
pub struct Stats {
    pub states: usize,
    pub transitions: usize,
}

struct Node {
    state: State,
    parent: Option<(usize, Event)>,
    depth: usize,
}

fn trace(nodes: &[Node], mut index: usize, last: Event) -> Vec<Event> {
    let mut steps = vec![last];
    while let Some((parent, event)) = nodes[index].parent {
        steps.push(event);
        index = parent;
    }
    steps.reverse();
    steps
}

// Independent observer. In particular this never asks the implementation
// whether a record is authorized. Inspect pre-state, actual effects and
// post-state, including side effects of rejected records.
fn violation(s: State, event: Event, effect: Effect, next: State) -> Option<&'static str> {
    let current = s
        .active
        .filter(|g| s.retained && !s.revoked && !s.credential_expired && g.until > s.now);
    if let Record(path, id, _) = event
        && current.is_none_or(|g| g.scope.id != id || g.scope.path != path)
        && (s != next || effect != Silent)
    {
        return Some("an unauthorized record affected the job or reply state");
    }
    if let Some(g) = current
        && !g.writable
        && matches!(event, Record(_, _, Input(_) | Resize(_) | Close))
        && (next != s || effect != Silent)
    {
        return Some("read-only viewer changed the job");
    }
    if !s.retained && next.retained {
        return Some("a retired job came back");
    }
    if next.local != s.local && event != Rekey {
        return Some("network input changed the local handshake");
    }
    // Client intent is an independent witness for the observer. It is
    // invisible to the service, which can check only the proof it receives.
    if effect == Moved && (s.intent.is_none() || s.packet != s.intent) {
        return Some("handover committed without the client's approval");
    }
    if next.client_channel_ready()
        && next
            .active
            .is_some_and(|g| g.scope != next.client.scope || g.scope.path != next.local)
    {
        return Some("client resumed input on a different binding than the live grant");
    }
    if event == Sign
        && effect == Buffered
        && next
            .intent
            .is_none_or(|p| p.signed.to != s.local || p.signer != s.client.key)
    {
        return Some("client signed for a different channel");
    }
    if let Confirm(received) = event
        && s.client != next.client
        && (s.intent.is_none()
            || s.ack != s.intent
            || next.client.scope.path != received
            || s.ack.is_none_or(|p| p.signed.to != received))
    {
        return Some("ACK confirmed a different handover");
    }
    if let Some(g) = next.active
        && (!next.retained
            || next.credential_expired
            || next.revoked
            || next.now >= g.until
            || g.scope.path == X)
    {
        return Some("invalid active grant");
    }
    if next.active != s.active && next.active.is_some() && !matches!(effect, Moved | Attached) {
        return Some("attachment changed without a decision");
    }
    if next.accepted != s.accepted && !matches!(effect, Applied | Attached) {
        return Some("unexpected sequence change");
    }
    match effect {
        Frame(scope)
            if s.frame != Some(scope)
                || current.is_none_or(|g| g.scope != scope)
                || scope.path != s.sending =>
        {
            return Some("frame crossed scope or send binding");
        }
        EndReceipt(scope)
            if !matches!(event, RetryEnd(p, id)
            if p == scope.path && id == scope.id && p == s.sending)
                || s.revoked
                || s.credential_expired
                || s.last_end
                    .is_none_or(|e| e.scope != scope || s.now >= e.until) =>
        {
            return Some("final receipt outlived its scope");
        }
        Applied
            if !matches!(event, Record(_,_,Input(n) | Resize(n))
            if s.accepted.checked_add(1) == Some(n) && next.accepted == n
            && current.is_some_and(|g| g.writable)) =>
        {
            return Some("input applied out of order or without permission");
        }
        Moved => {
            let (Some(old), Some(new), Some(p)) = (current, next.active, s.packet) else {
                return Some("missing handover evidence");
            };
            if event != Deliver(s.sending)
                || s.pending != Some(p.signed)
                || old.key != p.signer
                || p.signed.from != old.scope
                || p.signed.to != s.sending
                || s.now >= p.signed.until
                || new.scope.path != s.sending
                || new.scope.epoch != old.scope.epoch + 1
                || new.scope.id != old.scope.id
                || new.until != old.until
                || new.key != old.key
                || new.writable != old.writable
            {
                return Some("handover changed authority or accepted a stale proof");
            }
        }
        Repeated
            if current.is_none_or(|g| g.scope.path != s.sending)
                || event != Deliver(s.sending)
                || s.last_move != s.packet
                || s.active != next.active =>
        {
            return Some("handover retry changed authority");
        }
        Attached
            if event != Resume
                || !s.retained
                || s.active.is_some()
                || s.resumed
                || s.revoked
                || s.credential_expired
                || s.sending != B
                || s.local != B
                || next
                    .active
                    .is_none_or(|g| g.scope.id != Second || g.scope.path != B) =>
        {
            return Some("resume without a fresh grant");
        }
        _ => {}
    }
    None
}

pub fn search(policy: Policy) -> Result<Stats, String> {
    let start = State::initial();
    let mut seen = HashSet::from([start]);
    let mut nodes = vec![Node {
        state: start,
        parent: None,
        depth: 0,
    }];
    let mut transitions = 0;
    let mut index = 0;
    while index < nodes.len() {
        let Node { state, depth, .. } = nodes[index];
        if depth == DEPTH {
            break;
        }
        for &event in EVENTS {
            let mut next = state;
            let effect = next.step(policy, event);
            transitions += 1;
            if let Some(reason) = violation(state, event, effect, next) {
                return Err(format!(
                    "{reason}\n{:?} -> {effect:?}",
                    trace(&nodes, index, event)
                ));
            }
            if seen.insert(next) {
                assert!(
                    nodes.len() < LIMIT,
                    "state bound exceeded, search incomplete"
                );
                nodes.push(Node {
                    state: next,
                    parent: Some((index, event)),
                    depth: depth + 1,
                });
            }
        }
        index += 1;
    }
    Ok(Stats {
        states: nodes.len(),
        transitions,
    })
}
