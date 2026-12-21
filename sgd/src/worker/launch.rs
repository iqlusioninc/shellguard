//! The listener's launch policy, shared by every clone of its reaper.
//! The only mutation consumes the slot before any fallible handoff.
//! Keep the resource opaque here so the policy needs no socket or clock.

#[derive(Default)]
pub(crate) enum Launch<S> {
    #[default]
    Local,
    Ready(S),
    Spent,
}

impl<S> Launch<S> {
    pub(crate) fn split(&self) -> bool {
        !matches!(self, Self::Local)
    }

    pub(crate) fn spent(&self) -> bool {
        matches!(self, Self::Spent)
    }

    pub(crate) fn allows_deadline(&self, covers: impl FnOnce(&S) -> bool) -> bool {
        match self {
            Self::Local => true,
            Self::Ready(slot) => covers(slot),
            Self::Spent => false,
        }
    }

    pub(crate) fn take_slot(&mut self) -> Option<S> {
        match core::mem::replace(self, Self::Spent) {
            Self::Ready(slot) => Some(slot),
            other => {
                *self = other;
                None
            }
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn a_spent_slot_stays_spent_and_never_becomes_local() {
    // Check one transition from every state, including a previously spent
    // slot. The result of the monitor's deadline check is independent.
    let local: bool = kani::any();
    let ready = !local && kani::any();
    let id: u64 = kani::any();
    let mut policy = if local {
        Launch::Local
    } else if ready {
        Launch::Ready(id)
    } else {
        Launch::Spent
    };

    let fits = kani::any();
    let mut queried = false;
    let allowed = policy.allows_deadline(|_| {
        queried = true;
        fits
    });
    assert!(queried == ready);
    assert!(allowed == (local || (ready && fits)));
    assert!(policy.split() == !local);
    assert!(policy.spent() == (!local && !ready));

    // Even a caller which skipped admission gets at most one handoff.
    let taken = policy.take_slot();
    assert!(taken == ready.then_some(id));
    assert!(policy.spent() == !local);
    assert!(policy.split() == !local);
    assert!(policy.allows_deadline(|_| true) == local);
    assert!(policy.take_slot().is_none());
    assert!(policy.split() == !local);
    assert!(policy.spent() == !local);
    kani::cover!(
        ready && !fits && taken.is_some(),
        "refusal left the worker unspent"
    );
    kani::cover!(
        ready && fits && policy.spent(),
        "spent before receiving a reply"
    );
}
