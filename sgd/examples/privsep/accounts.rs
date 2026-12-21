//! Deterministic traces for the fixed-UID design in docs/PRIVSEP.md.
//!
//! One slot per account, one shell name shared by both accounts. Identities
//! stand for verified credentials. Role-specific calls stand for delivery
//! on authenticated channels. Times are monotonic seconds. This model
//! assumes an authoritative snapshot and tests decision lifetimes only.

use anyhow::{Context, Result, ensure};

const PROOF: u64 = 15;
const STARTUP: u64 = 2;
const LIFETIME: u64 = 60;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Operation {
    New,
    Resume,
}

// A verified user certificate, its explicit principal, and the observed device.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    principal: &'static str,
    device: u8,
    subject: u8,
    issuer: u8,
}

const ALICE: Identity = Identity {
    principal: "alice",
    device: 1,
    subject: 2,
    issuer: 3,
};
const BUILD: Identity = Identity {
    principal: "build",
    device: 4,
    subject: 5,
    issuer: 6,
};

// The manager fixes the login UID. The client only supplies a selector.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Snapshot {
    uid: u32,
    generation: u64,
    enrolled: Identity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Request {
    attempt: u64,
    identity: Identity,
    binding: u8,
    operation: Operation,
    name: &'static str,
}

impl Request {
    fn new(identity: Identity, attempt: u64) -> Self {
        Self {
            attempt,
            identity,
            binding: 1,
            operation: Operation::New,
            name: "work",
        }
    }
}

// Record the guard's view of the slot before the authorizer issues a
// challenge. The exchange number identifies one decision in this instance.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Exchange {
    service: u64,
    policy: Snapshot,
    number: u64,
    sequence: u64,
    request: Request,
    expires: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Decision {
    exchange: Exchange,
    // Supplied by the trusted authorizer, independently of the proof
    // window and of the manager's limit on a retained job.
    access_until: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Slot {
    decision: Decision,
    generation: u64,
    deadline: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    Reserved,
    Armed,
    Dispatched { report_by: u64 },
    ReportedRunning,
    Retiring,
}

#[derive(Clone, Copy)]
struct Job {
    slot: Slot,
    stage: Stage,
    endpoints_closed: bool,
    subtree_empty: bool,
}

// ACKs and independent shutdown evidence must name the same transition.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Fence {
    service: u64,
    next: Snapshot,
}

enum Evidence {
    GuardAck,
    TransportAck,
    ManagerStoppedGuard,
    ManagerStoppedTransport,
}

struct Barrier {
    fence: Fence,
    guard: bool,
    transport: bool,
}

struct Account {
    service: u64,
    active: Snapshot,
    durable: Snapshot,
    barrier: Option<Barrier>,
    sequence: u64,
    exchanges: u64,
    pending: Option<Exchange>,
    job: Option<Job>,
}

impl Account {
    fn provision(uid: u32, enrolled: Identity) -> Self {
        let active = Snapshot {
            uid,
            generation: 1,
            enrolled,
        };
        Self {
            service: 1,
            active,
            durable: active,
            barrier: None,
            sequence: 0,
            exchanges: 0,
            pending: None,
            job: None,
        }
    }

    fn register(&mut self, request: Request, now: u64, register_by: u64) -> Result<Exchange> {
        // Registration and the guard ACK are synchronous in this model.
        // A retry cannot refresh the challenge or recapture the sequence.
        ensure!(self.barrier.is_none() && now < register_by);
        if let Some(old) = self.pending
            && old.request.attempt == request.attempt
            && old.request.binding == request.binding
        {
            ensure!(old.request == request && now < old.expires);
            return Ok(old);
        }
        self.exchanges = self
            .exchanges
            .checked_add(1)
            .context("exchange exhausted")?;
        let exchange = Exchange {
            service: self.service,
            policy: self.active,
            number: self.exchanges,
            sequence: self.sequence,
            request,
            expires: now.checked_add(PROOF).context("proof clock overflow")?,
        };
        self.pending = Some(exchange);
        Ok(exchange)
    }

    fn authorize(&self, exchange: Exchange, now: u64, access_until: u64) -> Result<Decision> {
        ensure!(self.pending == Some(exchange) && now < exchange.expires);
        // This profile grants New only. Compare one entire enrollment row
        // before examining the shell name or disclosing occupancy.
        ensure!(exchange.request.identity == self.active.enrolled);
        ensure!(exchange.request.operation == Operation::New);
        ensure!(now < access_until);
        Ok(Decision {
            exchange,
            access_until,
        })
    }

    fn reserve(&mut self, decision: Decision, binding: u8, now: u64) -> Result<Slot> {
        let exchange = decision.exchange;
        ensure!(self.pending == Some(exchange));
        self.pending = None; // The matching decision is consumed even on failure.
        ensure!(
            exchange.sequence == self.sequence
                && now < exchange.expires
                && now < decision.access_until
        );
        ensure!(exchange.request.binding == binding && self.job.is_none());
        let deadline = now.checked_add(LIFETIME).context("job clock overflow")?;
        self.sequence = self.sequence.checked_add(1).context("sequence exhausted")?;
        let slot = Slot {
            decision,
            generation: self.sequence,
            deadline,
        };
        self.job = Some(Job {
            slot,
            stage: Stage::Reserved,
            endpoints_closed: false,
            subtree_empty: false,
        });
        Ok(slot)
    }

    fn current(&mut self, slot: Slot) -> Result<&mut Job> {
        self.job
            .as_mut()
            .filter(|job| job.slot == slot)
            .ok_or_else(|| anyhow::anyhow!("stale slot"))
    }

    fn monitor_armed(&mut self, slot: Slot) -> Result<()> {
        let job = self.current(slot)?;
        ensure!(job.stage == Stage::Reserved);
        job.stage = Stage::Armed;
        Ok(())
    }

    // The guard and transport both check the final binding and generation
    // immediately before an effect. A cached or queued record carries its slot.
    fn live(&self, slot: Slot, binding: u8, now: u64) -> bool {
        let exchange = slot.decision.exchange;
        self.barrier.is_none()
            && exchange.service == self.service
            && exchange.policy == self.active
            && exchange.request.binding == binding
            && now < slot.decision.access_until
            && now < slot.deadline
            && self.job.is_some_and(|job| job.slot == slot)
    }

    fn dispatch(&mut self, slot: Slot, binding: u8, now: u64) -> Result<()> {
        ensure!(self.live(slot, binding, now) && now < slot.decision.exchange.expires);
        let job = self.current(slot)?;
        ensure!(job.stage == Stage::Armed);
        let report_by = now
            .checked_add(STARTUP)
            .context("startup clock overflow")?
            .min(slot.deadline)
            .min(slot.decision.access_until);
        job.stage = Stage::Dispatched { report_by };
        Ok(())
    }

    // Missing or delayed startup evidence means the program might have
    // run. Retire this generation. Only independent cleanup can free it.
    fn tick(&mut self, now: u64) {
        if let Some(job) = &mut self.job {
            let due = match job.stage {
                Stage::Reserved | Stage::Armed => job
                    .slot
                    .decision
                    .exchange
                    .expires
                    .min(job.slot.decision.access_until),
                Stage::Dispatched { report_by } => report_by,
                Stage::ReportedRunning | Stage::Retiring => job.slot.deadline,
            };
            if now >= due.min(job.slot.deadline) {
                job.stage = Stage::Retiring;
            }
        }
    }

    // The guard supplies its current binding. The worker cannot choose it.
    fn worker_started(&mut self, slot: Slot, binding: u8, now: u64) -> Result<()> {
        self.tick(now);
        ensure!(self.live(slot, binding, now));
        let job = self.current(slot)?;
        ensure!(matches!(job.stage, Stage::Dispatched { .. }));
        job.stage = Stage::ReportedRunning;
        Ok(())
    }

    fn effect(&self, slot: Slot, binding: u8, now: u64) -> bool {
        let running = self.job.is_some_and(|j| j.stage == Stage::ReportedRunning);
        running && self.live(slot, binding, now)
    }

    // An exit report or revocation can begin retirement. Neither proves
    // termination, and an empty subtree alone does not revoke an escaped FD.
    fn retire(&mut self, slot: Slot) -> Result<()> {
        self.current(slot)?.stage = Stage::Retiring;
        Ok(())
    }

    fn release(&mut self, slot: Slot) -> Result<()> {
        let job = self.current(slot)?;
        ensure!(job.stage == Stage::Retiring && job.endpoints_closed && job.subtree_empty);
        self.sequence = self.sequence.checked_add(1).context("sequence exhausted")?;
        self.job = None;
        Ok(())
    }

    fn revoke(&mut self, next: Snapshot) -> Result<Fence> {
        ensure!(self.barrier.is_none() && next.uid == self.active.uid);
        ensure!(next.generation > self.active.generation);
        let fence = Fence {
            service: self.service,
            next,
        };
        self.pending = None;
        if let Some(job) = self.job {
            self.retire(job.slot)?;
        }
        self.barrier = Some(Barrier {
            fence,
            guard: false,
            transport: false,
        });
        Ok(fence)
    }

    fn confirm(&mut self, fence: Fence, evidence: Evidence) -> Result<()> {
        let barrier = self
            .barrier
            .as_mut()
            .filter(|b| b.fence == fence)
            .ok_or_else(|| anyhow::anyhow!("stale confirmation"))?;
        match evidence {
            Evidence::GuardAck | Evidence::ManagerStoppedGuard => barrier.guard = true,
            Evidence::TransportAck | Evidence::ManagerStoppedTransport => barrier.transport = true,
        }
        Ok(())
    }

    fn revoked(&self) -> bool {
        self.barrier
            .as_ref()
            .is_some_and(|b| b.guard && b.transport && b.fence.next == self.durable)
    }

    fn restart(&mut self, supplied: Snapshot) -> Result<()> {
        ensure!(self.revoked() && self.job.is_none() && supplied == self.durable);
        self.service = self.service.checked_add(1).context("service exhausted")?;
        self.active = supplied;
        self.barrier = None;
        self.sequence = 0;
        self.exchanges = 0;
        Ok(())
    }
}

fn launch(account: &mut Account, identity: Identity, start: u64) -> Result<Slot> {
    let request = Request::new(identity, 100 + start);
    let binding = request.binding;
    let exchange = account.register(request, start, start + 2)?;
    let decision = account.authorize(exchange, start + 1, start + 90)?;
    let slot = account.reserve(decision, binding, start + 2)?;
    ensure!(account.reserve(decision, binding, start + 2).is_err());
    ensure!(account.dispatch(slot, binding, start + 3).is_err());
    ensure!(account.worker_started(slot, binding, start + 3).is_err());
    account.monitor_armed(slot)?;
    account.dispatch(slot, binding, start + 4)?;
    ensure!(account.dispatch(slot, binding, start + 4).is_err());
    ensure!(!account.effect(slot, binding, start + 4));
    account.worker_started(slot, binding, start + 5)?;
    ensure!(account.effect(slot, binding, start + 5));
    Ok(slot)
}

pub(super) fn probe() -> Result<()> {
    let mut alice = Account::provision(1001, ALICE);
    let mut build = Account::provision(1002, BUILD);
    // Each bit selects one field from the other account. Test all 15
    // nonempty substitutions, including the whole other enrollment.
    for mask in 1..16 {
        let pick = |bit| if mask & bit != 0 { BUILD } else { ALICE };
        let identity = Identity {
            principal: pick(1).principal,
            device: pick(2).device,
            subject: pick(4).subject,
            issuer: pick(8).issuer,
        };
        let attempt = alice.register(Request::new(identity, mask as u64), 0, 1)?;
        ensure!(alice.authorize(attempt, 0, 100).is_err());
    }
    let mut denied = Request::new(ALICE, 16);
    denied.operation = Operation::Resume;
    let attempt = alice.register(denied, 0, 1)?;
    ensure!(alice.authorize(attempt, 0, 100).is_err());
    let old = launch(&mut alice, ALICE, 0)?;
    let sibling = launch(&mut build, BUILD, 0)?;
    ensure!(!build.effect(old, 1, 6) && !alice.effect(sibling, 1, 6));
    ensure!(!alice.effect(old, 2, 6));

    let stale = alice.active;
    let rotated = Identity {
        subject: 7,
        ..ALICE
    };
    let next = Snapshot {
        generation: 2,
        enrolled: rotated,
        ..stale
    };
    let fence = alice.revoke(next)?;
    alice.confirm(fence, Evidence::GuardAck)?;
    let previous = Fence {
        next: stale,
        ..fence
    };
    ensure!(alice.confirm(previous, Evidence::TransportAck).is_err());
    alice.durable = next;
    ensure!(!alice.revoked());
    alice.confirm(fence, Evidence::ManagerStoppedTransport)?;
    ensure!(alice.revoked());
    ensure!(!alice.effect(old, 1, 7) && build.effect(sibling, 1, 7));

    ensure!(alice.release(old).is_err());
    alice.current(old)?.subtree_empty = true;
    ensure!(alice.release(old).is_err());
    alice.current(old)?.endpoints_closed = true;
    alice.release(old)?;
    ensure!(alice.restart(stale).is_err());
    let conflicting = Snapshot {
        generation: 2,
        ..stale
    };
    ensure!(alice.restart(conflicting).is_err());
    alice.restart(next)?;
    let exchange = alice.register(Request::new(ALICE, 1), 7, 8)?;
    ensure!(alice.authorize(exchange, 7, 100).is_err());
    let fresh = launch(&mut alice, rotated, 8)?;
    ensure!(!alice.effect(old, 1, 14) && alice.effect(fresh, 1, 14));

    let fence = build.revoke(Snapshot {
        generation: 2,
        ..build.active
    })?;
    build.confirm(fence, Evidence::TransportAck)?;
    build.confirm(fence, Evidence::ManagerStoppedGuard)?;
    ensure!(!build.revoked());
    build.durable = fence.next;
    ensure!(build.revoked() && alice.effect(fresh, 1, 15));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_accounts_and_restart() -> Result<()> {
        probe()
    }

    #[test]
    fn stale_exchange_cannot_follow_a_reused_name() -> Result<()> {
        let mut a = Account::provision(1001, ALICE);
        let old = launch(&mut a, ALICE, 0)?;
        let pending = a.register(Request::new(ALICE, 1), 5, 6)?;
        let decision = a.authorize(pending, 6, 100)?;
        a.retire(old)?;
        a.current(old)?.endpoints_closed = true;
        ensure!(a.release(old).is_err());
        a.current(old)?.subtree_empty = true;
        a.release(old)?;
        ensure!(a.reserve(decision, 1, 7).is_err());
        let fresh = launch(&mut a, ALICE, 8)?;
        ensure!(a.retire(old).is_err() && a.effect(fresh, 1, 14));
        Ok(())
    }

    #[test]
    fn check_binding_and_deadline_at_commit() -> Result<()> {
        let mut a = Account::provision(1001, ALICE);
        let new = Request::new(ALICE, 1);
        ensure!(a.register(new, 2, 2).is_err());
        let pending = a.register(new, 2, 3)?;
        let decision = a.authorize(pending, 3, 100)?;
        ensure!(a.reserve(decision, 2, 4).is_err());
        ensure!(a.reserve(decision, 1, 4).is_err());
        let pending = a.register(new, 5, 6)?;
        let decision = a.authorize(pending, 6, 100)?;
        ensure!(a.reserve(decision, 1, 20).is_err());
        let fresh = launch(&mut a, ALICE, 21)?;
        ensure!(!a.effect(fresh, 1, fresh.deadline));
        Ok(())
    }

    #[test]
    fn retry_cannot_extend_a_pending_exchange() -> Result<()> {
        let mut a = Account::provision(1001, ALICE);
        let request = Request::new(ALICE, 1);
        let first = a.register(request, 0, 1)?;
        let retry = a.register(request, 14, 15)?;
        ensure!(first == retry);
        let changed = Request {
            name: "other",
            ..request
        };
        ensure!(a.register(changed, 14, 15).is_err());
        ensure!(a.register(request, 15, 16).is_err());
        ensure!(a.authorize(retry, 15, 100).is_err());
        Ok(())
    }

    #[test]
    fn a_missing_startup_report_cannot_become_late_success() -> Result<()> {
        let mut a = Account::provision(1001, ALICE);
        let pending = a.register(Request::new(ALICE, 1), 0, 1)?;
        let decision = a.authorize(pending, 1, 100)?;
        let slot = a.reserve(decision, 1, 2)?;
        a.monitor_armed(slot)?;
        a.dispatch(slot, 1, 4)?;
        // No report for 26 seconds. The original job budget still runs.
        ensure!(a.worker_started(slot, 1, 30).is_err());
        ensure!(a.dispatch(slot, 1, 30).is_err());
        ensure!(a.current(slot)?.stage == Stage::Retiring);
        ensure!(a.release(slot).is_err());
        ensure!(!a.effect(slot, 1, 30));
        Ok(())
    }

    #[test]
    fn a_lost_startup_ack_requires_independent_cleanup() -> Result<()> {
        let mut a = Account::provision(1001, ALICE);
        let pending = a.register(Request::new(ALICE, 1), 0, 1)?;
        let decision = a.authorize(pending, 1, 100)?;
        let slot = a.reserve(decision, 1, 2)?;
        a.monitor_armed(slot)?;
        a.dispatch(slot, 1, 4)?;
        a.tick(6);
        ensure!(a.current(slot)?.stage == Stage::Retiring);
        ensure!(a.worker_started(slot, 1, 6).is_err());
        ensure!(a.dispatch(slot, 1, 6).is_err());
        let next = a.register(Request::new(ALICE, 2), 6, 7)?;
        let decision = a.authorize(next, 6, 100)?;
        ensure!(a.reserve(decision, 1, 7).is_err());
        a.current(slot)?.subtree_empty = true;
        ensure!(a.release(slot).is_err());
        a.current(slot)?.endpoints_closed = true;
        a.release(slot)?;
        let fresh = launch(&mut a, ALICE, 8)?;
        ensure!(a.worker_started(slot, 1, 14).is_err());
        ensure!(a.effect(fresh, 1, 14));
        Ok(())
    }

    #[test]
    fn grant_expiry_cuts_off_dispatch_startup_and_io_separately() -> Result<()> {
        for end in [2, 3, 4, 5] {
            let mut a = Account::provision(1001, ALICE);
            let pending = a.register(Request::new(ALICE, 1), 0, 1)?;
            let decision = a.authorize(pending, 1, end)?;
            if end == 2 {
                ensure!(a.reserve(decision, 1, 2).is_err());
                continue;
            }
            let slot = a.reserve(decision, 1, 2)?;
            a.monitor_armed(slot)?;
            if end == 3 {
                ensure!(a.dispatch(slot, 1, 3).is_err());
                continue;
            }
            a.dispatch(slot, 1, 3)?;
            if end == 4 {
                ensure!(a.worker_started(slot, 1, 4).is_err());
                continue;
            }
            a.worker_started(slot, 1, 4)?;
            ensure!(a.effect(slot, 1, 4) && !a.effect(slot, 1, end));
            a.tick(end);
            ensure!(a.current(slot)?.stage == Stage::ReportedRunning);
            a.tick(slot.deadline);
            ensure!(a.current(slot)?.stage == Stage::Retiring);
        }
        Ok(())
    }
}
