//! Compare the interpreter and the implementation through the same
//! total relation. Only the first proof needs to unroll the VM.
use super::*;
use crate::jobs::{Decision as Claim, Plan, Window};
use ::shikaku::{Facts, Program};
use shellguard_protocol::jobs::{OperationId, Summary};

// ShellGuard.allowed, in the entry order of status.shk. Natural
// addition needs 65 bits here. Neither implementation computes this sum.
fn allowed(flags: [bool; 2], words: [u64; 9], ids: [Id; 4]) -> bool {
    let [bound, revoked] = flags;
    let [reader, owner, subject, from, unix, until, claim, ttl, now] = words;
    let [requested, job, current, granted] = ids;
    bound
        && !revoked
        && reader != owner
        && subject == reader
        && requested == job
        && current == granted
        && from <= unix
        && unix < until
        && claim <= now
        && u128::from(now) < u128::from(claim) + u128::from(ttl)
}

// No assumptions. Cover every input to allowed(), including tables
// which cannot arise in a successful ShellGuard exchange.
#[kani::proof]
#[kani::unwind(35)]
fn fixed_status_matches_relation() {
    let flags = kani::any();
    let words = kani::any();
    let ids = kani::any();
    let expected = allowed(flags, words, ids);
    let bytes: &[u8; 72] = include_bytes!("../../../tests/shikaku/status.shkc");
    let program = Program::validate(bytes).unwrap();
    let facts = Facts {
        flags: &flags,
        words: &words,
        ids: &ids,
    };
    assert!(program.evaluate(facts, 34) == Ok(expected));

    let [.., claim, ttl, now] = words;
    let end = u128::from(claim) + u128::from(ttl);
    kani::cover!(expected && now == claim, "first tick");
    kani::cover!(
        expected && end > u128::from(u64::MAX),
        "end beyond the tick domain"
    );
    let mut earlier = words;
    earlier[8] = now.saturating_sub(1);
    kani::cover!(
        u128::from(now) == end && allowed(flags, earlier, ids),
        "only the right endpoint excludes the reader"
    );
}

fn open(owner: u64, reader: u64, claim: u64, ttl: u64, id: Id, job: Id) -> Option<Window<u64, u8>> {
    let start = Duration::from_secs(claim);
    let window = Window::with_status_reader(owner, id, start, reader, Duration::from_secs(ttl));
    assert!(window.is_some() == (owner != reader && ttl != 0));
    let mut w = window?;
    let op = OperationId {
        window: id,
        nonce: [8; 16],
    };
    let plan = Plan::Shell(None, 80, 24);
    assert!(matches!(
        w.authorize(&owner)
            .unwrap()
            .claim(op, JobRef(job), plan, start, None),
        Claim::Proceed(())
    ));
    Some(w)
}

// Exercise every table again. Sample at the query, then record and
// retry at a later or equal tick. A retry on a different path supplies
// bound=false. A move to a different window reuses the job deliberately.
#[kani::proof]
#[kani::unwind(17)]
fn first_release_and_immediate_retry() {
    let flags = kani::any();
    let words = kani::any();
    let ids = kani::any();
    let [bound, revoked] = flags;
    let [reader, owner, subject, from, unix, until, claim, ttl, tick] = words;
    let [requested, job, current, granted] = ids;
    // The host had a valid certificate when asking for the snapshot.
    // The clock and revocation state can change before the first send.
    let query = kani::any::<u64>().min(tick);
    let revoked_early = revoked && kani::any::<bool>();
    let origin = [requested, job, granted, granted];
    let eligible = allowed(
        [true, revoked_early],
        [reader, owner, subject, 0, 0, 1, claim, ttl, query],
        origin,
    );
    let first_allowed = eligible && allowed([true, revoked], words, origin);
    let disclose = eligible && allowed(flags, words, ids);

    let Some(mut w) = open(owner, reader, claim, ttl, granted, job) else {
        assert!(!eligible);
        kani::cover!(owner == reader && ttl != 0, "owner enrollment rejected");
        kani::cover!(owner != reader && ttl == 0, "empty lease rejected");
        return;
    };
    if revoked_early {
        w.revoke_status();
    }
    let snapshot = w.status(
        &subject,
        JobRef(requested),
        Duration::from_secs(query),
        || unreachable!(),
    );
    assert!(snapshot.is_some() == eligible);
    let Some(r) = snapshot else { return };

    // Neither the first send nor an exact retry may recompute the snapshot.
    w.retire();
    if revoked {
        w.revoke_status();
    }
    let now = Time {
        elapsed: Duration::from_secs(tick),
        unix: Some(unix),
    };
    let mut d = decision();
    d.role = Role::Status(JobRef(requested));
    let mut cache = Login::default();
    let reply = Admission::Status(r);
    let first = cache.record(now, d, reply, Some(from..until));
    if !(from <= unix && unix < until) {
        assert!(first == Admission::Reply(LoginReply::Denied));
        assert!(cache.status.is_none());
        assert!(!first_allowed && !disclose);
        kani::cover!(from < until && unix == until, "expired before recording");
        kani::cover!(from < until && unix < from, "before certificate start");
        return;
    }
    assert!(first == reply);
    let original = Reply::Summary(JobRef(job), Summary::DispatchPossible);
    assert!(w.resolve_status(r, now.elapsed) == first_allowed.then_some(original));
    kani::cover!(
        revoked && query == tick && current == granted,
        "revoked after snapshot"
    );
    kani::cover!(
        !revoked && tick - claim == ttl && bound && current == granted,
        "expired before send"
    );
    let path = if bound { PATH } else { PATH + 1 };
    cache.expire(now, None);
    let retry = cache.receive(now, path, (&PACKET, Msg::Proof(ATTEMPT, &PACKET)));
    let actual = match retry {
        Some(Action::Retry(ATTEMPT, Admission::Status(snapshot))) => {
            assert!(bound && snapshot == r);
            if current == granted {
                w.resolve_status(snapshot, now.elapsed)
            } else {
                open(owner, reader, claim, ttl, current, job)
                    .unwrap()
                    .resolve_status(snapshot, now.elapsed)
            }
        }
        None => {
            assert!(!bound);
            None
        }
        Some(_) => unreachable!(),
    };
    assert!(actual == disclose.then_some(original));
    kani::cover!(
        disclose && unix == from && query < tick,
        "first certificate second"
    );
    kani::cover!(
        first_allowed && bound && current != granted,
        "same job on another window"
    );
    kani::cover!(
        first_allowed && !bound && current == granted,
        "wrong retry path"
    );
}

// The entire retry-only cache is either empty or holds the exact
// admission. In particular, a hit cannot move the start of its lifetime.
fn check_cache(
    cache: &Login<u8>,
    retained: bool,
    at: Duration,
    validity: Range<u64>,
    reply: Admission,
) {
    assert!(cache.pending.is_none() && cache.verifying.is_none());
    assert!(cache.welcome.is_none() && cache.other.is_none());
    assert!(cache.observer_welcome.is_none() && cache.observer_other.is_none());
    assert!(cache.viewer_welcome.is_none() && cache.viewer_other.is_none());
    assert!(cache.next_check == Duration::ZERO);
    assert!(cache.status.is_some() == retained);
    if let Some(c) = &cache.status {
        assert!(c.at == at && c.validity.as_ref() == Some(&validity));
        assert!(c.decision.attempt() == ATTEMPT && c.decision.binding() == PATH);
        assert!(c.decision.packet == PACKET && c.decision.role == Role::Status(JOB));
        assert!(c.reply == reply);
    }
}

const JOB: JobRef = JobRef([6; 16]);
const WINDOW: Id = [7; 16];

// Establish the cache invariant with record(), then check one arbitrary
// step from either possible state. No new login or owner traffic.
#[kani::proof]
#[kani::unwind(17)]
fn retry_step_preserves_the_original_decision() {
    let [from, until, ttl, admitted]: [u64; 4] = kani::any();
    kani::assume(from < until && admitted < ttl);
    let at = Duration::from_secs(admitted);
    let mut w = open(1, 2, 0, ttl, WINDOW, JOB.0).unwrap();
    let first = w.status(&2, JOB, at, || unreachable!()).unwrap();
    let reply = Admission::Status(first);
    let mut cache = Login::default();
    let retained = kani::any();
    if retained {
        let mut d = decision();
        d.role = Role::Status(JOB);
        let now = Time {
            elapsed: at,
            unix: Some(from),
        };
        assert!(cache.record(now, d, reply, Some(from..until)) == reply);
    }
    check_cache(&cache, retained, at, from..until, reply);

    // Fractional seconds matter at both boundaries. Since claim,
    // admission, and the lease width are whole seconds, comparing the
    // floor of each sample suffices for the independent reference.
    let sweep = Time {
        elapsed: kani::any(),
        unix: kani::any(),
    };
    let now = Time {
        elapsed: kani::any(),
        unix: kani::any(),
    };
    kani::assume(at <= sweep.elapsed && sweep.elapsed <= now.elapsed);
    let path: u8 = kani::any();
    let attempt: Id = kani::any();
    let packet: [u8; 2] = kani::any();
    let revoked: bool = kani::any();
    let valid = |time: Time| time.unix.is_some_and(|s| from <= s && s < until);
    let survives = retained && sweep.elapsed.as_secs() - admitted < 15 && valid(sweep);
    let exact = path == PATH && attempt == ATTEMPT && packet == PACKET;
    let tick = now.elapsed.as_secs();
    let bound = survives && exact && tick - admitted < 15;
    let disclose = now.unix.is_some_and(|unix| {
        allowed(
            [bound, revoked],
            [2, 1, 2, from, unix, until, 0, ttl, tick],
            [JOB.0, JOB.0, WINDOW, WINDOW],
        )
    });

    w.retire();
    if revoked {
        w.revoke_status();
    }
    cache.expire(sweep, None);
    let response = cache.receive(now, path, (&packet, Msg::Proof(attempt, &packet)));
    let retry = bound && valid(now);
    assert!(response.is_some() == retry);
    let actual = match response {
        Some(Action::Retry(ATTEMPT, Admission::Status(r))) => {
            assert!(r == first);
            w.resolve_status(r, now.elapsed)
        }
        None => None,
        Some(_) => unreachable!(),
    };
    let original = Reply::Summary(JOB, Summary::DispatchPossible);
    assert!(actual == disclose.then_some(original));
    check_cache(&cache, survives, at, from..until, reply);

    kani::cover!(
        disclose && now.elapsed - at == Duration::new(14, 999_999_999),
        "last nanosecond"
    );
    kani::cover!(retry && revoked && tick < ttl, "revocation");
    kani::cover!(
        retry && !revoked && now.elapsed == Duration::from_secs(ttl),
        "lease expiry"
    );
    kani::cover!(
        bound && now.unix == Some(until),
        "certificate expired after sweep"
    );
    kani::cover!(bound && now.unix.is_none(), "lost wall clock after sweep");
    kani::cover!(
        survives && exact && tick - admitted == 15 && valid(now),
        "receipt expired after sweep"
    );
    kani::cover!(
        retained
            && sweep.unix == Some(until)
            && now.unix == Some(from)
            && exact
            && tick - admitted < 15,
        "clock rollback after eviction"
    );
    kani::cover!(
        !retained && exact && valid(sweep) && valid(now) && tick - admitted < 15,
        "absent receipt stays absent"
    );
    kani::cover!(
        path != PATH
            && attempt == ATTEMPT
            && packet == PACKET
            && survives
            && now.elapsed == at
            && valid(now),
        "wrong path"
    );
}

// An authenticated observer has just received a non-welcome decision.
// The dispatch prerequisite is explicit in the fixture. Retirement, like
// revocation, removes its permission to see even the old offset decision.
#[kani::proof]
#[kani::unwind(17)]
fn observer_receipts_follow_the_live_grant() {
    use crate::jobs::ObserverOutcome;
    let ttl = kani::any::<u64>();
    kani::assume(ttl > 0);
    let (mut window, id, job) = Window::dispatched_for_observer(ttl);
    let offsets = kani::any();
    let (outcome, original) = if kani::any() {
        (ObserverOutcome::Busy, LoginReply::Busy)
    } else if kani::any() {
        (ObserverOutcome::Unavailable, LoginReply::Unavailable)
    } else {
        (
            ObserverOutcome::Gap(offsets),
            LoginReply::Jobs(Reply::ObserveGap(job, offsets)),
        )
    };
    let receipt = window
        .observer_receipt(job, outcome, Duration::ZERO)
        .unwrap();
    assert!(window.resolve_observer(receipt, Duration::ZERO) == Some(original));
    let revoked = kani::any();
    let retired = kani::any();
    if revoked {
        window.revoke_observer();
    }
    if retired {
        window.retire();
    }
    let now: Duration = kani::any();
    // The cache already checked the exchange and certificate. Hold
    // those facts true to isolate the grant at the final release.
    let disclose = !retired
        && allowed(
            [true, revoked],
            [2, 1, 2, 10, 10, 20, 0, ttl, now.as_secs()],
            [job.0, job.0, id, id],
        );
    let released = window.resolve_observer(receipt, now);
    assert!(released == disclose.then_some(original));
    kani::cover!(
        disclose && original == LoginReply::Busy,
        "recover occupancy"
    );
    kani::cover!(
        disclose && original == LoginReply::Unavailable,
        "recover offset refusal"
    );
    kani::cover!(
        disclose && matches!(original, LoginReply::Jobs(_)),
        "recover gap"
    );
    kani::cover!(
        revoked && !retired && now.as_secs() < ttl,
        "revoked within lease"
    );
    kani::cover!(
        !revoked && !retired && now.as_secs() == ttl,
        "lease boundary"
    );
    kani::cover!(
        !revoked && retired && now.as_secs() < ttl,
        "retired within lease"
    );
}
