//! Post-authentication decisions. Identity comparison is all the guard
//! needs from the host, so we use byte-sized subjects and bindings.

use super::*;
use shellguard_protocol::pipe::{MAX_ARGS, MAX_SECONDS};

const OWNER: u8 = 1;
const OP: OperationId = OperationId {
    window: [1; 16],
    nonce: [2; 16],
};
const JOB: JobRef = JobRef([3; 16]);
const TOKEN: Id = [4; 16];

fn command(length: u32, seconds: u32) -> Plan {
    Plan::Command(Command {
        id: "x".parse().unwrap(),
        length,
        seconds,
        digest: [0; 32],
    })
}

#[kani::proof]
#[kani::unwind(17)]
fn command_reservation_respects_the_signed_budget() {
    let opened: Duration = kani::any();
    let now: Duration = kani::any();
    kani::assume(opened <= now);
    let end: Duration = kani::any();
    let length: u32 = kani::any();
    let seconds: u32 = kani::any();
    let mut window = Window::<_, u8>::new(OWNER, OP.window, opened);
    let mut guard = window.authorize(&OWNER).unwrap();
    let plan = command(length, seconds);
    let accepted = matches!(
        guard.claim(OP, JOB, plan, now, Some(end)),
        Decision::Proceed(())
    );

    // Compute the latest permitted instant independently of the guard's
    // remaining-time subtraction, including at Duration::MAX.
    let limit = now.saturating_add(Duration::from_secs(seconds.into()));
    let legal = length >= 2 && length <= MAX_ARGS as u32 && seconds > 0 && seconds <= MAX_SECONDS;
    let open = now - opened < Duration::from_secs(60);
    let allowed = legal && open && now < end && end <= limit;
    assert!(accepted == allowed);
    assert!(guard.record.is_some() == allowed);
    if let Some(record) = guard.record {
        assert!(matches!(record.phase, Phase::Staging { deadline, .. } if deadline == end));
    }
    kani::cover!(accepted, "valid reservation");
    kani::cover!(legal && open && end > limit, "budget exceeded");
    kani::cover!(legal && !open && now < end && end <= limit, "closed window");
}

// Enter just after argument verification. The digest and argv are opaque
// here. The upload lease may already have ended when Start arrives.
const END: Duration = Duration::from_secs(60);

fn staged(ready: bool) -> Window<u8, u8> {
    let mut window = Window::new(OWNER, OP.window, Duration::ZERO);
    window.record = Some(Record {
        claimed: Duration::ZERO,
        operation: OP,
        job: JOB,
        plan: command(2, 60),
        phase: Phase::Staging {
            deadline: END,
            generation: 1,
            upload: Some(Upload {
                id: [5; 16],
                binding: 1,
                validity: 0..100,
                until: UPLOAD,
                bytes: Zeroizing::new(alloc::vec![b'x', 0]),
                ready: ready.then_some(TOKEN),
            }),
        },
    });
    window
}

// Kani cannot execute the inline assembly in zeroize 1.9.2. Use its
// portable observer for this harness only. All writes and drops still run.
#[allow(dead_code, reason = "called by Kani through the stub attribute")]
fn observe<T: ?Sized>(value: &T) {
    core::hint::black_box(value);
}

#[kani::proof]
#[kani::stub(zeroize::optimization_barrier, observe)]
#[kani::unwind(17)]
fn start_consumes_only_the_exact_live_plan_once() {
    let ready = kani::any();
    let mut window = staged(ready);
    let now: Duration = kani::any();
    let cancel = kani::any();
    let job = JobRef(kani::any());
    let token: Id = kani::any();

    let mut guard = window.authorize(&OWNER).unwrap();
    if cancel {
        assert!(guard.stop(JOB) == Some(Stop::Cancelled));
    }
    let eligible = ready && !cancel && now < END;
    let allowed = eligible && job == JOB && token == TOKEN;
    let first = guard.start(now, job, token);
    assert!(matches!(first, Decision::Proceed(_)) == allowed);
    assert!(matches!(first, Decision::Reply(LoginReply::Unavailable)) == !allowed);
    if let Decision::Proceed(bytes) = first {
        assert!(bytes.as_slice() == b"x\0");
    }

    // A bad request cannot spend another request's authority. A lost
    // worker reply cannot restore the authority already spent.
    let later = now.saturating_add(kani::any());
    let retry = guard.start(later, JOB, TOKEN);
    assert!(matches!(retry, Decision::Proceed(_)) == (eligible && !allowed && later < END));
    assert!(matches!(retry, Decision::Reply(LoginReply::Jobs(Reply::Known(JOB)))) == allowed);
    assert!(guard.dispatched(JOB).is_some() == (allowed || (eligible && later < END)));
    kani::cover!(allowed && later >= END, "recover the decision after expiry");
    kani::cover!(
        eligible && !allowed && later < END,
        "valid retry after rejection"
    );
    kani::cover!(cancel && ready && now < END, "cancel before Start");
}

#[kani::proof]
#[kani::unwind(17)]
fn status_requires_a_live_reader_at_query_and_delivery() {
    let claimed = Duration::from_secs(10);
    let subject = kani::any();
    let lifetime: Duration = kani::any();
    let Some(mut window) =
        Window::<_, u8>::with_status_reader(OWNER, OP.window, claimed, subject, lifetime)
    else {
        assert!(subject == OWNER || lifetime.is_zero());
        kani::cover!(
            subject == OWNER && !lifetime.is_zero(),
            "owner cannot be a reader"
        );
        return;
    };
    assert!(subject != OWNER && !lifetime.is_zero());
    // Model an already dispatched command. Even sampling its completion
    // is observable to the host and must require a grant.
    window.record = Some(Record {
        claimed,
        operation: OP,
        job: JOB,
        plan: command(2, 60),
        phase: Phase::Spent(Some(TOKEN)),
    });
    let caller = kani::any();
    assert!(window.authorize(&caller).is_some() == (caller == OWNER));
    let job = JobRef(kani::any());
    let now: Duration = kani::any();
    let mut consulted = false;
    let receipt = window.status(&caller, job, now, || {
        consulted = true;
        true
    });

    // Use an absolute upper bound, independently of readable's age check.
    // If it overflows, every representable instant after claim is in range.
    let end = claimed.checked_add(lifetime);
    let live = |at: Duration| at >= claimed && end.is_none_or(|until| at < until);
    let allowed = caller == subject && job == JOB && live(now);
    assert!(consulted == allowed);
    assert!(receipt.is_some() == allowed);
    if let Some(receipt) = receipt {
        let revoke = kani::any();
        if revoke {
            window.revoke_status();
        }
        let at = now.saturating_add(kani::any());
        let reply = window.resolve_status(receipt, at);
        assert!(reply == (!revoke && live(at)).then_some(Reply::Summary(JOB, Summary::Complete)));
        kani::cover!(revoke && live(at), "revoked with time remaining");
        kani::cover!(!revoke && !live(at), "expired in flight");
        kani::cover!(reply.is_some(), "authorized delivery");
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn status_retry_preserves_the_snapshot_but_rechecks_the_grant() {
    const READER: u8 = 2;
    const CLAIM: Duration = Duration::from_secs(10);
    const LEASE: Duration = Duration::from_secs(60);

    // A delayed claim starts the lease at second 10, so it expires at
    // second 70 even though the submission window closes at second 60.
    fn claimed(id: Id, job: JobRef) -> Window<u8, u8> {
        let mut window =
            Window::with_status_reader(OWNER, id, Duration::ZERO, READER, LEASE).unwrap();
        let op = OperationId { window: id, ..OP };
        let plan = Plan::Shell(None, 80, 24);
        let mut guard = window.authorize(&OWNER).unwrap();
        assert!(matches!(
            guard.claim(op, job, plan, CLAIM, None),
            Decision::Proceed(())
        ));
        window
    }

    // The first release succeeded but the client did not receive it.
    // A shell must never consult the command completion callback.
    let mut window = claimed(OP.window, JOB);
    let cached = window
        .status(&READER, JOB, CLAIM, || unreachable!())
        .unwrap();
    let original = Reply::Summary(JOB, Summary::DispatchPossible);
    assert!(window.resolve_status(cached, CLAIM) == Some(original));

    // Another live grant for the same subject cannot release this
    // receipt. Vary each selector independently to check both comparisons.
    let id: Id = kani::any();
    let job = JobRef(kani::any());
    kani::assume(id != OP.window || job != JOB);
    let other = claimed(id, job);
    assert!(other.resolve_status(cached, CLAIM).is_none());
    kani::cover!(id != OP.window && job == JOB, "only the window differs");
    kani::cover!(id == OP.window && job != JOB, "only the job differs");

    // A new query observes retirement. A retry must repeat its earlier
    // snapshot, subject to exactly the same live lease as the new query.
    window.retire();
    let fresh = window
        .status(&READER, JOB, CLAIM, || unreachable!())
        .unwrap();
    let revoke = kani::any();
    if revoke {
        window.revoke_status();
    }
    let at: Duration = kani::any();
    kani::assume(at >= CLAIM);
    let expires = Duration::from_secs(70);
    let live = !revoke && at < expires;
    let retired = Reply::Summary(JOB, Summary::Retired);
    assert!(window.resolve_status(cached, at) == live.then_some(original));
    assert!(window.resolve_status(fresh, at) == live.then_some(retired));
    kani::cover!(live && at >= ADMISSION, "retry after submissions close");
    kani::cover!(revoke && at < expires, "revocation after the first send");
    kani::cover!(!revoke && at == expires, "retry exactly at expiry");
}

#[kani::proof]
#[kani::unwind(17)]
fn shell_retry_cannot_reopen_a_claim_even_after_retirement() {
    let mut window = Window::<_, u8>::new(OWNER, OP.window, Duration::ZERO);
    let plan = Plan::Shell(None, 80, 24);
    let mut guard = window.authorize(&OWNER).unwrap();
    assert!(matches!(
        guard.claim(OP, JOB, plan, Duration::ZERO, None),
        Decision::Proceed(())
    ));
    let retired = kani::any();
    if retired {
        window.retire();
    }

    let op = OperationId {
        window: kani::any(),
        nonce: kani::any(),
    };
    let cols: u16 = kani::any();
    let now: Duration = kani::any();
    let mut guard = window.authorize(&OWNER).unwrap();
    let retry = guard.claim(op, JobRef([9; 16]), Plan::Shell(None, cols, 24), now, None);
    let Decision::Reply(reply) = retry else {
        panic!("second shell dispatch");
    };
    if op == OP {
        let answer = if cols == 80 {
            Reply::Known(JOB)
        } else {
            Reply::Conflict
        };
        assert!(reply == LoginReply::Jobs(answer));
    }
    assert!(guard.lookup(OP, now) == Reply::Known(JOB));
    assert!(guard.dispatched(JOB) == (!retired).then_some(plan));
    assert!(!window.replaceable(now));
    kani::cover!(
        retired && op == OP && cols == 80 && now > ADMISSION,
        "late retry"
    );
    kani::cover!(op == OP && cols != 80, "changed intent");
}

// The cache proof begins just after a command has been dispatched. No
// argument bytes, worker or execution result are needed to check release.
impl Window<u64, u8> {
    pub(crate) fn dispatched_for_observer(ttl: u64) -> (Self, Id, JobRef) {
        let mut window = Self::with_readers(
            1,
            OP.window,
            Duration::ZERO,
            None,
            Some(ObserverPolicy {
                subject: 2,
                lifetime: Duration::from_secs(ttl),
                live_only: false,
            }),
        )
        .unwrap();
        window.record = Some(Record {
            claimed: Duration::ZERO,
            operation: OP,
            job: JOB,
            plan: command(2, 60),
            phase: Phase::Spent(Some(TOKEN)),
        });
        (window, OP.window, JOB)
    }
}
