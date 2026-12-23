//! The observer has its own credential, dispatch prerequisite and enrollment.
//! Use the fixture only for the grant checks shared with status queries.

use super::*;
use shellguard_server::jobs::{ObserverOutcome, ObserverPolicy};

const OBSERVER: u64 = 3;
const AVAILABLE: [u64; 2] = [64, 8];
const OTHER: JobRef = JobRef([4; 16]);

fn dispatched(id: Id, lifetime: u64, live_only: bool) -> Window<u64, u8> {
    let mut w = Window::with_readers(
        OWNER,
        id,
        Duration::ZERO,
        Some((READER, ns(30 * SEC))),
        Some(ObserverPolicy {
            subject: OBSERVER,
            lifetime: ns(lifetime),
            live_only,
        }),
    )
    .unwrap();
    let op = OperationId {
        window: id,
        nonce: [6; 16],
    };
    let (spec, argv) = Command::encode_bytes("demo".parse().unwrap(), &[b"true"], 90).unwrap();
    let now = clock(CLAIM, Some(FROM));
    let mut owner = w.authorize(&OWNER).unwrap();
    assert!(matches!(
        owner.claim(
            op,
            JOB,
            Plan::Command(spec),
            now.elapsed,
            Some(ns(DEADLINE))
        ),
        Decision::Proceed(())
    ));
    let upload = [7; 16];
    let ready = [8; 16];
    let stage = Request::Stage(JOB, 0, spec.length, spec.digest);
    owner
        .stage(now.elapsed, stage, upload, PATH, FROM..UNTIL)
        .unwrap();
    assert_eq!(
        w.part(now, PATH, JOB, upload, (0, &argv), || Some(ready)),
        Some(spec.length)
    );
    // A status reader can see Pending before dispatch. The observer
    // cannot access output until the owner spends the start decision.
    assert!(
        w.status(&READER, JOB, now.elapsed, || unreachable!())
            .is_some()
    );
    assert!(!w.observer_live(JOB, now.elapsed));
    assert!(matches!(
        w.authorize(&OWNER).unwrap().start(now.elapsed, JOB, ready),
        Decision::Proceed(_)
    ));
    w
}

#[test]
fn observer_admission_and_release() {
    let ttl = 10 * SEC;
    let end = CLAIM + ttl;
    let mut w = dispatched(WINDOW, ttl, true);
    assert!(
        w.status(&OBSERVER, JOB, ns(ADMIT), || unreachable!())
            .is_none()
    );
    for revoked in [false, true] {
        if revoked {
            w.revoke_observer();
        }
        for elapsed in [CLAIM - 1, CLAIM, end - 1, end] {
            let sample = Sample {
                elapsed,
                revoked,
                ..FIRST
            };
            for job in [JOB, OTHER] {
                for subject in [OBSERVER, OWNER, READER] {
                    let permit = grant_allowed(OBSERVER, OWNER, subject, job, ttl, sample);
                    let mut sampled = false;
                    let floor = w.observer_floor(&subject, job, ns(elapsed), || {
                        sampled = true;
                        [5, 3]
                    });
                    assert_eq!(sampled, permit);
                    assert_eq!(floor, permit.then_some([5, 3]));
                }
                // At each send the attachment already identifies its subject.
                assert_eq!(
                    w.observer_live(job, ns(elapsed)),
                    grant_allowed(OBSERVER, OWNER, OBSERVER, job, ttl, sample)
                );
            }
        }
        assert!(w.status(&READER, JOB, ns(ADMIT), || false).is_some());
    }
}

#[test]
fn observer_commit_rechecks_the_grant() {
    let ttl = 3 * SEC;
    for elapsed in [CLAIM + ttl - 1, CLAIM + ttl] {
        for revoked in [false, true] {
            let mut w = dispatched(WINDOW, ttl, true);
            // A refused preview at the earlier offsets must have no effect.
            assert_eq!(
                w.observer_floor(&OBSERVER, JOB, ns(ADMIT), || [5, 3]),
                Some([5, 3])
            );
            let ends = [11, 7];
            assert_eq!(
                w.observer_floor(&OBSERVER, JOB, ns(ADMIT + 1), || ends),
                Some(ends)
            );
            if revoked {
                w.revoke_observer();
            }
            let sample = Sample {
                elapsed,
                revoked,
                ..FIRST
            };
            let permit = grant_allowed(OBSERVER, OWNER, OBSERVER, JOB, ttl, sample);
            assert_eq!(
                w.authorize_observe(&OBSERVER, JOB, ns(elapsed), || ends),
                permit.then_some(ends)
            );
            // A new preview may not lower or advance a committed cutoff.
            assert_eq!(
                w.observer_floor(&OBSERVER, JOB, ns(elapsed), || [15, 9]),
                permit.then_some(ends)
            );
        }
    }
}

#[test]
fn observer_receipt_retries() {
    // The lease or the receipt can expire first. Exercise each boundary
    // independently and change one component of the original exchange.
    for ttl in [3 * SEC, 20 * SEC] {
        let other = dispatched([2; 16], ttl, false);
        for delay in [0, 2 * SEC - 1, 2 * SEC, CACHE - 1, CACHE] {
            for unix in [FROM - 1, FROM, UNTIL - 1, UNTIL] {
                for change in [Exact, Path, Attempt, Packet, Window] {
                    for revoked in [false, true] {
                        let step = Step {
                            delay,
                            unix,
                            change,
                            revoke: revoked,
                        };
                        for (outcome, expected) in [
                            (
                                ObserverOutcome::Gap(AVAILABLE),
                                LoginReply::Jobs(Reply::ObserveGap(JOB, AVAILABLE)),
                            ),
                            (ObserverOutcome::Busy, LoginReply::Busy),
                            (ObserverOutcome::Unavailable, LoginReply::Unavailable),
                        ] {
                            check_receipt(ttl, step, &other, outcome, expected);
                        }
                    }
                }
            }
        }
    }
}

fn check_receipt(
    ttl: u64,
    step: Step,
    other: &Window<u64, u8>,
    outcome: ObserverOutcome,
    original: LoginReply,
) {
    let Step {
        delay,
        unix,
        change,
        revoke,
    } = step;
    let mut w = dispatched(WINDOW, ttl, false);
    let initial = clock(ADMIT, Some(FROM));
    let (mut login, decision) = verified(Request::Observe(JOB, [Some(0), None]));
    assert!(w.is_observer(&OBSERVER, JOB, initial.elapsed));
    let receipt = w.observer_receipt(JOB, outcome, initial.elapsed).unwrap();
    let response = login.record(
        initial,
        decision,
        Admission::Observer(receipt),
        Some(FROM..UNTIL),
    );
    assert_eq!(response, Admission::Observer(receipt));
    assert_eq!(w.resolve_observer(receipt, initial.elapsed), Some(original));

    // A status revocation alone does not invalidate the independent
    // observer grant. The daemon signal revokes both portable grants.
    w.revoke_status();
    if revoke {
        w.revoke_observer();
    }
    let elapsed = ADMIT + delay;
    let bound = delay < CACHE && matches!(change, Exact | Window);
    let sample = Sample {
        bound,
        revoked: revoke,
        elapsed,
        unix,
        window: if change == Window { [2; 16] } else { WINDOW },
    };
    let disclose = grant_allowed(OBSERVER, OWNER, OBSERVER, JOB, ttl, sample);
    let expected = if disclose {
        Some(original)
    } else if bound && (FROM..UNTIL).contains(&unix) {
        Some(LoginReply::Denied)
    } else {
        None
    };

    let now = clock(elapsed, Some(unix));
    let target = if change == Window { other } else { &w };
    let actual = match retry(&mut login, now, change) {
        None => None,
        Some(Action::Retry(ATTEMPT, Admission::Observer(r))) => {
            assert_eq!(r, receipt);
            Some(
                target
                    .resolve_observer(r, now.elapsed)
                    .unwrap_or(LoginReply::Denied),
            )
        }
        Some(_) => panic!("unexpected observer login action"),
    };
    assert_eq!(actual, expected, "ttl={ttl}, {step:?}");
}
