//! Compare status and observer disclosures with a policy that sees only generated
//! events. Synthetic proof bytes stand for a successful verifier result.
//!
//! Fixture: shikaku-lang/shikaku at d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e.
//! From its lean directory: lake env lean --run Main.lean compile ../examples/status.shikaku status.shk
//! Compare with lean/Shikaku/Status.lean (program, cost, decision_iff).

#[path = "shikaku/peer_slots.rs"]
mod peer_slots;

use shellguard_protocol::{
    Id, LoginReply, MAX_PAYLOAD, Msg, SessionRequest,
    jobs::{JobRef, OperationId, Reply, Request, State, Summary},
    parse_jobs,
    pipe::Command,
};
use shellguard_server::{
    jobs::{Decision, Plan, Window},
    login::{Action, Admission, Login, Time},
};
use shikaku::{Facts, Program};
use std::{sync::LazyLock, time::Duration};

#[path = "shikaku/observer.rs"]
mod observer;

static STATUS: LazyLock<Program<'static>> =
    LazyLock::new(|| Program::validate(include_bytes!("shikaku/status.shk")).unwrap());

const OWNER: u64 = 1;
const READER: u64 = 2;
const WINDOW: Id = [1; 16];
const JOB: JobRef = JobRef([3; 16]);
const ATTEMPT: Id = [5; 16];
const PATH: u8 = 1;

// Tick units are nanoseconds. Keep Unix seconds on a separate clock.
const SEC: u64 = 1_000_000_000;
const CLAIM: u64 = 7 * SEC;
const ADMIT: u64 = CLAIM + SEC;
const DEADLINE: u64 = ADMIT + 2 * SEC;
const CACHE: u64 = 15 * SEC;
const FROM: u64 = 100;
const UNTIL: u64 = 500;

fn ns(n: u64) -> Duration {
    Duration::from_nanos(n)
}

#[derive(Clone, Copy, Debug)]
struct Sample {
    bound: bool,
    revoked: bool,
    window: Id,
    elapsed: u64,
    unix: u64,
}

const FIRST: Sample = Sample {
    bound: true,
    revoked: false,
    window: WINDOW,
    elapsed: ADMIT,
    unix: FROM,
};

fn allowed(owner: u64, subject: u64, job: JobRef, lifetime: u64, t: Sample) -> bool {
    grant_allowed(READER, owner, subject, job, lifetime, t)
}

fn grant_allowed(
    reader: u64,
    owner: u64,
    subject: u64,
    job: JobRef,
    lifetime: u64,
    t: Sample,
) -> bool {
    // Follow the entry table in status.shikaku. An error is a broken
    // fixture, never a denial that could make the comparison pass.
    let facts = Facts {
        flags: &[t.bound, t.revoked],
        words: &[
            reader, owner, subject, FROM, t.unix, UNTIL, CLAIM, lifetime, t.elapsed,
        ],
        ids: &[job.0, JOB.0, t.window, WINDOW],
    };
    STATUS.evaluate(facts, 34).unwrap()
}

fn claimed(id: Id, lifetime: u64) -> Window<u64, u8> {
    let mut window =
        Window::with_status_reader(OWNER, id, Duration::ZERO, READER, ns(lifetime)).unwrap();
    let op = OperationId {
        window: id,
        nonce: [6; 16],
    };
    let (spec, _) = Command::encode_bytes("demo".parse().unwrap(), &[b"true"], 90).unwrap();
    assert!(matches!(
        window.authorize(&OWNER).unwrap().claim(
            op,
            JOB,
            Plan::Command(spec),
            ns(CLAIM),
            Some(ns(DEADLINE))
        ),
        Decision::Proceed(())
    ));
    window
}

#[test]
fn enrollment_requires_a_distinct_reader_and_nonempty_lease() {
    // At claim time all other conditions hold. Vary the grant's owner
    // independently of the subject presenting the request.
    let at_claim = Sample {
        elapsed: CLAIM,
        ..FIRST
    };
    for owner in [OWNER, READER] {
        for lifetime in [0, 1] {
            let enrolled = Window::<_, u8>::with_status_reader(
                owner,
                WINDOW,
                Duration::ZERO,
                READER,
                ns(lifetime),
            );
            assert_eq!(
                enrolled.is_some(),
                allowed(owner, READER, JOB, lifetime, at_claim),
                "owner={owner}, lifetime={lifetime}"
            );
        }
    }
}

#[test]
fn admission_boundaries() {
    let lifetime = 10 * SEC;
    let end = CLAIM + lifetime;
    let mut w = claimed(WINDOW, lifetime);
    for revoked in [false, true] {
        if revoked {
            w.revoke_status();
        }
        for subject in [READER, OWNER, 3] {
            for job in [JOB, JobRef([4; 16])] {
                for elapsed in [CLAIM - 1, CLAIM, end - 1, end] {
                    let t = Sample {
                        revoked,
                        elapsed,
                        ..FIRST
                    };
                    let receipt = w.status(&subject, job, ns(elapsed), || unreachable!());
                    assert_eq!(
                        receipt.is_some(),
                        allowed(OWNER, subject, job, lifetime, t),
                        "subject={subject}, job={job:?}, sample={t:?}"
                    );
                }
            }
        }
    }
}

fn clock(elapsed: u64, unix: Option<u64>) -> Time {
    Time {
        elapsed: ns(elapsed),
        unix,
    }
}

fn receive(login: &mut Login<u8>, now: Time, path: u8, msg: Msg<'_>) -> Option<Action<u8>> {
    login.expire(now, None);
    receive_after_expiry_check(login, now, path, msg)
}

fn receive_after_expiry_check(
    login: &mut Login<u8>,
    now: Time,
    path: u8,
    msg: Msg<'_>,
) -> Option<Action<u8>> {
    let mut buf = [0; MAX_PAYLOAD];
    let bytes = msg.encode(&mut buf).unwrap();
    login.receive(now, path, (bytes, parse_jobs(bytes).unwrap()))
}

fn verified(request: Request) -> (Login<u8>, shellguard_server::login::Decision<u8>) {
    let mut login = Login::default();
    let now = clock(ADMIT, Some(FROM));
    let query = SessionRequest::Jobs(request);
    let hello = Msg::Hello(ATTEMPT, 0, 0, query);
    let Some(Action::Challenge(offer)) = receive(&mut login, now, PATH, hello) else {
        panic!("missing challenge");
    };
    login.issued(offer, [7; 32], now.elapsed);
    assert!(matches!(
        receive(&mut login, now, PATH, Msg::Proof(ATTEMPT, b"proof")),
        Some(Action::Verify(_))
    ));
    let decision = login.finish(now.elapsed).unwrap();
    (login, decision)
}

fn record_at(window: &Window<u64, u8>, recorded: Time) -> (Login<u8>, Admission) {
    let (mut login, decision) = verified(Request::Status(JOB));
    let pending = window
        .status(&READER, JOB, ns(ADMIT), || unreachable!())
        .unwrap();
    let reply = login.record(
        recorded,
        decision,
        Admission::Status(pending),
        Some(FROM..UNTIL),
    );
    (login, reply)
}

fn admit(window: &Window<u64, u8>) -> Login<u8> {
    let now = clock(ADMIT, Some(FROM));
    let (login, Admission::Status(first)) = record_at(window, now) else {
        panic!("missing receipt");
    };
    assert_eq!(
        window.resolve_status(first, now.elapsed),
        Some(Reply::Summary(JOB, Summary::Pending))
    );
    login
}

#[test]
fn certificate_can_expire_before_the_first_reply() {
    let lifetime = 20 * SEC;
    let window = claimed(WINDOW, lifetime);
    // The query was valid at FIRST. The dispatcher samples both clocks
    // again at record(), whose return value drives the very first send.
    let elapsed = ADMIT + 1;
    let bounds = [
        Some(FROM - 1),
        Some(FROM),
        Some(UNTIL - 1),
        Some(UNTIL),
        None,
    ];
    for unix in bounds {
        let recorded = clock(elapsed, unix);
        let permit = unix.is_some_and(|unix| {
            let t = Sample {
                unix,
                elapsed,
                ..FIRST
            };
            allowed(OWNER, READER, JOB, lifetime, t)
        });
        let (mut login, first) = record_at(&window, recorded);
        if permit {
            let Admission::Status(receipt) = first else {
                panic!("lost first reply")
            };
            assert_eq!(
                window.resolve_status(receipt, recorded.elapsed),
                Some(Reply::Summary(JOB, Summary::Pending))
            );
        } else {
            assert_eq!(first, Admission::Reply(LoginReply::Denied), "unix={unix:?}");
        }

        // A clock correction must not resurrect a rejected snapshot.
        let retry = clock(elapsed + 1, Some(FROM));
        let action = receive(&mut login, retry, PATH, Msg::Proof(ATTEMPT, b"proof"));
        if permit {
            assert!(matches!(action, Some(Action::Retry(ATTEMPT, cached)) if cached == first));
        } else {
            assert!(action.is_none(), "cached a refused snapshot at {unix:?}");
        }
    }
}

#[test]
fn retry_rechecks_time_after_housekeeping() {
    let lifetime = 20 * SEC;
    let window = claimed(WINDOW, lifetime);
    for (delay, unix) in [(CACHE - 1, FROM), (CACHE, FROM), (1, UNTIL), (1, FROM - 1)] {
        let mut login = admit(&window);
        let elapsed = ADMIT + delay;
        // sgd calls expire() and receive() with separate clock readings.
        login.expire(clock(elapsed - 1, Some(FROM)), None);
        let sample = Sample {
            elapsed,
            unix,
            bound: delay < CACHE,
            ..FIRST
        };
        let now = clock(elapsed, Some(unix));
        let action =
            receive_after_expiry_check(&mut login, now, PATH, Msg::Proof(ATTEMPT, b"proof"));
        if allowed(OWNER, READER, JOB, lifetime, sample) {
            assert!(matches!(
                action,
                Some(Action::Retry(ATTEMPT, Admission::Status(_)))
            ));
        } else {
            assert!(action.is_none(), "stale retry at {sample:?}");
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Change {
    Exact,
    Path,
    Attempt,
    Packet,
    Window,
}

use Change::*;

#[derive(Clone, Copy, Debug)]
struct Step {
    delay: u64,
    unix: u64,
    change: Change,
    revoke: bool,
}

fn retry(login: &mut Login<u8>, now: Time, change: Change) -> Option<Action<u8>> {
    let path = if change == Path { 2 } else { PATH };
    let attempt = if change == Attempt { [8; 16] } else { ATTEMPT };
    let proof: &[u8] = if change == Packet { b"other" } else { b"proof" };
    receive(login, now, path, Msg::Proof(attempt, proof))
}

fn check(lifetime: u64, steps: &[Step]) {
    let mut original = claimed(WINDOW, lifetime);
    // Reuse the job deliberately to isolate the window check.
    let other = claimed([2; 16], lifetime);
    let mut login = admit(&original);
    assert!(allowed(OWNER, READER, JOB, lifetime, FIRST));
    let mut elapsed = ADMIT;
    let mut revoked = false;
    let mut retained = true;
    for &Step {
        delay,
        unix,
        change,
        revoke,
    } in steps
    {
        let previous = elapsed;
        elapsed += delay;
        let now = clock(elapsed, Some(unix));
        // Both inspection paths can report Cancelled from the clock alone.
        // The host needs the transition exactly once to release its buffers.
        assert_eq!(
            original.expire(now.elapsed),
            previous < DEADLINE && elapsed >= DEADLINE
        );
        if revoke {
            original.revoke_status();
        }

        // The oracle models the exchange from its history. No cache hit,
        // grant lookup, or resolution result is an input to Shikaku.
        revoked |= revoke;
        let bound = retained && elapsed - ADMIT < CACHE && matches!(change, Exact | Window);
        let window = if change == Window { [2; 16] } else { WINDOW };
        let t = Sample {
            bound,
            revoked,
            window,
            elapsed,
            unix,
        };
        let disclose = allowed(OWNER, READER, JOB, lifetime, t);
        // Expiration discards the entry even if wall time later moves back.
        retained &= elapsed - ADMIT < CACHE && (FROM..UNTIL).contains(&unix);

        let expected = if disclose {
            // The admission snapshot survives a change to the job phase.
            Some(LoginReply::Jobs(Reply::Summary(JOB, Summary::Pending)))
        } else if bound && retained {
            Some(LoginReply::Denied)
        } else {
            None
        };

        let target = if change == Window { &other } else { &original };
        let actual = match retry(&mut login, now, change) {
            None => None,
            Some(Action::Retry(ATTEMPT, Admission::Status(r))) => Some(
                target
                    .resolve_status(r, now.elapsed)
                    .map_or(LoginReply::Denied, LoginReply::Jobs),
            ),
            Some(_) => panic!("unexpected login action"),
        };
        assert_eq!(actual, expected, "lifetime={lifetime}, {change:?}, {t:?}");

        // A separately authenticated query can see a later state. It
        // does not enter the cache in this experiment. Neither read may
        // consume or renew the owner's reservation.
        if (FROM..UNTIL).contains(&unix) {
            let fresh = Sample {
                elapsed,
                revoked,
                unix,
                ..FIRST
            };
            let summary = if elapsed < DEADLINE {
                Summary::Pending
            } else {
                Summary::Cancelled
            };
            let answer = original
                .status(&READER, JOB, now.elapsed, || unreachable!())
                .and_then(|r| original.resolve_status(r, now.elapsed));
            assert_eq!(
                answer,
                allowed(OWNER, READER, JOB, lifetime, fresh)
                    .then_some(Reply::Summary(JOB, summary)),
                "fresh {fresh:?}"
            );
        }
        let state = if elapsed < DEADLINE {
            State::Reserved(0, (DEADLINE - elapsed) / 1_000_000)
        } else {
            State::Cancelled
        };
        assert_eq!(
            original
                .authorize(&OWNER)
                .unwrap()
                .inspect(JOB, now.elapsed, None),
            Reply::Status(JOB, state)
        );
    }
}

#[test]
fn delivery_boundaries() {
    for lifetime in [SEC + 1, 3 * SEC, 16 * SEC, 20 * SEC] {
        for delay in [0, 1, 2 * SEC - 1, 2 * SEC, CACHE - 1, CACHE] {
            for unix in [FROM - 1, FROM, UNTIL - 1, UNTIL] {
                for change in [Exact, Path, Attempt, Packet, Window] {
                    for revoke in [false, true] {
                        check(
                            lifetime,
                            &[Step {
                                delay,
                                unix,
                                change,
                                revoke,
                            }],
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn every_five_retry_schedule() {
    // Every step attempts delivery. A bad packet leaves the original
    // exchange intact, but an observed certificate expiry evicts it.
    // Starting a second after claim leaves five seconds on this grant.
    let exact = Step {
        delay: 0,
        unix: FROM,
        change: Exact,
        revoke: false,
    };
    let events = [
        exact,
        Step {
            change: Path,
            ..exact
        },
        Step {
            change: Packet,
            ..exact
        },
        Step {
            change: Window,
            ..exact
        },
        Step {
            revoke: true,
            ..exact
        },
        Step {
            unix: UNTIL,
            ..exact
        },
        Step {
            delay: 2 * SEC,
            ..exact
        },
        Step {
            delay: 5 * SEC,
            ..exact
        },
    ];
    for mut n in 0..events.len().pow(5) {
        let steps: [Step; 5] = std::array::from_fn(|_| {
            let event = events[n % events.len()];
            n /= events.len();
            event
        });
        check(6 * SEC, &steps);
    }
}
