//! Compare status disclosures with a policy that sees only generated
//! events. Synthetic proof bytes stand for a successful verifier result.
//!
//! Fixture: shikaku-lang/shikaku at d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e.
//! From its lean directory: lake env lean --run Main.lean compile ../examples/status.shikaku status.shk
//! Compare with lean/Shikaku/Status.lean (program, cost, decision_iff).

use proptest::prelude::*;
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
use std::time::Duration;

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

fn allowed(subject: u64, job: JobRef, lifetime: u64, t: Sample) -> bool {
    // Follow the entry table in status.shikaku. An error is a broken
    // fixture, never a denial that could make the comparison pass.
    let facts = Facts {
        flags: &[t.bound, t.revoked],
        words: &[
            READER, OWNER, subject, FROM, t.unix, UNTIL, CLAIM, lifetime, t.elapsed,
        ],
        ids: &[job.0, JOB.0, t.window, WINDOW],
    };
    Program::validate(include_bytes!("shikaku/status.shk"))
        .unwrap()
        .evaluate(facts, 34)
        .unwrap()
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
                        allowed(subject, job, lifetime, t),
                        "subject={subject}, job={job:?}, sample={t:?}"
                    );
                }
            }
        }
    }
}

fn receive(login: &mut Login<u8>, now: Time, path: u8, msg: Msg<'_>) -> Option<Action<u8>> {
    let mut buf = [0; MAX_PAYLOAD];
    let bytes = msg.encode(&mut buf).unwrap();
    login.expire(now, None);
    login.receive(now, path, (bytes, parse_jobs(bytes).unwrap()))
}

fn admit(window: &Window<u64, u8>) -> Login<u8> {
    let mut login = Login::default();
    let now = Time {
        elapsed: ns(ADMIT),
        unix: Some(FROM),
    };
    let query = SessionRequest::Jobs(Request::Status(JOB));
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
    let pending = window
        .status(&READER, JOB, now.elapsed, || unreachable!())
        .unwrap();
    let Admission::Status(first) =
        login.record(now, decision, Admission::Status(pending), Some(FROM..UNTIL))
    else {
        panic!("missing receipt");
    };
    assert_eq!(
        window.resolve_status(first, now.elapsed),
        Some(Reply::Summary(JOB, Summary::Pending))
    );
    login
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

fn check(lifetime: u64, steps: &[Step]) {
    let mut original = claimed(WINDOW, lifetime);
    // Reuse the job deliberately to isolate the window check.
    let other = claimed([2; 16], lifetime);
    let mut login = admit(&original);
    assert!(allowed(READER, JOB, lifetime, FIRST));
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
        elapsed += delay;
        let now = Time {
            elapsed: ns(elapsed),
            unix: Some(unix),
        };
        original.expire(now.elapsed);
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
        let disclose = allowed(READER, JOB, lifetime, t);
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

        let path = if change == Path { 2 } else { PATH };
        let attempt = if change == Attempt { [8; 16] } else { ATTEMPT };
        let proof: &[u8] = if change == Packet { b"other" } else { b"proof" };
        let target = if change == Window { &other } else { &original };
        let actual = match receive(&mut login, now, path, Msg::Proof(attempt, proof)) {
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
                allowed(READER, JOB, lifetime, fresh).then_some(Reply::Summary(JOB, summary)),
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

fn step() -> impl Strategy<Value = Step> {
    let delay = prop_oneof![
        Just(0),
        Just(1),
        Just(2 * SEC),
        Just(CACHE - 1),
        Just(CACHE),
        0..4 * SEC
    ];
    let unix = prop_oneof![4 => FROM..UNTIL, 2 => Just(FROM), 1 => Just(FROM-1), 1 => Just(UNTIL)];
    let change = prop_oneof![6 => Just(Exact), 1 => Just(Path), 1 => Just(Attempt), 1 => Just(Packet), 1 => Just(Window)];
    (delay, unix, change, prop::bool::weighted(0.125)).prop_map(|(delay, unix, change, revoke)| {
        Step {
            delay,
            unix,
            change,
            revoke,
        }
    })
}

proptest! {
    #[test]
    fn retry_traces(
        lifetime in prop_oneof![Just(SEC+1), Just(3*SEC), Just(16*SEC), SEC+1..30*SEC],
        steps in prop::collection::vec(step(), 1..=8),
    ) {
        check(lifetime, &steps);
    }
}
