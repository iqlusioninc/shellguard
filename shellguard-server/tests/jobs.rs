//! Drive both endpoints with a virtual clock. The dispatch counter sits in
//! the host callback, outside the decision record and the pipe state machine.

use anyhow::{Result, bail};
use shellguard_client::jobs::Upload;
use shellguard_protocol::{
    Delivery, Hash, Id, LoginReply, MAX_INPUT, MAX_PAYLOAD, Msg, SessionRequest,
    jobs::{JobRef, OperationId, Reply, Request, State, Summary},
    pipe::{Command, Exit, MAX_ARGS, Output},
};
use shellguard_server::{
    jobs::{Decision, Plan, Stop as StopAction, Window},
    login::{Action, Admission, Login, Time},
    pipe::{Job, Process, Transfer},
};
use std::{collections::VecDeque, time::Duration};

const OP: OperationId = OperationId {
    window: [1; 16],
    nonce: [2; 16],
};
const JOB: JobRef = JobRef([3; 16]);
const UPLOAD: Id = [4; 16];
const READY: Id = [5; 16];
const PATH: Hash = [6; 32];
const OWNER: u8 = 7;
const ZERO: Duration = Duration::ZERO;
const DEADLINE: Duration = Duration::from_secs(90);

fn reserve(spec: Command) -> Window<u8, Hash> {
    let mut window = Window::new(OWNER, OP.window, ZERO);
    assert!(matches!(
        window
            .authorize(&OWNER)
            .unwrap()
            .claim(OP, JOB, Plan::Command(spec), ZERO, Some(DEADLINE)),
        Decision::Proceed(())
    ));
    window
}

#[test]
fn status_is_scoped_to_the_claim_and_rechecked_on_delivery() -> Result<()> {
    const READER: u8 = 8;
    let ttl = Duration::from_secs(10);
    let claim = Duration::from_secs(35);
    let end = claim + ttl;
    let make = Window::<u8, Hash>::with_status_reader;
    assert!(make(OWNER, OP.window, ZERO, OWNER, ttl).is_none());
    assert!(make(OWNER, OP.window, ZERO, READER, ZERO).is_none());
    let mut w = make(OWNER, OP.window, ZERO, READER, ttl).unwrap();
    assert!(w.authorize(&READER).is_none());
    assert!(w.status(&READER, JOB, claim, || unreachable!()).is_none());
    let (spec, argv) = Command::encode_bytes("demo".parse().unwrap(), &[b"true"], 90)?;
    let reserve = |w: &mut Window<u8, Hash>, now| {
        w.authorize(&OWNER)
            .unwrap()
            .claim(OP, JOB, Plan::Command(spec), now, Some(DEADLINE))
    };
    assert!(matches!(reserve(&mut w, claim), Decision::Proceed(())));
    for key in [OWNER, 9] {
        assert!(w.status(&key, JOB, claim, || unreachable!()).is_none());
    }
    assert!(
        w.status(&READER, JobRef(READY), claim, || unreachable!())
            .is_none()
    );
    assert!(w.status(&READER, JOB, ZERO, || unreachable!()).is_none());
    let receipt = w.status(&READER, JOB, claim, || unreachable!()).unwrap();
    let pending = Some(Reply::Summary(JOB, Summary::Pending));
    assert_eq!(w.resolve_status(receipt, claim), pending);
    let mut other = make(OWNER, [77; 16], ZERO, READER, ttl).unwrap();
    let op = OperationId {
        window: [77; 16],
        ..OP
    };
    assert!(matches!(
        other
            .authorize(&OWNER)
            .unwrap()
            .claim(op, JOB, Plan::Command(spec), claim, Some(DEADLINE)),
        Decision::Proceed(())
    ));
    assert!(other.resolve_status(receipt, claim).is_none());

    w.authorize(&OWNER)
        .unwrap()
        .stage(claim, stage(spec), UPLOAD, PATH, 0..100)
        .unwrap();
    assert_eq!(
        w.part(
            Time {
                elapsed: claim,
                unix: Some(1)
            },
            PATH,
            JOB,
            UPLOAD,
            (0, &argv),
            || Some(READY)
        ),
        Some(spec.length)
    );
    assert_eq!(
        w.status(&READER, JOB, claim, || unreachable!()),
        Some(receipt)
    );
    let last = end - Duration::from_nanos(1);
    assert!(matches!(
        reserve(&mut w, last),
        Decision::Reply(LoginReply::Jobs(Reply::Known(JOB)))
    ));
    assert!(matches!(
        w.authorize(&OWNER).unwrap().start(last, JOB, READY),
        Decision::Proceed(_)
    ));
    assert_eq!(w.resolve_status(receipt, last), pending);
    let progress = w.status(&READER, JOB, last, || false).unwrap();
    assert_eq!(
        w.resolve_status(progress, last),
        Some(Reply::Summary(JOB, Summary::DispatchPossible))
    );
    assert!(w.status(&OWNER, JOB, last, || unreachable!()).is_none());
    let complete = w.status(&READER, JOB, last, || true).unwrap();
    assert_eq!(
        w.resolve_status(complete, last),
        Some(Reply::Summary(JOB, Summary::Complete))
    );
    assert!(w.status(&READER, JOB, end, || unreachable!()).is_none());
    assert!(w.resolve_status(complete, end).is_none());
    w.revoke_status();
    assert!(w.resolve_status(receipt, last).is_none());
    // Even a nested diagnostic must not bypass the live disclosure check.
    assert_eq!(format!("{receipt:?}"), "StatusReceipt { .. }");
    assert_eq!(format!("{complete:#?}"), "StatusReceipt { .. }");
    assert_eq!(
        format!("{:?}", Admission::Status(receipt)),
        format!("{:?}", Admission::Status(complete))
    );
    assert!(w.status(&READER, JOB, last, || unreachable!()).is_none());
    assert!(w.authorize(&READER).is_none());
    assert_eq!(
        w.authorize(&OWNER).unwrap().dispatched(JOB),
        Some(Plan::Command(spec))
    );
    Ok(())
}

#[test]
fn status_never_polls_the_worker_for_a_shell_or_cancelled_reservation() -> Result<()> {
    let (spec, _) = Command::encode_bytes("demo".parse().unwrap(), &[b"true"], 90)?;
    for (plan, deadline, expected) in [
        (Plan::Command(spec), Some(DEADLINE), Summary::Cancelled),
        (Plan::Shell(None, 80, 24), None, Summary::Retired),
    ] {
        let mut w =
            Window::<u8, Hash>::with_status_reader(OWNER, OP.window, ZERO, 8, DEADLINE).unwrap();
        let mut guard = w.authorize(&OWNER).unwrap();
        assert!(matches!(
            guard.claim(OP, JOB, plan, ZERO, deadline),
            Decision::Proceed(())
        ));
        assert!(guard.stop(JOB).is_some());
        let receipt = w.status(&8, JOB, ZERO, || unreachable!()).unwrap();
        assert_eq!(
            w.resolve_status(receipt, ZERO),
            Some(Reply::Summary(JOB, expected))
        );
    }
    Ok(())
}

fn stage(spec: Command) -> Request {
    Request::Stage(JOB, 0, spec.length, spec.digest)
}

#[test]
fn reader_replies_hide_upload_progress_and_survive_owner_start() -> Result<()> {
    const READER: u8 = 8;
    const ATTEMPT: Id = [9; 16];
    const READER_PATH: Hash = [13; 32];
    const NOW: Time = Time {
        elapsed: ZERO,
        unix: Some(1),
    };

    // Hold the reader exchange and clock fixed. Only the owner changes
    // the argument bytes, the ready token, and when the upload finishes.
    fn trace(arg: &[u8], token: Id, ready_before_query: bool) -> Result<[Vec<u8>; 2]> {
        let mut w = Window::with_status_reader(OWNER, OP.window, ZERO, READER, DEADLINE).unwrap();
        let (spec, bytes) = Command::encode_bytes("demo".parse().unwrap(), &[arg], 90)?;
        let mut owner = w.authorize(&OWNER).unwrap();
        assert!(matches!(
            owner.claim(OP, JOB, Plan::Command(spec), ZERO, Some(DEADLINE)),
            Decision::Proceed(())
        ));
        owner
            .stage(ZERO, stage(spec), UPLOAD, PATH, 0..100)
            .unwrap();
        let upload = |w: &mut Window<u8, Hash>| {
            assert_eq!(
                w.part(NOW, PATH, JOB, UPLOAD, (0, &bytes), || Some(token)),
                Some(spec.length)
            );
        };
        let state = if ready_before_query {
            upload(&mut w);
            State::Ready(token, 90_000)
        } else {
            State::Reserved(1, 90_000)
        };
        assert_eq!(
            w.authorize(&OWNER).unwrap().inspect(JOB, ZERO, None),
            Reply::Status(JOB, state)
        );

        // Use the production cache with synthetic proof bytes. Compare the
        // entire encoded login response, including its marker and length.
        let mut cache = Login::default();
        let mut packet = [0; MAX_PAYLOAD];
        let query = SessionRequest::Jobs(Request::Status(JOB));
        let hello = Msg::Hello(ATTEMPT, 0, 0, query);
        let Some(Action::Challenge(offer)) =
            cache.receive(NOW, READER_PATH, (hello.encode(&mut packet)?, hello))
        else {
            bail!("missing challenge");
        };
        cache.issued(offer, [10; 32], ZERO);
        let proof = || Msg::Proof(ATTEMPT, b"proof");
        let exact = proof().encode(&mut packet)?;
        assert!(matches!(
            cache.receive(NOW, READER_PATH, (exact, proof())),
            Some(Action::Verify(_))
        ));
        let decision = cache.finish(ZERO).unwrap();
        let pending = w.status(&READER, JOB, ZERO, || unreachable!()).unwrap();
        let first = cache.record(NOW, decision, Admission::Status(pending), Some(0..100));
        let encode = |w: &Window<u8, Hash>, admission| -> Result<Vec<u8>> {
            let Admission::Status(receipt) = admission else {
                bail!("missing status receipt");
            };
            let reply = w.resolve_status(receipt, ZERO).unwrap();
            assert_eq!(reply, Reply::Summary(JOB, Summary::Pending));
            let msg = Msg::Login(ATTEMPT, LoginReply::Jobs(reply));
            Ok(msg.encode(&mut [0; MAX_PAYLOAD])?.to_vec())
        };
        let lost = encode(&w, first)?;

        // The owner can still dispatch the exact signed arguments. A
        // fresh query can now distinguish dispatch from staging, but a
        // retry of the lost response must preserve the earlier snapshot.
        if !ready_before_query {
            upload(&mut w);
        }
        let Decision::Proceed(argv) = w.authorize(&OWNER).unwrap().start(ZERO, JOB, token) else {
            bail!("reader changed dispatch");
        };
        assert_eq!(argv.as_slice(), bytes.as_slice());
        let fresh = w.status(&READER, JOB, ZERO, || false).unwrap();
        assert_eq!(
            w.resolve_status(fresh, ZERO),
            Some(Reply::Summary(JOB, Summary::DispatchPossible))
        );
        let Some(Action::Retry(ATTEMPT, retry)) = cache.receive(NOW, READER_PATH, (exact, proof()))
        else {
            bail!("lost the original reader decision");
        };
        let recovered = encode(&w, retry)?;
        assert_eq!(lost, recovered);
        assert_eq!(
            w.authorize(&OWNER).unwrap().dispatched(JOB),
            Some(Plan::Command(spec))
        );
        Ok([lost, recovered])
    }

    let reserved = trace(b"true", READY, false)?;
    for arg in [b"true".as_slice(), b"false"] {
        for token in [READY, [11; 16]] {
            assert_eq!(trace(arg, token, true)?, reserved);
        }
    }
    Ok(())
}

#[test]
fn maximum_upload_fits_the_original_lease_despite_a_gap_and_lost_final_ack() -> Result<()> {
    const RTT: Duration = Duration::from_millis(450);
    const TICK: Duration = Duration::from_millis(3);
    let (spec, argv) =
        Command::encode_bytes("demo".parse().unwrap(), &[&[b'x'; MAX_ARGS - 1]], 90)?;
    assert_eq!(spec.length as usize, MAX_ARGS);
    let mut window = reserve(spec);
    let mut guard = window.authorize(&OWNER).unwrap();
    assert_eq!(
        guard.stage(ZERO, stage(spec), UPLOAD, PATH, 0..100),
        Some(Reply::Upload(JOB, UPLOAD, 1))
    );
    let mut client = Upload::new(JOB, UPLOAD, PATH, argv.into())?;
    let mut acks = VecDeque::new();
    let mut lost_part = false;
    let mut lost_ack = false;
    let mut freezes = 0;
    let mut elapsed = ZERO;
    loop {
        // A fixed one-way delay preserves send order. The Stage reply
        // already used half an RTT of the server's lease before tick zero.
        client.transmit(elapsed, |path, msg| {
            let Msg::JobPart(job, id, offset, part) = msg else {
                unreachable!()
            };
            if offset == MAX_INPUT as u32 && !lost_part {
                lost_part = true;
            } else {
                let time = Time {
                    elapsed: elapsed + RTT,
                    unix: Some(42),
                };
                if let Some(end) = window.part(time, path, job, id, (offset, part), || {
                    freezes += 1;
                    Some(READY)
                }) {
                    if end == spec.length && !lost_ack {
                        lost_ack = true;
                    } else {
                        acks.push_back((elapsed + RTT, Msg::JobAck(job, id, end)));
                    }
                }
            }
            Ok(Delivery::Sent(path))
        })?;
        if acks.front().is_some_and(|(due, _)| *due <= elapsed)
            && let Some((_, ack)) = acks.pop_front()
            && client.accept(elapsed, PATH, Some(PATH), ack)?
        {
            break;
        }
        elapsed += TICK;
    }
    assert!(lost_part && lost_ack);
    eprintln!(
        "Stage to final ACK at {RTT:?} RTT with two losses took {:?}",
        elapsed + RTT / 2
    );
    assert!(elapsed + RTT / 2 < Duration::from_secs(15), "{elapsed:?}");
    assert_eq!(freezes, 1);
    let guard = window.authorize(&OWNER).unwrap();
    assert_eq!(guard.dispatched(JOB), None);
    assert!(matches!(
        guard.inspect(JOB, elapsed + RTT / 2, None),
        Reply::Status(JOB, State::Ready(READY, _))
    ));
    Ok(())
}

struct Running;

impl Process for Running {
    fn write(&mut self, _: &[u8]) -> Result<Transfer> {
        panic!("unexpected stdin")
    }
    fn close_input(&mut self) {}
    fn read(&mut self, _: Output, _: &mut [u8]) -> Result<Transfer> {
        Ok(Transfer::Pending)
    }
    fn try_wait(&mut self) -> Result<Option<Exit>> {
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Retry,
    Upload,
    Start,
    LostWorkerReply,
    ExpiredGrant,
    Stop,
    Discard,
    Advance,
}

#[test]
fn every_five_step_schedule_spends_at_most_one_start_and_one_handoff() -> Result<()> {
    use Step::*;
    let choices = [
        Retry,
        Upload,
        Start,
        LostWorkerReply,
        ExpiredGrant,
        Stop,
        Discard,
        Advance,
    ];
    let (spec, _) = Command::encode_bytes("demo".parse().unwrap(), &[b"cat"], 90)?;
    for mut n in 0..choices.len().pow(5) {
        let steps: [Step; 5] = std::array::from_fn(|_| {
            let step = choices[n % choices.len()];
            n /= choices.len();
            step
        });
        run_trace(spec, steps)?;
    }
    Ok(())
}

fn run_trace(spec: Command, steps: [Step; 5]) -> Result<()> {
    use Step::*;
    let mut window = reserve(spec);
    let mut job = Job::staged(spec, ZERO)?;
    let mut now = ZERO;
    let mut rights = 0;
    let mut handoffs = 0;
    for step in steps {
        assert!(window.authorize(&0).is_none());
        let mut guard = window.authorize(&OWNER).unwrap();
        match step {
            Retry => {
                assert!(matches!(
                    guard.claim(
                        OP,
                        JobRef([9; 16]),
                        Plan::Command(spec),
                        now,
                        Some(DEADLINE)
                    ),
                    Decision::Reply(LoginReply::Jobs(Reply::Known(JOB)))
                ));
                let changed = Command {
                    seconds: 91,
                    ..spec
                };
                assert_eq!(
                    guard.prior(OP, Plan::Command(changed), now),
                    Some(LoginReply::Jobs(Reply::Conflict))
                );
            }
            Upload => {
                let _ = guard.stage(now, stage(spec), UPLOAD, PATH, 0..1000);
                let time = Time {
                    elapsed: now,
                    unix: Some(now.as_secs()),
                };
                let _ = window.part(time, PATH, JOB, UPLOAD, (0, b"cat\0"), || Some(READY));
            }
            Start | LostWorkerReply | ExpiredGrant => {
                if let Decision::Proceed(bytes) = guard.start(now, JOB, READY) {
                    rights += 1;
                    assert!(
                        job.start_staged(
                            &bytes,
                            || Ok(now),
                            || step != ExpiredGrant,
                            |command, args, deadline| {
                                handoffs += 1;
                                assert_eq!(
                                    (command, args, deadline),
                                    (spec, &b"cat\0"[..], DEADLINE)
                                );
                                assert!(now < deadline);
                                if step == LostWorkerReply {
                                    bail!("uncertain dispatch");
                                }
                                Ok(Some(Running))
                            }
                        ),
                        "{steps:?}"
                    );
                    assert!(matches!(
                        guard.start(now, JOB, READY),
                        Decision::Reply(LoginReply::Jobs(Reply::Known(JOB)))
                    ));
                }
            }
            Stop => {
                if guard.stop(JOB) == Some(StopAction::Command) {
                    job.request_stop();
                }
            }
            Discard => {
                let _ = guard.discard(JOB, job.status().exit.is_some());
            }
            Advance => {
                now += Duration::from_secs(60);
                window.expire(now);
                if rights > 0 {
                    job.poll(|| Ok(now), || true, |_, _, _| panic!("poll launched a job"));
                }
            }
        }
        let guard = window.authorize(&OWNER).unwrap();
        assert_eq!(guard.lookup(OP, now), Reply::Known(JOB), "{steps:?}");
        assert!(handoffs <= rights && rights <= 1, "{steps:?}");
    }
    // Check progress independently from snapshots. Only a start after
    // upload and before a stop or the second clock advance can win.
    let mut advances = 0;
    let winner = steps
        .into_iter()
        .take_while(|step| {
            advances += usize::from(*step == Advance);
            *step != Stop && advances < 2
        })
        .skip_while(|step| *step != Upload)
        .find(|step| matches!(step, Start | LostWorkerReply | ExpiredGrant));
    assert_eq!(rights, usize::from(winner.is_some()), "{steps:?}");
    assert_eq!(
        handoffs,
        usize::from(matches!(winner, Some(Start | LostWorkerReply))),
        "{steps:?}"
    );
    Ok(())
}

#[test]
fn output_observer_cursors_floor_gaps_and_revocation_are_independent() -> Result<()> {
    use shellguard_protocol::jobs::{ObserveMessage, ObserveStatus};
    use shellguard_server::{
        jobs::ObserverPolicy,
        pipe::{ObserveOpen, ObserveReceipt},
    };

    const OBSERVER: u8 = 9;
    let ttl = Duration::from_secs(10);
    let mut w = Window::<u8, Hash>::with_readers(
        OWNER,
        OP.window,
        ZERO,
        None,
        Some(ObserverPolicy {
            subject: OBSERVER,
            lifetime: ttl,
            live_only: true,
        }),
    )
    .unwrap();
    let (spec, argv) = Command::encode_bytes("obs".parse().unwrap(), &[b"echo"], 90)?;
    assert!(matches!(
        w.authorize(&OWNER)
            .unwrap()
            .claim(OP, JOB, Plan::Command(spec), ZERO, Some(DEADLINE)),
        Decision::Proceed(())
    ));
    w.authorize(&OWNER)
        .unwrap()
        .stage(ZERO, stage(spec), UPLOAD, PATH, 0..100)
        .unwrap();
    assert_eq!(
        w.part(
            Time {
                elapsed: ZERO,
                unix: Some(1)
            },
            PATH,
            JOB,
            UPLOAD,
            (0, &argv),
            || Some(READY)
        ),
        Some(spec.length)
    );
    assert!(
        w.authorize_observe(&OBSERVER, JOB, ZERO, || [0, 0])
            .is_none()
    );
    assert!(matches!(
        w.authorize(&OWNER).unwrap().start(ZERO, JOB, READY),
        Decision::Proceed(_)
    ));
    // Owner and unauthorized keys cannot open observe.
    assert!(w.authorize_observe(&OWNER, JOB, ZERO, || [0, 0]).is_none());
    assert!(w.authorize_observe(&10, JOB, ZERO, || [0, 0]).is_none());

    struct FixedChild {
        chunks: VecDeque<Vec<u8>>,
        eof: bool,
    }
    impl Process for FixedChild {
        fn write(&mut self, _: &[u8]) -> Result<Transfer> {
            Ok(Transfer::Closed)
        }
        fn close_input(&mut self) {}
        fn read(&mut self, stream: Output, buf: &mut [u8]) -> Result<Transfer> {
            if stream == Output::Stderr {
                return Ok(if self.eof {
                    Transfer::Closed
                } else {
                    Transfer::Pending
                });
            }
            if let Some(chunk) = self.chunks.pop_front() {
                buf[..chunk.len()].copy_from_slice(&chunk);
                Ok(Transfer::Progress(chunk.len()))
            } else if self.eof {
                Ok(Transfer::Closed)
            } else {
                Ok(Transfer::Pending)
            }
        }
        fn try_wait(&mut self) -> Result<Option<Exit>> {
            Ok(self.eof.then_some(Exit::Code(0)))
        }
    }

    // Retain only 10 bytes per stream for observers.
    let mut job = Job::staged_with_observer_log(spec, ZERO, 10)?;
    assert!(job.start_staged(
        &argv,
        || Ok(ZERO),
        || true,
        |_, _, _| Ok(Some(FixedChild {
            chunks: VecDeque::from([b"01234".to_vec(), b"56789".to_vec()]),
            eof: false,
        })),
    ));
    job.poll(|| Ok(ZERO), || true, |_, _, _| unreachable!());
    // The primary ACK and the observer's admission offset are independent.
    let mut primary_out = Vec::new();
    job.send(ZERO, |m| {
        if let shellguard_protocol::pipe::Message::Output(Output::Stdout, _, b) = m {
            primary_out.extend_from_slice(b);
        }
        Ok(true)
    })?;
    assert_eq!(primary_out, b"0123456789");
    let _ = job.receive(shellguard_protocol::pipe::Message::Poll([6, 0], None));
    assert_eq!(job.status().base, [6, 0]);

    let floor = w
        .observer_floor(&OBSERVER, JOB, ZERO, || job.observe_ends())
        .unwrap();
    assert_eq!(floor, [10, 0]);
    assert!(matches!(
        job.observe_open(floor, [Some(0), None]),
        ObserveOpen::Forbidden
    ));
    assert!(matches!(
        job.observe_open(floor, [Some(9), None]),
        ObserveOpen::Forbidden
    ));
    assert!(matches!(
        job.observe_open(floor, [Some(11), None]),
        ObserveOpen::Unavailable
    ));
    let ObserveOpen::Ready(mut obs) = job.observe_open(floor, [None, None]) else {
        panic!("expected ready observer");
    };
    assert_eq!(
        w.authorize_observe(&OBSERVER, JOB, ZERO, || job.observe_ends()),
        Some(floor)
    );
    // Push 6 more bytes so retention evicts the first two frames.
    job.process_mut()
        .unwrap()
        .chunks
        .push_back(b"abcdef".to_vec());
    job.poll(|| Ok(ZERO), || true, |_, _, _| unreachable!());
    let mut seen = Vec::new();
    let mut status = None;
    job.observe_send(&mut obs, ZERO, |m| {
        match m {
            ObserveMessage::Output(Output::Stdout, off, b) => seen.push((off, b.to_vec())),
            ObserveMessage::Status(s) => status = Some(s),
            _ => {}
        }
        Ok(true)
    })?;
    assert_eq!(seen, vec![(10, b"abcdef".to_vec())]);
    assert_eq!(
        status,
        Some(ObserveStatus {
            base: [10, 0],
            eof: [None, None],
            gap: [None, None],
            truncated: false,
        })
    );
    // Renewing the attachment after losing a welcome must keep the first cutoff.
    assert_eq!(
        w.authorize_observe(&OBSERVER, JOB, ZERO, || job.observe_ends()),
        Some(floor)
    );
    // Out-of-range ACKs (below floor or above sent) are ignored.
    assert_eq!(
        job.observe_receive(&mut obs, ObserveMessage::Poll([0, 0])),
        ObserveReceipt::Contact
    );
    assert_eq!(
        job.observe_receive(&mut obs, ObserveMessage::Poll([99, 0])),
        ObserveReceipt::Contact
    );
    obs.resend();
    let mut resent = Vec::new();
    job.observe_send(&mut obs, ZERO, |m| {
        if let ObserveMessage::Output(Output::Stdout, off, _) = m {
            resent.push(off);
        }
        Ok(true)
    })?;
    assert_eq!(resent, vec![10]);
    // Ack all 16 bytes on observer -> primary still retains [6, 16).
    assert_eq!(
        job.observe_receive(&mut obs, ObserveMessage::Poll([16, 0])),
        ObserveReceipt::Contact
    );
    assert_eq!(job.status().base, [6, 0]);

    // Push 12 more bytes while observer sits still -> retention overtakes observer!
    job.process_mut()
        .unwrap()
        .chunks
        .push_back(b"GHIJKL".to_vec());
    job.process_mut()
        .unwrap()
        .chunks
        .push_back(b"MNOPQR".to_vec());
    job.poll(|| Ok(ZERO), || true, |_, _, _| unreachable!());
    let mut gap_status = None;
    job.observe_send(&mut obs, ZERO, |m| {
        if let ObserveMessage::Status(s) = m {
            gap_status = Some(s);
        }
        Ok(true)
    })?;
    assert_eq!(gap_status.unwrap().gap, [Some(22), None]);
    assert!(matches!(
        job.observe_open([0, 0], [Some(16), None]),
        ObserveOpen::Gap([22, 0])
    ));
    assert!(matches!(
        job.observe_open(floor, [Some(22), None]),
        ObserveOpen::Ready(_)
    ));

    // Expiry & revocation affect only the observer.
    assert!(!w.observer_live(JOB, ttl));
    w.revoke_observer();
    assert!(
        w.authorize_observe(&OBSERVER, JOB, ZERO, || [0, 0])
            .is_none()
    );
    assert_eq!(
        w.authorize(&OWNER).unwrap().dispatched(JOB),
        Some(Plan::Command(spec))
    );
    Ok(())
}

#[test]
fn dual_attachment_handover_recovers_both_lost_acks() -> Result<()> {
    use shellguard_protocol::handover::{Claim, HandoverKey, Point};
    use shellguard_server::handover::{Action, Active, Handover};

    let mut moves = Handover::<u8>::default();
    let k1 = HandoverKey::from_welcome(&[1; 32])?;
    let k2 = HandoverKey::from_welcome(&[2; 32])?;
    let a1 = Active {
        id: [0x11; 16],
        binding: 1,
        epoch: 0,
    };
    let a2 = Active {
        id: [0x22; 16],
        binding: 1,
        epoch: 0,
    };
    let mv = |moves: &mut Handover<u8>,
              now: Duration,
              key: &HandoverKey,
              a: Active<u8>,
              attempt: Id,
              nonce: Hash|
     -> Result<(Vec<u8>, Msg<'static>)> {
        moves.challenge(now, attempt, 2, || Ok(nonce))?;
        let bytes = Claim {
            id: a.id,
            from: Point {
                binding: [1; 32],
                epoch: a.epoch,
            },
            alternate: None,
        }
        .sign(key, attempt, nonce, [2; 32])?;
        let part = Msg::MovePart(attempt, bytes.len() as u16, 0, &bytes);
        let Some(Action::Verify(proof)) = moves.proof_any(now, 2, part, &[a1, a2]) else {
            panic!("expected verify");
        };
        assert_eq!(proof.id(), a.id);
        let verified = proof.verify(key, |b| [b; 32])?;
        let commit = moves.finish(now, Some(verified)).unwrap();
        let ack = moves.confirm(now, commit).unwrap();
        Ok((bytes, ack))
    };
    let (p1, ack1) = mv(&mut moves, ZERO, &k1, a1, [0xa1; 16], [0xb1; 32])?;
    let (p2, ack2) = mv(
        &mut moves,
        Duration::from_millis(100),
        &k2,
        a2,
        [0xa2; 16],
        [0xb2; 32],
    )?;
    let m1 = Active {
        binding: 2,
        epoch: 1,
        ..a1
    };
    let m2 = Active {
        binding: 2,
        epoch: 1,
        ..a2
    };
    let r1 = moves.proof_any(
        ZERO,
        2,
        Msg::MovePart([0xa1; 16], p1.len() as u16, 0, &p1),
        &[m1, m2],
    );
    let r2 = moves.proof_any(
        ZERO,
        2,
        Msg::MovePart([0xa2; 16], p2.len() as u16, 0, &p2),
        &[m1, m2],
    );
    assert!(
        matches!((r1, ack1), (Some(Action::Retry(Msg::Moved(a, n, 1))), Msg::Moved(b, m, 1)) if (a, n) == (b, m))
    );
    assert!(
        matches!((r2, ack2), (Some(Action::Retry(Msg::Moved(a, n, 1))), Msg::Moved(b, m, 1)) if (a, n) == (b, m))
    );
    Ok(())
}

#[test]
fn live_observer_cutoff_uses_collected_offsets_even_with_a_pipe_backlog() -> Result<()> {
    use shellguard_protocol::{
        jobs::ObserveMessage,
        pipe::{Message, WINDOW},
    };
    use shellguard_server::pipe::ObserveOpen;

    // Every byte is already pending when the observer joins. Model the
    // process returning one byte per read and no later writes.
    struct Backlog(VecDeque<u8>);
    impl Process for Backlog {
        fn write(&mut self, _: &[u8]) -> Result<Transfer> {
            Ok(Transfer::Closed)
        }
        fn close_input(&mut self) {}
        fn read(&mut self, stream: Output, buf: &mut [u8]) -> Result<Transfer> {
            if stream == Output::Stdout
                && let Some(b) = self.0.pop_front()
            {
                buf[0] = b;
                return Ok(Transfer::Progress(1));
            }
            Ok(Transfer::Closed)
        }
        fn try_wait(&mut self) -> Result<Option<Exit>> {
            Ok(None)
        }
    }

    let (spec, argv) = Command::encode_bytes("backlog".parse().unwrap(), &[b"demo"], 90)?;
    let mut job = Job::staged_with_observer_log(spec, ZERO, 960)?;
    let mut preloaded = VecDeque::from(vec![b'X'; WINDOW]);
    preloaded.push_back(b'Y');
    assert!(job.start_staged(
        &argv,
        || Ok(ZERO),
        || true,
        |_, _, _| Ok(Some(Backlog(preloaded)))
    ));
    job.poll(|| Ok(ZERO), || true, |_, _, _| unreachable!());
    let floor = job.observe_ends();
    assert_eq!(floor, [WINDOW as u64, 0]);
    let ObserveOpen::Ready(mut observer) = job.observe_open(floor, [None, None]) else {
        bail!("observer did not open")
    };
    // An owner acknowledgement frees one frame. No additional write.
    job.send(ZERO, |_| Ok(true))?;
    let _ = job.receive(Message::Poll([1, 0], None));
    job.poll(|| Ok(ZERO), || true, |_, _, _| unreachable!());
    let mut seen = Vec::<u8>::new();
    job.observe_send(&mut observer, ZERO, |msg| {
        if let ObserveMessage::Output(Output::Stdout, _, bytes) = msg {
            seen.extend_from_slice(bytes);
        }
        Ok(true)
    })?;
    // The listener cannot know when this byte entered the pipe. The
    // cutoff protects the collected prefix, which consists of X bytes.
    assert_eq!(seen, b"Y");
    Ok(())
}
