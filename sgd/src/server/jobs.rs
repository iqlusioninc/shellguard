//! Adapter for the single-operation experiment. Ordinary logins cannot
//! select work on this listener by label or bypass the dispatch ledger.
//!
//! # The build that lost its reply
//!
//! Suppose a client's `Start` reached this listener but the reply never
//! arrived. Three objects can now answer different questions.
//!
//! * The [`Window`] remembers the owner's operation and plan. Repeating
//!   the same accepted start can recover the job reference. A second
//!   worker cannot take the same argument vector.
//! * A [`Job`] tracks process observations and two output streams. The
//!   owner can inspect it and recover output without launching again.
//! * A [`super::Attachment`] grants access to the streams. Losing the
//!   reader does not undo the dispatch.
//!
//! These records live in this listener's memory. A successful lookup can
//! show that dispatch was possible. It cannot tell you whether the compiler
//! wrote a file. See the [jobs design][design] for that distinction.
//!
//! [design]: https://github.com/iqlusioninc/shellguard/blob/main/docs/JOBS.md

use super::{Job, Sessions, Shell, Terminal};
use crate::{
    handshake::{Admission, OwnerRequest, StatusAnswer, StatusQuery},
    pipe_worker,
    reply::{ReplyPath, ServerLink},
};
use anyhow::{Context, Result, ensure};
use shellguard_protocol::{
    Id, LoginReply, Msg, SessionRequest,
    auth::Owner,
    jobs::{JobRef, Reply, Request, State},
    keys::random,
};
use shellguard_server::{
    jobs::{Decision, Plan, StatusReceipt, Stop, Window},
    login::Time,
    session::Session,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Local permission to see a coarse status. Its duration starts when the
/// operation is claimed. A signal can revoke it before or after the claim.
struct Reader {
    subject: Owner,
    lifetime: Duration,
    revoked: Arc<AtomicBool>,
}

/// Keep a reserved command here until a signed start consumes its argv.
/// Only then does it join the normal [`Sessions`] polling path.
#[derive(Default)]
pub(super) struct Jobs {
    window: Option<Window<Owner, ReplyPath>>,
    reader: Option<Reader>,
    pub(super) input_blocked: bool,
    // An inert command cannot receive any ordinary pipe input.
    reserved: Option<Job>,
    retired: Option<Instant>,
}

impl Jobs {
    fn policy(&self) -> Option<ReaderPolicy<'_>> {
        Some(ReaderPolicy {
            window: self.window.as_ref()?,
            revoked: &self.reader.as_ref()?.revoked,
        })
    }
}

/// A live borrow of one enrollment. The signal handler can revoke it
/// even while the listener is processing a batch. Never cache a load.
pub(crate) struct ReaderPolicy<'a> {
    window: &'a Window<Owner, ReplyPath>,
    revoked: &'a AtomicBool,
}

impl ReaderPolicy<'_> {
    /// Only this module can supply a policy. Only the verifier knows the
    /// subject and job in the query. Neither exposes them to the caller.
    pub(crate) fn snapshot(
        self,
        reader: &Owner,
        job: JobRef,
        complete: impl FnOnce() -> bool,
    ) -> Option<StatusReceipt> {
        self.authorize(|window, now| window.status(reader, job, now, complete))
    }

    fn authorize<T>(
        self,
        inspect: impl FnOnce(&Window<Owner, ReplyPath>, Duration) -> Option<T>,
    ) -> Option<T> {
        let now = pipe_worker::now().ok()?;
        if self.revoked.load(Ordering::SeqCst) {
            return None;
        }
        let value = inspect(self.window, now)?;
        // A signal during lookup also suppresses the result. Once released
        // to the transport a datagram cannot be recalled.
        (!self.revoked.load(Ordering::SeqCst)).then_some(value)
    }
}

/// One read of this listener's job. The private closure answers only
/// "complete?" and cannot be replaced by the caller. The reader never
/// receives a session list, a command handle, an owner guard, or a link.
pub(crate) struct StatusReader<'a, F> {
    policy: ReaderPolicy<'a>,
    complete: F,
}

impl<F: FnOnce() -> bool> StatusReader<'_, F> {
    pub(crate) fn query(self, query: StatusQuery) -> Option<StatusAnswer> {
        query.snapshot(self.policy, self.complete)
    }
}

fn answer(reply: Reply) -> Result<Admission> {
    Ok(Admission::Reply(LoginReply::Jobs(reply)))
}

impl Sessions {
    pub(crate) fn enable_jobs(&mut self, policy: crate::JobPolicy) -> Result<()> {
        ensure!(
            self.jobs.is_none() && (self.subject.is_none() || self.subject == policy.owner),
            "cannot replace job enrollment"
        );
        let mut jobs = Jobs::default();
        if let Some((subject, lifetime)) = policy.reader {
            ensure!(
                policy.owner.is_some_and(|owner| owner != subject),
                "invalid status enrollment"
            );
            let revoked = Arc::new(AtomicBool::new(false));
            signal_hook::flag::register(nix::libc::SIGUSR1, revoked.clone())?;
            jobs.reader = Some(Reader {
                subject,
                lifetime,
                revoked,
            });
        }
        // Pin before even the first Window. Revocation never removes this pin.
        self.subject = policy.owner;
        self.jobs = Some(jobs);
        Ok(())
    }

    /// Narrow the inventory here, before entering the reader path.
    /// Capture the command separately so the closure never borrows all
    /// of the listener. Even the completion bit is sampled lazily.
    pub(crate) fn status_reader(&self) -> Option<StatusReader<'_, impl FnOnce() -> bool + '_>> {
        let command = self.job.as_ref();
        Some(StatusReader {
            policy: self.jobs.as_ref()?.policy()?,
            complete: move || command.is_some_and(Job::complete),
        })
    }

    /// Resolve the same snapshot on retry, checking that it can still be
    /// disclosed. The reader's time limit can expire while a reply is lost.
    pub(super) fn status_reply(&self, receipt: StatusReceipt) -> LoginReply {
        self.jobs
            .as_ref()
            .and_then(Jobs::policy)
            .and_then(|policy| policy.authorize(|w, now| w.resolve_status(receipt, now)))
            .map_or(LoginReply::Denied, LoginReply::Jobs)
    }

    pub(super) fn expire_jobs(&mut self) -> Result<bool> {
        let Some(jobs) = &mut self.jobs else {
            return Ok(false);
        };
        // Retire local policy even before the first Window. The delivery
        // check also observes signals received within a packet batch.
        if jobs
            .reader
            .as_ref()
            .is_some_and(|r| r.revoked.load(Ordering::SeqCst))
        {
            jobs.reader = None;
            if let Some(window) = &mut jobs.window {
                window.revoke_status();
            }
        }

        // When a reservation expires, release its buffers and retain the
        // decision for lookup. The 300 seconds start at retirement. A
        // slow upload cannot consume this interval before it starts.
        if let Some(window) = &mut jobs.window
            && window.expire(pipe_worker::now()?)
        {
            jobs.reserved = None;
            jobs.retired = Some(Instant::now());
        }
        Ok(jobs
            .retired
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(300)))
    }

    pub(super) fn retire_operation(&mut self) {
        if let Some(jobs) = &mut self.jobs
            && let Some(window) = &mut jobs.window
        {
            window.retire();
            jobs.retired.get_or_insert_with(Instant::now);
        }
    }

    /// Accept a fragment of the separately authorized upload. An ACK
    /// covers a contiguous prefix of argv. Even a complete upload still
    /// needs the owner's signed `Start` before it can reach a process.
    pub(super) fn job_part(
        &mut self,
        link: &mut ServerLink,
        path: ReplyPath,
        job: JobRef,
        id: Id,
        offset: u32,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(window) = self.jobs.as_mut().and_then(|j| j.window.as_mut()) else {
            return Ok(());
        };
        if !path.is_current(link) {
            return Ok(());
        }
        let time = Time {
            elapsed: pipe_worker::now()?,
            unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|t| t.as_secs()),
        };
        if let Some(next) = window.part(time, path, job, id, (offset, bytes), || random().ok()) {
            path.send(link, Msg::JobAck(job, id, next))?;
        }
        Ok(())
    }

    /// Apply one signed owner request. First choose the operation window,
    /// then let its state machine decide whether an OS effect is due.
    pub(super) fn jobs_login(&mut self, grant: OwnerRequest) -> Result<Admission> {
        let SessionRequest::Jobs(request) = grant.request else {
            return Ok(Admission::Reply(LoginReply::Denied));
        };
        let unavailable = Admission::Reply(LoginReply::Unavailable);
        let now = pipe_worker::now()?;
        let jobs = self.jobs.as_mut().expect("opt-in listener");

        // Only a request for a window can create one. A delayed lookup
        // cannot recreate a missing history or allocate a new worker.
        if request == Request::Window && jobs.window.as_ref().is_none_or(|w| w.replaceable(now)) {
            let id = random()?;
            jobs.window = Some(match &jobs.reader {
                Some(reader) => Window::with_status_reader(
                    grant.owner,
                    id,
                    now,
                    reader.subject,
                    reader.lifetime,
                )
                .context("invalid reader policy")?,
                None => Window::new(grant.owner, id, now),
            });
        }

        let Some(window) = jobs.window.as_mut() else {
            return answer(Reply::Unknown);
        };
        let Some(mut guard) = window.authorize(&grant.owner) else {
            return Ok(Admission::Reply(LoginReply::Denied));
        };

        match request {
            // Only the separate, immutable path can produce a reader receipt.
            Request::Status(_) => Ok(Admission::Reply(LoginReply::Denied)),
            Request::Window => Ok(Admission::Reply(guard.window(now))),
            Request::Lookup(op) => answer(guard.lookup(op, now)),
            Request::Inspect(job) => {
                let observed = if let Some(command) = &self.job {
                    Some(command.inspection())
                } else if jobs.input_blocked {
                    Some(State::InputBlocked)
                } else {
                    self.shells
                        .last()
                        .map(|s| State::Shell(s.number, self.active.is_some()))
                };
                answer(guard.inspect(job, now, observed))
            }
            Request::Shell(op, name, cols, rows) => {
                let plan = Plan::Shell(name, cols, rows);
                let job = JobRef(random()?);
                // Mark the operation spent before any PTY allocation. Even
                // an ambiguous worker startup can never be sent again.
                if let Decision::Reply(reply) = guard.claim(op, job, plan, now, None) {
                    return Ok(Admission::Reply(reply));
                }
                let terminal = match Terminal::spawn(
                    cols,
                    rows,
                    &self.reaper,
                    &grant.validity,
                    self.resume_policy.clone(),
                ) {
                    Ok(terminal) => terminal,
                    Err(error) => {
                        eprintln!("sgd: job shell startup: {error}");
                        jobs.retired = Some(Instant::now());
                        return Ok(unavailable);
                    }
                };
                self.shells.push(Shell {
                    number: 1,
                    name,
                    owner: grant.owner,
                    terminal,
                    started: Instant::now(),
                    session: Session::new(Duration::ZERO),
                });
                answer(Reply::Known(job))
            }
            Request::Reserve(op, spec) => {
                // A retry must preserve the first reservation's deadline.
                // Resolve any earlier claim before sampling a new budget.
                let plan = Plan::Command(spec);
                if let Some(reply) = guard.prior(op, plan, now) {
                    return Ok(Admission::Reply(reply));
                }
                if !spec.valid() {
                    return Ok(Admission::Reply(LoginReply::Denied));
                }

                // Check the absolute deadline against the provisioned
                // monitor while the worker slot is still unspent.
                let reservation = Job::staged(grant.owner, spec, self.reaper.clone())?;
                #[cfg(target_os = "linux")]
                if !reservation.fits_slot() {
                    return answer(Reply::DeadlineRefused);
                }

                let job = JobRef(random()?);
                if let Decision::Reply(reply) = guard.claim(
                    op,
                    job,
                    plan,
                    pipe_worker::now()?,
                    Some(reservation.deadline()),
                ) {
                    return Ok(Admission::Reply(reply));
                }
                jobs.reserved = Some(reservation);
                answer(Reply::Known(job))
            }
            Request::Stage(..) => {
                match guard.stage(now, request, random()?, grant.binding, grant.validity.0) {
                    Some(reply) => answer(reply),
                    None => Ok(unavailable),
                }
            }
            Request::Start(job, ready) => {
                // The transition to Spent returns the uploaded bytes
                // exactly once. Publish the Job even on launch error so
                // inspection can explain what the listener observed.
                let argv = match guard.start(now, job, ready) {
                    Decision::Proceed(argv) => argv,
                    Decision::Reply(reply) => return Ok(Admission::Reply(reply)),
                };
                let mut command = jobs.reserved.take().expect("reserved plan");
                command.start_staged(&argv, &grant.validity);
                self.job = Some(command);
                answer(Reply::Known(job))
            }
            Request::Recover(job, offsets) => {
                let Some(Plan::Command(spec)) = guard.dispatched(job) else {
                    return Ok(unavailable);
                };
                self.login_job(OwnerRequest {
                    request: SessionRequest::Recover(spec.id, offsets),
                    ..grant
                })
            }
            Request::Attach(job) => {
                if jobs.input_blocked || !matches!(guard.dispatched(job), Some(Plan::Shell(..))) {
                    return Ok(unavailable);
                }
                // This listener can contain only the referenced shell.
                self.ordinary_login(OwnerRequest {
                    request: SessionRequest::Resume(None),
                    ..grant
                })
            }
            Request::Stop(job) => {
                let state = match guard.stop(job) {
                    None => return answer(Reply::Unknown),
                    Some(Stop::Command) => {
                        // A command may have output left to collect.
                        // Freeze its retained prefixes before answering.
                        let Some(command) = &mut self.job else {
                            return Ok(unavailable);
                        };
                        command.request_stop();
                        return answer(Reply::Status(job, command.inspection()));
                    }
                    Some(Stop::Cancelled) => State::Cancelled,
                    Some(Stop::Retired) => State::Retired,
                };
                jobs.reserved = None;
                jobs.retired.get_or_insert_with(Instant::now);
                self.retire();
                self.shells.clear();
                answer(Reply::Status(job, state))
            }
            Request::Discard(job) => {
                // Releasing stored output is a separate decision. Protect
                // an active collector even after the command has exited.
                let releasable = self.job.as_ref().is_some_and(|j| {
                    j.complete() && (self.active.is_none() || j.contact.elapsed() >= super::QUIET)
                });
                if !guard.discard(job, releasable) {
                    return Ok(unavailable);
                }
                jobs.retired.get_or_insert_with(Instant::now);
                self.retire();
                self.job = None;
                answer(Reply::Status(job, State::Retired))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{OwnerGrant, Validity};
    use shellguard_protocol::jobs::OperationId;

    fn login(s: &mut Sessions, req: Request) -> Result<Admission> {
        s.login(OwnerGrant::fixture(OwnerRequest {
            owner: Owner::Sha256([1; 32]),
            binding: ReplyPath::fixture(3),
            size: if matches!(req, Request::Attach(_)) {
                (80, 24)
            } else {
                (0, 0)
            },
            request: SessionRequest::Jobs(req),
            validity: Validity(0..u64::MAX),
        }))
    }

    #[test]
    fn revocation_during_lookup_suppresses_the_result() -> Result<()> {
        let owner = Owner::Sha256([1; 32]);
        let reader = Owner::Sha256([2; 32]);
        let now = pipe_worker::now()?;
        let op = OperationId {
            window: [3; 16],
            nonce: [4; 16],
        };
        let job = JobRef([5; 16]);
        let mut window =
            Window::with_status_reader(owner, op.window, now, reader, Duration::from_secs(60))
                .unwrap();
        assert!(matches!(
            window
                .authorize(&owner)
                .unwrap()
                .claim(op, job, Plan::Shell(None, 80, 24), now, None),
            Decision::Proceed(())
        ));
        let revoked = AtomicBool::new(false);
        let policy = || ReaderPolicy {
            window: &window,
            revoked: &revoked,
        };
        let receipt = policy().snapshot(&reader, job, || unreachable!()).unwrap();
        // Toggle the same flag SIGUSR1 sets, between a successful lookup
        // and release. This schedule needs no sleeps or signal handler.
        let result = policy().authorize(|w, at| {
            let reply = w.resolve_status(receipt, at);
            assert!(matches!(reply, Some(Reply::Summary(id, _)) if id == job));
            revoked.store(true, Ordering::SeqCst);
            reply
        });
        assert!(result.is_none());
        assert!(
            policy()
                .authorize::<()>(|_, _| panic!("read after revocation"))
                .is_none()
        );
        assert!(window.authorize(&owner).is_some());
        Ok(())
    }

    #[test]
    fn a_late_reader_cancel_cannot_release_a_successor_or_its_result() -> Result<()> {
        use shellguard_protocol::{
            Scope,
            pipe::{Command, Exit, Message},
        };

        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        let mut s = Sessions::default();
        s.enable_jobs(Default::default())?;
        let Admission::Reply(LoginReply::Jobs(Reply::Window(window))) =
            login(&mut s, Request::Window)?
        else {
            panic!("window")
        };
        let op = OperationId {
            window,
            nonce: [1; 16],
        };
        let (spec, bytes) = Command::encode_bytes("demo".parse().unwrap(), &[b"/dev/null"], 60)?;
        let Admission::Reply(LoginReply::Jobs(Reply::Known(job))) =
            login(&mut s, Request::Reserve(op, spec))?
        else {
            panic!("reservation")
        };
        let stage = Request::Stage(job, 0, spec.length, spec.digest);
        let Admission::Reply(LoginReply::Jobs(Reply::Upload(_, upload, 1))) = login(&mut s, stage)?
        else {
            panic!("upload")
        };
        let path = ReplyPath::fixture(3);
        let time = Time {
            elapsed: pipe_worker::now()?,
            unix: Some(42),
        };
        let window = s.jobs.as_mut().unwrap().window.as_mut().unwrap();
        assert_eq!(
            window.part(time, path, job, upload, (0, &bytes), || Some([7; 16])),
            Some(spec.length)
        );
        login(&mut s, Request::Start(job, [7; 16]))?;
        let before = s.job.as_ref().unwrap().inspection();
        assert!(
            matches!(before, State::Command(status, _, _, None) if status.exit == Some(Exit::LaunchFailed))
        );

        let mut link = super::super::tests::test_link()?;
        let recover = Request::Recover(job, [None; 2]);
        let Admission::Welcome(id, 0) = login(&mut s, recover)? else {
            panic!("first reader")
        };
        let cancel = || Msg::Pipe(Scope { id, epoch: 0 }, Message::Cancel);
        s.receive(&mut link, path, cancel())?;
        let Admission::Welcome(next, 0) = login(&mut s, recover)? else {
            panic!("second reader")
        };
        assert_ne!(id, next);
        s.receive(&mut link, path, cancel())?;
        assert_eq!(
            login(&mut s, Request::Discard(job))?,
            Admission::Reply(LoginReply::Unavailable)
        );
        assert_eq!(
            login(&mut s, Request::Stop(job))?,
            Admission::Reply(LoginReply::Jobs(Reply::Status(job, before)))
        );
        assert_eq!(s.unconfirmed(), Some(next));
        s.receive(
            &mut link,
            path,
            Msg::Pipe(Scope { id: next, epoch: 0 }, Message::Cancel),
        )?;
        assert_eq!(
            login(&mut s, Request::Discard(job))?,
            Admission::Reply(LoginReply::Jobs(Reply::Status(job, State::Retired)))
        );
        assert!(s.empty());
        Ok(())
    }

    #[test]
    fn abandoned_pty_prefix_blocks_reattachment_but_preserves_inspect_and_stop() -> Result<()> {
        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        for written in [0, 1] {
            let mut s = Sessions::default();
            assert_eq!(
                login(&mut s, Request::Window)?,
                Admission::Reply(LoginReply::Denied)
            );
            s.enable_jobs(Default::default())?;
            let Admission::Reply(LoginReply::Jobs(Reply::Window(window))) =
                login(&mut s, Request::Window)?
            else {
                panic!("window")
            };
            let op = OperationId {
                window,
                nonce: [1; 16],
            };
            let Admission::Reply(LoginReply::Jobs(Reply::Known(job))) =
                login(&mut s, Request::Shell(op, None, 80, 24))?
            else {
                panic!("shell")
            };
            assert!(matches!(
                login(&mut s, Request::Attach(job))?,
                Admission::Welcome(..)
            ));
            let session = &mut s.shells[0].session;
            assert!(session.queue(1, b"xy"));
            session.written(written, Duration::ZERO)?;
            s.retire();
            let result = login(&mut s, Request::Attach(job))?;
            if written == 0 {
                assert!(matches!(result, Admission::Welcome(..)));
            } else {
                assert_eq!(result, Admission::Reply(LoginReply::Unavailable));
                assert_eq!(
                    login(&mut s, Request::Inspect(job))?,
                    Admission::Reply(LoginReply::Jobs(Reply::Status(job, State::InputBlocked)))
                );
            }
            assert_eq!(
                login(&mut s, Request::Stop(job))?,
                Admission::Reply(LoginReply::Jobs(Reply::Status(job, State::Retired)))
            );
            assert!(s.empty());
        }
        Ok(())
    }
}
