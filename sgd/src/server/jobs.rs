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

use super::{CloseReceipt, Job, Sessions, Shell, Terminal};
use crate::{
    ObserverConfig,
    handshake::{Admission, ObserverRequest, OwnerRequest, StatusAnswer, StatusQuery, Validity},
    pipe_worker,
    reply::{ReplyPath, ServerLink},
};
use anyhow::{Context, Result, ensure};
use shellguard_protocol::{
    Delivery, Id, LoginReply, Msg, Scope, SessionRequest,
    auth::Owner,
    handover::HandoverKey,
    jobs::{JobRef, OBSERVE_SLOT, ObserveMessage, Reply, Request, State},
    keys::random,
};
use shellguard_server::{
    jobs::{
        Decision, ObserverOutcome, ObserverPolicy, ObserverReceipt, Plan, StatusReceipt, Stop,
        Window,
    },
    login::Time,
    pipe::{ObserveOpen, ObserveReceipt, Observer},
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
}

pub(super) struct ObserverAttachment {
    scope: Scope,
    binding: ReplyPath,
    key: Arc<HandoverKey>,
    validity: Validity,
    confirmed: bool,
    job: JobRef,
    contact: Instant,
    cursor: Observer,
}

/// Keep a reserved command here until a signed start consumes its argv.
/// Only then does it join the normal [`Sessions`] polling path.
#[derive(Default)]
pub(super) struct Jobs {
    window: Option<Window<Owner, ReplyPath>>,
    reader: Option<Reader>,
    observer: Option<ObserverConfig>,
    revoked: Option<Arc<AtomicBool>>,
    pub(super) observer_active: Option<ObserverAttachment>,
    observer_closed: Option<(JobRef, CloseReceipt)>,
    pub(super) input_blocked: bool,
    // An inert command cannot receive any ordinary pipe input.
    reserved: Option<Job>,
    retired: Option<Instant>,
}

impl Jobs {
    fn is_revoked(&self) -> bool {
        self.revoked
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    }

    fn policy(&self) -> Option<ReaderPolicy<'_>> {
        self.reader.as_ref()?;
        Some(ReaderPolicy {
            window: self.window.as_ref()?,
            revoked: self.revoked.as_deref()?,
        })
    }

    fn observer_close_ack(&self, scope: Scope, binding: ReplyPath) -> Option<u64> {
        let (job, receipt) = self.observer_closed.as_ref()?;
        let ack = receipt.ack(scope, binding, Instant::now())?;
        self.observer_live(*job).then_some(ack)
    }

    fn observer_live(&self, job: JobRef) -> bool {
        if self.is_revoked() || self.observer.is_none() {
            return false;
        }
        let Ok(now) = pipe_worker::now() else {
            return false;
        };
        self.window
            .as_ref()
            .is_some_and(|w| w.observer_live(job, now))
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

/// A verified observer can open its own cursor but cannot select a
/// different job, acknowledge owner output or start a command.
pub(crate) struct ObserverSlot<'a> {
    window: &'a mut Window<Owner, ReplyPath>,
    revoked: &'a AtomicBool,
    command: &'a Job,
    active: &'a mut Option<ObserverAttachment>,
}

impl ObserverSlot<'_> {
    pub(crate) fn admit(self, grant: ObserverRequest) -> Result<Admission> {
        let denied = Admission::Reply(LoginReply::Denied);
        if self.revoked.load(Ordering::SeqCst) || !grant.validity.live() {
            return Ok(denied);
        }
        let Ok(now) = pipe_worker::now() else {
            return Ok(denied);
        };
        let (job, offsets) = (grant.job, grant.offsets);
        let window = self.window;
        // A preview discloses no occupancy and commits no reader state.
        let Some(floor) =
            window.observer_floor(&grant.subject, job, now, || self.command.observe_ends())
        else {
            return Ok(denied);
        };
        let snapshot = |outcome| {
            window
                .observer_receipt(job, outcome, now)
                .map_or(denied, Admission::Observer)
        };
        if let Some(active) = &*self.active
            && active.validity.live()
            && !active.cursor.has_gap()
            && active.contact.elapsed() < super::QUIET
        {
            return Ok(snapshot(ObserverOutcome::Busy));
        }
        let cursor = match self.command.observe_open(floor, offsets) {
            ObserveOpen::Ready(cursor) => *cursor,
            ObserveOpen::Forbidden => return Ok(denied),
            ObserveOpen::Gap(avail) => return Ok(snapshot(ObserverOutcome::Gap(avail))),
            ObserveOpen::Unavailable => return Ok(snapshot(ObserverOutcome::Unavailable)),
        };
        let id = random()?;
        let key = Arc::new(HandoverKey::generate()?);
        // There is no polling between preview and commit. Recheck both
        // clocks and the revocation flag after the last fallible setup step.
        let Ok(commit) = pipe_worker::now() else {
            return Ok(denied);
        };
        if self.revoked.load(Ordering::SeqCst) || !grant.validity.live() {
            return Ok(denied);
        }
        if window.authorize_observe(&grant.subject, job, commit, || floor) != Some(floor) {
            return Ok(denied);
        }
        *self.active = Some(ObserverAttachment {
            scope: Scope { id, epoch: 0 },
            binding: grant.binding(),
            key,
            validity: grant.validity,
            confirmed: false,
            job,
            contact: Instant::now(),
            cursor,
        });
        Ok(Admission::ObserverWelcome(id))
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
            jobs.reader = Some(Reader { subject, lifetime });
        }
        if let Some(observer) = policy.observer {
            ensure!(
                policy.owner.is_some_and(|owner| owner != observer.subject),
                "invalid observer enrollment"
            );
            jobs.observer = Some(observer);
        }
        if jobs.reader.is_some() || jobs.observer.is_some() {
            let revoked = Arc::new(AtomicBool::new(false));
            signal_hook::flag::register(nix::libc::SIGUSR1, revoked.clone())?;
            jobs.revoked = Some(revoked);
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

    pub(super) fn observer_reply(&self, receipt: ObserverReceipt) -> LoginReply {
        let Some(jobs) = self.jobs.as_ref() else {
            return LoginReply::Denied;
        };
        if jobs.is_revoked() || jobs.observer.is_none() {
            return LoginReply::Denied;
        }
        let Ok(now) = pipe_worker::now() else {
            return LoginReply::Denied;
        };
        jobs.window
            .as_ref()
            .and_then(|w| w.resolve_observer(receipt, now))
            .filter(|_| !jobs.is_revoked())
            .unwrap_or(LoginReply::Denied)
    }

    /// Lend the dispatcher one observer slot and an immutable command.
    pub(crate) fn observer_slot(&mut self) -> Option<ObserverSlot<'_>> {
        let jobs = self.jobs.as_mut()?;
        jobs.observer.as_ref()?;
        Some(ObserverSlot {
            window: jobs.window.as_mut()?,
            revoked: jobs.revoked.as_deref()?,
            command: self.job.as_ref()?,
            active: &mut jobs.observer_active,
        })
    }

    pub(super) fn observer_welcome_message(
        &self,
        binding: ReplyPath,
        attempt: Id,
        id: Id,
    ) -> Option<Msg<'_>> {
        let jobs = self.jobs.as_ref()?;
        let active = jobs.observer_active.as_ref()?;
        if active.confirmed
            || active.binding != binding
            || active.scope != (Scope { id, epoch: 0 })
            || !active.validity.live()
            || !jobs.observer_live(active.job)
        {
            return None;
        }
        Some(Msg::Welcome(
            attempt,
            id,
            OBSERVE_SLOT,
            active.key.welcome_bytes(),
        ))
    }

    pub(super) fn unconfirmed_observer(&self) -> Option<Id> {
        let jobs = self.jobs.as_ref()?;
        let active = jobs.observer_active.as_ref()?;
        (!active.confirmed && active.validity.live() && jobs.observer_live(active.job))
            .then_some(active.scope.id)
    }

    pub(super) fn observer_handover_state(&self) -> Option<super::Active<'_>> {
        let jobs = self.jobs.as_ref()?;
        let active = jobs.observer_active.as_ref()?;
        if !active.validity.live() || !jobs.observer_live(active.job) {
            return None;
        }
        Some(super::Active {
            id: active.scope.id,
            binding: active.binding,
            epoch: active.scope.epoch,
            key: &active.key,
        })
    }

    pub(super) fn commit_observer_handover(
        &mut self,
        id: Id,
        from: ReplyPath,
        epoch: u64,
        to: ReplyPath,
    ) -> bool {
        let Some(jobs) = self.jobs.as_mut() else {
            return false;
        };
        let Some(job) = jobs.observer_active.as_ref().map(|a| a.job) else {
            return false;
        };
        if !jobs.observer_live(job) {
            jobs.observer_active = None;
            return false;
        }
        let Some(active) = jobs.observer_active.as_mut() else {
            return false;
        };
        let Some(next) = epoch.checked_add(1) else {
            return false;
        };
        if from == to
            || active.scope.id != id
            || active.binding != from
            || active.scope.epoch != epoch
            || !active.validity.live()
        {
            return false;
        }
        active.scope.epoch = next;
        active.binding = to;
        active.confirmed = true;
        active.cursor.resend();
        true
    }

    pub(super) fn observe_receive(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        scope: Scope,
        msg: ObserveMessage<'_>,
    ) -> Result<()> {
        let Some(jobs) = self.jobs.as_mut() else {
            binding.send(link, Msg::Unavailable(scope))?;
            return Ok(());
        };
        let alive = jobs
            .observer_active
            .as_ref()
            .is_some_and(|a| a.validity.live() && jobs.observer_live(a.job));
        if !alive {
            jobs.observer_active = None;
        }
        let Some(active) = jobs
            .observer_active
            .as_mut()
            .filter(|a| a.scope == scope && a.binding == binding)
        else {
            let reply = jobs
                .observer_close_ack(scope, binding)
                .map_or(Msg::Unavailable(scope), |accepted| {
                    Msg::Closed(scope, accepted)
                });
            binding.send(link, reply)?;
            return Ok(());
        };
        let Some(command) = &self.job else {
            jobs.observer_active = None;
            binding.send(link, Msg::Unavailable(scope))?;
            return Ok(());
        };
        match command.observe_receive(&mut active.cursor, msg) {
            ObserveReceipt::Contact => {
                active.confirmed = true;
                active.contact = Instant::now();
            }
            ObserveReceipt::Ignored => {}
            ObserveReceipt::Leave => {
                let departed = jobs.observer_active.take().expect("active observer");
                if departed.validity.live() && jobs.observer_live(departed.job) {
                    jobs.observer_closed = Some((
                        departed.job,
                        CloseReceipt {
                            scope: departed.scope,
                            binding: departed.binding,
                            validity: departed.validity,
                            accepted: 0,
                            at: Instant::now(),
                        },
                    ));
                    departed
                        .binding
                        .send(link, Msg::Closed(departed.scope, 0))?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn poll_observer(&mut self, link: &mut ServerLink) -> Result<()> {
        self.poll_observer_with(pipe_worker::now, |path, message| {
            Ok(matches!(path.send(link, message)?, Delivery::Sent(_)))
        })
    }

    fn poll_observer_with(
        &mut self,
        now: impl Fn() -> Result<Duration>,
        mut send: impl FnMut(ReplyPath, Msg<'_>) -> Result<bool>,
    ) -> Result<()> {
        let Some(jobs) = self.jobs.as_mut() else {
            return Ok(());
        };
        if jobs.observer_closed.as_ref().is_some_and(|(job, r)| {
            r.at.elapsed() >= super::CLOSE_WINDOW || !r.validity.live() || !jobs.observer_live(*job)
        }) {
            jobs.observer_closed = None;
        }
        let Some(job_ref) = jobs.observer_active.as_ref().map(|a| a.job) else {
            return Ok(());
        };
        let Some(command) = &self.job else {
            jobs.observer_active = None;
            return Ok(());
        };
        let valid = jobs.observer_live(job_ref)
            && jobs
                .observer_active
                .as_ref()
                .is_some_and(|a| a.validity.live());
        if !valid {
            jobs.observer_active = None;
            return Ok(());
        }
        let Some(active) = jobs.observer_active.as_mut() else {
            return Ok(());
        };
        if !active.confirmed || active.contact.elapsed() >= super::QUIET {
            return Ok(());
        }
        let scope = active.scope;
        let binding = active.binding;
        let validity = &active.validity;
        let (Some(window), Some(revoked)) = (&jobs.window, &jobs.revoked) else {
            return Ok(());
        };
        // A single poll can offer a status and two bursts of frames.
        // Check the grant immediately before each individual release.
        command.observe_send(&mut active.cursor, |message| {
            Ok(validity.live()
                && now().is_ok_and(|at| window.observer_live(job_ref, at))
                && !revoked.load(Ordering::SeqCst)
                && send(binding, Msg::Observe(scope, message))?)
        })
    }

    pub(super) fn revocable(&self) -> bool {
        self.jobs
            .as_ref()
            .is_some_and(|jobs| jobs.revoked.is_some())
    }

    pub(super) fn jobs_deadlines(&self, deadlines: &mut super::Deadlines, link: &ServerLink) {
        let Some(jobs) = &self.jobs else { return };
        if let Some(at) = jobs.window.as_ref().and_then(Window::deadline) {
            deadlines.worker(at);
        }
        if let Some(at) = jobs.retired {
            deadlines.add(at + Duration::from_secs(300));
        }
        if let Some((_, receipt)) = &jobs.observer_closed {
            deadlines.add(receipt.at + super::CLOSE_WINDOW);
            deadlines.certificate(&receipt.validity);
        }
        if let Some(active) = &jobs.observer_active {
            deadlines.certificate(&active.validity);
            if let Some(job) = &self.job
                && active.confirmed
                && active.contact.elapsed() < super::QUIET
            {
                deadlines.output(job.observer_deadline(&active.cursor), link);
            }
        }
    }

    pub(super) fn expire_jobs(&mut self) -> Result<bool> {
        let Some(jobs) = &mut self.jobs else {
            return Ok(false);
        };
        // Retire local policy even before the first Window. The delivery
        // check also observes signals received within a packet batch.
        if jobs.is_revoked() {
            jobs.reader = None;
            jobs.observer = None;
            jobs.observer_active = None;
            jobs.observer_closed = None;
            if let Some(window) = &mut jobs.window {
                window.revoke_status();
                window.revoke_observer();
            }
        }

        // When a reservation expires, release its buffers and retain the
        // decision for lookup. The 300 seconds start at retirement. A
        // slow upload cannot consume this interval before it starts.
        if let Some(window) = &mut jobs.window
            && window.expire(pipe_worker::now()?)
        {
            jobs.reserved = None;
            jobs.observer_active = None;
            jobs.retired = Some(Instant::now());
        }
        Ok(jobs
            .retired
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(300)))
    }

    pub(super) fn retire_operation(&mut self) {
        if let Some(jobs) = &mut self.jobs {
            jobs.observer_active = None;
            if let Some(window) = &mut jobs.window {
                window.retire();
                jobs.retired.get_or_insert_with(Instant::now);
            }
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
            let status = jobs.reader.as_ref().map(|r| (r.subject, r.lifetime));
            let observer = jobs.observer.map(|o| ObserverPolicy {
                subject: o.subject,
                lifetime: o.lifetime,
                live_only: o.live_only,
            });
            jobs.window = Some(
                Window::with_readers(grant.owner, id, now, status, observer)
                    .context("invalid reader policy")?,
            );
        }

        let Some(window) = jobs.window.as_mut() else {
            return answer(Reply::Unknown);
        };
        let Some(mut guard) = window.authorize(&grant.owner) else {
            return Ok(Admission::Reply(LoginReply::Denied));
        };

        match request {
            // Only the separate, immutable paths can produce reader receipts.
            Request::Status(_) | Request::Observe(..) => Ok(Admission::Reply(LoginReply::Denied)),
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
                    &self.resume_programs,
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
                let observe_bytes = jobs.observer.map_or(0, |o| o.max_bytes);
                let reservation = Job::staged_with_observer_log(
                    grant.owner,
                    spec,
                    self.reaper.clone(),
                    observe_bytes,
                )?;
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
    use crate::handshake::{ObserverGrant, OwnerGrant};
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

    fn start_command(s: &mut Sessions, args: &[&[u8]]) -> Result<JobRef> {
        use shellguard_protocol::pipe::Command;

        let Admission::Reply(LoginReply::Jobs(Reply::Window(window))) = login(s, Request::Window)?
        else {
            panic!("window")
        };
        let op = OperationId {
            window,
            nonce: [1; 16],
        };
        let (spec, bytes) = Command::encode_bytes("demo".parse().unwrap(), args, 60)?;
        let Admission::Reply(LoginReply::Jobs(Reply::Known(job))) =
            login(s, Request::Reserve(op, spec))?
        else {
            panic!("reservation")
        };
        let stage = Request::Stage(job, 0, spec.length, spec.digest);
        let Admission::Reply(LoginReply::Jobs(Reply::Upload(_, upload, 1))) = login(s, stage)?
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
        login(s, Request::Start(job, [7; 16]))?;
        Ok(job)
    }

    fn observer_session() -> Result<(Sessions, JobRef, ReplyPath, Scope)> {
        let mut s = Sessions::default();
        let observer = Owner::Sha256([2; 32]);
        s.enable_jobs(crate::JobPolicy {
            owner: Some(Owner::Sha256([1; 32])),
            observer: Some(ObserverConfig {
                subject: observer,
                lifetime: Duration::from_secs(300),
                live_only: false,
                max_bytes: 960,
            }),
            reader: None,
        })?;
        let job = start_command(&mut s, &[b"/bin/sh", b"-c", b"printf out; printf err >&2"])?;
        let command = s.job.as_mut().unwrap();
        let start = Instant::now();
        while !command.complete() {
            ensure!(
                start.elapsed() < Duration::from_secs(5),
                "waiting for command"
            );
            command.poll(None);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(command.observe_ends(), [3, 3]);
        let binding = ReplyPath::fixture(4);
        ObserverGrant::fixture(observer, job, binding).join(s.observer_slot().unwrap())?;
        let id = s.unconfirmed_observer().context("observer refused")?;
        let scope = Scope { id, epoch: 0 };
        Ok((s, job, binding, scope))
    }

    #[test]
    fn revocation_invalidates_a_cached_observer_close_within_the_batch() -> Result<()> {
        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        let (mut s, _, binding, scope) = observer_session()?;
        let mut link = super::super::tests::test_link()?;
        s.observe_receive(&mut link, binding, scope, ObserveMessage::Leave)?;
        let jobs = s.jobs.as_ref().unwrap();
        assert_eq!(jobs.observer_close_ack(scope, binding), Some(0));
        jobs.revoked.as_ref().unwrap().store(true, Ordering::SeqCst);
        assert_eq!(jobs.observer_close_ack(scope, binding), None);
        Ok(())
    }

    #[test]
    fn observer_access_can_end_between_status_and_output() -> Result<()> {
        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        interrupt_observer_burst(false)?;
        interrupt_observer_burst(true)
    }

    fn interrupt_observer_burst(revoke: bool) -> Result<()> {
        use shellguard_protocol::pipe::{Message, Output};
        use std::cell::Cell;

        let (mut s, job, binding, scope) = observer_session()?;
        let mut link = super::super::tests::test_link()?;
        s.observe_receive(&mut link, binding, scope, ObserveMessage::Poll([0, 0]))?;

        // Without interruption both outputs would follow the status.
        // Decline the sends to keep all three pending for the next poll.
        let mut pending = Vec::new();
        s.poll_observer_with(pipe_worker::now, |_, message| {
            if let Msg::Observe(_, ObserveMessage::Output(stream, ..)) = message {
                pending.push(stream);
            }
            Ok(false)
        })?;
        assert_eq!(pending, [Output::Stdout, Output::Stderr]);

        // Cross the grant deadline or set SIGUSR1's one-way flag immediately
        // after sending the status. No further frame can be released.
        let revoked = s.jobs.as_ref().unwrap().revoked.clone().unwrap();
        let now = Cell::new(pipe_worker::now()?);
        let mut status = false;
        s.poll_observer_with(
            || Ok(now.get()),
            |path, message| {
                assert!(path == binding);
                assert!(
                    matches!(message, Msg::Observe(s, ObserveMessage::Status(_)) if s == scope)
                );
                assert!(!status);
                status = true;
                if revoke {
                    revoked.store(true, Ordering::SeqCst);
                } else {
                    now.set(Duration::MAX);
                }
                Ok(true)
            },
        )?;
        assert!(status);

        // Revocation leaves the primary reader's bytes available.
        s.expire_jobs()?;
        assert!(matches!(
            login(&mut s, Request::Recover(job, [None; 2]))?,
            Admission::Welcome(_, 0)
        ));
        let mut seen = Vec::new();
        s.job.as_mut().unwrap().send(|m| {
            if let Message::Output(stream, _, bytes) = m {
                seen.push((stream, bytes.to_vec()));
            }
            Ok(true)
        })?;
        assert_eq!(
            seen,
            [
                (Output::Stdout, b"out".to_vec()),
                (Output::Stderr, b"err".to_vec())
            ]
        );
        Ok(())
    }

    #[test]
    fn a_late_reader_cancel_cannot_release_a_successor_or_its_result() -> Result<()> {
        use shellguard_protocol::{
            Scope,
            pipe::{Exit, Message},
        };

        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        let mut s = Sessions::default();
        s.enable_jobs(Default::default())?;
        let job = start_command(&mut s, &[b"/dev/null"])?;
        let path = ReplyPath::fixture(3);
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
