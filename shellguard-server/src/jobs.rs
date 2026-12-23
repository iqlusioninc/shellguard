//! One authority, one admission window, at most one accepted operation.
//!
//! The host authenticates every request, binds the guard to one service
//! instance/account and supplies fresh random identifiers. Once claimed,
//! keep the record until that instance is fenced. Restart with a new window.
//! Only a first shell submission or a successful start yields dispatch work.
//!
//! # Did my request reach the worker?
//!
//! A client may lose its answer after the listener has already dispatched a
//! job. The experimental jobs protocol gives it a stable question to ask.
//! The client knows its [`OperationId`] before the first submission. The
//! listener assigns a [`JobRef`] on acceptance. Retrying with the same intent
//! recovers the reference, even when it is too late to accept new work.
//!
//! In this example the original answer is lost. The second claim cannot
//! launch another shell. The owner and IDs stand in for an authenticated
//! identity and independent random values. No real process is created.
//!
//! ```
//! use core::time::Duration;
//! use shellguard_server::{
//!     jobs::{Decision, Plan, Window},
//!     protocol::{LoginReply, jobs::{JobRef, OperationId, Reply}},
//! };
//!
//! let owner = [1_u8; 32];
//! let op = OperationId { window: [2; 16], nonce: [3; 16] };
//! let mut window = Window::<_, [u8; 32]>::new(owner, op.window, Duration::ZERO);
//! let job = JobRef([4; 16]);
//! let plan = Plan::Shell(None, 80, 24);
//! let mut guard = window.authorize(&owner).unwrap();
//! let first = guard.claim(op, job, plan, Duration::from_secs(1), None);
//! assert!(matches!(first, Decision::Proceed(())));
//!
//! // The 60-second admission window has elapsed. A fresh signed request
//! // with the original operation ID still finds the original decision.
//! let mut guard = window.authorize(&owner).unwrap();
//! let retry = guard.claim(op, JobRef([5; 16]), plan, Duration::from_secs(70), None);
//! assert!(matches!(retry, Decision::Reply(LoginReply::Jobs(Reply::Known(id))) if id == job));
//! ```
//!
//! # Commands have a separate start
//!
//! A shell claim consumes the dispatch decision immediately. A command
//! claim reserves a budget. Use [`Guard::stage`] to open an upload and
//! [`Window::part`] to assemble the arguments. Once [`Guard::inspect`] reports
//! a ready token, require a new signed `Start` for that exact job and token.
//! Only [`Guard::start`] can release the argument vector to
//! [`crate::pipe::Job::start_staged`]. A lost reply at the worker boundary
//! leaves execution uncertain, so keep the decision even after retirement.
//!
//! The [jobs specification][spec] separates this opt-in listener from
//! ordinary `Exec`, which receives its argument prefix over the input pipe.
//!
//! [spec]: https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#experimental-job-operations

use crate::login::Time;
use alloc::vec::Vec;
use core::{ops::Range, time::Duration};
use shellguard_protocol::{
    Id, LoginReply, MAX_INPUT, SessionName,
    jobs::{JobRef, OperationId, Reply, Request, State, Summary},
    pipe::Command,
    valid_size,
};
use zeroize::Zeroizing;

const ADMISSION: Duration = Duration::from_secs(60);
const UPLOAD: Duration = Duration::from_secs(15);

/// Only the launch-affecting fields participate in intent equality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    /// Optional name and initial terminal size in columns and rows.
    Shell(Option<SessionName>, u16, u16),
    /// Signed name, digest, byte length, and runtime limit.
    Command(Command),
}

/// The host may only allocate or dispatch on the first decision. Even a
/// successful duplicate yields a reply without a second effect.
#[must_use]
pub enum Decision<T> {
    /// The caller acquired this step once. Keep the decision on worker error.
    Proceed(T),
    /// Send the decision without repeating any side effect.
    Reply(LoginReply),
}

/// Only the exact dispatched command can retain output on Stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    /// Staging is over. The command cannot start.
    Cancelled,
    /// Ask the host to stop collection and preserve the command result.
    Command,
    /// Retire the shell or acknowledge a previous retirement.
    Retired,
}

struct Upload<B> {
    id: Id,
    binding: B,
    validity: Range<u64>,
    until: Duration,
    bytes: Zeroizing<Vec<u8>>,
    ready: Option<Id>,
}

impl<B> Upload<B> {
    fn partial_deadline(&self) -> Option<Duration> {
        self.ready.is_none().then_some(self.until)
    }
}

enum Phase<B> {
    Staging {
        deadline: Duration,
        generation: u32,
        upload: Option<Upload<B>>,
    },
    // No representation can reconstruct a launch from this marker.
    Spent(Option<Id>),
    Cancelled,
    Retired,
}

struct Record<B> {
    claimed: Duration,
    operation: OperationId,
    job: JobRef,
    plan: Plan,
    phase: Phase<B>,
}

/// Fixed host policy. A successful claim binds it to the sole job and
/// starts the lease. A duplicate can neither issue nor extend a grant.
struct StatusReader<O> {
    subject: O,
    lifetime: Duration,
}

/// Fixed host policy for one independent read-only output observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObserverPolicy<O> {
    pub subject: O,
    pub lifetime: Duration,
    pub live_only: bool,
}

struct ObserverGrant<O> {
    subject: O,
    lifetime: Duration,
    live_only: bool,
    floor: Option<[u64; 2]>,
}

/// Opaque snapshot for the login cache. Resolve it against the same
/// window and live grant before the first send and on every retry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct StatusReceipt {
    window: Id,
    pub(crate) job: JobRef,
    summary: Summary,
}

/// Even a refused join can disclose occupancy or the result of an offset
/// check. Keep the original decision under the same grant as a gap.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ObserverOutcome {
    /// Another observer occupies the slot.
    Busy,
    /// The command or requested offsets were unavailable.
    Unavailable,
    /// First available stdout and stderr offsets.
    Gap([u64; 2]),
}

/// Opaque observer snapshot for the login cache. Resolve it against the same
/// window and live observer grant before the first send and on every retry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ObserverReceipt {
    window: Id,
    pub(crate) job: JobRef,
    outcome: ObserverOutcome,
}

impl core::fmt::Debug for ObserverReceipt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ObserverReceipt { .. }")
    }
}

// Formatting an Admission must not disclose the snapshot or its selectors,
// including after the grant has been revoked.
impl core::fmt::Debug for StatusReceipt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StatusReceipt { .. }")
    }
}

/// A window belongs to one stable subject under the host's pinned CA.
///
/// `O` compares authenticated subjects across logins. `B` compares the
/// handshake bindings that carry an upload. A reissued certificate for
/// the same subject can authorize a new request without reviving a stale
/// upload. Use the same monotonic origin for the window and its job.
pub struct Window<O, B> {
    owner: O,
    reader: Option<StatusReader<O>>,
    observer: Option<ObserverGrant<O>>,
    id: Id,
    until: Duration,
    record: Option<Record<B>>,
}

/// Authorize against the verified owner before learning any job metadata.
pub struct Guard<'a, B> {
    id: Id,
    until: Duration,
    record: &'a mut Option<Record<B>>,
}

impl<O: Eq, B: Eq> Window<O, B> {
    /// Offer one unused window for 60 seconds with a fresh random ID.
    /// Keep it while the host can still receive submissions for this instance.
    pub fn new(owner: O, id: Id, now: Duration) -> Self {
        Self {
            owner,
            reader: None,
            observer: None,
            id,
            until: now.saturating_add(ADMISSION),
            record: None,
        }
    }

    /// Enroll one distinct, status-only subject at window creation.
    /// There is no reader replacement or renewal within a window.
    /// The reader's nonzero lifetime begins at the successful claim.
    /// The owner and a zero lifetime are rejected with `None`.
    pub fn with_status_reader(
        owner: O,
        id: Id,
        now: Duration,
        subject: O,
        lifetime: Duration,
    ) -> Option<Self> {
        Self::with_readers(owner, id, now, Some((subject, lifetime)), None)
    }

    /// Enroll distinct status and/or output observer subjects at window creation.
    /// Grants never replace or extend within a window.
    pub fn with_readers(
        owner: O,
        id: Id,
        now: Duration,
        status: Option<(O, Duration)>,
        observer: Option<ObserverPolicy<O>>,
    ) -> Option<Self> {
        let reader = match status {
            Some((subject, lifetime)) => {
                if subject == owner || lifetime.is_zero() {
                    return None;
                }
                Some(StatusReader { subject, lifetime })
            }
            None => None,
        };
        let observer = match observer {
            Some(policy) => {
                if policy.subject == owner || policy.lifetime.is_zero() {
                    return None;
                }
                Some(ObserverGrant {
                    subject: policy.subject,
                    lifetime: policy.lifetime,
                    live_only: policy.live_only,
                    floor: None,
                })
            }
            None => None,
        };
        Some(Self {
            reader,
            observer,
            ..Self::new(owner, id, now)
        })
    }

    /// Revoke permanently, including outstanding status receipts.
    pub fn revoke_status(&mut self) {
        self.reader = None;
    }

    /// Revoke the output observer grant permanently for this window.
    pub fn revoke_observer(&mut self) {
        self.observer = None;
    }

    /// True while the enrolled observer grant is active for this exact job.
    pub fn observer_live(&self, job: JobRef, now: Duration) -> bool {
        let Some(observer) = &self.observer else {
            return false;
        };
        let Some(record) = &self.record else {
            return false;
        };
        record.job == job
            && matches!(record.phase, Phase::Spent(Some(_)))
            && now
                .checked_sub(record.claimed)
                .is_some_and(|elapsed| elapsed < observer.lifetime)
    }

    /// Check whether `subject` holds a live observer grant for `job` without
    /// latching any live-only floor.
    pub fn is_observer(&self, subject: &O, job: JobRef, now: Duration) -> bool {
        self.observer_live(job, now)
            && self
                .observer
                .as_ref()
                .is_some_and(|o| subject == &o.subject)
    }

    /// Build a cacheable observer receipt bound to this window and job.
    pub fn observer_receipt(
        &self,
        job: JobRef,
        outcome: ObserverOutcome,
        now: Duration,
    ) -> Option<ObserverReceipt> {
        self.observer_live(job, now).then_some(ObserverReceipt {
            window: self.id,
            job,
            outcome,
        })
    }

    /// Recheck the window and live observer grant before sending or retrying
    /// a cached response without recomputing the original outcome.
    pub fn resolve_observer(&self, receipt: ObserverReceipt, now: Duration) -> Option<LoginReply> {
        if self.id != receipt.window || !self.observer_live(receipt.job, now) {
            return None;
        }
        Some(match receipt.outcome {
            ObserverOutcome::Busy => LoginReply::Busy,
            ObserverOutcome::Unavailable => LoginReply::Unavailable,
            ObserverOutcome::Gap(offsets) => {
                LoginReply::Jobs(Reply::ObserveGap(receipt.job, offsets))
            }
        })
    }

    /// Preview the floor used to validate both streams. A refused request
    /// must leave the first successful admission free to choose a later floor.
    pub fn observer_floor(
        &self,
        subject: &O,
        job: JobRef,
        now: Duration,
        ends: impl FnOnce() -> [u64; 2],
    ) -> Option<[u64; 2]> {
        if !self.is_observer(subject, job, now) {
            return None;
        }
        let observer = self.observer.as_ref()?;
        Some(if observer.live_only {
            observer.floor.unwrap_or_else(ends)
        } else {
            [0, 0]
        })
    }

    /// Commit the live-only floor after validating the requested offsets
    /// and preparing the attachment. Supply the ends used for the preview.
    pub fn authorize_observe(
        &mut self,
        subject: &O,
        job: JobRef,
        now: Duration,
        ends: impl FnOnce() -> [u64; 2],
    ) -> Option<[u64; 2]> {
        let floor = self.observer_floor(subject, job, now, ends)?;
        let observer = self.observer.as_mut()?;
        if observer.live_only {
            observer.floor = Some(floor);
        }
        Some(floor)
    }

    fn readable(&self, job: JobRef, now: Duration) -> Option<&Record<B>> {
        let record = self.record.as_ref()?;
        (record.job == job && now.checked_sub(record.claimed)? < self.reader.as_ref()?.lifetime)
            .then_some(record)
    }

    /// Authenticate the subject and certificate interval in the host.
    /// Query the host for command completion only after authorization.
    /// Use a separately verified status credential. Return the same denial
    /// for every `None` so a reader cannot distinguish an unknown job from
    /// one outside its grant. A complete result can include truncated output.
    pub fn status(
        &self,
        subject: &O,
        job: JobRef,
        now: Duration,
        complete: impl FnOnce() -> bool,
    ) -> Option<StatusReceipt> {
        if subject != &self.reader.as_ref()?.subject {
            return None;
        }
        let record = self.readable(job, now)?;

        // The reader gets only a coarse answer. In particular, neither
        // the upload token needed for Start nor the output offsets for
        // recovery belong in this snapshot.
        let summary = match &record.phase {
            Phase::Staging { deadline, .. } if now < *deadline => Summary::Pending,
            Phase::Staging { .. } | Phase::Cancelled => Summary::Cancelled,
            Phase::Spent(Some(_)) if complete() => Summary::Complete,
            Phase::Spent(_) => Summary::DispatchPossible,
            Phase::Retired => Summary::Retired,
        };
        Some(StatusReceipt {
            window: self.id,
            job,
            summary,
        })
    }

    /// The login cache separately checks the exact proof, attempt, binding
    /// and certificate. A retry repeats the original snapshot.
    /// Recheck this reader lease at delivery and deny the request if
    /// the grant expired or was revoked. For a new snapshot, require a
    /// fresh signed status query.
    pub fn resolve_status(&self, receipt: StatusReceipt, now: Duration) -> Option<Reply> {
        if self.id != receipt.window {
            return None;
        }
        self.readable(receipt.job, now)?;
        Some(Reply::Summary(receipt.job, receipt.summary))
    }

    /// Only an unused window can be replaced. A spent ID must survive as
    /// long as submissions remain possible, even after the job disappears.
    pub fn replaceable(&self, now: Duration) -> bool {
        self.record.is_none() && now >= self.until
    }

    /// Borrow the window for one authenticated owner operation. Check the
    /// signature, certificate, and account policy before calling. A reader
    /// uses [`Self::status`] instead and cannot obtain this guard.
    pub fn authorize(&mut self, owner: &O) -> Option<Guard<'_, B>> {
        (&self.owner == owner).then_some(Guard {
            id: self.id,
            until: self.until,
            record: &mut self.record,
        })
    }

    /// Next instant when [`Self::expire`] can change staging state.
    /// A partial upload can expire before its reservation. A ready plan
    /// remains available until the reservation ends or is consumed.
    pub fn deadline(&self) -> Option<Duration> {
        let Phase::Staging {
            deadline, upload, ..
        } = &self.record.as_ref()?.phase
        else {
            return None;
        };
        let partial = upload.as_ref().and_then(Upload::partial_deadline);
        Some(partial.map_or(*deadline, |at| at.min(*deadline)))
    }

    /// Expiration can discard partial data without changing the generation.
    /// A complete plan survives the upload lease until start or job expiry.
    /// Returns `true` on the transition to cancelled so the host can release
    /// its reservation. Losing only a partial upload leaves it reserved.
    pub fn expire(&mut self, now: Duration) -> bool {
        if let Some(r) = &mut self.record
            && let Phase::Staging {
                deadline, upload, ..
            } = &mut r.phase
        {
            if now >= *deadline {
                r.phase = Phase::Cancelled;
                return true;
            }
            if upload
                .as_ref()
                .and_then(Upload::partial_deadline)
                .is_some_and(|at| now >= at)
            {
                *upload = None;
            }
        }
        false
    }

    /// Accept only a contiguous prefix or an exact duplicate on the
    /// authenticated upload binding. Never interpret bytes as process input.
    ///
    /// Supply a fresh random token through `ready`. Return the accepted
    /// fragment's exclusive end in `JobAck`, or send nothing on `None`.
    /// For example, receiving 20 bytes again at offset 0 acknowledges 20,
    /// even if a later fragment already extended the buffer to 40.
    pub fn part(
        &mut self,
        time: Time,
        binding: B,
        job: JobRef,
        id: Id,
        part: (u32, &[u8]),
        ready: impl FnOnce() -> Option<Id>,
    ) -> Option<u32> {
        let (offset, bytes) = part;
        let r = self.record.as_mut()?;
        let Plan::Command(spec) = r.plan else {
            return None;
        };
        let Phase::Staging {
            deadline,
            upload: Some(u),
            ..
        } = &mut r.phase
        else {
            return None;
        };
        if r.job != job
            || u.id != id
            || u.binding != binding
            || time.elapsed >= *deadline
            || time.elapsed >= u.until
            || !u.validity.contains(&time.unix?)
            || !(1..=MAX_INPUT).contains(&bytes.len())
        {
            return None;
        }

        // A contiguous buffer makes one offset a cumulative ACK. Refuse
        // gaps and partial overlaps, even if the overlapping bytes match.
        let end = offset.checked_add(bytes.len() as u32)?;
        if end > spec.length {
            return None;
        }
        if offset as usize == u.bytes.len() {
            u.bytes.extend_from_slice(bytes);
        } else if u.bytes.get(offset as usize..end as usize) != Some(bytes) {
            return None;
        }

        // Freeze the upload only after checking the complete signed argv.
        // A repeated final fragment must recover the same ready state.
        if end == spec.length && u.ready.is_none() {
            let _ = spec.decode_bytes(&u.bytes).ok()?;
            u.ready = Some(ready()?);
        }
        Some(end)
    }

    /// The host removed the process and its recoverable output. Retain
    /// the identity and refusal to redispatch until listener shutdown.
    pub fn retire(&mut self) {
        if let Some(r) = &mut self.record
            && matches!(r.phase, Phase::Spent(_))
        {
            r.phase = Phase::Retired;
        }
    }
}

impl<B> Guard<'_, B> {
    /// Return the open window ID without extending its deadline. A claim
    /// keeps this listener busy even when its result has been discarded.
    pub fn window(&self, now: Duration) -> LoginReply {
        if self.record.is_some() {
            LoginReply::Busy
        } else if now >= self.until {
            LoginReply::Jobs(Reply::Unknown)
        } else {
            LoginReply::Jobs(Reply::Window(self.id))
        }
    }

    /// Look for a submission, including after the window closes. `Known`
    /// means a decision exists. `Unseen` describes an open window at this
    /// instant. `Unknown` gives no evidence about prior execution.
    pub fn lookup(&self, op: OperationId, now: Duration) -> Reply {
        match self.record.as_ref() {
            Some(r) if r.operation == op => Reply::Known(r.job),
            _ if op.window == self.id && now < self.until => Reply::Unseen,
            _ => Reply::Unknown,
        }
    }

    /// Resolve duplicates before checking worker availability. Dispatch is
    /// permitted only if claim succeeds, even for an immediate shell.
    pub fn prior(&self, op: OperationId, plan: Plan, now: Duration) -> Option<LoginReply> {
        match self.lookup(op, now) {
            Reply::Known(job) if self.record.as_ref()?.plan == plan => {
                Some(LoginReply::Jobs(Reply::Known(job)))
            }
            Reply::Known(_) => Some(LoginReply::Jobs(Reply::Conflict)),
            Reply::Unseen if self.record.is_none() => None,
            Reply::Unseen => Some(LoginReply::Busy),
            _ => Some(LoginReply::Jobs(Reply::Unknown)),
        }
    }

    /// Use the absolute reservation deadline, never a new budget at start.
    /// Supply a fresh host-generated job reference. A shell takes `None`
    /// and consumes dispatch immediately. A command takes the deadline of
    /// the already reserved [`crate::pipe::Job`] and enters staging.
    pub fn claim(
        &mut self,
        op: OperationId,
        job: JobRef,
        plan: Plan,
        now: Duration,
        deadline: Option<Duration>,
    ) -> Decision<()> {
        if let Some(reply) = self.prior(op, plan, now) {
            return Decision::Reply(reply);
        }

        // A delayed claim may have less time left than the signed budget.
        // Compare the remaining duration so a stale deadline cannot wrap
        // and a new deadline cannot lengthen the original authorization.
        let phase = match (plan, deadline) {
            (Plan::Shell(_, cols, rows), None) if valid_size(cols, rows) => Phase::Spent(None),
            (Plan::Command(spec), Some(end))
                if spec.valid()
                    && now < end
                    && end - now <= Duration::from_secs(spec.seconds.into()) =>
            {
                Phase::Staging {
                    deadline: end,
                    generation: 0,
                    upload: None,
                }
            }
            _ => return Decision::Reply(LoginReply::Denied),
        };

        // Install the identity and intent before letting the host touch
        // a worker. A duplicate must find this record even on launch error.
        *self.record = Some(Record {
            claimed: now,
            operation: op,
            job,
            plan,
            phase,
        });
        Decision::Proceed(())
    }

    fn matching(&self, job: JobRef) -> Option<&Record<B>> {
        self.record.as_ref().filter(|r| r.job == job)
    }

    /// Resolve a reference before delegating to an existing attachment path.
    pub fn dispatched(&self, job: JobRef) -> Option<Plan> {
        let r = self.matching(job)?;
        matches!(r.phase, Phase::Spent(_)).then_some(r.plan)
    }

    /// Combine the retained decision with the host's observation of this
    /// job. For a dispatched job without an observation, report uncertainty.
    /// Staging reports the remaining budget in whole milliseconds.
    pub fn inspect(&self, job: JobRef, now: Duration, observed: Option<State>) -> Reply {
        let Some(r) = self.matching(job) else {
            return Reply::Unknown;
        };
        let state = match &r.phase {
            Phase::Staging {
                deadline,
                generation,
                upload,
            } => {
                if now >= *deadline {
                    return Reply::Status(job, State::Cancelled);
                }
                let ms = (*deadline - now).as_millis() as u64;
                match upload.as_ref().and_then(|u| u.ready) {
                    Some(token) => State::Ready(token, ms),
                    None => State::Reserved(*generation, ms),
                }
            }
            Phase::Spent(_) => observed.unwrap_or(State::DispatchPossible),
            Phase::Cancelled => State::Cancelled,
            Phase::Retired => State::Retired,
        };
        Reply::Status(job, state)
    }

    /// Compare-and-replace prevents delayed login completions from
    /// invalidating a successor upload. Its fresh ID never authorizes Start.
    /// Pass the verified login binding and half-open certificate interval in
    /// Unix seconds. Uploads last up to 15 seconds within the command budget.
    pub fn stage(
        &mut self,
        now: Duration,
        request: Request,
        id: Id,
        binding: B,
        validity: Range<u64>,
    ) -> Option<Reply> {
        let Request::Stage(job, expected, length, digest) = request else {
            return None;
        };
        let r = self.record.as_mut().filter(|r| r.job == job)?;
        let Plan::Command(spec) = r.plan else {
            return None;
        };
        let Phase::Staging {
            deadline,
            generation,
            upload,
        } = &mut r.phase
        else {
            return None;
        };
        if length != spec.length
            || digest != spec.digest
            || *generation != expected
            || now >= *deadline
            || upload.as_ref().is_some_and(|u| u.ready.is_some())
        {
            return None;
        }

        // Only a request naming the current generation can replace it.
        // Do not wrap to zero, which would make the first request new again.
        *generation = generation.checked_add(1)?;
        *upload = Some(Upload {
            id,
            binding,
            validity,
            until: now.saturating_add(UPLOAD),
            bytes: Zeroizing::new(Vec::with_capacity(spec.length as usize)),
            ready: None,
        });
        Some(Reply::Upload(job, id, *generation))
    }

    /// Consume dispatch authority before handing bytes to the host. Only
    /// the same signed start can obtain a duplicate decision.
    pub fn start(&mut self, now: Duration, job: JobRef, token: Id) -> Decision<Zeroizing<Vec<u8>>> {
        let Some(r) = self.record.as_mut().filter(|r| r.job == job) else {
            return Decision::Reply(LoginReply::Unavailable);
        };
        match &mut r.phase {
            Phase::Staging {
                deadline,
                upload: Some(u),
                ..
            } if now < *deadline && u.ready == Some(token) => {
                let argv = core::mem::take(&mut u.bytes);
                r.phase = Phase::Spent(Some(token));
                Decision::Proceed(argv)
            }
            Phase::Spent(Some(original)) if *original == token => {
                Decision::Reply(LoginReply::Jobs(Reply::Known(job)))
            }
            _ => Decision::Reply(LoginReply::Unavailable),
        }
    }

    /// A command retains its spent start and its recovery path. The host
    /// requests cancellation and reports the retained snapshot separately.
    pub fn stop(&mut self, job: JobRef) -> Option<Stop> {
        let r = self.record.as_mut().filter(|r| r.job == job)?;
        match r.phase {
            Phase::Staging { .. } | Phase::Cancelled => {
                r.phase = Phase::Cancelled;
                Some(Stop::Cancelled)
            }
            Phase::Spent(Some(_)) => Some(Stop::Command),
            Phase::Spent(None) | Phase::Retired => {
                r.phase = Phase::Retired;
                Some(Stop::Retired)
            }
        }
    }

    /// The host checks that both retained lengths are final and no reader
    /// is live. Discard cannot launch, cancel, or affect another job.
    pub fn discard(&mut self, job: JobRef, releasable: bool) -> bool {
        let Some(r) = self.record.as_mut().filter(|r| r.job == job) else {
            return false;
        };
        if !matches!(r.plan, Plan::Command(_)) {
            return false;
        }
        match r.phase {
            Phase::Spent(Some(_)) if releasable => {
                r.phase = Phase::Retired;
                true
            }
            Phase::Retired => true,
            _ => false,
        }
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;

    const OP: OperationId = OperationId {
        window: [1; 16],
        nonce: [2; 16],
    };
    const JOB: JobRef = JobRef([3; 16]);
    const UPLOAD_A: Id = [4; 16];
    const UPLOAD_B: Id = [5; 16];
    const READY: Id = [6; 16];
    const OTHER: JobRef = JobRef([7; 16]);
    const ZERO: Duration = Duration::ZERO;
    const DEADLINE: Duration = Duration::from_secs(90);
    const NOW: Time = Time {
        elapsed: ZERO,
        unix: Some(12),
    };

    fn reserve() -> (Window<u8, u8>, Command) {
        let (spec, _) = Command::encode_bytes("make".parse().unwrap(), &[b"cat"], 90).unwrap();
        let mut w = Window::new(1, OP.window, ZERO);
        assert!(matches!(
            w.authorize(&1)
                .unwrap()
                .claim(OP, JOB, Plan::Command(spec), ZERO, Some(DEADLINE)),
            Decision::Proceed(())
        ));
        (w, spec)
    }

    fn stage(w: &mut Window<u8, u8>, spec: Command, generation: u32, id: Id) -> Option<Reply> {
        w.authorize(&1)?.stage(
            ZERO,
            Request::Stage(JOB, generation, spec.length, spec.digest),
            id,
            1,
            10..15,
        )
    }

    #[test]
    fn window_closure_preserves_discovery_and_retirement_fences_replay() {
        let mut w = Window::<_, u8>::new(1, OP.window, ZERO);
        assert_eq!(w.deadline(), None);
        assert!(!w.replaceable(ADMISSION - Duration::from_millis(1)));
        assert!(w.replaceable(ADMISSION));
        assert!(w.authorize(&2).is_none());
        let shell = Plan::Shell(None, 80, 24);
        let mut g = w.authorize(&1).unwrap();
        assert_eq!(g.lookup(OP, ZERO), Reply::Unseen);
        assert_eq!(g.lookup(OP, ADMISSION), Reply::Unknown);
        assert!(matches!(
            g.claim(OP, JOB, shell, ADMISSION, None),
            Decision::Reply(LoginReply::Jobs(Reply::Unknown))
        ));
        let mut w = Window::<_, u8>::new(1, OP.window, ZERO);
        let mut g = w.authorize(&1).unwrap();
        assert!(matches!(
            g.claim(OP, JOB, shell, ZERO, None),
            Decision::Proceed(())
        ));
        assert!(matches!(
            g.claim(OP, OTHER, shell, ZERO, None),
            Decision::Reply(LoginReply::Jobs(Reply::Known(JOB)))
        ));
        assert_eq!(
            g.prior(OP, Plan::Shell(None, 81, 24), ZERO),
            Some(LoginReply::Jobs(Reply::Conflict))
        );
        assert_eq!(g.stop(OTHER), None);
        assert_eq!(
            g.inspect(JOB, ZERO, None),
            Reply::Status(JOB, State::DispatchPossible)
        );
        w.retire();
        assert!(!w.replaceable(ADMISSION));
        let g = w.authorize(&1).unwrap();
        for now in [ZERO, ADMISSION, DEADLINE] {
            assert_eq!(g.lookup(OP, now), Reply::Known(JOB));
            assert_eq!(
                g.inspect(JOB, now, None),
                Reply::Status(JOB, State::Retired)
            );
            assert_eq!(
                g.prior(OP, shell, now),
                Some(LoginReply::Jobs(Reply::Known(JOB)))
            );
        }
    }

    #[test]
    fn lost_ack_and_previous_upload_cannot_finish_a_successor() {
        let (mut w, spec) = reserve();
        assert_eq!(
            stage(&mut w, spec, 0, UPLOAD_A),
            Some(Reply::Upload(JOB, UPLOAD_A, 1))
        );
        assert_eq!(w.part(NOW, 1, JOB, UPLOAD_A, (0, b"ca"), || None), Some(2));
        assert_eq!(
            stage(&mut w, spec, 1, UPLOAD_B),
            Some(Reply::Upload(JOB, UPLOAD_B, 2))
        );
        assert_eq!(stage(&mut w, spec, 1, UPLOAD_A), None);
        assert_eq!(
            w.part(NOW, 1, JOB, UPLOAD_A, (2, b"t\0"), || Some(READY)),
            None
        );
        assert_eq!(
            w.part(NOW, 1, JOB, UPLOAD_B, (2, b"t\0"), || Some(READY)),
            None
        );
        assert_eq!(w.part(NOW, 1, JOB, UPLOAD_B, (0, b"ca"), || None), Some(2));
        assert_eq!(w.part(NOW, 1, JOB, UPLOAD_B, (0, b"xx"), || None), None);
        assert_eq!(
            w.part(NOW, 1, JOB, UPLOAD_B, (2, b"t\0"), || Some(READY)),
            Some(4)
        );
        assert_eq!(
            w.part(NOW, 1, JOB, UPLOAD_B, (2, b"t\0"), || panic!(
                "regenerated nonce"
            )),
            Some(4)
        );
        assert_eq!(stage(&mut w, spec, 2, UPLOAD_A), None);
        assert_eq!(w.deadline(), Some(DEADLINE));
        assert!(!w.expire(ADMISSION));
        let mut g = w.authorize(&1).unwrap();
        assert_eq!(g.lookup(OP, ADMISSION), Reply::Known(JOB));
        assert_eq!(
            g.inspect(JOB, ADMISSION, None),
            Reply::Status(JOB, State::Ready(READY, 30_000))
        );
        assert!(matches!(
            g.start(ADMISSION, JOB, UPLOAD_B),
            Decision::Reply(LoginReply::Unavailable)
        ));
        let Decision::Proceed(bytes) = g.start(ADMISSION, JOB, READY) else {
            panic!("ready")
        };
        assert_eq!(bytes.as_slice(), b"cat\0");
        assert!(matches!(
            g.start(ADMISSION, JOB, READY),
            Decision::Reply(LoginReply::Jobs(Reply::Known(JOB)))
        ));
        assert_eq!(g.stop(JOB), Some(Stop::Command));
        assert!(!g.discard(OTHER, true));
        assert!(!g.discard(JOB, false));
        assert_eq!(g.dispatched(JOB), Some(Plan::Command(spec)));
        assert!(g.discard(JOB, true));
        assert!(g.discard(JOB, false));
        assert_eq!(g.dispatched(JOB), None);
        assert_eq!(g.lookup(OP, ADMISSION), Reply::Known(JOB));
        assert_eq!(
            g.inspect(JOB, ADMISSION, None),
            Reply::Status(JOB, State::Retired)
        );
        assert!(matches!(
            g.start(ADMISSION, JOB, READY),
            Decision::Reply(LoginReply::Unavailable)
        ));
    }

    #[test]
    fn require_the_exact_plan_binding_and_both_clocks_on_every_fragment() {
        let (mut w, spec) = reserve();
        assert!(stage(&mut w, spec, 0, UPLOAD_A).is_some());
        for (binding, job, elapsed, unix) in [
            (2, JOB, ZERO, Some(10)),
            (1, OTHER, ZERO, Some(10)),
            (1, JOB, ZERO, None),
            (1, JOB, ZERO, Some(9)),
            (1, JOB, ZERO, Some(15)),
            (1, JOB, UPLOAD, Some(12)),
        ] {
            assert_eq!(
                w.part(
                    Time { elapsed, unix },
                    binding,
                    job,
                    UPLOAD_A,
                    (0, b"cat\0"),
                    || Some(READY)
                ),
                None
            );
        }
        assert_eq!(
            w.part(NOW, 1, JOB, UPLOAD_A, (u32::MAX, b"t"), || None),
            None
        );
        assert_eq!(
            w.part(NOW, 1, JOB, UPLOAD_A, (0, b"bat\0"), || Some(READY)),
            None
        );
        assert!(matches!(
            w.authorize(&1).unwrap().start(ZERO, JOB, READY),
            Decision::Reply(LoginReply::Unavailable)
        ));
        assert_eq!(w.deadline(), Some(UPLOAD));
        assert!(!w.expire(UPLOAD));
        assert_eq!(w.deadline(), Some(DEADLINE));
        let mut g = w.authorize(&1).unwrap();
        assert!(
            g.stage(
                UPLOAD,
                Request::Stage(JOB, 1, 4, spec.digest),
                UPLOAD_B,
                2,
                10..15
            )
            .is_some()
        );
        let later = Time {
            elapsed: UPLOAD,
            unix: Some(10),
        };
        assert_eq!(
            w.part(later, 2, JOB, UPLOAD_B, (0, b"cat\0"), || Some(READY)),
            Some(4)
        );
        assert_eq!(w.deadline(), Some(DEADLINE));
        assert!(w.expire(DEADLINE));
        assert_eq!(w.deadline(), None);
        assert!(matches!(
            w.authorize(&1).unwrap().start(DEADLINE, JOB, READY),
            Decision::Reply(LoginReply::Unavailable)
        ));
    }

    #[test]
    fn a_late_upload_cannot_extend_the_reservation() {
        let (mut w, spec) = reserve();
        let late = DEADLINE - Duration::from_secs(1);
        assert!(
            w.authorize(&1)
                .unwrap()
                .stage(
                    late,
                    Request::Stage(JOB, 0, spec.length, spec.digest),
                    UPLOAD_A,
                    1,
                    10..15,
                )
                .is_some()
        );
        assert_eq!(w.deadline(), Some(DEADLINE));
        assert!(!w.expire(late));
        assert!(w.expire(DEADLINE));
        assert_eq!(w.deadline(), None);
    }

    #[test]
    fn a_stop_before_start_retires_staging_permanently() {
        let (mut w, spec) = reserve();
        assert!(stage(&mut w, spec, 0, UPLOAD_A).is_some());
        assert_eq!(w.authorize(&1).unwrap().stop(JOB), Some(Stop::Cancelled));
        assert_eq!(
            w.part(NOW, 1, JOB, UPLOAD_A, (0, b"cat\0"), || Some(READY)),
            None
        );
        assert_eq!(stage(&mut w, spec, 1, UPLOAD_B), None);
        let mut g = w.authorize(&1).unwrap();
        assert_eq!(g.stop(JOB), Some(Stop::Cancelled));
        assert_eq!(g.lookup(OP, ZERO), Reply::Known(JOB));
        assert_eq!(
            g.inspect(JOB, ZERO, None),
            Reply::Status(JOB, State::Cancelled)
        );
        assert!(matches!(
            g.claim(OP, OTHER, Plan::Command(spec), ZERO, Some(DEADLINE)),
            Decision::Reply(LoginReply::Jobs(Reply::Known(JOB)))
        ));
    }
}
