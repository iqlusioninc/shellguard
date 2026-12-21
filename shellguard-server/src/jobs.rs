//! One authority, one admission window, at most one accepted operation.
//!
//! The host authenticates every request, binds the guard to one service
//! instance/account and supplies fresh random identifiers. Once claimed,
//! keep the record until that instance is fenced. Restart with a new window.
//! Only a first shell submission or a successful start yields dispatch work.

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
    Shell(Option<SessionName>, u16, u16),
    Command(Command),
}

/// The host may only allocate or dispatch on the first decision. Even a
/// successful duplicate yields a reply without a second effect.
#[must_use]
pub enum Decision<T> {
    Proceed(T),
    Reply(LoginReply),
}

/// Only the exact dispatched command can retain output on Stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    Cancelled,
    Command,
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

/// Opaque snapshot for the login cache. Resolve it against the same
/// window and live grant before the first send and on every retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusReceipt {
    window: Id,
    pub(crate) job: JobRef,
    summary: Summary,
}

/// A window belongs to one stable subject under the host's pinned CA.
pub struct Window<O, B> {
    owner: O,
    reader: Option<StatusReader<O>>,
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
    pub fn new(owner: O, id: Id, now: Duration) -> Self {
        Self {
            owner,
            reader: None,
            id,
            until: now.saturating_add(ADMISSION),
            record: None,
        }
    }

    /// Enroll one distinct, status-only subject at window creation.
    /// There is no reader replacement or renewal within a window.
    pub fn with_status_reader(
        owner: O,
        id: Id,
        now: Duration,
        subject: O,
        lifetime: Duration,
    ) -> Option<Self> {
        if subject == owner || lifetime.is_zero() {
            return None;
        }
        Some(Self {
            reader: Some(StatusReader { subject, lifetime }),
            ..Self::new(owner, id, now)
        })
    }

    /// Revoke permanently, including outstanding status receipts.
    pub fn revoke_status(&mut self) {
        self.reader = None;
    }

    fn readable(&self, job: JobRef, now: Duration) -> Option<&Record<B>> {
        let record = self.record.as_ref()?;
        (record.job == job && now.checked_sub(record.claimed)? < self.reader.as_ref()?.lifetime)
            .then_some(record)
    }

    /// Authenticate the subject and certificate interval in the host.
    /// Query the host for command completion only after authorization.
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

    pub fn authorize(&mut self, owner: &O) -> Option<Guard<'_, B>> {
        (&self.owner == owner).then_some(Guard {
            id: self.id,
            until: self.until,
            record: &mut self.record,
        })
    }

    /// Expiration can discard partial data without changing the generation.
    /// A complete plan survives the upload lease until start or job expiry.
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
                .is_some_and(|u| now >= u.until && u.ready.is_none())
            {
                *upload = None;
            }
        }
        false
    }

    /// Accept only a contiguous prefix or an exact duplicate on the
    /// authenticated upload binding. Never interpret bytes as process input.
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
        let end = offset.checked_add(bytes.len() as u32)?;
        if end > spec.length {
            return None;
        }
        if offset as usize == u.bytes.len() {
            u.bytes.extend_from_slice(bytes);
        } else if u.bytes.get(offset as usize..end as usize) != Some(bytes) {
            return None;
        }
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
    pub fn window(&self, now: Duration) -> LoginReply {
        if self.record.is_some() {
            LoginReply::Busy
        } else if now >= self.until {
            LoginReply::Jobs(Reply::Unknown)
        } else {
            LoginReply::Jobs(Reply::Window(self.id))
        }
    }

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
        w.expire(UPLOAD);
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
        assert!(w.expire(DEADLINE));
        assert!(matches!(
            w.authorize(&1).unwrap().start(DEADLINE, JOB, READY),
            Decision::Reply(LoginReply::Unavailable)
        ));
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
