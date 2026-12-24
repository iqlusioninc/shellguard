//! Verify one credential profile and bind its result to one exchange.
//!
//! The verifier thread has the proof but no inventory. Only the listener
//! can supply the still-pending attempt and its current reply path. Until
//! they match, the worker's answer has no admission interface.

use super::{Admission, OwnerRequest, ReplyPath, Validity};
use shellguard_protocol::{
    Id, Selector, SessionRequest,
    auth::{Authority, Owner},
    jobs::{JobRef, Request},
};
use shellguard_server::{jobs::StatusReceipt, login::Proof};
use std::time::SystemTime;

/// The daemon can consume this once to *attempt* owner admission.
/// The subject pin and the operation ledger are still authoritative.
pub(crate) struct OwnerGrant(OwnerRequest);

impl OwnerGrant {
    pub(crate) fn into_request(self) -> OwnerRequest {
        self.0
    }

    #[cfg(test)]
    pub(crate) fn fixture(request: OwnerRequest) -> Self {
        Self(request)
    }
}

/// A reader cannot substitute a job, supply an owner operation, or
/// extract a subject and use it to ask another question.
pub(crate) struct StatusQuery {
    reader: Owner,
    job: JobRef,
    validity: Validity,
}

/// Hand the snapshot back to the dispatcher without exposing a portable
/// receipt to the caller. Only this module and its parent can open it.
/// In particular a reader cannot resolve it on a window of its own.
pub(crate) struct StatusAnswer(pub(super) StatusReceipt);

impl StatusQuery {
    /// The window consults the completion predicate only after matching
    /// the enrolled reader, signed job, and live lease.
    pub(crate) fn snapshot(
        self,
        policy: crate::server::ReaderPolicy<'_>,
        complete: impl FnOnce() -> bool,
    ) -> Option<StatusAnswer> {
        if !self.validity.live() {
            return None;
        }
        policy
            .snapshot(&self.reader, self.job, complete)
            .map(StatusAnswer)
    }
}

/// One signed request for an observer cursor. Only this module can
/// construct the request or pair its answer with a pending exchange.
pub(crate) struct ObserverGrant(ObserverRequest);
pub(crate) struct ObserverRequest {
    pub subject: Owner,
    pub job: JobRef,
    pub offsets: [Option<u64>; 2],
    pub validity: Validity,
    binding: ReplyPath,
}

impl ObserverRequest {
    pub(crate) fn binding(&self) -> ReplyPath {
        self.binding
    }
}

pub(crate) struct ObserverAnswer(pub(super) Admission);

impl ObserverGrant {
    pub(crate) fn join(
        self,
        slot: crate::server::ObserverSlot<'_>,
    ) -> anyhow::Result<ObserverAnswer> {
        slot.admit(self.0).map(ObserverAnswer)
    }

    #[cfg(test)]
    pub(crate) fn fixture(subject: Owner, job: JobRef, binding: ReplyPath) -> Self {
        Self(ObserverRequest {
            subject,
            job,
            binding,
            offsets: [None; 2],
            validity: Validity(0..u64::MAX),
        })
    }
}

/// One signed request to attach a shared read-only PTY viewer.
/// Only this module can construct the request or its single-use grant.
pub(crate) struct ViewerRequest {
    pub owner: Owner,
    pub binding: ReplyPath,
    pub selector: Option<Selector>,
    pub validity: Validity,
}

pub(crate) struct ViewerGrant(ViewerRequest);

impl ViewerGrant {
    pub(crate) fn into_request(self) -> ViewerRequest {
        self.0
    }

    #[cfg(test)]
    pub(crate) fn fixture(request: ViewerRequest) -> Self {
        Self(request)
    }
}

pub(super) enum Access {
    Owner(OwnerGrant),
    Status(StatusQuery),
    Observe(ObserverGrant),
    View(ViewerGrant),
}

/// Keep owner-only data out of the reader variant, even in transit.
enum Intent {
    Owner(SessionRequest, (u16, u16)),
    Status(JobRef),
    Observe(JobRef, [Option<u64>; 2]),
    View(Option<Selector>),
}

pub(super) struct Verified {
    attempt: Id,
    binding: ReplyPath,
    subject: Owner,
    validity: Validity,
    intent: Intent,
}

impl Verified {
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(super) fn check(
        authority: &Authority,
        user: &str,
        proof: Proof<ReplyPath>,
    ) -> Option<Self> {
        let hash = proof.binding.hash();
        let (nonce, bytes) = (&proof.nonce, &proof.bytes);

        // Require an explicit choice for every new protocol operation.
        // Failure in one profile never tries the other verifier.
        let ((subject, validity), intent) = match proof.request {
            SessionRequest::Jobs(Request::Status(job)) => (
                authority
                    .verify_status(&hash, nonce, user, bytes, job)
                    .ok()?,
                Intent::Status(job),
            ),
            SessionRequest::Jobs(Request::Observe(job, offsets)) => (
                authority
                    .verify_observe(&hash, nonce, user, bytes, job, offsets)
                    .ok()?,
                Intent::Observe(job, offsets),
            ),
            SessionRequest::View(selector) => (
                authority
                    .verify_with_validity(&hash, nonce, user, bytes, proof.request)
                    .ok()?,
                Intent::View(selector),
            ),
            SessionRequest::New(_)
            | SessionRequest::Resume(_)
            | SessionRequest::List
            | SessionRequest::Exec(_)
            | SessionRequest::Recover(..)
            | SessionRequest::Jobs(
                Request::Window
                | Request::Shell(..)
                | Request::Reserve(..)
                | Request::Lookup(_)
                | Request::Inspect(_)
                | Request::Stage(..)
                | Request::Start(..)
                | Request::Attach(_)
                | Request::Recover(..)
                | Request::Stop(_)
                | Request::Discard(_),
            ) => (
                authority
                    .verify_with_validity(&hash, nonce, user, bytes, proof.request)
                    .ok()?,
                Intent::Owner(proof.request, proof.size),
            ),
        };
        Some(Self {
            attempt: proof.attempt,
            binding: proof.binding,
            subject,
            validity: Validity(validity),
            intent,
        })
    }

    /// Mint a permit only for the exchange that submitted the proof.
    /// Return the same certificate interval for the independent retry cache.
    pub(super) fn open(
        self,
        attempt: Id,
        binding: ReplyPath,
        now: SystemTime,
    ) -> Option<(Access, Validity)> {
        if self.attempt != attempt || self.binding != binding || !self.validity.contains(now) {
            return None;
        }
        let validity = self.validity.clone();
        let access = match self.intent {
            Intent::Status(job) => Access::Status(StatusQuery {
                reader: self.subject,
                job,
                validity,
            }),
            Intent::Observe(job, offsets) => Access::Observe(ObserverGrant(ObserverRequest {
                subject: self.subject,
                job,
                offsets,
                validity,
                binding,
            })),
            Intent::View(selector) => Access::View(ViewerGrant(ViewerRequest {
                owner: self.subject,
                binding,
                selector,
                validity,
            })),
            Intent::Owner(request, size) => Access::Owner(OwnerGrant(OwnerRequest {
                owner: self.subject,
                binding,
                request,
                size,
                validity,
            })),
        };
        Some((access, self.validity))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn the_verifier_result_belongs_to_one_live_exchange() {
        let a = ReplyPath::fixture(1);
        let b = ReplyPath::fixture(2);
        let subject = Owner::Sha256([3; 32]);
        let job = JobRef([4; 16]);
        let start = UNIX_EPOCH + Duration::from_secs(10);
        let end = UNIX_EPOCH + Duration::from_secs(20);
        let tick = Duration::from_nanos(1);

        for (now, live) in [
            (UNIX_EPOCH - tick, false),
            (start - tick, false),
            (start, true),
            (end - tick, true),
            (end, false),
        ] {
            for (attempt, binding) in [([5; 16], a), ([6; 16], a), ([5; 16], b)] {
                let open = |intent| {
                    Verified {
                        attempt: [5; 16],
                        binding: a,
                        subject,
                        validity: Validity(10..20),
                        intent,
                    }
                    .open(attempt, binding, now)
                };
                let owner = open(Intent::Owner(SessionRequest::List, (0, 0)));
                let reader = open(Intent::Status(job));
                let offsets = [Some(4), None];
                let observer = open(Intent::Observe(job, offsets));
                let selector = Some("build".parse().unwrap());
                let viewer = open(Intent::View(selector));
                let allowed = live && attempt == [5; 16] && binding == a;
                assert_eq!(owner.is_some(), allowed);
                assert_eq!(reader.is_some(), allowed);
                assert_eq!(observer.is_some(), allowed);
                assert_eq!(viewer.is_some(), allowed);
                if allowed {
                    assert!(matches!(owner, Some((Access::Owner(g), v))
                        if g.0.owner == subject && g.0.request == SessionRequest::List && v.0 == (10..20)));
                    assert!(
                        matches!(observer, Some((Access::Observe(ObserverGrant(q)), v))
                        if q.subject == subject && q.job == job && q.offsets == offsets
                        && q.binding == binding && q.validity.0 == (10..20) && v.0 == (10..20))
                    );
                    assert!(matches!(reader, Some((Access::Status(q), v))
                        if q.reader == subject && q.job == job && v.0 == (10..20)));
                    assert!(matches!(viewer, Some((Access::View(ViewerGrant(q)), v))
                        if q.owner == subject && q.selector == selector
                        && q.binding == binding && q.validity.0 == (10..20) && v.0 == (10..20)));
                }
            }
        }
    }
}
