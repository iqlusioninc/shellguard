//! Only this module turns verified evidence into inventory admission.
//! A sibling can inspect a borrowed request. It cannot edit the request,
//! mint another admission from its fields or submit it to two consumers.

use super::*;

pub(super) struct Admitted(OwnerRequest);

impl Admitted {
    pub(super) fn request(&self) -> &OwnerRequest {
        &self.0
    }

    pub(super) fn into_request(self) -> OwnerRequest {
        self.0
    }
}

pub(super) struct AdmittedViewer(ViewerRequest);

impl AdmittedViewer {
    pub(super) fn into_request(self) -> ViewerRequest {
        self.0
    }
}

impl Sessions {
    /// Admit one shared read-only PTY viewer on an ordinary non-jobs,
    /// non-privsep listener.
    pub(crate) fn login_viewer(&mut self, permit: ViewerGrant) -> Result<Admission> {
        let grant = permit.into_request();
        self.expire(SystemTime::now());
        if self.jobs.is_some()
            || self.subject.is_some()
            || !self.terminals.owned_by(grant.owner)
            || self
                .job
                .as_ref()
                .is_some_and(|job| job.owner != grant.owner)
            || !grant.validity.live()
        {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        self.admit_viewer(AdmittedViewer(grant))
    }

    /// Check the certified subject before revealing names or occupancy.
    /// Verification ran without a view of outstanding writes or workers.
    pub(crate) fn login(&mut self, permit: OwnerGrant) -> Result<Admission> {
        let grant = permit.into_request();
        self.expire(SystemTime::now());
        if self.subject.is_some_and(|key| key != grant.owner)
            || !self.terminals.owned_by(grant.owner)
            || self
                .job
                .as_ref()
                .is_some_and(|job| job.owner != grant.owner)
            || !grant.validity.live()
        {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        let busy = Admission::Reply(LoginReply::Busy);
        match (self.jobs.is_some(), grant.request) {
            (true, SessionRequest::Jobs(_)) => self.jobs_login(Admitted(grant)),
            (true, _) | (false, SessionRequest::Jobs(_) | SessionRequest::View(_)) => {
                Ok(Admission::Reply(LoginReply::Denied))
            }
            (false, SessionRequest::New(_) | SessionRequest::Exec(_)) if self.reaper.spent() => {
                Ok(busy)
            }
            (false, SessionRequest::Exec(_) | SessionRequest::Recover(..)) => self.login_job(grant),
            (false, SessionRequest::List | SessionRequest::New(_) | SessionRequest::Resume(_)) => {
                if self.job.is_some() && grant.request != SessionRequest::List {
                    return Ok(busy);
                }
                self.login_terminal(Admitted(grant))
            }
        }
    }
}
