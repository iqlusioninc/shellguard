//! Only this module turns verified evidence into inventory admission.
//! A sibling can inspect a borrowed request. It cannot edit the request,
//! mint another admission from its fields or submit it to two consumers.

use super::*;
use shellguard_protocol::SessionName;

pub(super) struct Admitted(OwnerRequest);

/// The certified subject this listener serves, once chosen. Only the
/// login check reads it. No method can clear or change an existing pin.
#[derive(Default)]
pub(super) struct Pin(Option<Owner>);

impl Pin {
    pub(super) fn new(owner: Owner) -> Self {
        Self(Some(owner))
    }

    /// Return false for a policy that would loosen or replace the pin.
    #[must_use]
    pub(super) fn enroll(&mut self, owner: Option<Owner>) -> bool {
        if self.0.is_some() && self.0 != owner {
            return false;
        }
        self.0 = owner;
        true
    }

    fn admits(&self, owner: Owner) -> bool {
        self.0.is_none_or(|pin| pin == owner)
    }
}

impl Admitted {
    pub(super) fn request(&self) -> &OwnerRequest {
        &self.0
    }

    /// Narrow an admitted jobs request to its retained output.
    pub(super) fn recover(mut self, id: SessionName, offsets: [Option<u64>; 2]) -> Self {
        self.0.request = SessionRequest::Recover(id, offsets);
        self
    }

    pub(super) fn into_request(self) -> OwnerRequest {
        self.0
    }
}

impl Sessions {
    /// Check the certified subject before revealing names or occupancy.
    /// Verification ran without a view of outstanding writes or workers.
    pub(crate) fn login(&mut self, permit: OwnerGrant) -> Result<Admission> {
        let grant = permit.into_request();
        self.expire(SystemTime::now());
        if !self.subject.admits(grant.owner)
            || !self.terminals.owned_by(grant.owner)
            || self
                .commands
                .job()
                .is_some_and(|job| job.owner != grant.owner)
            || !grant.validity.live()
        {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        let busy = Admission::Reply(LoginReply::Busy);
        match (self.jobs.is_some(), grant.request) {
            (true, SessionRequest::Jobs(_)) => self.jobs_login(Admitted(grant)),
            (true, _) | (false, SessionRequest::Jobs(_)) => {
                Ok(Admission::Reply(LoginReply::Denied))
            }
            (false, SessionRequest::New(_) | SessionRequest::Exec(_)) if self.reaper.spent() => {
                Ok(busy)
            }
            (false, SessionRequest::Exec(_) | SessionRequest::Recover(..)) => {
                self.login_job(Admitted(grant))
            }
            (false, SessionRequest::List | SessionRequest::New(_) | SessionRequest::Resume(_)) => {
                if self.commands.job().is_some() && grant.request != SessionRequest::List {
                    return Ok(busy);
                }
                self.login_terminal(Admitted(grant))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_never_loosens() {
        let (a, b) = (Owner::Sha256([1; 32]), Owner::Sha256([2; 32]));
        let mut pin = Pin::default();
        assert!(pin.enroll(None) && pin.admits(a) && pin.admits(b));
        assert!(pin.enroll(Some(a)));
        for other in [None, Some(b)] {
            assert!(!pin.enroll(other));
            assert!(pin.admits(a) && !pin.admits(b));
        }
        assert!(pin.enroll(Some(a)));
    }
}
