//! Own the one command and the grant of its current reader.
//!
//! A sibling can inspect the command through a shared borrow. It cannot
//! install a command or a reader, extend a grant, or feed either one.
//! Those steps consume an [`Admitted`] permit or a dispatched [`PipeRecord`].

use super::{dispatch::PipeRecord, *};
use shellguard_protocol::{jobs::State, pipe::Message};

#[derive(Default)]
pub(super) struct Commands {
    job: Option<Job>,
    reader: Option<Attachment>,
}

impl Commands {
    pub(super) fn job(&self) -> Option<&Job> {
        self.job.as_ref()
    }

    pub(super) fn reader(&self) -> Option<&Attachment> {
        self.reader.as_ref()
    }

    pub(super) fn handover(&mut self, proposed: Move) -> bool {
        self.reader.as_mut().is_some_and(|r| r.advance(proposed))
    }

    pub(super) fn retire(&mut self) -> Option<Attachment> {
        let reader = self.reader.take()?;
        if let Some(job) = &mut self.job {
            job.close_input();
        }
        Some(reader)
    }

    /// Launch a staged command. Keep it even on a launch error so that
    /// inspection can explain what the listener observed.
    pub(super) fn start(&mut self, permit: Admitted, mut command: Job, argv: &[u8]) {
        command.start_staged(argv, &permit.request().validity);
        self.job = Some(command);
    }

    /// Freeze the retained prefixes of any output left to collect.
    pub(super) fn stop(&mut self, _permit: Admitted) -> Option<State> {
        let command = self.job.as_mut()?;
        command.request_stop();
        Some(command.inspection())
    }

    /// An active collector protects its command even after exit.
    pub(super) fn releasable(&self) -> bool {
        self.job.as_ref().is_some_and(|j| {
            j.complete() && (self.reader.is_none() || j.contact.elapsed() >= QUIET)
        })
    }

    pub(super) fn discard(&mut self, _permit: Admitted) {
        self.retire();
        self.job = None;
    }

    #[cfg(test)]
    pub(super) fn job_mut(&mut self) -> &mut Job {
        self.job.as_mut().unwrap()
    }

    #[cfg(test)]
    pub(super) fn reader_mut(&mut self) -> &mut Attachment {
        self.reader.as_mut().unwrap()
    }
}

impl Sessions {
    /// For an ordinary `Exec`, welcome reserves a command. The worker
    /// starts later, once the input stream supplies the signed argument
    /// vector. Recovery reopens retained output with stdin closed.
    pub(super) fn login_job(&mut self, permit: Admitted) -> Result<Admission> {
        let OwnerRequest {
            owner,
            binding,
            request,
            validity,
            ..
        } = permit.into_request();
        let active = Attachment::new(binding, validity.clone())?;
        if !validity.live() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        match request {
            SessionRequest::Exec(spec) => {
                if self.active().is_some() || self.commands.job.is_some() {
                    return Ok(Admission::Reply(LoginReply::Busy));
                }
                if !spec.valid() {
                    return Ok(Admission::Reply(LoginReply::Denied));
                }
                let job = Job::new(owner, spec, self.reaper.clone())?;
                #[cfg(target_os = "linux")]
                if !job.fits_slot() {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
                self.commands.job = Some(job);
            }
            SessionRequest::Recover(name, offsets) => {
                let Some(job) = &mut self.commands.job else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                if self.commands.reader.is_some() && job.contact.elapsed() < QUIET {
                    return Ok(Admission::Reply(LoginReply::Busy));
                }
                if !job.recover(name, offsets) {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
            }
            _ => return Ok(Admission::Reply(LoginReply::Denied)),
        }
        let id = active.scope.id;
        self.commands.reader = Some(active);
        Ok(Admission::Welcome(id, 0))
    }

    /// Supervise and drain the command even when nobody is collecting it.
    pub(super) fn poll_job(&mut self, link: &mut ServerLink) -> Result<()> {
        let Some(job) = &mut self.commands.job else {
            return Ok(());
        };
        if job.abandoned() {
            self.commands.reader = None;
            self.commands.job = None;
            self.retire_operation();
            return Ok(());
        }

        // Only a confirmed grant can supply new input or dispatch argv.
        // The worker's absolute deadline still applies without a reader.
        let live = self
            .commands
            .reader
            .as_ref()
            .filter(|a| a.confirmed && a.validity.live());
        job.poll(live.map(|a| &a.validity));

        // Output has another condition. Stop transmitting after a quiet
        // interval and check validity again for each individual packet.
        if let Some(active) = live
            && job.contact.elapsed() < QUIET
        {
            job.send(|message| {
                Ok(active.validity.live()
                    && matches!(
                        active
                            .binding
                            .send(link, Msg::Pipe(active.scope, message))?,
                        Delivery::Sent(_)
                    ))
            })?;
        }
        Ok(())
    }

    /// Check the original route again before touching the command, even
    /// if the message is a duplicate.
    pub(super) fn receive_command(
        &mut self,
        link: &mut ServerLink,
        record: PipeRecord<'_>,
    ) -> Result<()> {
        let (path, scope, message) = record.into_parts();
        let (Some(job), Some(active)) = (&mut self.commands.job, &mut self.commands.reader) else {
            return Ok(());
        };
        if active.scope != scope || active.binding != path || !active.validity.live() {
            return Ok(());
        }
        active.confirmed = true;
        if self.jobs.is_some() && matches!(message, Message::Cancel) {
            // A local sink error or interrupt cancels this collection
            // attempt. Only a signed Stop can terminate the command.
            if let Some(reader) = self.commands.retire() {
                self.ack_close(link, reader, 0)?;
            }
        } else if job.receive(message)
            && let Some(reader) = self.commands.reader.take()
        {
            self.commands.job = None;
            self.retire_operation();
            self.ack_close(link, reader, 0)?;
        }
        Ok(())
    }

    /// Snapshot wake hints for the command. They carry no authority.
    pub(super) fn command_interests(
        &mut self,
        wait: &mut Interests,
        deadlines: &mut Deadlines,
        link: &ServerLink,
    ) -> Result<()> {
        if let Some(job) = &mut self.commands.job {
            let live = self
                .commands
                .reader
                .as_ref()
                .is_some_and(|a| a.confirmed && a.validity.live());
            job.interests(wait, live)?;
            if let Some(end) = job.running_deadline() {
                deadlines.worker(end);
            }
            deadlines.include(job.abandonment_deadline());
            if live && job.contact.elapsed() < QUIET {
                deadlines.output(job.send_deadline(), link);
            }
        }
        Ok(())
    }
}
