//! Drive one paired peer's shells, command, and current attachment.
//!
//! Think of [`serve`] as a loop around three different lifetimes.
//!
//! | Object | What persists | What ends or replaces it |
//! | --- | --- | --- |
//! | PTY | Running process, PTY, and terminal emulator | Exit, closure, failure, or idle expiry |
//! | [`Attachment`] | Permission for one viewer to interact with a shell or command | Detach, replacement, expiry, or close |
//! | [`ReplyPath`] | One handshake's binding for incoming and outgoing traffic | A new handshake gives a new binding |
//!
//! Take the shell named `build`. Moving between Wi-Fi networks can change
//! the peer's address without changing any of these objects. A rekey needs
//! a verified [move](Sessions::commit_handover) to carry the attachment
//! onto the new binding. A signed resume creates a new attachment, so the
//! first input or resize is record 1 and the first repaint needs no base image.
//!
//! Ordinary mode keeps up to four shells and one [pipe command](Job).
//! Only one can have a viewer at a time. The [jobs] experiment adds a
//! separate record of whether a single operation may have been dispatched.

mod admission;
mod dispatch;
pub use dispatch::serve;
mod jobs;
mod terminals;
use admission::{Admitted, AdmittedViewer};
pub(crate) use jobs::{ObserverSlot, ReaderPolicy};
use terminals::ResumePrograms;
pub(crate) use terminals::configure;

use crate::{
    exec::Job,
    handover::{Active, Handover, Move},
    handshake::{
        Admission, Handshake, LoginDelivery, OwnerGrant, OwnerRequest, Validity, ViewerGrant,
        ViewerRequest, WelcomeTarget,
    },
    reactor::{Interests, Signals},
    reply::{ReplyPath, ServerLink},
    worker::Reaper,
};
use anyhow::Result;
use shellguard_protocol::{
    Delivery, Id, LoginReply, MAX_SHARED_VIEWERS, Msg, Scope, SessionRequest,
    auth::{Authority, Owner},
    handover::HandoverKey,
    keys::random,
    parse,
};
use shellguard_server::session::authority::{Tenure, ViewerTenure};
use std::{
    future::poll_fn,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

// A lost client need not wait for idle expiry to authenticate again. Old
// packets remain valid only on the current authorized binding, while live.
const QUIET: Duration = Duration::from_secs(15);
// Keep only the latest final ACK. One second covers several 180 ms retries.
const CLOSE_WINDOW: Duration = Duration::from_secs(1);
/// Convert other clocks only into wake hints. The next turn resamples
/// wall and worker time before using a grant or advancing a command.
#[derive(Default)]
struct Deadlines {
    host: Option<Instant>,
    worker: Option<Duration>,
}

impl Deadlines {
    fn add(&mut self, at: Instant) {
        self.host = Some(self.host.map_or(at, |old| old.min(at)));
    }

    fn include(&mut self, at: Option<Instant>) {
        if let Some(at) = at {
            self.add(at);
        }
    }

    fn certificate(&mut self, validity: &Validity) {
        let now = Instant::now();
        let wall = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        self.include(now.checked_add(Duration::from_secs(validity.0.end).saturating_sub(wall)));
    }

    fn worker(&mut self, end: Duration) {
        self.worker = Some(self.worker.map_or(end, |old| old.min(end)));
    }

    fn arm(&mut self, wait: &mut Interests) -> Result<Option<Instant>> {
        if let Some(end) = self.worker {
            // Check for zero as well. An all-zero Linux timer disarms.
            #[cfg(not(target_os = "linux"))]
            let now = Instant::now();
            let clock = crate::pipe_worker::now()?;
            if end <= clock {
                wait.again();
            } else {
                // Linux charges suspend time to the command. A Tokio
                // Instant alone could sleep through the original budget.
                #[cfg(target_os = "linux")]
                wait.worker_timer(end)?;
                #[cfg(not(target_os = "linux"))]
                self.add(now + (end - clock));
            }
        }
        Ok(self.host)
    }

    fn output(&mut self, deadline: Instant, link: &ServerLink) {
        self.add(link.next_attempt(deadline));
    }
}

/// Common channel state. An interactive shell owns its driver. A command
/// owns a separate collection grant while the PTYs remain detached.
struct Attachment {
    scope: Scope,
    binding: ReplyPath,
    key: Arc<HandoverKey>,
    validity: Validity,
    confirmed: bool,
}

impl Attachment {
    fn new(binding: ReplyPath, validity: Validity) -> Result<Self> {
        Ok(Self {
            scope: Scope {
                id: random()?,
                epoch: 0,
            },
            binding,
            key: Arc::new(HandoverKey::generate()?),
            validity,
            confirmed: false,
        })
    }

    fn advance(&mut self, proposed: Move) -> bool {
        if !self.validity.live() || !proposed.apply(&mut self.scope, &mut self.binding, &self.key) {
            return false;
        }
        self.confirmed = true;
        true
    }
}

#[derive(Default)]
pub(crate) struct Sessions {
    terminals: terminals::Table,
    jobs: Option<jobs::Jobs>,
    // A command occupies the sole attachment while any PTYs stay detached.
    job: Option<Job>,
    collector: Option<Attachment>,
    detached: Option<DetachReceipt>,
    closed: Option<CloseReceipt>,
    viewer_detached: Vec<DetachReceipt>,
    viewer_closed: Vec<CloseReceipt>,
    reaper: Reaper,
    resume_programs: ResumePrograms,
    // Pre-enrollment applies before the first job, including a signed List.
    subject: Option<Owner>,
}

/// The final ACK can be repeated without retaining a PTY, screen, or command.
struct CloseReceipt {
    scope: Scope,
    binding: ReplyPath,
    validity: Validity,
    accepted: u64,
    at: Instant,
}

impl CloseReceipt {
    fn ack(&self, scope: Scope, binding: ReplyPath, now: Instant) -> Option<u64> {
        (self.scope == scope
            && self.binding == binding
            && now.duration_since(self.at) < CLOSE_WINDOW
            && self.validity.live())
        .then_some(self.accepted)
    }
}

/// Detaching keeps the shell. A repeated request may recover the same
/// answer without detaching whichever shell the user opened next.
struct DetachReceipt {
    scope: Scope,
    binding: ReplyPath,
    validity: Validity,
    at: Instant,
}

impl Sessions {
    pub(crate) fn ordinary(programs: Vec<String>) -> Self {
        Self {
            resume_programs: Arc::new(programs.into_iter().collect()),
            ..Self::default()
        }
    }

    fn empty(&self) -> bool {
        self.terminals.is_empty() && self.job.is_none()
    }

    // An ordinary jobs listener keeps its decision available for lookup.
    // A spent privsep slot still requires prompt manager teardown.
    fn draining(&self, started: bool) -> bool {
        started && self.empty() && (self.jobs.is_none() || self.reaper.spent())
    }

    fn active(&self) -> Option<&Attachment> {
        self.collector.as_ref().or_else(|| self.terminals.active())
    }

    fn handover_states(&self) -> Vec<Active<'_>> {
        let mut out = Vec::with_capacity(2 + MAX_SHARED_VIEWERS);
        if let Some(active) = self.active().filter(|a| a.validity.live()) {
            out.push(Active {
                id: active.scope.id,
                binding: active.binding,
                epoch: active.scope.epoch,
                key: &active.key,
            });
        }
        out.extend(self.terminals.viewer_handover_states());
        if let Some(observer) = self.observer_handover_state() {
            out.push(observer);
        }
        out
    }

    #[cfg(test)]
    fn handover_state(&self) -> Option<Active<'_>> {
        self.handover_states().into_iter().next()
    }

    /// Apply a verified handover only if the predecessor is still live.
    ///
    /// While the worker checked the MAC, another turn could have closed
    /// this attachment. Match the exact ID, binding, and epoch again.
    /// Keep pending input, the job, the key, and every deadline. Reset
    /// the screen transfer so the new channel can start with a full image.
    fn commit_handover(&mut self, proposed: Move) -> bool {
        if self.active().is_some_and(|a| a.scope.id == proposed.id()) {
            if let Some(reader) = self.collector.as_mut() {
                return reader.advance(proposed);
            }
            return self.terminals.handover(proposed);
        }
        if self.terminals.has_viewer_id(proposed.id()) {
            return self.terminals.handover_viewer(proposed);
        }
        self.commit_observer_handover(proposed)
    }

    /// Revoke the old driver before installing a fresh one. Do not let a
    /// new viewer finish an earlier viewer's paste.
    fn retire(&mut self) -> Option<Attachment> {
        if let Some(reader) = self.collector.take() {
            if let Some(job) = &mut self.job {
                job.close_input();
            }
            return Some(reader);
        }
        self.terminals.retire()
    }

    /// The certificate gates both live I/O and retransmitted results.
    /// Apply the same wall clock sample to all three paths.
    fn expire(&mut self, now: SystemTime) {
        if self.active().is_some_and(|a| !a.validity.contains(now)) {
            self.retire();
        }
        if self
            .detached
            .as_ref()
            .is_some_and(|d| !d.validity.contains(now))
        {
            self.detached = None;
        }
        if self
            .closed
            .as_ref()
            .is_some_and(|c| !c.validity.contains(now))
        {
            self.closed = None;
        }
        self.terminals.expire_viewers(now, Instant::now());
        self.viewer_detached.retain(|d| d.validity.contains(now));
        self.viewer_closed.retain(|c| c.validity.contains(now));
    }

    #[cfg(test)]
    fn unconfirmed(&self) -> Option<Id> {
        self.active().filter(|a| !a.confirmed).map(|a| a.scope.id)
    }

    fn is_unconfirmed(&self, id: Id) -> bool {
        self.active()
            .is_some_and(|a| !a.confirmed && a.scope.id == id)
            || self.terminals.unconfirmed_viewer(id)
            || self.unconfirmed_observer() == Some(id)
    }

    pub(crate) fn welcome_target(&self, binding: ReplyPath, id: Id) -> Option<Tenure> {
        self.terminals.stamp(binding, Scope { id, epoch: 0 })
    }

    pub(crate) fn viewer_welcome_target(&self, binding: ReplyPath, id: Id) -> Option<ViewerTenure> {
        self.terminals.viewer_stamp(binding, Scope { id, epoch: 0 })
    }

    /// Resolve and send in one place. The dispatcher supplies a delivery
    /// from the cache, never an independent destination or attempt.
    pub(crate) fn send_login(&self, link: &mut ServerLink, delivery: LoginDelivery) -> Result<()> {
        let (path, attempt, reply, approved) = delivery.into_parts();
        if let Some(msg) = self.login_message(path, attempt, reply, approved) {
            path.send(link, msg)?;
        }
        Ok(())
    }

    /// Produce the first response and every retry from the same live grant.
    /// The login cache owns metadata only. A completed or superseded grant
    /// can never supply key bytes, even while its receipt awaits collection.
    fn login_message(
        &self,
        binding: ReplyPath,
        attempt: Id,
        reply: Admission,
        approved: Option<WelcomeTarget>,
    ) -> Option<Msg<'_>> {
        let (id, number) = match reply {
            Admission::Status(receipt) => {
                return Some(Msg::Login(attempt, self.status_reply(receipt)));
            }
            Admission::Observer(receipt) => {
                return Some(Msg::Login(attempt, self.observer_reply(receipt)));
            }
            Admission::ObserverWelcome(id) => {
                return self.observer_welcome_message(binding, attempt, id);
            }
            Admission::ViewerWelcome(id, number) => {
                let Some(WelcomeTarget::Viewer(tenure)) = approved else {
                    return None;
                };
                let (viewer, slot) = self.terminals.viewer_welcome(tenure)?;
                if viewer.confirmed
                    || viewer.binding != binding
                    || viewer.scope != (Scope { id, epoch: 0 })
                    || !viewer.validity.live()
                    || number != slot
                {
                    return None;
                }
                return Some(Msg::Welcome(
                    attempt,
                    id,
                    number,
                    viewer.key.welcome_bytes(),
                ));
            }
            Admission::Reply(result) => return Some(Msg::Login(attempt, result)),
            Admission::Welcome(id, number) => (id, number),
        };
        let (active, slot) = if let Some(collector) = &self.collector {
            (collector, 0)
        } else {
            let Some(WelcomeTarget::Driver(tenure)) = approved else {
                return None;
            };
            self.terminals.welcome(tenure)?
        };
        if active.confirmed
            || active.binding != binding
            || active.scope != (Scope { id, epoch: 0 })
            || !active.validity.live()
            || number != slot
        {
            return None;
        }
        Some(Msg::Welcome(
            attempt,
            id,
            number,
            active.key.welcome_bytes(),
        ))
    }

    #[cfg(target_os = "linux")]
    pub fn split(subject: Owner, slot: crate::slot::Slot) -> Self {
        Self {
            subject: Some(subject),
            reaper: Reaper::with_slot(slot),
            ..Self::default()
        }
    }

    /// For an ordinary `Exec`, welcome reserves a command. The worker
    /// starts later, once the input stream supplies the signed argument
    /// vector. Recovery reopens retained output with stdin closed.
    fn login_job(&mut self, grant: OwnerRequest) -> Result<Admission> {
        let OwnerRequest {
            owner,
            binding,
            request,
            validity,
            ..
        } = grant;
        let active = Attachment::new(binding, validity.clone())?;
        if !validity.live() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        match request {
            SessionRequest::Exec(spec) => {
                if self.active().is_some() || self.job.is_some() {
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
                self.job = Some(job);
            }
            SessionRequest::Recover(name, offsets) => {
                let Some(job) = &mut self.job else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                if self.collector.is_some() && job.contact.elapsed() < QUIET {
                    return Ok(Admission::Reply(LoginReply::Busy));
                }
                if !job.recover(name, offsets) {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
            }
            _ => return Ok(Admission::Reply(LoginReply::Denied)),
        }
        let id = active.scope.id;
        self.collector = Some(active);
        Ok(Admission::Welcome(id, 0))
    }

    /// Supervise and drain the command even when nobody is collecting it.
    fn poll_job(&mut self, link: &mut ServerLink) -> Result<()> {
        let Some(job) = &mut self.job else {
            return Ok(());
        };
        if job.abandoned() {
            self.collector = None;
            self.job = None;
            self.retire_operation();
            return Ok(());
        }

        // Only a confirmed grant can supply new input or dispatch argv.
        // The worker's absolute deadline still applies without a reader.
        let live = self
            .collector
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

    /// Snapshot interests after this turn. Never schedule a write for
    /// detached input. The next turn checks each grant again at the effect.
    fn interests(&mut self, deadlines: &mut Deadlines, link: &ServerLink) -> Result<Interests> {
        let mut wait = Interests::default();
        if let Some(at) = self.reaper.next_escalation() {
            deadlines.add(at);
        }
        if let Some(d) = &self.detached {
            deadlines.add(d.at + QUIET);
            deadlines.certificate(&d.validity);
        }
        if let Some(c) = &self.closed {
            deadlines.add(c.at + CLOSE_WINDOW);
            deadlines.certificate(&c.validity);
        }
        for d in &self.viewer_detached {
            deadlines.add(d.at + QUIET);
            deadlines.certificate(&d.validity);
        }
        for c in &self.viewer_closed {
            deadlines.add(c.at + CLOSE_WINDOW);
            deadlines.certificate(&c.validity);
        }
        if let Some(a) = self.active() {
            deadlines.certificate(&a.validity);
        }
        self.terminals.interests(&mut wait, deadlines)?;
        if let Some(job) = &mut self.job {
            let live = self
                .collector
                .as_ref()
                .is_some_and(|a| a.confirmed && a.validity.live());
            job.interests(&mut wait, live)?;
            if let Some(end) = job.running_deadline() {
                deadlines.worker(end);
            }
            deadlines.include(job.abandonment_deadline());
            if live && job.contact.elapsed() < QUIET {
                deadlines.output(job.send_deadline(), link);
            }
        }
        self.jobs_deadlines(deadlines, link);
        Ok(wait)
    }

    fn poll(&mut self, link: &mut ServerLink) -> Result<()> {
        self.reaper.poll();
        self.expire(SystemTime::now());
        let now = Instant::now();
        if self
            .detached
            .as_ref()
            .is_some_and(|d| now.duration_since(d.at) >= QUIET)
        {
            self.detached = None;
        }
        if self
            .closed
            .as_ref()
            .is_some_and(|r| now.duration_since(r.at) >= CLOSE_WINDOW)
        {
            self.closed = None;
        }
        self.viewer_detached
            .retain(|d| now.duration_since(d.at) < QUIET);
        self.viewer_closed
            .retain(|r| now.duration_since(r.at) < CLOSE_WINDOW);
        self.poll_terminals(link)
    }

    fn record_viewer_detach(&mut self, receipt: DetachReceipt) {
        if self.viewer_detached.len() >= MAX_SHARED_VIEWERS {
            self.viewer_detached.remove(0);
        }
        self.viewer_detached.push(receipt);
    }

    fn ack_viewer_close(&mut self, link: &mut ServerLink, active: Attachment) -> Result<()> {
        if !active.validity.live() {
            return Ok(());
        }
        if self.viewer_closed.len() >= MAX_SHARED_VIEWERS {
            self.viewer_closed.remove(0);
        }
        self.viewer_closed.push(CloseReceipt {
            scope: active.scope,
            binding: active.binding,
            validity: active.validity,
            accepted: 0,
            at: Instant::now(),
        });
        active.binding.send(link, Msg::Closed(active.scope, 0))?;
        Ok(())
    }

    fn ack_close(
        &mut self,
        link: &mut ServerLink,
        active: Attachment,
        accepted: u64,
    ) -> Result<()> {
        // Teardown may have crossed the deadline. Both the unsolicited
        // close and retries are restricted to the final live binding.
        if !active.validity.live() {
            return Ok(());
        }
        self.closed = Some(CloseReceipt {
            scope: active.scope,
            binding: active.binding,
            validity: active.validity,
            accepted,
            at: Instant::now(),
        });
        active
            .binding
            .send(link, Msg::Closed(active.scope, accepted))?;
        Ok(())
    }
}
