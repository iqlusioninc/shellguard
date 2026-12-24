//! Drive one paired peer's shells, command, and current attachment.
//!
//! Think of [`serve`] as a loop around three different lifetimes.
//!
//! | Object | What persists | What ends or replaces it |
//! | --- | --- | --- |
//! | [`Shell`] | Running process, PTY, and terminal emulator | Exit, closure, failure, or idle expiry |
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

mod control;
pub(crate) use control::AuxPolicy;
mod jobs;
pub(crate) use jobs::{ObserverSlot, ReaderPolicy};
mod tunnel;
pub(crate) use tunnel::{ForwardPolicy, TunnelSlot};

use crate::{
    exec::Job,
    handover::{Active, Handover},
    handshake::{Admission, Handshake, LoginDelivery, OwnerGrant, OwnerRequest, Validity},
    reply::{ReplyPath, ServerLink},
    terminal::{ResumePrograms, Terminal},
    worker::Reaper,
};
use anyhow::Result;
use shellguard_protocol::{
    Delivery, Id, LoginReply, MAX_SHELLS, Msg, Scope, SessionInfo, SessionList, SessionName,
    SessionRequest,
    auth::{Authority, Owner},
    display::Screens,
    handover::HandoverKey,
    keys::random,
};
use shellguard_server::session::{Decision, Session, select};
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

// A lost client need not wait for idle expiry to authenticate again. Old
// packets remain valid only on the current authorized binding, while live.
const QUIET: Duration = Duration::from_secs(15);
// Keep only the latest final ACK. One second covers several 180 ms retries.
const CLOSE_WINDOW: Duration = Duration::from_secs(1);
const TURN: Duration = Duration::from_millis(3);

/// The [`Terminal`] owns the OS resources. The portable [`Session`] holds
/// ordering and idle state and can be reset on resume. All of its time
/// samples use this shell's `started` instant as their origin.
struct Shell {
    // Allocation identity is unique while any grant retains a token.
    // Tokens cannot keep the PTY alive or authorize a replacement.
    instance: Arc<()>,
    number: u8,
    name: Option<SessionName>,
    owner: Owner,
    terminal: Terminal,
    started: Instant,
    session: Session,
}

impl Shell {
    /// Try one write of the pending suffix. Suppose record 7 contains
    /// `make\r` and the PTY accepts `ma`. The ACK stays at 6, and the
    /// next attempt writes only `ke\r`, even if the sender repeats all
    /// five bytes. ACK 7 tells us nothing about the outcome of `make`.
    fn flush(&mut self) -> Result<()> {
        if let Some(bytes) = self.session.pending() {
            let count = self.terminal.input(bytes)?;
            self.session.written(count, self.started.elapsed())?;
        }
        Ok(())
    }

    /// Drain every PTY independently of requests. Give the attached viewer
    /// time to acknowledge the final frame before reporting a normal exit.
    fn finished(&mut self, now: Instant, attached: Option<&Validity>) -> Result<bool> {
        let elapsed = now.duration_since(self.started);
        if self.session.ended() || self.terminal.exited()? {
            return Ok(self.session.poll_exit(elapsed, attached.is_some()));
        }

        // A live viewer may have filled the kernel input queue. Try
        // again on a later turn without waiting for a network retry.
        if self.session.pending().is_some() && attached.is_some_and(Validity::live) {
            self.flush()?;
        }

        // A terminal printing a clock can be idle. A silent compiler can
        // be busy. Consult the foreground group when the idle timer asks.
        Ok(self
            .session
            .expired(elapsed, || self.terminal.shell_in_foreground()))
    }
}

/// One live grant. The scope identifies the attachment and its handover
/// epoch. The binding identifies the channel allowed to use that scope.
/// The screen cache lives here because its base is what *this* viewer
/// acknowledged, even if the PTY itself is much older.
struct Attachment {
    scope: Scope,
    binding: ReplyPath,
    key: Arc<HandoverKey>,
    validity: Validity,
    confirmed: bool,
    screens: Screens,
    acked_signals: u64,
    next_signals: Instant,
    acked_clipboard: u64,
    acked_open_url: u64,
    next_aux: Instant,
}

/// Shells are ordered by last login. Only the last entry can be attached.
/// Removing an entry never changes another shell's user-visible number.
#[derive(Default)]
pub(crate) struct Sessions {
    shells: Vec<Shell>,
    jobs: Option<jobs::Jobs>,
    // A command occupies job_active independently of any PTY attachment in
    // ordinary mode. Privsep preserves strict single-slot exclusion.
    job: Option<Job>,
    active: Option<Attachment>,
    job_active: Option<Attachment>,
    detached: Option<DetachReceipt>,
    closed: Option<CloseReceipt>,
    job_closed: Option<CloseReceipt>,
    tunnels: Vec<tunnel::TunnelAttachment>,
    tunnel_closed: Vec<CloseReceipt>,
    forward_policy: ForwardPolicy,
    shared_viewers: Vec<control::SharedViewer>,
    control_ops: Vec<control::ControlOp>,
    control_closed: Vec<CloseReceipt>,
    aux_policy: AuxPolicy,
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
    pub(crate) fn ordinary_with_policies(
        programs: Vec<String>,
        forward_policy: ForwardPolicy,
        aux_policy: AuxPolicy,
    ) -> Self {
        Self {
            resume_programs: Arc::new(programs.into_iter().collect()),
            forward_policy,
            aux_policy,
            ..Self::default()
        }
    }

    fn empty(&self) -> bool {
        self.shells.is_empty()
            && self.job.is_none()
            && self.tunnels.is_empty()
            && self.shared_viewers.is_empty()
            && self.control_ops.is_empty()
    }

    // An ordinary jobs listener keeps its decision available for lookup.
    // A spent privsep slot still requires prompt manager teardown.
    fn draining(&self, started: bool) -> bool {
        started && self.empty() && (self.jobs.is_none() || self.reaper.spent())
    }

    fn handover_states(&self) -> Vec<Active<'_>> {
        let mut out = Vec::with_capacity(2 + self.tunnels.len());
        if let Some(active) = self.active.as_ref().filter(|a| a.validity.live()) {
            out.push(Active {
                id: active.scope.id,
                binding: active.binding,
                epoch: active.scope.epoch,
                key: &active.key,
            });
        }
        if let Some(active) = self.job_active.as_ref().filter(|a| a.validity.live()) {
            out.push(Active {
                id: active.scope.id,
                binding: active.binding,
                epoch: active.scope.epoch,
                key: &active.key,
            });
        }
        if let Some(observer) = self.observer_handover_state() {
            out.push(observer);
        }
        out.extend(self.tunnel_handover_states());
        out.extend(self.control_handover_states());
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
    pub(super) fn commit_handover(
        &mut self,
        id: Id,
        from: ReplyPath,
        epoch: u64,
        to: ReplyPath,
    ) -> bool {
        if let Some(active) = self.active.as_mut().filter(|a| a.scope.id == id) {
            let Some(next) = epoch.checked_add(1) else {
                return false;
            };
            if from == to
                || active.binding != from
                || active.scope.epoch != epoch
                || !active.validity.live()
            {
                return false;
            }
            active.scope.epoch = next;
            active.binding = to;
            active.confirmed = true;
            active.screens = Screens::default();
            active.acked_signals = 0;
            active.next_signals = Instant::now();
            return true;
        }
        if let Some(active) = self.job_active.as_mut().filter(|a| a.scope.id == id) {
            let Some(next) = epoch.checked_add(1) else {
                return false;
            };
            if from == to
                || active.binding != from
                || active.scope.epoch != epoch
                || !active.validity.live()
            {
                return false;
            }
            active.scope.epoch = next;
            active.binding = to;
            active.confirmed = true;
            return true;
        }
        if self.commit_observer_handover(id, from, epoch, to) {
            return true;
        }
        if self.commit_tunnel_handover(id, from, epoch, to) {
            return true;
        }
        self.commit_control_handover(id, from, epoch, to)
    }

    /// End this viewer's access while leaving the job in the inventory.
    /// The next viewer cannot safely finish an earlier viewer's paste.
    fn retire(&mut self) -> Option<Attachment> {
        let previous = self.active.take()?;
        if let Some(shell) = self.shells.last_mut() {
            if let Some(jobs) = &mut self.jobs {
                // The PTY may already have acted on the prefix. Jobs mode
                // keeps inspection and stop available but blocks reattach.
                jobs.input_blocked |= shell.session.partial_input();
            }
            shell.session.discard_input();
        }
        Some(previous)
    }

    fn retire_job(&mut self) -> Option<Attachment> {
        let previous = self.job_active.take()?;
        if let Some(job) = &mut self.job {
            job.close_input();
        }
        Some(previous)
    }

    /// The certificate gates both live I/O and retransmitted results.
    /// Apply the same wall clock sample to all three paths.
    fn expire(&mut self, now: SystemTime) {
        if self
            .active
            .as_ref()
            .is_some_and(|a| !a.validity.contains(now))
        {
            self.retire();
        }
        if self
            .job_active
            .as_ref()
            .is_some_and(|a| !a.validity.contains(now))
        {
            self.retire_job();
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
        if self
            .job_closed
            .as_ref()
            .is_some_and(|c| !c.validity.contains(now))
        {
            self.job_closed = None;
        }
        self.expire_tunnels(now);
        self.expire_control(now);
    }

    #[cfg(test)]
    fn unconfirmed(&self) -> Option<Id> {
        self.active
            .as_ref()
            .filter(|a| !a.confirmed)
            .or_else(|| self.job_active.as_ref().filter(|a| !a.confirmed))
            .map(|a| a.scope.id)
    }

    fn is_unconfirmed(&self, id: Id) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| !a.confirmed && a.scope.id == id)
            || self
                .job_active
                .as_ref()
                .is_some_and(|a| !a.confirmed && a.scope.id == id)
            || self.unconfirmed_observer() == Some(id)
            || self.unconfirmed_tunnel(id)
            || self.unconfirmed_control(id)
    }

    /// Project recency order into stable, one-based slot numbers.
    ///
    /// Quiet time changes whether another signed login can select this
    /// shell. Silence alone neither kills the process nor moves a binding.
    fn list(&self, now: Instant) -> SessionList {
        let mut list = [None; MAX_SHELLS];
        for (i, shell) in self.shells.iter().enumerate() {
            // Both elapsed values start at shell creation. Their difference
            // is time without contact, including time after the last pull.
            let attached = self.active.is_some()
                && i + 1 == self.shells.len()
                && now
                    .duration_since(shell.started)
                    .saturating_sub(shell.session.last_contact())
                    < QUIET;
            list[usize::from(shell.number) - 1] = Some(SessionInfo {
                number: shell.number,
                name: shell.name,
                attached,
            });
        }
        list
    }

    /// Resolve and send in one place. The dispatcher supplies a delivery
    /// from the cache, never an independent destination or attempt.
    pub(crate) fn send_login(&self, link: &mut ServerLink, delivery: LoginDelivery) -> Result<()> {
        let (path, attempt, reply) = delivery.into_parts();
        if let Some(msg) = self.login_message(path, attempt, reply) {
            path.send(link, msg)?;
        }
        Ok(())
    }

    /// Produce the first response and every retry from the same live grant.
    /// The login cache owns metadata only. A completed or superseded grant
    /// can never supply key bytes, even while its receipt awaits collection.
    fn login_message(&self, binding: ReplyPath, attempt: Id, reply: Admission) -> Option<Msg<'_>> {
        let (id, number) = match reply {
            Admission::Status(receipt) => {
                return Some(Msg::Login(attempt, self.status_reply(receipt)));
            }
            Admission::ObserveGap(receipt) => {
                return Some(Msg::Login(attempt, self.observe_gap_reply(receipt)));
            }
            Admission::ObserverWelcome(id) => {
                return self.observer_welcome_message(binding, attempt, id);
            }
            Admission::TunnelWelcome(id, slot) => {
                return self.tunnel_welcome_message(binding, attempt, id, slot);
            }
            Admission::SharedWelcome(id, slot) => {
                return self.shared_welcome_message(binding, attempt, id, slot);
            }
            Admission::ControlWelcome(id, slot) => {
                return self.control_welcome_message(binding, attempt, id, slot);
            }
            Admission::Reply(result) => return Some(Msg::Login(attempt, result)),
            Admission::Welcome(id, number) => (id, number),
        };
        if number == 0 {
            let active = self.job_active.as_ref()?;
            if self.job.is_none()
                || active.confirmed
                || active.binding != binding
                || active.scope != (Scope { id, epoch: 0 })
                || !active.validity.live()
            {
                return None;
            }
            return Some(Msg::Welcome(attempt, id, 0, active.key.welcome_bytes()));
        }
        let active = self.active.as_ref()?;
        let slot = self.shells.last()?.number;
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

    /// Apply a verified request to the inventory the listener has *now*.
    /// The verifier had no view of pending writes or workers already in use.
    pub(crate) fn login(&mut self, permit: OwnerGrant) -> Result<Admission> {
        let grant = permit.into_request();
        self.expire(SystemTime::now());

        // A paired WireGuard key alone cannot list or resume a shell.
        // Check the certified subject before revealing names or occupancy.
        if self.subject.is_some_and(|key| key != grant.owner)
            || self.shells.iter().any(|s| s.owner != grant.owner)
            || self
                .job
                .as_ref()
                .is_some_and(|job| job.owner != grant.owner)
            || self.tunnels.iter().any(|t| t.owner != grant.owner)
            || !grant.validity.live()
        {
            return Ok(Admission::Reply(LoginReply::Denied));
        }

        // Choose the protocol at listener startup. A request cannot switch
        // modes to avoid a prior decision about dispatching the operation.
        match (self.jobs.is_some(), grant.request) {
            (true, SessionRequest::Jobs(_)) => self.jobs_login(grant),
            (true, _) | (false, SessionRequest::Jobs(_)) => {
                Ok(Admission::Reply(LoginReply::Denied))
            }
            (false, _) => self.ordinary_login(grant),
        }
    }

    /// Select a shell before changing any resources. A name collision,
    /// ambiguous resume, or listing can be answered without a new viewer.
    fn ordinary_login(&mut self, grant: OwnerRequest) -> Result<Admission> {
        if matches!(
            grant.request,
            SessionRequest::New(_) | SessionRequest::Exec(_)
        ) && self.reaper.spent()
        {
            return Ok(Admission::Reply(LoginReply::Busy));
        }
        if matches!(
            grant.request,
            SessionRequest::Exec(_) | SessionRequest::Recover(..)
        ) {
            return self.login_job(grant);
        }
        if matches!(grant.request, SessionRequest::Control(_)) {
            return self.login_control(grant);
        }

        let OwnerRequest {
            owner,
            binding,
            size: (cols, rows),
            request,
            validity,
        } = grant;
        if self.reaper.split() && self.job.is_some() && request != SessionRequest::List {
            return Ok(Admission::Reply(LoginReply::Busy));
        }
        let decision = select(self.list(Instant::now()), request);
        if let Decision::Reply(reply) = decision {
            return Ok(Admission::Reply(reply));
        }

        // Generate both values before modifying a PTY. A resumed job always
        // starts with a fresh attachment and an independent handover key.
        let id = random()?;
        let key = Arc::new(HandoverKey::generate()?);
        let shell = match decision {
            Decision::Resume(number) => {
                let Some(index) = self.shells.iter().position(|s| s.number == number) else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                let shell = &mut self.shells[index];
                // Keep a partially accepted input record on its original
                // attachment until its unwritten suffix reaches the PTY.
                if shell.session.ended() || shell.session.pending().is_some() {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
                if let Err(error) = shell.terminal.resize(cols, rows) {
                    eprintln!("resize session {number}: {error}");
                    self.discard(index);

                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
                shell.session = Session::new(shell.started.elapsed());
                self.retire();
                self.shells.remove(index)
            }
            Decision::Start(number, name) => {
                // Failure to allocate a PTY must leave other jobs intact.
                let terminal = match Terminal::spawn(
                    cols,
                    rows,
                    &self.reaper,
                    &validity,
                    &self.resume_programs,
                ) {
                    Ok(terminal) => terminal,
                    Err(error) => {
                        eprintln!("start session {number}: {error}");
                        return Ok(Admission::Reply(LoginReply::Unavailable));
                    }
                };
                self.retire();
                Shell {
                    instance: Default::default(),
                    number,
                    name,
                    owner,
                    terminal,
                    started: Instant::now(),
                    session: Session::new(Duration::ZERO),
                }
            }
            Decision::Reply(reply) => return Ok(Admission::Reply(reply)),
        };

        // Both paths now have a working PTY. Push the selected shell last
        // so receive and poll agree on which terminal owns this viewer.
        let number = shell.number;
        self.shells.push(shell);
        self.detached = None;
        self.active = Some(Attachment {
            scope: Scope { id, epoch: 0 },
            binding,
            key,
            validity,
            confirmed: false,
            screens: Screens::default(),
            acked_signals: 0,
            next_signals: Instant::now(),
            acked_clipboard: 0,
            acked_open_url: 0,
            next_aux: Instant::now(),
        });
        Ok(Admission::Welcome(id, number))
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
        let id = random()?;
        let key = Arc::new(HandoverKey::generate()?);
        if !validity.live() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        match request {
            SessionRequest::Exec(spec) => {
                if self.job_active.is_some()
                    || self.job.is_some()
                    || (self.reaper.split() && (self.active.is_some() || !self.shells.is_empty()))
                {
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
                if self.job_active.is_some() && job.contact.elapsed() < QUIET {
                    return Ok(Admission::Reply(LoginReply::Busy));
                }
                if !job.recover(name, offsets) {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
            }
            _ => return Ok(Admission::Reply(LoginReply::Denied)),
        }
        self.job_active = Some(Attachment {
            scope: Scope { id, epoch: 0 },
            binding,
            key,
            validity,
            confirmed: false,
            screens: Screens::default(),
            acked_signals: 0,
            next_signals: Instant::now(),
            acked_clipboard: 0,
            acked_open_url: 0,
            next_aux: Instant::now(),
        });
        // Slot zero is reserved for commands and cannot select a PTY.
        Ok(Admission::Welcome(id, 0))
    }

    /// Supervise and drain the command even when nobody is collecting it.
    fn poll_job(&mut self, link: &mut ServerLink) -> Result<()> {
        let Some(job) = &mut self.job else {
            return Ok(());
        };
        if job.abandoned() {
            self.job_active = None;
            self.job = None;
            self.retire_operation();
            return Ok(());
        }

        // Only a confirmed grant can supply new input or dispatch argv.
        // The worker's absolute deadline still applies without a reader.
        let live = self
            .job_active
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

    fn discard(&mut self, index: usize) {
        if index + 1 == self.shells.len() {
            self.active = None;
        }
        let shell = self.shells.remove(index);
        self.retire_control(&shell);
        self.retire_operation();
    }

    /// Advance the retained jobs independently. Return true only when the
    /// attached job needs a final close acknowledgment.
    fn poll(&mut self) -> bool {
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
        if self
            .job_closed
            .as_ref()
            .is_some_and(|r| now.duration_since(r.at) >= CLOSE_WINDOW)
        {
            self.job_closed = None;
        }
        // Visit the attached shell last. Removing older entries shifts it
        // left but cannot change whether it has a viewer.
        let mut i = 0;
        while i < self.shells.len() {
            let attached = self.active.as_ref().filter(|_| i + 1 == self.shells.len());
            let shell = &mut self.shells[i];
            match shell.finished(now, attached.map(|a| &a.validity)) {
                Ok(false) => {
                    i += 1;
                    continue;
                }
                Ok(true) => {}
                Err(error) => eprintln!("session {}: {error}", shell.number),
            }
            if attached.is_some() {
                return true;
            }
            self.discard(i);
        }
        false
    }

    fn finish(&mut self, link: &mut ServerLink) -> Result<()> {
        if let Some(active) = self.active.take()
            && let Some(shell) = self.shells.pop()
        {
            self.retire_control(&shell);
            self.retire_operation();
            self.ack_close(link, active, shell.session.accepted())?;
        }
        Ok(())
    }

    fn finish_job(&mut self, link: &mut ServerLink) -> Result<()> {
        if let Some(active) = self.job_active.take()
            && self.job.take().is_some()
        {
            self.retire_operation();
            self.ack_job_close(link, active, 0)?;
        }
        Ok(())
    }

    fn ack_job_close(
        &mut self,
        link: &mut ServerLink,
        active: Attachment,
        accepted: u64,
    ) -> Result<()> {
        if !active.validity.live() {
            return Ok(());
        }
        self.job_closed = Some(CloseReceipt {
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

    fn failed(&mut self, link: &mut ServerLink, error: anyhow::Error) -> Result<()> {
        eprintln!("closing affected terminal: {error}");
        self.finish(link)
    }

    /// Route one decrypted attachment record. Check the lease, scope, and
    /// binding before mutating a job, even if the message is a duplicate.
    fn receive(&mut self, link: &mut ServerLink, binding: ReplyPath, msg: Msg<'_>) -> Result<()> {
        self.expire(SystemTime::now());
        if let Msg::Observe(scope, message) = msg {
            return self.observe_receive(link, binding, scope, message);
        }
        if let Msg::Tunnel(scope, message) = msg {
            return self.tunnel_receive(link, binding, scope, message);
        }
        if let Msg::Control(scope, message) = msg {
            return self.control_receive(link, binding, scope, message);
        }
        if let Msg::Pipe(scope, message) = msg {
            let Some(active) = self
                .job_active
                .as_mut()
                .filter(|a| a.scope == scope && a.binding == binding)
            else {
                let reply = self
                    .job_closed
                    .as_ref()
                    .and_then(|r| r.ack(scope, binding, Instant::now()))
                    .map_or(Msg::Unavailable(scope), |accepted| {
                        Msg::Closed(scope, accepted)
                    });
                binding.send(link, reply)?;
                return Ok(());
            };
            if let Some(job) = &mut self.job
                && active.validity.live()
            {
                active.confirmed = true;
                if self.jobs.is_some()
                    && matches!(message, shellguard_protocol::pipe::Message::Cancel)
                {
                    if let Some(reader) = self.retire_job() {
                        self.ack_job_close(link, reader, 0)?;
                    }
                } else if job.receive(message) {
                    self.finish_job(link)?;
                }
            }
            return Ok(());
        }
        let scope = match msg {
            Msg::Detach(scope)
                if self.detached.as_ref().is_some_and(|d| {
                    d.scope == scope && d.binding == binding && d.at.elapsed() < QUIET
                }) =>
            {
                binding.send(link, Msg::Detached(scope))?;
                return Ok(());
            }
            Msg::Input(scope, ..)
            | Msg::Resize(scope, ..)
            | Msg::Pull(scope, _)
            | Msg::SignalsAck(scope, _)
            | Msg::Close(scope)
            | Msg::Detach(scope) => scope,
            _ => return Ok(()),
        };

        // Beyond the generic Unavailable response, only detach and close
        // receipts can answer a former viewer. Both require the old path.
        if self.shared_receive(link, binding, scope, &msg)? {
            return Ok(());
        }
        let Some(active) = self
            .active
            .as_mut()
            .filter(|a| a.scope == scope && a.binding == binding)
        else {
            // Unknown and unauthorized IDs get the same generic response.
            // Never let the ID alone recover the final input sequence.
            let reply = self
                .closed
                .as_ref()
                .and_then(|r| r.ack(scope, binding, Instant::now()))
                .map_or(Msg::Unavailable(scope), |accepted| {
                    Msg::Closed(scope, accepted)
                });
            binding.send(link, reply)?;
            return Ok(());
        };
        let Some(shell) = self.shells.last_mut() else {
            return Ok(());
        };

        // Only a record on the authorized binding for this epoch can affect
        // the quiet timer. The handover path alone can move the attachment.
        active.confirmed = true;
        shell.session.contact(shell.started.elapsed());

        // Input and resize share a sequence. A retransmission reports
        // the last complete operation, even if the next write is partial.
        match msg {
            Msg::Input(_, seq, data) if !shell.session.ended() => {
                if shell.session.queue(seq, data)
                    && let Err(error) = shell.flush()
                {
                    return self.failed(link, error);
                }
                if active.validity.live() {
                    binding.send(link, Msg::Ack(scope, shell.session.accepted()))?;
                }
            }
            Msg::Resize(_, seq, cols, rows) if !shell.session.ended() => {
                if let Err(error) = shell.session.resize(seq, cols, rows, |cols, rows| {
                    shell.terminal.resize(cols, rows)
                }) {
                    return self.failed(link, error);
                }
                if active.validity.live() {
                    binding.send(link, Msg::Ack(scope, shell.session.accepted()))?;
                }
            }
            Msg::Pull(_, req) => {
                // A pull can continue an old transfer or sample a new
                // screen. The grant can expire in the middle of a burst.
                let current = match active.screens.reply(
                    req,
                    || shell.terminal.snapshot(),
                    |part| {
                        if active.validity.live() {
                            binding.send(link, Msg::Frame(scope, part))?;
                        }
                        Ok(())
                    },
                ) {
                    Ok(current) => current,
                    Err(error) => return self.failed(link, error),
                };

                // Only a pull acknowledging the final image lets us close
                // early. Merely sending the last chunk proves no receipt.
                if current && active.validity.live() {
                    if shell.session.ended() {
                        return self.finish(link);
                    }
                    binding.send(link, Msg::Current(scope))?;
                }
                let sigs = shell.terminal.signals();
                let now = Instant::now();
                if active.validity.live()
                    && sigs.rev > active.acked_signals
                    && now >= active.next_signals
                    && sigs.valid()
                {
                    binding.send(link, Msg::Signals(scope, sigs.clone()))?;
                    active.next_signals = now + Duration::from_millis(180);
                }
            }
            Msg::SignalsAck(_, rev) => {
                if rev > active.acked_signals && rev <= shell.terminal.signals().rev {
                    active.acked_signals = rev;
                }
            }
            Msg::Detach(_) => {
                let Some(active) = self.retire() else {
                    return Ok(());
                };
                self.detached = Some(DetachReceipt {
                    scope,
                    binding,
                    validity: active.validity,
                    at: Instant::now(),
                });
                binding.send(link, Msg::Detached(scope))?;
            }
            Msg::Close(_) => return self.finish(link),
            _ => {}
        }
        Ok(())
    }
}

/// Drive ShellGuard Protocol V0.1 from one listener thread.
///
/// Each turn services timers and Unix I/O, applies finished verification
/// work, and then receives a bounded batch of messages. A detached terminal
/// still drains when the network is idle. A busy peer still gives the
/// daemon a chance to observe certificate expiry between batches.
///
/// [`TURN`] is the sleep between passes. Parsing a screen, starting a
/// worker, and other synchronous operations also cost time. Command
/// workers therefore enforce their own deadlines.
pub fn serve(
    mut link: ServerLink,
    authority: Authority,
    user: &str,
    mut sessions: Sessions,
) -> Result<()> {
    let mut handshake = Handshake::new(&link);
    let mut moves = Handover::new(&link);
    let mut started = false;
    fn parse_ordinary_with_tunnel(packet: &[u8]) -> Option<Msg<'_>> {
        shellguard_protocol::parse_ordinary(packet, true)
    }
    let decode: fn(&[u8]) -> Option<Msg<'_>> = if sessions.jobs.is_some() {
        shellguard_protocol::parse_jobs
    } else if sessions.forward_enabled() {
        parse_ordinary_with_tunnel
    } else {
        shellguard_protocol::parse_control
    };
    loop {
        // Advance local time before accepting more work. A worker may
        // have exited or an authorization expired since the last packet.
        link.tick()?;
        if sessions.expire_jobs()? {
            return Ok(());
        }
        if sessions.poll() {
            sessions.finish(&mut link)?;
        }
        sessions.poll_job(&mut link)?;
        sessions.poll_observer(&mut link)?;
        sessions.poll_tunnels(&mut link)?;
        sessions.poll_control(&mut link)?;

        // The verifier can propose a move. Only this thread can commit
        // it. A successful move can retire an outstanding Welcome.
        if let Some(mv) = moves.poll(&mut link)
            && sessions.commit_handover(mv.id, mv.from, mv.epoch, mv.to)
        {
            moves.confirm(&mut link, mv)?;
        }
        handshake.expire(|id| sessions.is_unconfirmed(id));

        // Once the last job closes, service final ACK retries for the
        // remaining receipt lifetime. Never commit another grant while draining.
        if sessions.draining(started) {
            if sessions.closed.is_none()
                && sessions.job_closed.is_none()
                && sessions.tunnel_closed.is_empty()
                && sessions.control_closed.is_empty()
            {
                return Ok(());
            }
        } else {
            handshake.poll(&mut link, &mut sessions)?;
            // A failed first launch may have consumed our only worker.
            started |= !sessions.empty() || sessions.reaper.spent();
        }

        // Bound both the packet batch and each PTY read turn. A busy peer
        // cannot starve a quiet detached job of output processing or expiry.
        for _ in 0..64 {
            let Some((binding, packet)) = link.recv()? else {
                break;
            };
            let Some(msg) = decode(&packet) else { continue };

            // Keep the path returned with this plaintext. Later receives
            // may have a different handshake, even for the same device.
            match msg {
                Msg::JobPart(job, id, offset, bytes) => {
                    sessions.job_part(&mut link, binding, job, id, offset, bytes)?;
                }
                Msg::Ping(id) => {
                    binding.send(&mut link, Msg::Pong(id))?;
                }
                Msg::MoveHello(..) | Msg::MovePart(..) => {
                    let states = sessions.handover_states();
                    moves.receive(&mut link, binding, msg, &states)?;
                }
                Msg::Hello(..) | Msg::Proof(..) | Msg::ProofPart(..) => {
                    if sessions.draining(started) {
                        continue;
                    }
                    // Recheck after an earlier packet in this same batch
                    // acknowledged, detached, or closed the attachment.
                    handshake.expire(|id| sessions.is_unconfirmed(id));
                    handshake.receive(
                        &mut link,
                        &authority,
                        user,
                        binding,
                        (&packet, msg),
                        &sessions,
                    )?;
                }
                _ => sessions.receive(&mut link, binding, msg)?,
            }
        }
        let tunnel_fds = sessions.tunnel_fds();
        let mut fds = Vec::with_capacity(1 + tunnel_fds.len());
        fds.push(nix::poll::PollFd::new(
            link.socket_fd(),
            nix::poll::PollFlags::POLLIN,
        ));
        for fd in tunnel_fds {
            fds.push(nix::poll::PollFd::new(fd, nix::poll::PollFlags::POLLIN));
        }
        let _ = nix::poll::poll(&mut fds, TURN.as_millis() as u16);
    }
}

#[cfg(test)]
mod tests {
    mod control;
    use super::*;
    use std::thread;

    const INITIAL: Scope = Scope {
        id: [2; 16],
        epoch: 0,
    };

    fn test_shell(number: u8) -> Result<Shell> {
        Ok(Shell {
            instance: Default::default(),
            number,
            name: None,
            owner: Owner::Sha256([1; 32]),
            terminal: crate::terminal::test_terminal("/bin/sh", &["-i"])?,
            started: Instant::now(),
            session: Session::new(Duration::ZERO),
        })
    }

    fn test_sessions() -> Result<Sessions> {
        Ok(Sessions {
            shells: vec![test_shell(1)?, test_shell(2)?],
            jobs: None,
            job: None,
            active: Some(Attachment {
                scope: INITIAL,
                binding: ReplyPath::fixture(3),
                key: Arc::new(HandoverKey::generate()?),
                validity: Validity(0..u64::MAX),
                confirmed: false,
                screens: Screens::default(),
                acked_signals: 0,
                next_signals: Instant::now(),
                acked_clipboard: 0,
                acked_open_url: 0,
                next_aux: Instant::now(),
            }),
            job_active: None,
            detached: None,
            closed: None,
            job_closed: None,
            tunnels: Vec::new(),
            tunnel_closed: Vec::new(),
            forward_policy: ForwardPolicy::default(),
            shared_viewers: Vec::new(),
            control_ops: Vec::new(),
            control_closed: Vec::new(),
            aux_policy: AuxPolicy::default(),
            reaper: Reaper::default(),
            resume_programs: ResumePrograms::default(),
            subject: None,
        })
    }

    pub(super) fn test_link() -> Result<ServerLink> {
        // A fresh, unconnected loopback listener cannot emit shell traffic.
        shellguard_protocol::Link::new(
            std::net::UdpSocket::bind("127.0.0.1:0")?,
            None,
            random()?.into(),
            [42; 32],
        )
        .map(Into::into)
    }

    #[test]
    fn final_ack_is_scoped_and_expires_without_extending_on_retry() {
        let path = ReplyPath::fixture(3);
        let now = Instant::now();
        let mut receipt = CloseReceipt {
            scope: INITIAL,
            binding: path,
            validity: Validity(0..u64::MAX),
            accepted: 12,
            at: now,
        };
        assert_eq!(receipt.ack(INITIAL, path, now), Some(12));
        assert_eq!(
            receipt.ack(
                Scope {
                    id: [9; 16],
                    ..INITIAL
                },
                path,
                now
            ),
            None
        );
        assert_eq!(receipt.ack(INITIAL, path, now + CLOSE_WINDOW / 2), Some(12));
        assert_eq!(receipt.ack(INITIAL, path, now + CLOSE_WINDOW), None);
        assert_eq!(receipt.ack(INITIAL, ReplyPath::fixture(4), now), None);
        assert_eq!(
            receipt.ack(
                Scope {
                    epoch: 1,
                    ..INITIAL
                },
                path,
                now
            ),
            None
        );
        receipt.validity = Validity(0..1);
        assert_eq!(receipt.ack(INITIAL, path, now), None);
    }

    #[test]
    fn duplicate_close_preserves_other_jobs_and_final_input_ack() -> Result<()> {
        let mut sessions = test_sessions()?;
        let mut link = test_link()?;
        let path = ReplyPath::fixture(3);
        for seq in 1..=7 {
            sessions.shells[1]
                .session
                .resize(seq, 80, 24, |_, _| Ok(()))?;
        }
        sessions.receive(&mut link, path, Msg::Close(INITIAL))?;
        sessions.receive(&mut link, path, Msg::Close(INITIAL))?;
        assert_eq!(sessions.shells.len(), 1);
        assert_eq!(sessions.shells[0].number, 1);
        let receipt = sessions.closed.as_ref().unwrap();
        assert_eq!(receipt.ack(INITIAL, path, receipt.at), Some(7));
        assert!(sessions.active.is_none());
        Ok(())
    }

    #[test]
    fn pipe_and_pty_records_cannot_operate_on_each_other() -> Result<()> {
        use shellguard_protocol::pipe::{Command, Message};
        let mut sessions = test_sessions()?;
        let mut link = test_link()?;
        let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
        let owner = Owner::Sha256([1; 32]);
        let name = "test".parse().unwrap();
        let (spec, _) = Command::encode(name, &["true".into()], 5)?;
        let grant = |owner, request| {
            OwnerGrant::fixture(OwnerRequest {
                owner,
                binding: a,
                size: (0, 0),
                request,
                validity: Validity(0..u64::MAX),
            })
        };
        let exec = SessionRequest::Exec(spec);
        // Pipe message on a PTY scope cannot confirm or cancel the PTY.
        sessions.receive(&mut link, a, Msg::Pipe(INITIAL, Message::Cancel))?;
        assert_eq!(sessions.unconfirmed(), Some(INITIAL.id));
        // Ordinary mode allows a concurrent command alongside an attached PTY.
        let Admission::Welcome(id, 0) = sessions.login(grant(owner, exec))? else {
            panic!("missing pipe attachment");
        };
        let scope = Scope { id, epoch: 0 };
        assert_eq!(sessions.unconfirmed(), Some(INITIAL.id));
        // Second Exec is still Busy.
        assert_eq!(
            sessions.login(grant(owner, exec))?,
            Admission::Reply(LoginReply::Busy)
        );
        let recover = SessionRequest::Recover(name, [None; 2]);
        assert_eq!(
            sessions.login(grant(Owner::Sha256([2; 32]), recover))?,
            Admission::Reply(LoginReply::Denied)
        );
        assert_eq!(
            sessions.login(grant(owner, recover))?,
            Admission::Reply(LoginReply::Busy)
        );
        // Cross-scope messages cannot affect the other attachment.
        sessions.receive(&mut link, a, Msg::Close(scope))?;
        sessions.receive(&mut link, b, Msg::Pipe(scope, Message::Cancel))?;
        assert!(sessions.is_unconfirmed(id));
        assert!(sessions.commit_handover(id, a, 0, b));
        sessions.receive(&mut link, a, Msg::Pipe(scope, Message::Cancel))?;
        sessions.receive(&mut link, b, Msg::Pipe(scope, Message::Cancel))?;
        let moved = Scope { id, epoch: 1 };
        sessions.receive(&mut link, b, Msg::Pipe(moved, Message::Finish([0, 0])))?;
        assert!(sessions.job.is_some());
        sessions.discard(1);
        assert!(sessions.handover_states().iter().any(|s| s.id == id));
        for _ in 0..2 {
            sessions.receive(&mut link, b, Msg::Pipe(moved, Message::Cancel))?;
        }
        assert!(sessions.job_active.is_none() && sessions.job.is_none());
        assert_eq!(sessions.shells.len(), 1);
        Ok(())
    }

    #[test]
    fn recovery_after_expiry_changes_attachment_and_preserves_owner() -> Result<()> {
        use shellguard_protocol::pipe::{Command, Message};

        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        let mut sessions = Sessions::default();
        let mut link = test_link()?;
        let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
        let owner = Owner::Sha256([1; 32]);
        let name = "retained".parse().unwrap();
        let grant = |owner, binding, request| {
            OwnerGrant::fixture(OwnerRequest {
                owner,
                binding,
                size: (0, 0),
                request,
                validity: Validity(0..u64::MAX),
            })
        };
        let (spec, argv) = Command::encode(name, &["/bin/cat".into()], 30)?;
        let Admission::Welcome(id, 0) =
            sessions.login(grant(owner, a, SessionRequest::Exec(spec)))?
        else {
            panic!("missing original attachment");
        };
        let old = Scope { id, epoch: 0 };
        sessions.receive(&mut link, a, Msg::Pipe(old, Message::Input(0, &argv)))?;
        sessions.poll_job(&mut link)?;
        let previous = Arc::clone(&sessions.job_active.as_ref().unwrap().key);
        sessions.job_active.as_mut().unwrap().validity = Validity(0..1);
        assert!(!sessions.poll());
        assert!(sessions.job_active.is_none());
        assert!(sessions.job.is_some());

        let recover = SessionRequest::Recover(name, [Some(0), Some(0)]);
        assert_eq!(
            sessions.login(grant(Owner::Sha256([2; 32]), b, recover))?,
            Admission::Reply(LoginReply::Denied)
        );
        let Admission::Welcome(new_id, 0) = sessions.login(grant(owner, b, recover))? else {
            panic!("missing recovery");
        };
        assert_ne!(new_id, id);
        assert!(
            sessions.job_active.as_ref().unwrap().key.welcome_bytes() != previous.welcome_bytes()
        );
        let new = Scope {
            id: new_id,
            epoch: 0,
        };
        for (binding, scope) in [(a, old), (b, old), (a, new)] {
            sessions.receive(&mut link, binding, Msg::Pipe(scope, Message::Cancel))?;
            assert!(sessions.is_unconfirmed(new_id));
            assert!(sessions.job.is_some());
        }
        sessions.receive(&mut link, b, Msg::Pipe(new, Message::Cancel))?;
        assert!(sessions.job_active.is_none() && sessions.job.is_none());
        Ok(())
    }

    #[test]
    fn a_failed_detached_parser_leaves_the_viewer_alive() -> Result<()> {
        let mut sessions = test_sessions()?;
        assert!(sessions.shells[0].terminal.fail_parser().is_err());
        assert!(!sessions.poll());
        assert_eq!(sessions.shells.len(), 1);
        assert_eq!(sessions.shells[0].number, 2);
        assert_eq!(sessions.unconfirmed(), Some([2; 16]));
        sessions.shells[0].terminal.snapshot()?;
        Ok(())
    }

    #[test]
    fn a_failed_active_snapshot_closes_only_its_pty() -> Result<()> {
        let mut sessions = test_sessions()?;
        assert!(sessions.shells[1].terminal.fail_parser().is_err());
        sessions.receive(
            &mut test_link()?,
            ReplyPath::fixture(3),
            Msg::Pull(INITIAL, Default::default()),
        )?;
        assert!(sessions.active.is_none());
        assert_eq!(sessions.shells.len(), 1);
        assert_eq!(sessions.shells[0].number, 1);
        sessions.shells[0].terminal.snapshot()?;
        Ok(())
    }

    #[test]
    fn stale_records_cannot_confirm_or_change_the_current_attachment() -> Result<()> {
        let mut sessions = test_sessions()?;
        let mut link = test_link()?;
        let original = ReplyPath::fixture(3);
        let contact = sessions.shells[1].session.last_contact();
        for (path, scope) in [
            (
                original,
                Scope {
                    id: [9; 16],
                    ..INITIAL
                },
            ),
            (
                original,
                Scope {
                    epoch: 1,
                    ..INITIAL
                },
            ),
            // Even the right ID and epoch on a different handshake must
            // never move a binding, confirm a welcome, or affect the PTY.
            (ReplyPath::fixture(4), INITIAL),
        ] {
            for msg in [
                Msg::Resize(scope, 1, 80, 24),
                Msg::Input(scope, 1, b"x"),
                Msg::Pull(scope, Default::default()),
                Msg::SignalsAck(scope, 1),
                Msg::Detach(scope),
                Msg::Close(scope),
            ] {
                sessions.receive(&mut link, path, msg)?;
                assert_eq!(sessions.unconfirmed(), Some(INITIAL.id));
                assert_eq!(sessions.shells[1].session.accepted(), 0);
                assert_eq!(sessions.shells[1].session.last_contact(), contact);
                assert_eq!(sessions.active.as_ref().unwrap().binding, original);
            }
        }
        sessions.receive(&mut link, original, Msg::Pull(INITIAL, Default::default()))?;
        assert!(sessions.unconfirmed().is_none());
        sessions.receive(&mut link, original, Msg::Detach(INITIAL))?;
        assert!(sessions.active.is_none());
        assert_eq!(sessions.detached.as_ref().unwrap().binding, original);
        Ok(())
    }

    #[test]
    fn handover_preserves_partial_input_and_retires_the_previous_epoch() -> Result<()> {
        let mut sessions = test_sessions()?;
        let mut link = test_link()?;
        let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
        let session = &mut sessions.shells[1].session;
        session.resize(1, 80, 24, |_, _| Ok(()))?;
        assert!(session.queue(2, b"sent-pending"));
        session.written(5, Duration::ZERO)?;
        let contact = session.last_contact();
        assert!(!sessions.commit_handover(INITIAL.id, b, 0, a));
        assert!(!sessions.commit_handover(INITIAL.id, a, 1, b));
        assert!(!sessions.commit_handover([9; 16], a, 0, b));
        assert!(!sessions.commit_handover(INITIAL.id, a, 0, a));
        assert!(sessions.commit_handover(INITIAL.id, a, 0, b));
        assert!(sessions.unconfirmed().is_none());
        assert!(!sessions.commit_handover(INITIAL.id, a, 0, b));
        let moved = Scope {
            epoch: 1,
            ..INITIAL
        };
        for (path, scope) in [(a, INITIAL), (b, INITIAL), (a, moved)] {
            sessions.receive(&mut link, path, Msg::Close(scope))?;
        }
        let active = sessions.active.as_ref().unwrap();
        assert_eq!(active.scope, moved);
        assert_eq!(active.binding, b);
        let shell = &sessions.shells[1];
        assert_eq!(shell.session.accepted(), 1);
        assert_eq!(shell.session.pending(), Some(b"pending".as_slice()));
        assert_eq!(shell.session.last_contact(), contact);

        sessions.receive(&mut link, b, Msg::Detach(moved))?;
        assert!(!sessions.commit_handover(INITIAL.id, b, 1, a));
        assert!(sessions.shells[1].session.pending().is_none());
        assert_eq!(sessions.detached.as_ref().unwrap().scope, moved);
        Ok(())
    }

    #[test]
    fn a_welcome_borrows_one_live_key_and_retires_on_confirmation() -> Result<()> {
        let mut sessions = test_sessions()?;
        let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
        let attempt = [7; 16];
        let reply = Admission::Welcome(INITIAL.id, 2);
        let active = sessions.active.as_ref().unwrap();
        let original = Arc::downgrade(&active.key);
        for _ in 0..2 {
            let Some(Msg::Welcome(echo, id, 2, bytes)) = sessions.login_message(a, attempt, reply)
            else {
                panic!("missing welcome");
            };
            assert_eq!((echo, id), (attempt, INITIAL.id));
            assert!(std::ptr::eq(bytes, active.key.welcome_bytes()));
        }
        assert!(sessions.login_message(b, attempt, reply).is_none());
        for stale in [
            Admission::Welcome([0; 16], 2),
            Admission::Welcome(INITIAL.id, 1),
        ] {
            assert!(sessions.login_message(a, attempt, stale).is_none());
        }
        assert!(sessions.commit_handover(INITIAL.id, a, 0, b));
        assert!(sessions.login_message(a, attempt, reply).is_none());
        assert!(sessions.login_message(b, attempt, reply).is_none());
        sessions.retire();
        assert!(original.upgrade().is_none());
        assert!(sessions.login_message(a, attempt, reply).is_none());
        Ok(())
    }

    #[test]
    fn expiry_retires_io_and_handover_but_preserves_the_job_for_fresh_resume() -> Result<()> {
        let mut sessions = test_sessions()?;
        let (a, b) = (ReplyPath::fixture(3), ReplyPath::fixture(4));
        let previous = Arc::clone(&sessions.active.as_ref().unwrap().key);
        sessions.active.as_mut().unwrap().validity = Validity(0..1);
        assert!(sessions.shells[1].session.queue(1, b"x"));
        assert!(sessions.handover_state().is_none());
        assert!(
            sessions
                .login_message(a, [5; 16], Admission::Welcome(INITIAL.id, 2))
                .is_none()
        );
        assert!(!sessions.commit_handover(INITIAL.id, a, 0, b));
        assert!(!sessions.poll());
        assert!(sessions.active.is_none());
        assert_eq!(sessions.shells.len(), 2);
        assert!(sessions.shells[1].session.pending().is_none());
        assert_eq!(sessions.shells[1].session.accepted(), 0);
        let resume = OwnerGrant::fixture(OwnerRequest {
            owner: Owner::Sha256([1; 32]),
            binding: b,
            size: (80, 24),
            request: SessionRequest::Resume(Some("2".parse().unwrap())),
            validity: Validity(0..u64::MAX),
        });
        let Admission::Welcome(id, 2) = sessions.login(resume)? else {
            panic!("resume failed");
        };
        assert_ne!(id, INITIAL.id);
        let active = sessions.active.as_ref().unwrap();
        assert_eq!(active.scope, Scope { id, epoch: 0 });
        assert!(active.key.welcome_bytes() != previous.welcome_bytes());
        assert!(!sessions.commit_handover(INITIAL.id, a, 0, b));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn named_and_anonymous_prompts_expire_after_one_day() -> Result<()> {
        // Use actual job-control PTYs and advance the Instant passed to
        // finished() so the exact cutoff can be exercised without sleeping.
        let day = Duration::from_secs(86_400);
        for name in [None, Some("build".parse().unwrap())] {
            let mut terminal = crate::terminal::test_terminal("/bin/sh", &["-i"])?;
            let start = Instant::now();
            while terminal.shell_in_foreground() != Some(true) {
                anyhow::ensure!(
                    start.elapsed() < Duration::from_secs(5) && !terminal.exited()?,
                    "shell did not get the PTY"
                );
                thread::sleep(TURN);
            }
            let mut shell = Shell {
                instance: Default::default(),
                number: 1,
                name,
                owner: Owner::Sha256([1; 32]),
                terminal,
                started: start,
                session: Session::new(Duration::ZERO),
            };
            assert!(!shell.finished(start + day - Duration::from_millis(1), None)?);
            assert!(shell.finished(start + day, None)?);
            assert!(
                !shell.session.ended(),
                "the child exited before idle expiry"
            );
        }
        Ok(())
    }
}
