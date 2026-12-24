//! The owner of all live PTY authority. Only admission resolves human
//! labels. Receive, progress, move and teardown use the driver on the
//! original shell, irrespective of its position in the inventory.

mod pty;
#[cfg(test)]
pub(super) mod tests;

use super::*;
pub(super) use pty::ResumePrograms;
use pty::Terminal;
pub(crate) use pty::configure;
use shellguard_protocol::{
    MAX_SHELLS, SessionInfo, SessionList, SessionName,
    control::{
        CONTROL_SLOT_BASE, ControlMsg, ControlReply, ControlRequest, MAX_CAPTURE_CHUNK,
        MAX_CONTROL_ATTACHMENTS, MAX_TOTAL_CAPTURE_BYTES, WaitKind, WaitOutcome,
    },
    display::Screens,
    jobs::{JobRef, Request, State},
};
use shellguard_server::session::{
    Decision, Session,
    authority::{Instance, Instances, Tenure},
    select,
};

const CONTROL_QUIET: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Table {
    // Keep the allocator even when the last shell is removed.
    instances: Instances,
    entries: Vec<Shell>,
    // Holds NO shell reference or PTY state: can only report WaitOutcome::Exited.
    finished_waits: Vec<FinishedWait>,
    control_closed: Vec<CloseReceipt>,
}

struct CaptureHandle {
    slot: u8,
    channel: Attachment,
    data: Vec<u8>,
    contact: Instant,
}

struct WaitHandle {
    slot: u8,
    channel: Attachment,
    kind: WaitKind,
    baseline_prompt: u64,
    baseline_rev: u64,
    deadline: Instant,
    contact: Instant,
    outcome: WaitOutcome,
}

struct FinishedWait {
    slot: u8,
    channel: Attachment,
    contact: Instant,
}

struct Shell {
    instance: Instance,
    job: Option<JobRef>,
    number: u8,
    name: Option<SessionName>,
    owner: Owner,
    terminal: Terminal,
    started: Instant,
    session: Session,
    driver: Option<Driver>,
    input_blocked: bool,
    captures: Vec<CaptureHandle>,
    waits: Vec<WaitHandle>,
}

/// One writer, screen base and handover key. A rekey keeps the tenure.
/// A fresh login always acquires a new one, even on the same transport.
struct Driver {
    tenure: Tenure,
    channel: Attachment,
    screens: Screens,
    acked_signals: u64,
    next_signals: Instant,
}

impl Driver {
    fn live(&self, target: &Instance) -> bool {
        permits(target, &self.tenure, &self.channel.validity)
    }
}

impl Table {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.finished_waits.is_empty()
    }

    pub(super) fn control_closed_empty(&self) -> bool {
        self.control_closed.is_empty()
    }

    fn control_count(&self) -> usize {
        self.entries
            .iter()
            .map(|s| s.captures.len() + s.waits.len())
            .sum::<usize>()
            + self.finished_waits.len()
    }

    fn capture_bytes(&self) -> usize {
        self.entries
            .iter()
            .flat_map(|s| s.captures.iter())
            .map(|c| c.data.len())
            .sum()
    }

    fn alloc_control_slot(&self) -> Option<u8> {
        if self.control_count() >= MAX_CONTROL_ATTACHMENTS {
            return None;
        }
        (0..MAX_CONTROL_ATTACHMENTS as u8)
            .map(|i| CONTROL_SLOT_BASE + i)
            .find(|&slot| {
                !self.entries.iter().any(|s| {
                    s.captures.iter().any(|c| c.slot == slot)
                        || s.waits.iter().any(|w| w.slot == slot)
                }) && !self.finished_waits.iter().any(|w| w.slot == slot)
            })
    }

    pub(super) fn has_live_control(&self, path: ReplyPath, scope: Scope) -> bool {
        self.entries.iter().any(|s| {
            s.captures.iter().any(|c| {
                c.channel.scope == scope && c.channel.binding == path && c.channel.validity.live()
            }) || s.waits.iter().any(|w| {
                w.channel.scope == scope && w.channel.binding == path && w.channel.validity.live()
            })
        }) || self.finished_waits.iter().any(|w| {
            w.channel.scope == scope && w.channel.binding == path && w.channel.validity.live()
        })
    }

    pub(super) fn closed_control_ack(&self, path: ReplyPath, scope: Scope) -> Option<u64> {
        let now = Instant::now();
        self.control_closed
            .iter()
            .find_map(|r| r.ack(scope, path, now))
    }

    pub(super) fn control_welcome(
        &self,
        binding: ReplyPath,
        id: Id,
        slot: u8,
    ) -> Option<&Attachment> {
        let scope = Scope { id, epoch: 0 };
        self.entries.iter().find_map(|s| {
            s.captures
                .iter()
                .find_map(|c| {
                    (!c.channel.confirmed
                        && c.slot == slot
                        && c.channel.scope == scope
                        && c.channel.binding == binding
                        && c.channel.validity.live())
                    .then_some(&c.channel)
                })
                .or_else(|| {
                    s.waits.iter().find_map(|w| {
                        (!w.channel.confirmed
                            && w.slot == slot
                            && w.channel.scope == scope
                            && w.channel.binding == binding
                            && w.channel.validity.live())
                        .then_some(&w.channel)
                    })
                })
        })
    }

    pub(super) fn unconfirmed_control(&self, id: Id) -> bool {
        self.entries.iter().any(|s| {
            s.captures
                .iter()
                .any(|c| !c.channel.confirmed && c.channel.scope.id == id)
                || s.waits
                    .iter()
                    .any(|w| !w.channel.confirmed && w.channel.scope.id == id)
        })
    }

    pub(super) fn control_handovers<'a>(&'a self, out: &mut Vec<Active<'a>>) {
        for s in &self.entries {
            for c in &s.captures {
                if c.channel.validity.live() {
                    out.push(Active {
                        id: c.channel.scope.id,
                        binding: c.channel.binding,
                        epoch: c.channel.scope.epoch,
                        key: &c.channel.key,
                    });
                }
            }
            for w in &s.waits {
                if w.channel.validity.live() {
                    out.push(Active {
                        id: w.channel.scope.id,
                        binding: w.channel.binding,
                        epoch: w.channel.scope.epoch,
                        key: &w.channel.key,
                    });
                }
            }
        }
        for w in &self.finished_waits {
            if w.channel.validity.live() {
                out.push(Active {
                    id: w.channel.scope.id,
                    binding: w.channel.binding,
                    epoch: w.channel.scope.epoch,
                    key: &w.channel.key,
                });
            }
        }
    }

    pub(super) fn handover_control(&mut self, proposed: Move) -> bool {
        let id = proposed.id();
        for s in &mut self.entries {
            if let Some(c) = s.captures.iter_mut().find(|c| c.channel.scope.id == id) {
                return c.channel.advance(proposed);
            }
            if let Some(w) = s.waits.iter_mut().find(|w| w.channel.scope.id == id) {
                return w.channel.advance(proposed);
            }
        }
        if let Some(w) = self
            .finished_waits
            .iter_mut()
            .find(|w| w.channel.scope.id == id)
        {
            return w.channel.advance(proposed);
        }
        false
    }

    pub(super) fn expire_control(&mut self, now: SystemTime, mono: Instant) {
        for s in &mut self.entries {
            s.captures.retain(|c| {
                c.channel.validity.contains(now) && mono.duration_since(c.contact) < CONTROL_QUIET
            });
            s.waits.retain(|w| {
                w.channel.validity.contains(now) && mono.duration_since(w.contact) < CONTROL_QUIET
            });
            for w in &mut s.waits {
                if w.outcome == WaitOutcome::Pending {
                    if w.kind == WaitKind::Prompt && s.terminal.prompt_seq() > w.baseline_prompt {
                        w.outcome = WaitOutcome::PromptReady;
                    } else if w.kind == WaitKind::Attention
                        && s.terminal.signals().rev > w.baseline_rev
                        && s.terminal
                            .signals()
                            .status
                            .as_ref()
                            .is_some_and(|st| st.needs_attention())
                    {
                        w.outcome = WaitOutcome::Attention;
                    } else if mono >= w.deadline {
                        w.outcome = WaitOutcome::TimedOut;
                    }
                }
            }
        }
        self.finished_waits.retain(|w| {
            w.channel.validity.contains(now) && mono.duration_since(w.contact) < CONTROL_QUIET
        });
        self.control_closed
            .retain(|r| r.validity.contains(now) && mono.duration_since(r.at) < CLOSE_WINDOW);
    }

    pub(super) fn owned_by(&self, owner: Owner) -> bool {
        self.entries.iter().all(|s| s.owner == owner)
    }

    pub(super) fn active(&self) -> Option<&Attachment> {
        self.entries
            .iter()
            .find_map(|s| s.driver.as_ref().map(|d| &d.channel))
    }

    pub(super) fn stamp(&self, path: ReplyPath, scope: Scope) -> Option<Tenure> {
        self.entries.iter().find_map(|s| {
            let driver = s.driver.as_ref()?;
            (driver.channel.scope == scope
                && driver.channel.binding == path
                && driver.live(&s.instance))
            .then_some(driver.tenure)
        })
    }

    pub(super) fn welcome(&self, approved: Tenure) -> Option<(&Attachment, u8)> {
        self.entries.iter().find_map(|s| {
            let driver = s.driver.as_ref()?;
            permits(&s.instance, &approved, &driver.channel.validity)
                .then_some((&driver.channel, s.number))
        })
    }

    pub(super) fn handover(&mut self, proposed: Move) -> bool {
        let Some(shell) = self.entries.iter_mut().find(|s| s.driver.is_some()) else {
            return false;
        };
        let Some(driver) = &mut shell.driver else {
            return false;
        };
        if !driver.live(&shell.instance) || !driver.channel.advance(proposed) {
            return false;
        }
        driver.screens = Screens::default();
        driver.acked_signals = 0;
        driver.next_signals = Instant::now();
        true
    }

    pub(super) fn retire(&mut self) -> Option<Attachment> {
        self.entries.iter_mut().find_map(Shell::retire)
    }

    pub(super) fn interests(&self, wait: &mut Interests, deadlines: &mut Deadlines) -> Result<()> {
        for shell in &self.entries {
            deadlines.include(shell.started.checked_add(shell.session.deadline()));
            if !shell.session.ended() {
                let write = shell.session.pending().is_some()
                    && shell
                        .driver
                        .as_ref()
                        .is_some_and(|d| d.live(&shell.instance));
                shell.terminal.interests(wait, write)?;
            }
            for c in &shell.captures {
                deadlines.add(c.contact + CONTROL_QUIET);
                deadlines.certificate(&c.channel.validity);
            }
            for w in &shell.waits {
                deadlines.add(w.deadline);
                deadlines.add(w.contact + CONTROL_QUIET);
                deadlines.certificate(&w.channel.validity);
            }
        }
        for w in &self.finished_waits {
            deadlines.add(w.contact + CONTROL_QUIET);
            deadlines.certificate(&w.channel.validity);
        }
        for r in &self.control_closed {
            deadlines.add(r.at + CLOSE_WINDOW);
            deadlines.certificate(&r.validity);
        }
        Ok(())
    }

    /// A human selector never crosses the admission boundary. Jobs mode
    /// additionally requires the exact immutable reference from the ledger.
    fn list(&self, now: Instant) -> SessionList {
        let mut list = [None; MAX_SHELLS];
        for shell in &self.entries {
            list[usize::from(shell.number) - 1] = Some(SessionInfo {
                number: shell.number,
                name: shell.name,
                attached: shell.busy(now),
            });
        }
        list
    }

    pub(super) fn inspect(&self, job: JobRef) -> Option<State> {
        let shell = self.entries.iter().find(|s| s.job == Some(job))?;
        Some(if shell.input_blocked {
            State::InputBlocked
        } else {
            State::Shell(shell.number, shell.driver.is_some())
        })
    }

    pub(super) fn spawn_job(
        &mut self,
        permit: Admitted,
        job: JobRef,
        reaper: &Reaper,
        programs: &ResumePrograms,
    ) -> Result<()> {
        let grant = permit.into_request();
        let SessionRequest::Jobs(Request::Shell(_, name, cols, rows)) = grant.request else {
            anyhow::bail!("expected a shell request")
        };
        anyhow::ensure!(self.is_empty(), "job already present");
        let instance = self
            .instances
            .allocate()
            .ok_or_else(|| anyhow::anyhow!("terminal identities exhausted"))?;
        let terminal = Terminal::spawn(cols, rows, reaper, &grant.validity, programs)?;
        self.entries.push(Shell::new(
            instance,
            Some(job),
            1,
            name,
            grant.owner,
            terminal,
        ));
        Ok(())
    }

    pub(super) fn stop(&mut self, permit: Admitted) {
        if let SessionRequest::Jobs(Request::Stop(job)) = permit.request().request {
            self.entries.retain(|s| s.job != Some(job));
        }
    }

    #[cfg(test)]
    pub(super) fn test_session(&mut self) -> &mut Session {
        &mut self.entries[0].session
    }
}

impl Shell {
    fn new(
        instance: Instance,
        job: Option<JobRef>,
        number: u8,
        name: Option<SessionName>,
        owner: Owner,
        terminal: Terminal,
    ) -> Self {
        Self {
            instance,
            job,
            number,
            name,
            owner,
            terminal,
            started: Instant::now(),
            session: Session::new(Duration::ZERO),
            driver: None,
            input_blocked: false,
            captures: Vec::new(),
            waits: Vec::new(),
        }
    }

    fn busy(&self, now: Instant) -> bool {
        self.driver.is_some()
            && now
                .duration_since(self.started)
                .saturating_sub(self.session.last_contact())
                < QUIET
    }

    fn install(&mut self, channel: Attachment) -> Result<()> {
        let tenure = self
            .instance
            .acquire()
            .ok_or_else(|| anyhow::anyhow!("terminal driver unavailable"))?;
        self.session = Session::new(self.started.elapsed());
        self.driver = Some(Driver {
            tenure,
            channel,
            screens: Screens::default(),
            acked_signals: 0,
            next_signals: Instant::now(),
        });
        Ok(())
    }

    fn retire(&mut self) -> Option<Attachment> {
        let driver = self.driver.take()?;
        self.instance.retire();
        // The PTY may already have acted on a prefix. In jobs mode the
        // owner may still inspect and stop it, but cannot attach again.
        self.input_blocked |= self.job.is_some() && self.session.partial_input();
        self.session.discard_input();
        Some(driver.channel)
    }

    /// The sole PTY input path for initial transmission and every retry.
    /// The queue owns the bytes. A wake cannot supply a target or suffix.
    fn flush(&mut self) -> Result<()> {
        if let Some(bytes) = self.session.pending()
            && let Some(driver) = &self.driver
            && driver.live(&self.instance)
        {
            let count = self.terminal.input(bytes)?;
            self.session.written(count, self.started.elapsed())?;
        }
        Ok(())
    }

    fn finished(&mut self, now: Instant) -> Result<bool> {
        let elapsed = now.duration_since(self.started);
        if self.session.ended() || self.terminal.exited()? {
            return Ok(self.session.poll_exit(elapsed, self.driver.is_some()));
        }
        self.flush()?;
        Ok(self
            .session
            .expired(elapsed, || self.terminal.shell_in_foreground()))
    }
}

impl Sessions {
    pub(super) fn login_terminal(&mut self, permit: Admitted) -> Result<Admission> {
        let OwnerRequest {
            owner,
            binding,
            size: (cols, rows),
            request,
            validity,
        } = permit.into_request();
        let unavailable = Admission::Reply(LoginReply::Unavailable);
        let now = Instant::now();
        let table = &mut self.terminals;
        let selected = match request {
            SessionRequest::Jobs(Request::Attach(job)) => {
                let Some(index) = table.entries.iter().position(|s| s.job == Some(job)) else {
                    return Ok(unavailable);
                };
                if table.entries[index].busy(now) {
                    return Ok(Admission::Reply(LoginReply::Busy));
                }
                index
            }
            _ => match select(table.list(now), request) {
                Decision::Reply(reply) => return Ok(Admission::Reply(reply)),
                Decision::Start(number, name) => {
                    let channel = Attachment::new(binding, validity)?;
                    let id = channel.scope.id;
                    let Some(instance) = table.instances.allocate() else {
                        return Ok(unavailable);
                    };
                    let terminal = match Terminal::spawn(
                        cols,
                        rows,
                        &self.reaper,
                        &channel.validity,
                        &self.resume_programs,
                    ) {
                        Ok(terminal) => terminal,
                        Err(error) => {
                            eprintln!("start session {number}: {error}");
                            return Ok(unavailable);
                        }
                    };
                    let mut shell = Shell::new(instance, None, number, name, owner, terminal);
                    shell.install(channel)?;
                    table.retire();
                    table.entries.push(shell);
                    self.detached = None;
                    return Ok(Admission::Welcome(id, number));
                }
                Decision::Resume(number) => {
                    let Some(index) = table
                        .entries
                        .iter()
                        .position(|s| s.job.is_none() && s.number == number)
                    else {
                        return Ok(unavailable);
                    };
                    index
                }
            },
        };
        let shell = &mut table.entries[selected];
        if shell.owner != owner
            || shell.input_blocked
            || shell.session.ended()
            || shell.session.pending().is_some()
            || !shell.instance.has_capacity()
        {
            return Ok(unavailable);
        }
        let number = shell.number;
        let channel = Attachment::new(binding, validity)?;
        let id = channel.scope.id;
        if !channel.validity.live() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        if let Err(error) = shell.terminal.resize(cols, rows) {
            eprintln!("resize session {number}: {error}");
            table.entries.remove(selected);
            self.retire_operation();
            return Ok(unavailable);
        }
        // Selection, resize and acquisition run under the same exclusive
        // borrow with no await, callback into the listener or re-resolution.
        table.retire();
        table.entries[selected].install(channel)?;
        self.detached = None;
        Ok(Admission::Welcome(id, number))
    }

    /// Drop the exact shell before issuing an inert final receipt. Never
    /// return a flag asking a later turn to close the then-current viewer.
    fn finish_terminal(&mut self, index: usize, link: &mut ServerLink) -> Result<()> {
        let mut shell = self.terminals.entries.remove(index);
        let accepted = shell.session.accepted();
        let live = shell
            .driver
            .as_ref()
            .is_some_and(|d| d.live(&shell.instance));
        let channel = shell.retire().filter(|_| live);
        // Captures are revoked immediately when their shell retires.
        // Waits retain NO shell reference and can only report Exited.
        let now = SystemTime::now();
        let mono = Instant::now();
        for w in shell.waits.drain(..) {
            if w.channel.validity.contains(now) && mono.duration_since(w.contact) < CONTROL_QUIET {
                self.terminals.finished_waits.push(FinishedWait {
                    slot: w.slot,
                    channel: w.channel,
                    contact: w.contact,
                });
            }
        }
        drop(shell);
        self.retire_operation();
        if let Some(channel) = channel {
            self.ack_close(link, channel, accepted)?;
        }
        Ok(())
    }

    pub(super) fn login_control(&mut self, permit: Admitted) -> Result<Admission> {
        let OwnerRequest {
            owner,
            binding,
            size: (cols, rows),
            request,
            validity,
        } = permit.into_request();
        let SessionRequest::Control(req) = request else {
            return Ok(Admission::Reply(LoginReply::Denied));
        };
        #[cfg(target_os = "linux")]
        if self.reaper.split() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        if !req.valid() || !validity.live() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        match req {
            ControlRequest::StartDetached(name) => {
                if self.reaper.spent() {
                    return Ok(Admission::Reply(LoginReply::Busy));
                }
                let list = self.terminals.list(Instant::now());
                if name.is_some() && list.iter().flatten().any(|s| s.name == name) {
                    return Ok(Admission::Reply(LoginReply::Exists));
                }
                let Some(idx) = list.iter().position(Option::is_none) else {
                    return Ok(Admission::Reply(LoginReply::Full));
                };
                let number = (idx + 1) as u8;
                let Some(instance) = self.terminals.instances.allocate() else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                let terminal = match Terminal::spawn(
                    cols,
                    rows,
                    &self.reaper,
                    &validity,
                    &self.resume_programs,
                ) {
                    Ok(t) => t,
                    Err(error) => {
                        eprintln!("start detached session {number}: {error}");
                        return Ok(Admission::Reply(LoginReply::Unavailable));
                    }
                };
                self.terminals
                    .entries
                    .push(Shell::new(instance, None, number, name, owner, terminal));
                Ok(Admission::Reply(LoginReply::Control(
                    ControlReply::Started(SessionInfo {
                        number,
                        name,
                        attached: false,
                    }),
                )))
            }
            ControlRequest::Capture {
                target,
                plain,
                scrollback,
            } => {
                let Some(index) = self.terminals.entries.iter().position(|s| match target {
                    shellguard_protocol::Selector::Number(n) => s.number == n.get(),
                    shellguard_protocol::Selector::Name(name) => s.name == Some(name),
                }) else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                let Some(slot) = self.terminals.alloc_control_slot() else {
                    return Ok(Admission::Reply(LoginReply::Full));
                };
                if self.terminals.entries[index].owner != owner {
                    return Ok(Admission::Reply(LoginReply::Denied));
                }
                let data = match self.terminals.entries[index]
                    .terminal
                    .capture(plain, scrollback)
                {
                    Ok(d) => d,
                    Err(error) => {
                        eprintln!("capture session: {error}");
                        return Ok(Admission::Reply(LoginReply::Unavailable));
                    }
                };
                if self.terminals.capture_bytes().saturating_add(data.len())
                    > MAX_TOTAL_CAPTURE_BYTES
                {
                    return Ok(Admission::Reply(LoginReply::Full));
                }
                let channel = Attachment::new(binding, validity)?;
                let id = channel.scope.id;
                self.terminals.entries[index].captures.push(CaptureHandle {
                    slot,
                    channel,
                    data,
                    contact: Instant::now(),
                });
                Ok(Admission::ControlWelcome(id, slot))
            }
            ControlRequest::Wait {
                target,
                kind,
                timeout_secs,
            } => {
                let Some(index) = self.terminals.entries.iter().position(|s| match target {
                    shellguard_protocol::Selector::Number(n) => s.number == n.get(),
                    shellguard_protocol::Selector::Name(name) => s.name == Some(name),
                }) else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                let Some(slot) = self.terminals.alloc_control_slot() else {
                    return Ok(Admission::Reply(LoginReply::Full));
                };
                let shell = &mut self.terminals.entries[index];
                if shell.owner != owner {
                    return Ok(Admission::Reply(LoginReply::Denied));
                }
                let channel = Attachment::new(binding, validity)?;
                let id = channel.scope.id;
                let now = Instant::now();
                shell.waits.push(WaitHandle {
                    slot,
                    channel,
                    kind,
                    baseline_prompt: shell.terminal.prompt_seq(),
                    baseline_rev: shell.terminal.signals().rev,
                    deadline: now + Duration::from_secs(u64::from(timeout_secs)),
                    contact: now,
                    outcome: WaitOutcome::Pending,
                });
                Ok(Admission::ControlWelcome(id, slot))
            }
        }
    }

    pub(super) fn receive_control(
        &mut self,
        link: &mut ServerLink,
        record: dispatch::ControlRecord<'_>,
    ) -> Result<()> {
        let (binding, scope, msg) = record.into_parts();
        let mono = Instant::now();
        self.terminals.expire_control(SystemTime::now(), mono);

        // 1. Live captures owned by their shell.
        for shell in &mut self.terminals.entries {
            if let Some(pos) = shell
                .captures
                .iter()
                .position(|c| c.channel.scope == scope && c.channel.binding == binding)
            {
                let close_now = {
                    let c = &mut shell.captures[pos];
                    if !c.channel.validity.live() {
                        true
                    } else {
                        c.channel.confirmed = true;
                        c.contact = mono;
                        match msg {
                            ControlMsg::Close => true,
                            ControlMsg::CapturePull { offset } => {
                                let total = c.data.len() as u32;
                                let start = (offset as usize).min(c.data.len());
                                let end = (start + MAX_CAPTURE_CHUNK).min(c.data.len());
                                binding.send(
                                    link,
                                    Msg::Control(
                                        scope,
                                        ControlMsg::CaptureData {
                                            total,
                                            offset: start as u32,
                                            bytes: &c.data[start..end],
                                        },
                                    ),
                                )?;
                                false
                            }
                            _ => false,
                        }
                    }
                };
                if close_now {
                    let c = shell.captures.remove(pos);
                    if c.channel.validity.live() {
                        self.terminals.control_closed.push(CloseReceipt {
                            scope: c.channel.scope,
                            binding: c.channel.binding,
                            validity: c.channel.validity,
                            accepted: 0,
                            at: mono,
                        });
                        c.channel.binding.send(link, Msg::Closed(scope, 0))?;
                    }
                }
                return Ok(());
            }
        }

        // 2. Live waits owned by their shell.
        for shell in &mut self.terminals.entries {
            if let Some(pos) = shell
                .waits
                .iter()
                .position(|w| w.channel.scope == scope && w.channel.binding == binding)
            {
                let close_now = {
                    let w = &mut shell.waits[pos];
                    if !w.channel.validity.live() {
                        true
                    } else {
                        w.channel.confirmed = true;
                        w.contact = mono;
                        match msg {
                            ControlMsg::Close => true,
                            ControlMsg::WaitPoll => {
                                binding.send(
                                    link,
                                    Msg::Control(scope, ControlMsg::WaitStatus(w.outcome)),
                                )?;
                                false
                            }
                            _ => false,
                        }
                    }
                };
                if close_now {
                    let w = shell.waits.remove(pos);
                    if w.channel.validity.live() {
                        self.terminals.control_closed.push(CloseReceipt {
                            scope: w.channel.scope,
                            binding: w.channel.binding,
                            validity: w.channel.validity,
                            accepted: 0,
                            at: mono,
                        });
                        w.channel.binding.send(link, Msg::Closed(scope, 0))?;
                    }
                }
                return Ok(());
            }
        }

        // 3. Finished waits (detached from any shell; can only report Exited).
        if let Some(pos) = self
            .terminals
            .finished_waits
            .iter()
            .position(|w| w.channel.scope == scope && w.channel.binding == binding)
        {
            let close_now = {
                let w = &mut self.terminals.finished_waits[pos];
                if !w.channel.validity.live() {
                    true
                } else {
                    w.channel.confirmed = true;
                    w.contact = mono;
                    match msg {
                        ControlMsg::Close => true,
                        ControlMsg::WaitPoll => {
                            binding.send(
                                link,
                                Msg::Control(scope, ControlMsg::WaitStatus(WaitOutcome::Exited)),
                            )?;
                            false
                        }
                        _ => false,
                    }
                }
            };
            if close_now {
                let w = self.terminals.finished_waits.remove(pos);
                if w.channel.validity.live() {
                    self.terminals.control_closed.push(CloseReceipt {
                        scope: w.channel.scope,
                        binding: w.channel.binding,
                        validity: w.channel.validity,
                        accepted: 0,
                        at: mono,
                    });
                    w.channel.binding.send(link, Msg::Closed(scope, 0))?;
                }
            }
            return Ok(());
        }

        let reply = self
            .terminals
            .control_closed
            .iter()
            .find_map(|r| r.ack(scope, binding, mono))
            .map_or(Msg::Unavailable(scope), |accepted| {
                Msg::Closed(scope, accepted)
            });
        binding.send(link, reply)?;
        Ok(())
    }

    pub(super) fn poll_terminals(&mut self, link: &mut ServerLink) -> Result<()> {
        let now = Instant::now();
        self.terminals.expire_control(SystemTime::now(), now);
        for i in (0..self.terminals.entries.len()).rev() {
            let shell = &mut self.terminals.entries[i];
            match shell.finished(now) {
                Ok(false) => continue,
                Ok(true) => {}
                Err(error) => eprintln!("session {}: {error}", shell.number),
            }
            self.finish_terminal(i, link)?;
        }
        Ok(())
    }

    pub(super) fn receive_terminal(
        &mut self,
        link: &mut ServerLink,
        record: dispatch::Record<'_>,
    ) -> Result<()> {
        let (approved, binding, scope, msg) = record.into_parts();
        // Select by the authenticated record. No slot, name or replacement
        // destination is accepted. Everything below is one listener turn.
        let Some(index) = self.terminals.entries.iter().position(|s| {
            s.driver.as_ref().is_some_and(|d| {
                d.channel.scope == scope
                    && d.channel.binding == binding
                    && permits(&s.instance, &approved, &d.channel.validity)
            })
        }) else {
            return Ok(());
        };
        let shell = &mut self.terminals.entries[index];
        let Some(driver) = &mut shell.driver else {
            return Ok(());
        };
        driver.channel.confirmed = true;
        shell.session.contact(shell.started.elapsed());
        match msg {
            Msg::Input(_, seq, data) if !shell.session.ended() => {
                if shell.session.queue(seq, data)
                    && let Err(error) = shell.flush()
                {
                    eprintln!("terminal input: {error}");
                    return self.finish_terminal(index, link);
                }
                shell.acknowledge(link)?;
            }
            Msg::Resize(_, seq, cols, rows) if !shell.session.ended() => {
                if driver.live(&shell.instance)
                    && let Err(error) = shell.session.resize(seq, cols, rows, |cols, rows| {
                        shell.terminal.resize(cols, rows)
                    })
                {
                    eprintln!("terminal resize: {error}");
                    return self.finish_terminal(index, link);
                }
                shell.acknowledge(link)?;
            }
            Msg::Pull(_, req) => {
                // Re-check before every disclosure, including each fragment.
                let instance = &shell.instance;
                let channel = &driver.channel;
                let tenure = &driver.tenure;
                let live = || permits(instance, tenure, &channel.validity);
                let current = match driver.screens.reply(
                    req,
                    || shell.terminal.snapshot(),
                    |part| {
                        if live() {
                            channel
                                .binding
                                .send(link, Msg::Frame(channel.scope, part))?;
                        }
                        Ok(())
                    },
                ) {
                    Ok(current) => current,
                    Err(error) => {
                        eprintln!("terminal snapshot: {error}");
                        return self.finish_terminal(index, link);
                    }
                };
                if current && live() {
                    if shell.session.ended() {
                        return self.finish_terminal(index, link);
                    }
                    channel.binding.send(link, Msg::Current(channel.scope))?;
                }
                let sigs = shell.terminal.signals();
                let now = Instant::now();
                if sigs.rev > driver.acked_signals
                    && now >= driver.next_signals
                    && sigs.valid()
                    && live()
                {
                    channel
                        .binding
                        .send(link, Msg::Signals(channel.scope, sigs.clone()))?;
                    driver.next_signals = now + Duration::from_millis(180);
                }
            }
            Msg::SignalsAck(_, rev) => {
                if rev > driver.acked_signals && rev <= shell.terminal.signals().rev {
                    driver.acked_signals = rev;
                }
            }
            Msg::Detach(_) => {
                if let Some(channel) = shell.retire()
                    && channel.validity.live()
                {
                    self.detached = Some(DetachReceipt {
                        scope: channel.scope,
                        binding: channel.binding,
                        validity: channel.validity,
                        at: Instant::now(),
                    });
                    channel.binding.send(link, Msg::Detached(channel.scope))?;
                }
            }
            Msg::Close(_) => return self.finish_terminal(index, link),
            _ => {}
        }
        Ok(())
    }
}

impl Shell {
    fn acknowledge(&self, link: &mut ServerLink) -> Result<()> {
        if let Some(driver) = &self.driver
            && driver.live(&self.instance)
        {
            let channel = &driver.channel;
            channel
                .binding
                .send(link, Msg::Ack(channel.scope, self.session.accepted()))?;
        }
        Ok(())
    }
}

fn permits(target: &Instance, tenure: &Tenure, validity: &Validity) -> bool {
    let unix = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|t| t.as_secs());
    target.permits(tenure, &validity.0, unix)
}
