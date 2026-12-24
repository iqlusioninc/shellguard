//! The owner of all live PTY authority. Only admission resolves human
//! labels. Receive, progress, move and teardown use the driver on the
//! original shell, irrespective of its position in the inventory.

#[cfg(feature = "network")]
mod agent;
#[cfg(feature = "network")]
pub(crate) use agent::Agents;
mod pty;
#[cfg(test)]
pub(super) mod tests;

use super::*;
pub(super) use pty::ResumePrograms;
use pty::Terminal;
pub(crate) use pty::configure;
use shellguard_protocol::{
    MAX_SHELLS, SessionInfo, SessionList, SessionName,
    display::Screens,
    jobs::{JobRef, Request, State},
};
use shellguard_server::session::{
    Decision, Session,
    authority::{Instance, Instances, Tenure},
    select,
};

#[derive(Default)]
pub(super) struct Table {
    // Keep the allocator even when the last shell is removed.
    instances: Instances,
    entries: Vec<Shell>,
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
    #[cfg(feature = "network")]
    agent_dir: Option<agent::Directory>,
    input_blocked: bool,
}

/// One writer, screen base and handover key. A rekey keeps the tenure.
/// A fresh login always acquires a new one, even on the same transport.
struct Driver {
    #[cfg(feature = "network")]
    agent: Option<agent::Route>,
    tenure: Tenure,
    channel: Attachment,
    screens: Screens,
    acked_signals: u64,
    acked_scroll: u64,
    next_signals: Instant,
}

impl Driver {
    fn live(&self, target: &Instance) -> bool {
        permits(target, &self.tenure, &self.channel.validity)
    }
}

impl Table {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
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
        let terminal = Terminal::spawn(
            cols,
            rows,
            reaper,
            &grant.validity,
            programs,
            #[cfg(feature = "network")]
            None,
        )?;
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
            #[cfg(feature = "network")]
            agent_dir: None,
            input_blocked: false,
        }
    }

    fn busy(&self, now: Instant) -> bool {
        self.driver.is_some()
            && now
                .duration_since(self.started)
                .saturating_sub(self.session.last_contact())
                < QUIET
    }

    fn install(
        &mut self,
        channel: Attachment,
        #[cfg(feature = "network")] agent: Option<agent::Route>,
    ) -> Result<()> {
        let tenure = self
            .instance
            .acquire()
            .ok_or_else(|| anyhow::anyhow!("terminal driver unavailable"))?;
        self.session = Session::new(self.started.elapsed());
        self.driver = Some(Driver {
            #[cfg(feature = "network")]
            agent,
            tenure,
            channel,
            screens: Screens::default(),
            acked_signals: 0,
            acked_scroll: 0,
            next_signals: Instant::now(),
        });
        Ok(())
    }

    fn retire(&mut self) -> Option<Attachment> {
        let driver = self.driver.take()?;
        self.instance.retire();
        self.terminal.forget_scrollback();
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
            // The final screen can outlive the process by several seconds.
            #[cfg(feature = "network")]
            if let Some(driver) = &mut self.driver {
                driver.agent = None;
            }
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
            agent_workspace,
            binding,
            size: (cols, rows),
            request,
            validity,
        } = permit.into_request();
        #[cfg(feature = "network")]
        let route = match agent_workspace {
            Some(name) => {
                let Some(target) = self.shell_agent.target(name) else {
                    return Ok(Admission::Reply(LoginReply::Denied));
                };
                Some(agent::Route::new(target))
            }
            None => None,
        };
        #[cfg(not(feature = "network"))]
        if agent_workspace.is_some() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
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
                    #[cfg(feature = "network")]
                    let Ok((agent_path, agent_dir)) = self.shell_agent.shell() else {
                        return Ok(unavailable);
                    };
                    let terminal = match Terminal::spawn(
                        cols,
                        rows,
                        &self.reaper,
                        &channel.validity,
                        &self.resume_programs,
                        #[cfg(feature = "network")]
                        agent_path.as_deref(),
                    ) {
                        Ok(terminal) => terminal,
                        Err(error) => {
                            eprintln!("start session {number}: {error}");
                            return Ok(unavailable);
                        }
                    };
                    let mut shell = Shell::new(instance, None, number, name, owner, terminal);
                    #[cfg(feature = "network")]
                    {
                        shell.agent_dir = agent_dir;
                    }
                    shell.install(
                        channel,
                        #[cfg(feature = "network")]
                        route,
                    )?;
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
        table.entries[selected].install(
            channel,
            #[cfg(feature = "network")]
            route,
        )?;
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
        drop(shell);
        self.retire_operation();
        if let Some(channel) = channel {
            self.ack_close(link, channel, accepted)?;
        }
        Ok(())
    }

    pub(super) fn poll_terminals(&mut self, link: &mut ServerLink) -> Result<()> {
        let now = Instant::now();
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
        #[cfg(feature = "network")]
        if !matches!(msg, Msg::Detach(_) | Msg::Close(_))
            && let (Some(route), Some(dir)) = (&mut driver.agent, &shell.agent_dir)
            && route.confirm(dir, &driver.channel.validity).is_err()
        {
            driver.agent = None;
            eprintln!("shell agent unavailable for this attachment");
        }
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
                    // Share the existing final screen deadline. A slow
                    // subscriber cannot extend the lifetime of this job.
                    if shell.session.ended() && shell.terminal.scroll_end() == driver.acked_scroll {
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
            Msg::ScrollPull(_, generation, requested) => {
                if driver.live(&shell.instance)
                    && let Some(history) = shell.terminal.scrollback(requested)
                {
                    if requested == history.end() {
                        driver.acked_scroll = requested;
                    }
                    history.reply(requested, |chunk| {
                        if driver.live(&shell.instance) {
                            let channel = &driver.channel;
                            channel
                                .binding
                                .send(link, Msg::Scroll(channel.scope, generation, chunk))?;
                        }
                        Ok::<_, anyhow::Error>(())
                    })?;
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
