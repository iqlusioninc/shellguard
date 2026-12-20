//! One paired peer, one attachment, up to four PTYs, and one pipe command.
//! A shell outlives its attachment. Reattaching requires a fresh login and
//! gives the new client a new input sequence space and a full screen.

use crate::{
    exec::Job,
    handover::{Active, Handover},
    handshake::{Admission, Grant, Handshake, Validity},
    reply::{ReplyPath, ServerLink},
    terminal::Terminal,
    worker::Reaper,
};
use anyhow::Result;
use shellguard_protocol::{
    Delivery, Id, LoginReply, MAX_INPUT, MAX_SHELLS, Msg, Scope, Selector, SessionInfo,
    SessionList, SessionName, SessionRequest,
    auth::{Authority, Owner},
    display::Screens,
    handover::HandoverKey,
    keys::random,
    parse, valid_size,
};
use std::{
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime},
};

// A lost client need not wait for idle expiry to authenticate again. Old
// packets remain valid only on the current authorized binding, while live.
const QUIET: Duration = Duration::from_secs(15);
const IDLE: Duration = Duration::from_secs(24 * 60 * 60);
const ABANDONED: Duration = Duration::from_secs(48 * 60 * 60);
// Keep only the latest final ACK. One second covers several 180 ms retries.
const CLOSE_WINDOW: Duration = Duration::from_secs(1);
const TURN: Duration = Duration::from_millis(3);

/// Automatic screen pulls show that the client is still there, but only
/// accepted keyboard input or a fresh login restarts the idle clock.
struct Activity {
    input: Instant,
    contact: Instant,
    probe: Instant,
}

impl Activity {
    fn new(now: Instant) -> Self {
        Self {
            input: now,
            contact: now,
            probe: now,
        }
    }

    fn expired(&mut self, now: Instant, foreground: impl FnOnce() -> Option<bool>) -> bool {
        // Bound the lifetime of a disconnected job even if it never returns
        // the terminal or the OS cannot identify the foreground group.
        if now.duration_since(self.contact) >= ABANDONED {
            return true;
        }
        if now.duration_since(self.input) < IDLE || now < self.probe {
            return false;
        }
        self.probe = now + Duration::from_secs(1);
        foreground() == Some(true)
    }
}

#[derive(Default)]
struct Input {
    accepted: u64,
    writing: Option<Vec<u8>>,
}

impl Input {
    fn next(&self, seq: u64) -> bool {
        self.accepted.checked_add(1) == Some(seq)
    }

    // Preserve the original bytes through short writes and handover.
    // Retirement drops any suffix that has not reached the PTY.
    fn flush(&mut self, term: &mut Terminal, activity: &mut Activity) -> Result<()> {
        if let Some(bytes) = &self.writing
            && term.input(bytes)?
        {
            self.writing = None;
            self.accepted += 1;
            activity.input = Instant::now();
        }
        Ok(())
    }
}

struct Shell {
    number: u8,
    name: Option<SessionName>,
    owner: Owner,
    terminal: Terminal,
    activity: Activity,
    input: Input,
    ended: Option<Instant>,
}

impl Shell {
    /// Drain every PTY independently of requests. Give the attached viewer
    /// time to acknowledge the final frame before reporting a normal exit.
    fn finished(&mut self, now: Instant, attached: Option<&Validity>) -> Result<bool> {
        if self.ended.is_none() && self.terminal.exited()? {
            self.ended = Some(now);
        }
        if let Some(end) = self.ended {
            return Ok(attached.is_none() || now.duration_since(end) >= Duration::from_secs(5));
        }
        if self.input.writing.is_some() && attached.is_some_and(Validity::live) {
            self.input.flush(&mut self.terminal, &mut self.activity)?;
        }
        Ok(self
            .activity
            .expired(now, || self.terminal.shell_in_foreground()))
    }
}

struct Attachment {
    scope: Scope,
    binding: ReplyPath,
    key: Arc<HandoverKey>,
    validity: Validity,
    confirmed: bool,
    screens: Screens,
}

#[derive(Debug, Eq, PartialEq)]
enum Decision {
    Start(u8, Option<SessionName>),
    Resume(u8),
    Reply(LoginReply),
}

/// Selection is read-only. Check the complete set before touching a PTY.
/// The array is indexed by slot minus one, independent of attachment order.
fn select(list: SessionList, request: SessionRequest) -> Decision {
    use Decision::{Reply, Resume, Start};
    if request != SessionRequest::List && list.iter().flatten().any(|s| s.attached) {
        return Reply(LoginReply::Busy);
    }
    match request {
        SessionRequest::New(name) => {
            if name.is_some() && list.iter().flatten().any(|s| s.name == name) {
                return Reply(LoginReply::Exists);
            }
            match list.iter().position(Option::is_none) {
                Some(i) => Start((i + 1) as u8, name),
                None => Reply(LoginReply::Full),
            }
        }
        SessionRequest::Resume(selector) => {
            let mut matches = list.iter().flatten().filter(|s| match selector {
                None => true,
                Some(Selector::Name(name)) => s.name == Some(name),
                Some(Selector::Number(number)) => s.number == number.get(),
            });
            match (matches.next(), matches.next()) {
                (None, _) => Reply(LoginReply::Unavailable),
                (Some(shell), None) => Resume(shell.number),
                (Some(_), Some(_)) => Reply(LoginReply::Sessions(list)),
            }
        }
        SessionRequest::List => Reply(LoginReply::Sessions(list)),
        SessionRequest::Exec(_) | SessionRequest::Recover(..) => Reply(LoginReply::Denied),
    }
}

/// Shells are ordered by last login. Only the last entry can be attached.
/// Removing an entry never changes another shell's user-visible number.
#[derive(Default)]
pub(crate) struct Sessions {
    shells: Vec<Shell>,
    // A command occupies the sole attachment while any PTYs stay detached.
    job: Option<Job>,
    active: Option<Attachment>,
    detached: Option<DetachReceipt>,
    closed: Option<CloseReceipt>,
    reaper: Reaper,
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

struct DetachReceipt {
    scope: Scope,
    binding: ReplyPath,
    validity: Validity,
    at: Instant,
}

impl Sessions {
    fn empty(&self) -> bool {
        self.shells.is_empty() && self.job.is_none()
    }

    fn handover_state(&self) -> Option<Active<'_>> {
        let active = self.active.as_ref().filter(|a| a.validity.live())?;
        Some(Active {
            id: active.scope.id,
            binding: active.binding,
            epoch: active.scope.epoch,
            key: &active.key,
        })
    }

    // Recheck the exact grant after off-thread MAC verification.
    // Handover preserves input (including an unwritten suffix), ownership
    // and every deadline. Only the display transfer starts over.
    pub(super) fn commit_handover(
        &mut self,
        id: Id,
        from: ReplyPath,
        epoch: u64,
        to: ReplyPath,
    ) -> bool {
        let Some(active) = self.active.as_mut() else {
            return false;
        };
        let Some(next) = epoch.checked_add(1) else {
            return false;
        };
        if from == to
            || active.scope.id != id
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
        true
    }

    fn retire(&mut self) -> Option<Attachment> {
        let previous = self.active.take()?;
        if let Some(job) = &mut self.job {
            job.close_input();
        } else if let Some(shell) = self.shells.last_mut() {
            shell.input.writing = None;
            shell.terminal.discard_input();
        }
        Some(previous)
    }

    fn expire(&mut self, now: SystemTime) {
        if self
            .active
            .as_ref()
            .is_some_and(|a| !a.validity.contains(now))
        {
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
    }

    fn unconfirmed(&self) -> Option<Id> {
        self.active
            .as_ref()
            .filter(|a| !a.confirmed)
            .map(|a| a.scope.id)
    }

    fn list(&self, now: Instant) -> SessionList {
        let mut list = [None; MAX_SHELLS];
        for (i, shell) in self.shells.iter().enumerate() {
            let attached = self.job.is_none()
                && self.active.is_some()
                && i + 1 == self.shells.len()
                && now.duration_since(shell.activity.contact) < QUIET;
            list[usize::from(shell.number) - 1] = Some(SessionInfo {
                number: shell.number,
                name: shell.name,
                attached,
            });
        }
        list
    }

    /// Produce the first response and every retry from the same live grant.
    /// The login cache owns metadata only. A completed or superseded grant
    /// can never supply key bytes, even while its receipt awaits collection.
    pub(crate) fn login_message(
        &self,
        binding: ReplyPath,
        attempt: Id,
        reply: Admission,
    ) -> Option<Msg<'_>> {
        let (id, number) = match reply {
            Admission::Reply(result) => return Some(Msg::Login(attempt, result)),
            Admission::Welcome(id, number) => (id, number),
        };
        let active = self.active.as_ref()?;
        let slot = if self.job.is_some() {
            0
        } else {
            self.shells.last()?.number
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

    pub(crate) fn login(&mut self, grant: Grant) -> Result<Admission> {
        self.expire(SystemTime::now());
        // A paired WireGuard key alone cannot list or resume a shell.
        // Check the certified subject before revealing names or occupancy.
        if self.subject.is_some_and(|key| key != grant.owner)
            || self.shells.iter().any(|s| s.owner != grant.owner)
            || self
                .job
                .as_ref()
                .is_some_and(|job| job.owner != grant.owner)
            || !grant.validity.live()
        {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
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
        let Grant {
            owner,
            binding,
            size: (cols, rows),
            request,
            validity,
        } = grant;
        if self.job.is_some() && request != SessionRequest::List {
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
                if shell.ended.is_some() || shell.input.writing.is_some() {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
                if let Err(error) = shell.terminal.resize(cols, rows) {
                    eprintln!("resize session {number}: {error}");
                    self.discard(index);

                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
                shell.input = Input::default();
                shell.activity = Activity::new(Instant::now());
                self.retire();
                self.shells.remove(index)
            }
            Decision::Start(number, name) => {
                // Failure to allocate a PTY must leave other jobs intact.
                let terminal = match Terminal::spawn(cols, rows, &self.reaper, &validity) {
                    Ok(terminal) => terminal,
                    Err(error) => {
                        eprintln!("start session {number}: {error}");
                        return Ok(Admission::Reply(LoginReply::Unavailable));
                    }
                };
                self.retire();
                Shell {
                    number,
                    name,
                    owner,
                    terminal,
                    activity: Activity::new(Instant::now()),
                    input: Input::default(),
                    ended: None,
                }
            }
            Decision::Reply(reply) => return Ok(Admission::Reply(reply)),
        };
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
        });
        Ok(Admission::Welcome(id, number))
    }

    fn login_job(&mut self, grant: Grant) -> Result<Admission> {
        let Grant {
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
                if self.active.is_some() || self.job.is_some() {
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
                if self.active.is_some() && job.contact.elapsed() < QUIET {
                    return Ok(Admission::Reply(LoginReply::Busy));
                }
                if !job.recover(name, offsets) {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                }
            }
            _ => return Ok(Admission::Reply(LoginReply::Denied)),
        }
        self.active = Some(Attachment {
            scope: Scope { id, epoch: 0 },
            binding,
            key,
            validity,
            confirmed: false,
            screens: Screens::default(),
        });
        // Slot zero is reserved for commands and cannot select a PTY.
        Ok(Admission::Welcome(id, 0))
    }

    fn poll_job(&mut self, link: &mut ServerLink) -> Result<()> {
        let Some(job) = &mut self.job else {
            return Ok(());
        };
        if job.abandoned() {
            self.active = None;
            self.job = None;
            return Ok(());
        }
        let live = self
            .active
            .as_ref()
            .filter(|a| a.confirmed && a.validity.live());
        job.poll(live.map(|a| &a.validity));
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
        if self.job.is_none() && index + 1 == self.shells.len() {
            self.active = None;
        }
        self.shells.remove(index);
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
        // Visit the attached shell last. Removing older entries shifts it
        // left but cannot change whether it has a viewer.
        let mut i = 0;
        while i < self.shells.len() {
            let attached = self
                .active
                .as_ref()
                .filter(|_| self.job.is_none() && i + 1 == self.shells.len());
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
        if let Some(active) = self.active.take() {
            let accepted = if self.job.take().is_some() {
                0
            } else if let Some(shell) = self.shells.pop() {
                shell.input.accepted
            } else {
                return Ok(());
            };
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
        }
        Ok(())
    }

    fn failed(&mut self, link: &mut ServerLink, error: anyhow::Error) -> Result<()> {
        eprintln!("closing affected terminal: {error}");
        self.finish(link)
    }

    fn receive(&mut self, link: &mut ServerLink, binding: ReplyPath, msg: Msg<'_>) -> Result<()> {
        self.expire(SystemTime::now());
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
            | Msg::Pipe(scope, _)
            | Msg::Close(scope)
            | Msg::Detach(scope) => scope,
            _ => return Ok(()),
        };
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
        if let Msg::Pipe(_, message) = msg {
            if let Some(job) = &mut self.job
                && active.validity.live()
            {
                active.confirmed = true;
                if job.receive(message) {
                    self.finish(link)?;
                }
            }
            return Ok(());
        }
        if self.job.is_some() {
            return Ok(());
        }
        let Some(shell) = self.shells.last_mut() else {
            return Ok(());
        };
        // Only a record on the authorized binding for this epoch can affect
        // the quiet timer. The handover path alone can move the attachment.
        active.confirmed = true;
        shell.activity.contact = Instant::now();
        let input = &mut shell.input;
        match msg {
            Msg::Input(_, seq, data) if shell.ended.is_none() => {
                if input.next(seq) && (1..=MAX_INPUT).contains(&data.len()) {
                    input.writing.get_or_insert_with(|| data.to_vec());
                    if let Err(error) = input.flush(&mut shell.terminal, &mut shell.activity) {
                        return self.failed(link, error);
                    }
                }
                if active.validity.live() {
                    binding.send(link, Msg::Ack(scope, input.accepted))?;
                }
            }
            Msg::Resize(_, seq, cols, rows) if shell.ended.is_none() => {
                if input.next(seq) && input.writing.is_none() && valid_size(cols, rows) {
                    if let Err(error) = shell.terminal.resize(cols, rows) {
                        return self.failed(link, error);
                    }
                    input.accepted = seq;
                }
                if active.validity.live() {
                    binding.send(link, Msg::Ack(scope, input.accepted))?;
                }
            }
            Msg::Pull(_, req) => {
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
                if current && active.validity.live() {
                    if shell.ended.is_some() {
                        return self.finish(link);
                    }
                    binding.send(link, Msg::Current(scope))?;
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

pub fn serve(
    mut link: ServerLink,
    authority: Authority,
    user: &str,
    mut sessions: Sessions,
) -> Result<()> {
    let mut handshake = Handshake::default();
    let mut moves = Handover::default();
    let mut started = false;
    loop {
        link.tick()?;
        if sessions.poll() {
            sessions.finish(&mut link)?;
        }
        sessions.poll_job(&mut link)?;
        if let Some(mv) = moves.poll(&mut link)
            && sessions.commit_handover(mv.id, mv.from, mv.epoch, mv.to)
        {
            moves.confirm(&mut link, mv)?;
        }
        handshake.expire(sessions.unconfirmed());
        // Once the last job closes, service final ACK retries for the
        // remaining receipt lifetime. Never commit another grant while draining.
        let draining = started && sessions.empty();
        if draining {
            if sessions.closed.is_none() {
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
            let Some(msg) = parse(&packet) else { continue };
            match msg {
                Msg::Ping(id) => {
                    binding.send(&mut link, Msg::Pong(id))?;
                }
                Msg::MoveHello(..) | Msg::MovePart(..) => {
                    moves.receive(&mut link, binding, msg, sessions.handover_state())?;
                }
                Msg::Hello(..) | Msg::Proof(..) | Msg::ProofPart(..) => {
                    if draining || (started && sessions.empty()) {
                        continue;
                    }
                    // Recheck after an earlier packet in this same batch
                    // acknowledged, detached, or closed the attachment.
                    handshake.expire(sessions.unconfirmed());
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
        thread::sleep(TURN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL: Scope = Scope {
        id: [2; 16],
        epoch: 0,
    };

    fn test_shell(number: u8) -> Result<Shell> {
        Ok(Shell {
            number,
            name: None,
            owner: Owner::Sha256([1; 32]),
            terminal: crate::terminal::test_terminal("/bin/sh", &["-i"])?,
            activity: Activity::new(Instant::now()),
            input: Input::default(),
            ended: None,
        })
    }

    fn test_sessions() -> Result<Sessions> {
        Ok(Sessions {
            shells: vec![test_shell(1)?, test_shell(2)?],
            job: None,
            active: Some(Attachment {
                scope: INITIAL,
                binding: ReplyPath::fixture(3),
                key: Arc::new(HandoverKey::generate()?),
                validity: Validity(0..u64::MAX),
                confirmed: false,
                screens: Screens::default(),
            }),
            detached: None,
            closed: None,
            reaper: Reaper::default(),
            subject: None,
        })
    }

    fn test_link() -> Result<ServerLink> {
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
        sessions.shells[1].input.accepted = 7;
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
        let grant = |owner, request| Grant {
            owner,
            binding: a,
            size: (0, 0),
            request,
            validity: Validity(0..u64::MAX),
        };
        let exec = SessionRequest::Exec(spec);
        sessions.receive(&mut link, a, Msg::Pipe(INITIAL, Message::Cancel))?;
        assert_eq!(sessions.unconfirmed(), Some(INITIAL.id));
        assert_eq!(
            sessions.login(grant(owner, exec))?,
            Admission::Reply(LoginReply::Busy)
        );
        sessions.retire();
        let Admission::Welcome(id, 0) = sessions.login(grant(owner, exec))? else {
            panic!("missing pipe attachment");
        };
        let scope = Scope { id, epoch: 0 };
        assert!(
            sessions
                .list(Instant::now())
                .iter()
                .flatten()
                .all(|s| !s.attached)
        );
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
        sessions.receive(&mut link, a, Msg::Close(scope))?;
        sessions.receive(&mut link, b, Msg::Pipe(scope, Message::Cancel))?;
        assert_eq!(sessions.unconfirmed(), Some(id));
        assert!(sessions.commit_handover(id, a, 0, b));
        sessions.receive(&mut link, a, Msg::Pipe(scope, Message::Cancel))?;
        sessions.receive(&mut link, b, Msg::Pipe(scope, Message::Cancel))?;
        let moved = Scope { id, epoch: 1 };
        sessions.receive(&mut link, b, Msg::Pipe(moved, Message::Finish([0, 0])))?;
        assert!(sessions.job.is_some());
        sessions.discard(1);
        assert!(sessions.handover_state().is_some());
        for _ in 0..2 {
            sessions.receive(&mut link, b, Msg::Pipe(moved, Message::Cancel))?;
        }
        assert!(sessions.active.is_none() && sessions.job.is_none());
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
        let grant = |owner, binding, request| Grant {
            owner,
            binding,
            size: (0, 0),
            request,
            validity: Validity(0..u64::MAX),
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
        let previous = Arc::clone(&sessions.active.as_ref().unwrap().key);
        sessions.active.as_mut().unwrap().validity = Validity(0..1);
        assert!(!sessions.poll());
        assert!(sessions.active.is_none());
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
        assert!(sessions.active.as_ref().unwrap().key.welcome_bytes() != previous.welcome_bytes());
        let new = Scope {
            id: new_id,
            epoch: 0,
        };
        for (binding, scope) in [(a, old), (b, old), (a, new)] {
            sessions.receive(&mut link, binding, Msg::Pipe(scope, Message::Cancel))?;
            assert_eq!(sessions.unconfirmed(), Some(new_id));
            assert!(sessions.job.is_some());
        }
        sessions.receive(&mut link, b, Msg::Pipe(new, Message::Cancel))?;
        assert!(sessions.active.is_none() && sessions.job.is_none());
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
        let contact = sessions.shells[1].activity.contact;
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
                Msg::Detach(scope),
                Msg::Close(scope),
            ] {
                sessions.receive(&mut link, path, msg)?;
                assert_eq!(sessions.unconfirmed(), Some(INITIAL.id));
                assert_eq!(sessions.shells[1].input.accepted, 0);
                assert_eq!(sessions.shells[1].activity.contact, contact);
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
        sessions.shells[1].input.accepted = 1;
        sessions.shells[1].input.writing = Some(b"pending".to_vec());
        let contact = sessions.shells[1].activity.contact;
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
        assert_eq!(shell.input.accepted, 1);
        assert_eq!(shell.input.writing.as_deref(), Some(b"pending".as_slice()));
        assert_eq!(shell.activity.contact, contact);

        sessions.receive(&mut link, b, Msg::Detach(moved))?;
        assert!(!sessions.commit_handover(INITIAL.id, b, 1, a));
        assert!(sessions.shells[1].input.writing.is_none());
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
        sessions.shells[1].input.writing = Some(b"x".to_vec());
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
        assert!(sessions.shells[1].input.writing.is_none());
        assert_eq!(sessions.shells[1].input.accepted, 0);
        let resume = Grant {
            owner: Owner::Sha256([1; 32]),
            binding: b,
            size: (80, 24),
            request: SessionRequest::Resume(Some("2".parse().unwrap())),
            validity: Validity(0..u64::MAX),
        };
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
                number: 1,
                name,
                owner: Owner::Sha256([1; 32]),
                terminal,
                activity: Activity::new(start),
                input: Input::default(),
                ended: None,
            };
            assert!(!shell.finished(start + day - Duration::from_millis(1), None)?);
            assert!(shell.finished(start + day, None)?);
            assert!(shell.ended.is_none(), "the child exited before idle expiry");
        }
        Ok(())
    }

    #[test]
    fn a_live_attachment_cannot_be_replaced() {
        let mut list = [None; MAX_SHELLS];
        list[0] = Some(SessionInfo {
            number: 1,
            name: Some("build".parse().unwrap()),
            attached: true,
        });
        for request in [
            SessionRequest::New(None),
            SessionRequest::Resume(None),
            SessionRequest::Resume(Some("build".parse().unwrap())),
        ] {
            assert_eq!(select(list, request), Decision::Reply(LoginReply::Busy));
        }
        assert_eq!(
            select(list, SessionRequest::List),
            Decision::Reply(LoginReply::Sessions(list))
        );
    }

    #[test]
    fn a_failed_resume_never_creates_a_shell() {
        let list = [None; MAX_SHELLS];
        for selector in [
            None,
            Some("build".parse().unwrap()),
            Some("2".parse().unwrap()),
        ] {
            assert_eq!(
                select(list, SessionRequest::Resume(selector)),
                Decision::Reply(LoginReply::Unavailable)
            );
        }
        assert_eq!(
            select(list, SessionRequest::New(None)),
            Decision::Start(1, None)
        );
    }

    #[test]
    fn pulls_do_not_keep_an_idle_prompt_alive() {
        let start = Instant::now();
        let mut activity = Activity::new(start);
        assert!(!activity.expired(start + IDLE - Duration::from_secs(1), || unreachable!()));
        activity.contact = start + IDLE;
        assert!(activity.expired(start + IDLE, || Some(true)));
    }

    #[test]
    fn a_silent_foreground_job_gets_a_bounded_extension() {
        let start = Instant::now();
        for state in [Some(false), None] {
            let mut activity = Activity::new(start);
            assert!(!activity.expired(start + IDLE, || state));
            assert!(!activity.expired(start + ABANDONED - Duration::from_secs(1), || state));
            assert!(activity.expired(start + ABANDONED, || unreachable!()));
        }
    }

    #[test]
    fn returning_to_the_prompt_after_the_deadline_expires_the_shell() {
        let start = Instant::now();
        let mut activity = Activity::new(start);
        assert!(!activity.expired(start + IDLE, || Some(false)));
        assert!(activity.expired(start + IDLE + Duration::from_secs(1), || Some(true)));
    }
}
