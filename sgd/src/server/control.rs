//! PTY automation (`StartDetached`, `Capture`, `SendInput`, `Wait`),
//! shared PTY viewers (`-x`), and opt-in clipboard/URL-open notifications
//! under the `SGC` envelope.

use super::{CloseReceipt, QUIET, Sessions, Shell};
use crate::{
    handover::Active,
    handshake::OwnerRequest,
    reply::{ReplyPath, ServerLink},
    terminal::Terminal,
};
use anyhow::Result;
use shellguard_protocol::{
    Id, LoginReply, Msg, Scope, Selector, SessionInfo, SessionRequest,
    auth::Owner,
    control::{
        CONTROL_SLOT_BASE, ControlMsg, ControlReply, ControlRequest, MAX_CAPTURE_CHUNK,
        MAX_CLIPBOARD_CHUNK, MAX_CONTROL_ATTACHMENTS, MAX_SHARED_VIEWERS, SHARED_SLOT_BASE,
        WaitKind, WaitOutcome, digest,
    },
    display::Screens,
    handover::HandoverKey,
    keys::random,
};
use shellguard_server::session::Session;
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use zeroize::Zeroizing;

const CONTROL_QUIET: Duration = Duration::from_secs(30);
const AUX_RETRY: Duration = Duration::from_millis(250);

/// Local operator policy for auxiliary terminal notifications (`SGC`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct AuxPolicy {
    pub allow_clipboard: bool,
    pub allow_open_url: bool,
}

// Resolve the selector exactly once, while applying the signed request.
// Retaining this token prevents allocation reuse, even for the same owner.
struct Target {
    instance: Arc<()>,
    owner: Owner,
}

impl Target {
    fn authorize(shell: &Shell, owner: Owner) -> Option<Self> {
        (shell.owner == owner).then(|| Self {
            instance: Arc::clone(&shell.instance),
            owner,
        })
    }

    fn matches(&self, shell: &Shell) -> bool {
        Arc::ptr_eq(&self.instance, &shell.instance) && self.owner == shell.owner
    }
}

pub(super) struct SharedViewer {
    pub slot: u8,
    target: Target,
    pub read_only: bool,
    pub scope: Scope,
    pub binding: ReplyPath,
    pub key: Arc<HandoverKey>,
    pub validity: crate::handshake::Validity,
    pub confirmed: bool,
    pub screens: Screens,
    pub acked_signals: u64,
    pub next_signals: Instant,
    pub acked_clipboard: u64,
    pub acked_open_url: u64,
    pub next_aux: Instant,
    pub input_seq: u64,
    pending_input: Option<(u64, Zeroizing<Vec<u8>>, usize)>,
    pub contact: Instant,
}

pub(super) enum ControlBody {
    Capture {
        data: Vec<u8>,
    },
    SendInput {
        len: u16,
        digest: [u8; 32],
        written: usize,
    },
    Wait {
        kind: WaitKind,
        baseline_prompt: u64,
        baseline_rev: u64,
        deadline: Instant,
        outcome: WaitOutcome,
    },
}

pub(super) struct ControlOp {
    target: Target,
    pub slot: u8,
    pub scope: Scope,
    pub binding: ReplyPath,
    pub key: Arc<HandoverKey>,
    pub validity: crate::handshake::Validity,
    pub confirmed: bool,
    pub contact: Instant,
    pub body: ControlBody,
}

fn find_shell_index(shells: &[Shell], target: Selector) -> Option<usize> {
    match target {
        Selector::Number(n) => shells.iter().position(|s| s.number == n.get()),
        Selector::Name(name) => shells.iter().position(|s| s.name == Some(name)),
    }
}

impl Sessions {
    pub(super) fn login_control(
        &mut self,
        grant: OwnerRequest,
    ) -> Result<crate::handshake::Admission> {
        use crate::handshake::Admission;
        let SessionRequest::Control(req) = grant.request else {
            return Ok(Admission::Reply(LoginReply::Denied));
        };
        if !req.valid() || !grant.validity.live() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }
        #[cfg(target_os = "linux")]
        if self.reaper.split() {
            return Ok(Admission::Reply(LoginReply::Denied));
        }

        match req {
            ControlRequest::StartDetached(name) => {
                if self.shells.len() >= shellguard_protocol::MAX_SHELLS {
                    return Ok(Admission::Reply(LoginReply::Full));
                }
                if name.is_some() && self.shells.iter().any(|s| s.name == name) {
                    return Ok(Admission::Reply(LoginReply::Exists));
                }
                let Some(number) = (1..=shellguard_protocol::MAX_SHELLS as u8)
                    .find(|n| !self.shells.iter().any(|s| s.number == *n))
                else {
                    return Ok(Admission::Reply(LoginReply::Full));
                };
                let (cols, rows) = grant.size;
                let terminal = match Terminal::spawn(
                    cols,
                    rows,
                    &self.reaper,
                    &grant.validity,
                    &self.resume_programs,
                ) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("start detached session {number}: {e}");
                        return Ok(Admission::Reply(LoginReply::Unavailable));
                    }
                };
                let shell = Shell {
                    instance: Default::default(),
                    number,
                    name,
                    owner: grant.owner,
                    terminal,
                    started: Instant::now(),
                    session: Session::new(Duration::ZERO),
                };
                // Keep self.shells.last() pointing at the primary active shell.
                if self.active.is_some() {
                    self.shells.insert(0, shell);
                } else {
                    self.shells.push(shell);
                }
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
                let Some(idx) = find_shell_index(&self.shells, target) else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                let Some(target) = Target::authorize(&self.shells[idx], grant.owner) else {
                    return Ok(Admission::Reply(LoginReply::Denied));
                };
                let Some(slot) = (0..MAX_CONTROL_ATTACHMENTS as u8)
                    .map(|i| CONTROL_SLOT_BASE + i)
                    .find(|s| !self.control_ops.iter().any(|c| c.slot == *s))
                else {
                    return Ok(Admission::Reply(LoginReply::Full));
                };
                let data = match self.shells[idx].terminal.capture(plain, scrollback) {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("capture session: {e}");
                        return Ok(Admission::Reply(LoginReply::Unavailable));
                    }
                };
                let id = random()?;
                let key = Arc::new(HandoverKey::generate()?);
                self.control_ops.push(ControlOp {
                    target,
                    slot,
                    scope: Scope { id, epoch: 0 },
                    binding: grant.binding,
                    key,
                    validity: grant.validity,
                    confirmed: false,
                    contact: Instant::now(),
                    body: ControlBody::Capture { data },
                });
                Ok(Admission::ControlWelcome(id, slot))
            }
            ControlRequest::SendInput {
                target,
                len,
                digest: want,
            } => {
                let Some(idx) = find_shell_index(&self.shells, target) else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                let Some(target) = Target::authorize(&self.shells[idx], grant.owner) else {
                    return Ok(Admission::Reply(LoginReply::Denied));
                };
                if self.shells[idx].session.pending().is_some() {
                    return Ok(Admission::Reply(LoginReply::Busy));
                }
                let Some(slot) = (0..MAX_CONTROL_ATTACHMENTS as u8)
                    .map(|i| CONTROL_SLOT_BASE + i)
                    .find(|s| !self.control_ops.iter().any(|c| c.slot == *s))
                else {
                    return Ok(Admission::Reply(LoginReply::Full));
                };
                let id = random()?;
                let key = Arc::new(HandoverKey::generate()?);
                self.control_ops.push(ControlOp {
                    target,
                    slot,
                    scope: Scope { id, epoch: 0 },
                    binding: grant.binding,
                    key,
                    validity: grant.validity,
                    confirmed: false,
                    contact: Instant::now(),
                    body: ControlBody::SendInput {
                        len,
                        digest: want,
                        written: 0,
                    },
                });
                Ok(Admission::ControlWelcome(id, slot))
            }
            ControlRequest::Wait {
                target,
                kind,
                timeout_secs,
            } => {
                let Some(idx) = find_shell_index(&self.shells, target) else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                let Some(target) = Target::authorize(&self.shells[idx], grant.owner) else {
                    return Ok(Admission::Reply(LoginReply::Denied));
                };
                let Some(slot) = (0..MAX_CONTROL_ATTACHMENTS as u8)
                    .map(|i| CONTROL_SLOT_BASE + i)
                    .find(|s| !self.control_ops.iter().any(|c| c.slot == *s))
                else {
                    return Ok(Admission::Reply(LoginReply::Full));
                };
                let sh = &self.shells[idx];
                let baseline_prompt = sh.terminal.prompt_seq();
                let baseline_rev = sh.terminal.signals().rev;
                let id = random()?;
                let key = Arc::new(HandoverKey::generate()?);
                let now = Instant::now();
                self.control_ops.push(ControlOp {
                    target,
                    slot,
                    scope: Scope { id, epoch: 0 },
                    binding: grant.binding,
                    key,
                    validity: grant.validity,
                    confirmed: false,
                    contact: now,
                    body: ControlBody::Wait {
                        kind,
                        baseline_prompt,
                        baseline_rev,
                        deadline: now + Duration::from_secs(u64::from(timeout_secs)),
                        outcome: WaitOutcome::Pending,
                    },
                });
                Ok(Admission::ControlWelcome(id, slot))
            }
            ControlRequest::AttachShared { target, read_only } => {
                let shell_idx = match target {
                    Some(sel) => find_shell_index(&self.shells, sel),
                    None => match self.shells.len() {
                        0 => None,
                        1 => Some(0),
                        _ => {
                            return Ok(Admission::Reply(LoginReply::Sessions(
                                self.list(Instant::now()),
                            )));
                        }
                    },
                };
                let Some(idx) = shell_idx else {
                    return Ok(Admission::Reply(LoginReply::Unavailable));
                };
                let Some(target) = Target::authorize(&self.shells[idx], grant.owner) else {
                    return Ok(Admission::Reply(LoginReply::Denied));
                };
                let Some(slot) = (0..MAX_SHARED_VIEWERS as u8)
                    .map(|i| SHARED_SLOT_BASE + i)
                    .find(|s| !self.shared_viewers.iter().any(|v| v.slot == *s))
                else {
                    return Ok(Admission::Reply(LoginReply::Full));
                };
                let id = random()?;
                let key = Arc::new(HandoverKey::generate()?);
                let now = Instant::now();
                self.shared_viewers.push(SharedViewer {
                    slot,
                    target,
                    read_only,
                    scope: Scope { id, epoch: 0 },
                    binding: grant.binding,
                    key,
                    validity: grant.validity,
                    confirmed: false,
                    screens: Screens::default(),
                    acked_signals: 0,
                    next_signals: now,
                    acked_clipboard: self.shells[idx].terminal.clipboard().map_or(0, |(s, _)| s),
                    acked_open_url: self.shells[idx].terminal.open_url().map_or(0, |(s, _)| s),
                    next_aux: now,
                    input_seq: 0,
                    pending_input: None,
                    contact: now,
                });
                Ok(Admission::SharedWelcome(id, slot))
            }
        }
    }

    pub(super) fn control_handover_states(&self) -> Vec<Active<'_>> {
        let mut out = Vec::with_capacity(self.shared_viewers.len() + self.control_ops.len());
        for v in &self.shared_viewers {
            if v.validity.live() {
                out.push(Active {
                    id: v.scope.id,
                    binding: v.binding,
                    epoch: v.scope.epoch,
                    key: &v.key,
                });
            }
        }
        for c in &self.control_ops {
            if c.validity.live() {
                out.push(Active {
                    id: c.scope.id,
                    binding: c.binding,
                    epoch: c.scope.epoch,
                    key: &c.key,
                });
            }
        }
        out
    }

    pub(super) fn commit_control_handover(
        &mut self,
        id: Id,
        from: ReplyPath,
        epoch: u64,
        to: ReplyPath,
    ) -> bool {
        if let Some(v) = self.shared_viewers.iter_mut().find(|v| v.scope.id == id) {
            let Some(next) = epoch.checked_add(1) else {
                return false;
            };
            if from == to || v.binding != from || v.scope.epoch != epoch || !v.validity.live() {
                return false;
            }
            v.scope.epoch = next;
            v.binding = to;
            v.confirmed = true;
            v.screens = Screens::default();
            v.acked_signals = 0;
            v.next_signals = Instant::now();
            v.next_aux = Instant::now();
            return true;
        }
        if let Some(c) = self.control_ops.iter_mut().find(|c| c.scope.id == id) {
            let Some(next) = epoch.checked_add(1) else {
                return false;
            };
            if from == to || c.binding != from || c.scope.epoch != epoch || !c.validity.live() {
                return false;
            }
            c.scope.epoch = next;
            c.binding = to;
            c.confirmed = true;
            return true;
        }
        false
    }

    pub(super) fn unconfirmed_control(&self, id: Id) -> bool {
        self.shared_viewers
            .iter()
            .any(|v| !v.confirmed && v.scope.id == id)
            || self
                .control_ops
                .iter()
                .any(|c| !c.confirmed && c.scope.id == id)
    }

    pub(super) fn shared_welcome_message(
        &self,
        binding: ReplyPath,
        attempt: Id,
        id: Id,
        slot: u8,
    ) -> Option<Msg<'_>> {
        let v = self.shared_viewers.iter().find(|v| v.scope.id == id)?;
        if v.confirmed
            || v.binding != binding
            || v.scope != (Scope { id, epoch: 0 })
            || v.slot != slot
            || !v.validity.live()
        {
            return None;
        }
        Some(Msg::Welcome(attempt, id, slot, v.key.welcome_bytes()))
    }

    pub(super) fn control_welcome_message(
        &self,
        binding: ReplyPath,
        attempt: Id,
        id: Id,
        slot: u8,
    ) -> Option<Msg<'_>> {
        let c = self.control_ops.iter().find(|c| c.scope.id == id)?;
        if c.confirmed
            || c.binding != binding
            || c.scope != (Scope { id, epoch: 0 })
            || c.slot != slot
            || !c.validity.live()
        {
            return None;
        }
        Some(Msg::Welcome(attempt, id, slot, c.key.welcome_bytes()))
    }

    pub(super) fn expire_control(&mut self, now: SystemTime) {
        let mono = Instant::now();
        self.shared_viewers.retain(|v| {
            v.validity.contains(now)
                && mono.duration_since(v.contact) < QUIET * 4
                && self.shells.iter().any(|s| v.target.matches(s))
        });
        self.control_ops
            .retain(|c| c.validity.contains(now) && mono.duration_since(c.contact) < CONTROL_QUIET);
        self.control_closed.retain(|r| {
            r.validity.contains(now) && mono.duration_since(r.at) < super::CLOSE_WINDOW
        });
    }

    pub(super) fn control_receive(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        scope: Scope,
        msg: ControlMsg<'_>,
    ) -> Result<()> {
        // Primary viewer auxiliary acknowledgements.
        if let Some(active) = self
            .active
            .as_mut()
            .filter(|a| a.scope == scope && a.binding == binding && a.validity.live())
        {
            match msg {
                ControlMsg::ClipboardAck(seq) => {
                    if seq > active.acked_clipboard {
                        active.acked_clipboard = seq;
                    }
                    return Ok(());
                }
                ControlMsg::OpenUrlAck(seq) => {
                    if seq > active.acked_open_url {
                        active.acked_open_url = seq;
                    }
                    return Ok(());
                }
                _ => {}
            }
        }
        // Shared viewer auxiliary acknowledgements.
        if let Some(v) = self
            .shared_viewers
            .iter_mut()
            .find(|v| v.scope == scope && v.binding == binding && v.validity.live())
        {
            v.confirmed = true;
            v.contact = Instant::now();
            match msg {
                ControlMsg::ClipboardAck(seq) => {
                    if seq > v.acked_clipboard {
                        v.acked_clipboard = seq;
                    }
                    return Ok(());
                }
                ControlMsg::OpenUrlAck(seq) => {
                    if seq > v.acked_open_url {
                        v.acked_open_url = seq;
                    }
                    return Ok(());
                }
                _ => {}
            }
        }

        let Some(pos) = self
            .control_ops
            .iter()
            .position(|c| c.scope == scope && c.binding == binding)
        else {
            let reply = self
                .control_closed
                .iter()
                .find_map(|r| r.ack(scope, binding, Instant::now()))
                .map_or(Msg::Unavailable(scope), |accepted| {
                    Msg::Closed(scope, accepted)
                });
            binding.send(link, reply)?;
            return Ok(());
        };

        let mut close_now = false;
        let mut send_reply: Option<Msg<'_>> = None;
        let mut send_capture_slice: Option<(u32, u32, Vec<u8>)> = None;

        {
            let op = &mut self.control_ops[pos];
            if !op.validity.live() {
                close_now = true;
            } else {
                op.confirmed = true;
                op.contact = Instant::now();
                match (&mut op.body, msg) {
                    (_, ControlMsg::CaptureClose) => {
                        close_now = true;
                    }
                    (ControlBody::Capture { data }, ControlMsg::CapturePull { offset }) => {
                        let total = data.len() as u32;
                        let start = (offset as usize).min(data.len());
                        let end = (start + MAX_CAPTURE_CHUNK).min(data.len());
                        send_capture_slice = Some((total, start as u32, data[start..end].to_vec()));
                    }
                    (
                        ControlBody::SendInput {
                            len,
                            digest: want,
                            written,
                        },
                        ControlMsg::SendBytes { bytes },
                    ) => {
                        if *written >= usize::from(*len) {
                            send_reply = Some(Msg::Control(scope, ControlMsg::SendAck));
                        } else if bytes.len() == usize::from(*len) && digest(bytes) == *want {
                            if let Some(shell) =
                                self.shells.iter_mut().find(|s| op.target.matches(s))
                            {
                                if shell.session.pending().is_none() {
                                    let n = shell.terminal.input(&bytes[*written..])?;
                                    *written += n;
                                }
                                if *written >= usize::from(*len) {
                                    send_reply = Some(Msg::Control(scope, ControlMsg::SendAck));
                                }
                            } else {
                                close_now = true;
                            }
                        } else {
                            send_reply = Some(Msg::Unavailable(scope));
                            close_now = true;
                        }
                    }
                    (
                        ControlBody::Wait {
                            kind,
                            baseline_prompt,
                            baseline_rev,
                            deadline,
                            outcome,
                        },
                        ControlMsg::WaitPoll,
                    ) => {
                        if *outcome == WaitOutcome::Pending {
                            if let Some(shell) = self.shells.iter().find(|s| op.target.matches(s)) {
                                let now = Instant::now();
                                if *kind == WaitKind::Prompt
                                    && shell.terminal.prompt_seq() > *baseline_prompt
                                {
                                    *outcome = WaitOutcome::PromptReady;
                                } else if *kind == WaitKind::Attention
                                    && shell.terminal.signals().rev > *baseline_rev
                                    && shell
                                        .terminal
                                        .signals()
                                        .status
                                        .as_ref()
                                        .is_some_and(|s| s.needs_attention())
                                {
                                    *outcome = WaitOutcome::Attention;
                                } else if now >= *deadline {
                                    *outcome = WaitOutcome::TimedOut;
                                }
                            } else {
                                *outcome = WaitOutcome::Exited;
                            }
                        }
                        send_reply = Some(Msg::Control(scope, ControlMsg::WaitStatus(*outcome)));
                    }
                    _ => {}
                }
            }
        }

        if let Some((total, offset, bytes)) = send_capture_slice {
            binding.send(
                link,
                Msg::Control(
                    scope,
                    ControlMsg::CaptureData {
                        total,
                        offset,
                        bytes: &bytes,
                    },
                ),
            )?;
        }
        if let Some(reply) = send_reply {
            binding.send(link, reply)?;
        }
        if close_now {
            let op = self.control_ops.remove(pos);
            if op.validity.live() {
                self.control_closed.push(CloseReceipt {
                    scope: op.scope,
                    binding: op.binding,
                    validity: op.validity,
                    accepted: 0,
                    at: Instant::now(),
                });
                op.binding.send(link, Msg::Closed(op.scope, 0))?;
            }
        }
        Ok(())
    }

    pub(super) fn shared_receive(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        scope: Scope,
        msg: &Msg<'_>,
    ) -> Result<bool> {
        let Some(pos) = self
            .shared_viewers
            .iter()
            .position(|v| v.scope == scope && v.binding == binding)
        else {
            return Ok(false);
        };
        let mut detach = false;
        let mut response: Option<Msg<'_>> = None;
        let mut pull_current = false;
        let mut pull_req = None;
        let shell_idx_opt;
        {
            let v = &mut self.shared_viewers[pos];
            if !v.validity.live() {
                return Ok(true);
            }
            v.confirmed = true;
            v.contact = Instant::now();
            let Some(shell_idx) = self.shells.iter().position(|s| v.target.matches(s)) else {
                detach = true;
                response = Some(Msg::Closed(scope, 0));
                return self.finish_shared_msg(link, binding, pos, detach, response);
            };
            shell_idx_opt = Some(shell_idx);
            match *msg {
                Msg::Detach(_) => {
                    detach = true;
                    response = Some(Msg::Detached(scope));
                }
                Msg::SignalsAck(_, rev) => {
                    if rev > v.acked_signals && rev <= self.shells[shell_idx].terminal.signals().rev
                    {
                        v.acked_signals = rev;
                    }
                }
                Msg::Pull(_, req) => {
                    pull_req = Some(req);
                }
                Msg::Input(_, seq, bytes) => {
                    if !v.read_only
                        && seq == v.input_seq + 1
                        && (1..=shellguard_protocol::MAX_INPUT).contains(&bytes.len())
                        && self.shells[shell_idx].session.pending().is_none()
                    {
                        if v.pending_input.is_none() {
                            v.pending_input = Some((seq, Zeroizing::new(bytes.to_vec()), 0));
                        }
                        if let Some((pending_seq, original, written)) = &mut v.pending_input
                            && *pending_seq == seq
                            && original.as_slice() == bytes
                        {
                            match self.shells[shell_idx].terminal.input(&original[*written..]) {
                                Ok(n) => {
                                    *written += n;
                                    if *written == original.len() {
                                        v.pending_input = None;
                                        v.input_seq = seq;
                                    }
                                }
                                Err(_) => detach = true,
                            }
                        }
                    }
                    response = Some(Msg::Ack(scope, v.input_seq));
                }
                Msg::Resize(_, seq, cols, rows) => {
                    let primary_same = self.active.is_some()
                        && self.shells.last().is_some_and(|s| v.target.matches(s));
                    if !v.read_only
                        && !primary_same
                        && v.pending_input.is_none()
                        && seq == v.input_seq + 1
                        && self.shells[shell_idx].terminal.resize(cols, rows).is_ok()
                    {
                        v.input_seq = seq;
                    }
                    response = Some(Msg::Ack(scope, v.input_seq));
                }
                Msg::Close(_) => {
                    // Shared viewers cannot kill a shell that has a primary viewer.
                    if v.read_only || self.active.is_some() {
                        response = Some(Msg::Unavailable(scope));
                    } else {
                        let accepted = v.input_seq;
                        self.discard(shell_idx);
                        binding.send(link, Msg::Closed(scope, accepted))?;
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
        if let (Some(req), Some(shell_idx)) = (pull_req, shell_idx_opt) {
            let v = &mut self.shared_viewers[pos];
            let shell = &mut self.shells[shell_idx];
            let validity = &v.validity;
            if let Ok(current) = v.screens.reply(
                req,
                || shell.terminal.snapshot(),
                |part| {
                    if validity.live() {
                        binding.send(link, Msg::Frame(scope, part))?;
                    }
                    Ok(())
                },
            ) {
                pull_current = current && validity.live();
            }
        }
        if pull_current {
            response = Some(Msg::Current(scope));
        }
        self.finish_shared_msg(link, binding, pos, detach, response)
    }

    fn finish_shared_msg(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        pos: usize,
        detach: bool,
        response: Option<Msg<'_>>,
    ) -> Result<bool> {
        if let Some(reply) = response {
            binding.send(link, reply)?;
        }
        if detach {
            self.shared_viewers.remove(pos);
        }
        Ok(true)
    }

    // Revoke every path to the retired PTY before a new login can
    // reuse its labels, even in the same receive batch. A wait retains
    // only its authorized final outcome.
    pub(super) fn retire_control(&mut self, shell: &Shell) {
        self.shared_viewers.retain(|v| !v.target.matches(shell));
        self.control_ops.retain_mut(|op| {
            if !op.target.matches(shell) {
                return true;
            }
            if let ControlBody::Wait { outcome, .. } = &mut op.body {
                if *outcome == WaitOutcome::Pending {
                    *outcome = WaitOutcome::Exited;
                }
                return true;
            }
            false
        });
    }

    pub(super) fn poll_control(&mut self, link: &mut ServerLink) -> Result<()> {
        let now = Instant::now();
        // Send pending clipboard / open-url notifications to primary viewer.
        if (self.aux_policy.allow_clipboard || self.aux_policy.allow_open_url)
            && let Some(active) = self.active.as_mut()
            && active.confirmed
            && active.validity.live()
            && now >= active.next_aux
            && let Some(shell) = self.shells.last()
        {
            send_aux_for_viewer(
                link,
                &self.aux_policy,
                shell,
                active.scope,
                active.binding,
                &mut active.acked_clipboard,
                &mut active.acked_open_url,
                &mut active.next_aux,
                now,
            )?;
        }

        // Send signals & aux notifications to shared viewers.
        let mut i = 0;
        while i < self.shared_viewers.len() {
            let dead = {
                let v = &mut self.shared_viewers[i];
                if !v.validity.live() {
                    true
                } else if let Some(shell) = self.shells.iter_mut().find(|s| v.target.matches(s)) {
                    let mut failed_input = false;
                    if let Some((seq, bytes, written)) = &mut v.pending_input
                        && shell.session.pending().is_none()
                    {
                        match shell.terminal.input(&bytes[*written..]) {
                            Ok(n) => {
                                *written += n;
                                if *written == bytes.len() {
                                    v.input_seq = *seq;
                                    v.pending_input = None;
                                    let _ = v.binding.send(link, Msg::Ack(v.scope, v.input_seq));
                                }
                            }
                            Err(_) => {
                                v.pending_input = None;
                                failed_input = true;
                            }
                        }
                    }
                    if failed_input {
                        let _ = v.binding.send(link, Msg::Unavailable(v.scope));
                        true
                    } else {
                        if v.confirmed && now >= v.next_signals {
                            let sigs = shell.terminal.signals();
                            if sigs.rev > v.acked_signals && sigs.valid() {
                                v.next_signals = now + AUX_RETRY;
                                let _ = v.binding.send(link, Msg::Signals(v.scope, sigs.clone()));
                            }
                        }
                        if v.confirmed
                            && (self.aux_policy.allow_clipboard || self.aux_policy.allow_open_url)
                            && now >= v.next_aux
                        {
                            let _ = send_aux_for_viewer(
                                link,
                                &self.aux_policy,
                                shell,
                                v.scope,
                                v.binding,
                                &mut v.acked_clipboard,
                                &mut v.acked_open_url,
                                &mut v.next_aux,
                                now,
                            );
                        }
                        false
                    }
                } else {
                    let _ = v.binding.send(link, Msg::Closed(v.scope, 0));
                    true
                }
            };
            if dead {
                self.shared_viewers.remove(i);
            } else {
                i += 1;
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn send_aux_for_viewer(
    link: &mut ServerLink,
    policy: &AuxPolicy,
    shell: &Shell,
    scope: Scope,
    binding: ReplyPath,
    acked_clipboard: &mut u64,
    acked_open_url: &mut u64,
    next_aux: &mut Instant,
    now: Instant,
) -> Result<()> {
    let mut sent = false;
    if policy.allow_clipboard
        && let Some((seq, text)) = shell.terminal.clipboard()
        && seq > *acked_clipboard
    {
        let raw = text.as_bytes();
        let total = raw.len() as u16;
        let mut offset = 0usize;
        while offset < raw.len() {
            let end = (offset + MAX_CLIPBOARD_CHUNK).min(raw.len());
            let _ = binding.send(
                link,
                Msg::Control(
                    scope,
                    ControlMsg::Clipboard {
                        seq,
                        offset: offset as u16,
                        total,
                        bytes: &raw[offset..end],
                    },
                ),
            );
            offset = end;
        }
        sent = true;
    }
    if policy.allow_open_url
        && let Some((seq, url)) = shell.terminal.open_url()
        && seq > *acked_open_url
    {
        let _ = binding.send(link, Msg::Control(scope, ControlMsg::OpenUrl { seq, url }));
        sent = true;
    }
    if sent {
        *next_aux = now + AUX_RETRY;
    }
    Ok(())
}
