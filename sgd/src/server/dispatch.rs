//! Trusted dispatch. A terminal handler consumes the record that was
//! checked here. No sibling can combine a path with newly supplied bytes.
use super::*;
use shellguard_server::session::authority::{Tenure, ViewerTenure};

/// The route and payload came from one authenticated packet. Stamp it
/// once. Holding this value never keeps a PTY, driver or key alive.
pub(super) struct Record<'a>(Tenure, ReplyPath, Scope, Msg<'a>);

impl<'a> Record<'a> {
    fn bind(table: &terminals::Table, path: ReplyPath, scope: Scope, msg: Msg<'a>) -> Option<Self> {
        Some(Self(table.stamp(path, scope)?, path, scope, msg))
    }

    pub(super) fn into_parts(self) -> (Tenure, ReplyPath, Scope, Msg<'a>) {
        (self.0, self.1, self.2, self.3)
    }

    #[cfg(test)]
    pub(super) fn fixture(
        table: &terminals::Table,
        path: ReplyPath,
        scope: Scope,
        msg: Msg<'a>,
    ) -> Self {
        Self::bind(table, path, scope, msg).unwrap()
    }
}

/// Read-only actions permitted on a shared viewer scope.
pub(super) enum ViewerAction {
    Pull(shellguard_protocol::Request),
    SignalsAck(u64),
    Detach,
}

/// Authenticated single-use read-only viewer record stamped against one
/// exact `ViewerTenure`. Cannot carry `Input`, `Resize`, `Close`, or `Pipe`.
pub(super) struct ViewerRecord(ViewerTenure, ReplyPath, Scope, ViewerAction);

impl ViewerRecord {
    fn bind(table: &terminals::Table, path: ReplyPath, scope: Scope, msg: Msg<'_>) -> Option<Self> {
        let action = match msg {
            Msg::Pull(_, req) => ViewerAction::Pull(req),
            Msg::SignalsAck(_, rev) => ViewerAction::SignalsAck(rev),
            Msg::Detach(_) => ViewerAction::Detach,
            _ => return None,
        };
        Some(Self(table.viewer_stamp(path, scope)?, path, scope, action))
    }

    pub(super) fn into_parts(self) -> (ViewerTenure, ReplyPath, Scope, ViewerAction) {
        (self.0, self.1, self.2, self.3)
    }

    #[cfg(test)]
    pub(super) fn fixture(
        table: &terminals::Table,
        path: ReplyPath,
        scope: Scope,
        msg: Msg<'_>,
    ) -> Self {
        Self::bind(table, path, scope, msg).unwrap()
    }
}

impl Sessions {
    #[cfg(test)]
    pub(super) fn receive(
        &mut self,
        link: &mut ServerLink,
        binding: ReplyPath,
        msg: Msg<'_>,
    ) -> Result<()> {
        self.route(link, binding, msg)
    }

    /// Route one decrypted attachment record. Check the lease, scope, and
    /// binding before mutating a job, even if the message is a duplicate.
    fn route(&mut self, link: &mut ServerLink, binding: ReplyPath, msg: Msg<'_>) -> Result<()> {
        self.expire(SystemTime::now());
        if let Msg::Observe(scope, message) = msg {
            return self.observe_receive(link, binding, scope, message);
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
            Msg::Detach(scope)
                if self.viewer_detached.iter().any(|d| {
                    d.scope == scope
                        && d.binding == binding
                        && d.at.elapsed() < QUIET
                        && d.validity.live()
                }) =>
            {
                binding.send(link, Msg::Detached(scope))?;
                return Ok(());
            }
            Msg::Input(scope, ..)
            | Msg::Resize(scope, ..)
            | Msg::Pull(scope, _)
            | Msg::SignalsAck(scope, _)
            | Msg::Pipe(scope, _)
            | Msg::Close(scope)
            | Msg::Detach(scope) => scope,
            _ => return Ok(()),
        };

        // Shared read-only viewers are routed strictly through ViewerRecord.
        // Any disallowed message (Input, Resize, Close, Pipe) on a viewer
        // scope is silently ignored without touching the shell or driver.
        if self.terminals.viewer_stamp(binding, scope).is_some() {
            if let Some(record) = ViewerRecord::bind(&self.terminals, binding, scope, msg) {
                self.receive_viewer(link, record)?;
            }
            return Ok(());
        }

        // Beyond the generic Unavailable response, only detach and close
        // receipts can answer a former viewer. Both require the old path.
        if self
            .active()
            .is_none_or(|a| a.scope != scope || a.binding != binding)
        {
            // Unknown and unauthorized IDs get the same generic response.
            // Never let the ID alone recover the final input sequence.
            let now = Instant::now();
            let reply = self
                .closed
                .as_ref()
                .and_then(|r| r.ack(scope, binding, now))
                .or_else(|| {
                    self.viewer_closed
                        .iter()
                        .find_map(|r| r.ack(scope, binding, now))
                })
                .map_or(Msg::Unavailable(scope), |accepted| {
                    Msg::Closed(scope, accepted)
                });
            binding.send(link, reply)?;
            return Ok(());
        }

        // A pipe and a PTY can coexist. Keep their record types separate
        // so a pipe reader can never type into the last detached shell.
        if let Msg::Pipe(_, message) = msg {
            if let (Some(job), Some(active)) = (&mut self.job, &mut self.collector)
                && active.validity.live()
            {
                active.confirmed = true;
                if self.jobs.is_some()
                    && matches!(message, shellguard_protocol::pipe::Message::Cancel)
                {
                    // A local sink error or interrupt cancels this collection
                    // attempt. Only a signed Stop can terminate the command.
                    if let Some(reader) = self.retire() {
                        self.ack_close(link, reader, 0)?;
                    }
                } else if job.receive(message)
                    && let Some(reader) = self.collector.take()
                {
                    self.job = None;
                    self.retire_operation();
                    self.ack_close(link, reader, 0)?;
                }
            }
            return Ok(());
        }
        if self.job.is_some() {
            return Ok(());
        }
        if let Some(record) = Record::bind(&self.terminals, binding, scope, msg) {
            self.receive_terminal(link, record)?;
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
/// Only the wait for the next turn is asynchronous. Commit, dispatch
/// and disclosure stay on this owner. A wake carries no authority.
/// Synchronous launch and parsing still cost time, so workers enforce
/// their own deadlines independently of reactor progress.
pub async fn serve(
    mut link: ServerLink,
    authority: Authority,
    user: &str,
    mut sessions: Sessions,
) -> Result<()> {
    let mut handshake = Handshake::default();
    let mut moves = Handover::default();
    let mut started = false;
    let signals = Signals::new(sessions.revocable())?;
    let decode = if sessions.jobs.is_some() {
        shellguard_protocol::parse_jobs
    } else if sessions.subject.is_some() {
        parse
    } else {
        shellguard_protocol::parse_view
    };
    loop {
        // Advance local time before accepting more work. A worker may
        // have exited or an authorization expired since the last packet.
        link.tick()?;
        if sessions.expire_jobs()? {
            return Ok(());
        }
        sessions.poll(&mut link)?;
        sessions.poll_job(&mut link)?;
        sessions.poll_observer(&mut link)?;

        // The verifier can propose a move. Only this thread can commit
        // it. A successful move can retire an outstanding Welcome.
        if let Some((proposed, mv)) = moves.poll(&mut link)
            && sessions.commit_handover(proposed)
        {
            moves.confirm(&mut link, mv)?;
        }
        handshake.expire(|id| sessions.is_unconfirmed(id));

        // Once the last job closes, service final ACK retries for the
        // remaining receipt lifetime. Never commit another grant while draining.
        if !sessions.draining(started) {
            handshake.poll(&mut link, &mut sessions)?;
            // A failed first launch may have consumed our only worker.
            started |= !sessions.empty() || sessions.reaper.spent();
        }
        if sessions.draining(started) && sessions.closed.is_none() {
            return Ok(());
        }

        // Bound both the packet batch and each PTY read turn. A busy peer
        // cannot starve a quiet detached job of output processing or expiry.
        let mut received = false;
        for _ in 0..64 {
            let Some((binding, packet)) = link.recv()? else {
                break;
            };
            received = true;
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
                _ => sessions.route(&mut link, binding, msg)?,
            }
        }
        if received {
            // Input, EOF, close and ACKs can enable work without another
            // descriptor wake. Always give Tokio a turn under a UDP flood.
            tokio::task::yield_now().await;
            continue;
        }
        let mut deadlines = Deadlines::default();
        deadlines.include(handshake.deadline());
        deadlines.include(moves.deadline());
        let mut interests = sessions.interests(&mut deadlines, &link)?;
        let until = deadlines.arm(&mut interests)?;
        let draining = sessions.draining(started);
        interests
            .wait(async {
                tokio::select! {
                    result = link.wait(until) => result,
                    result = signals.wait() => result,
                    () = poll_fn(|cx| handshake.poll_ready(cx)), if !draining => Ok(()),
                    () = poll_fn(|cx| moves.poll_ready(cx)) => Ok(()),
                }
            })
            .await?;
    }
}
