//! Ordered shell input and screen synchronization for one attachment.
//! Queue at most one record. Retry it independently of screen progress.
//! The caller owns terminal I/O, including validation of complete repaints.

use crate::RETRY;
use alloc::vec::Vec;
use anyhow::{Context, Result, bail, ensure};
use core::time::Duration;
use shellguard_protocol::{
    Delivery, Hash, Id, MAX_INPUT, Msg, Scope, display::Viewer, handover::Point, valid_size,
};
use zeroize::Zeroizing;

/// Resizes share the sequence space and backpressure of keyboard input.
pub enum Record {
    Keys(Zeroizing<Vec<u8>>),
    Resize(u16, u16),
}

impl Record {
    fn message(&self, scope: Scope, seq: u64) -> Msg<'_> {
        match self {
            Self::Keys(bytes) => Msg::Input(scope, seq, bytes),
            Self::Resize(cols, rows) => Msg::Resize(scope, seq, *cols, *rows),
        }
    }
}

/// Action after sampling the sending binding, before reading more local input.
pub enum Action {
    /// The approved binding is current. Queue input if possible, then transmit.
    Ready,
    /// Wait for the transport without reading more input.
    Wait,
    /// Send a fresh, unscoped ping on this binding to restart the transport.
    Probe(Hash),
    /// Suspend all traffic until a handover from this point succeeds.
    Handover { from: Point, target: Hash },
}

/// A complete screen still requires validation before writing it to a TTY.
pub enum Event<'a> {
    None,
    Screen(&'a [u8]),
    Closed,
}

/// Drive a single shell. Drop it after a close, an error, or an uncertain move.
/// Input may follow a confirmed handover but must never follow a new login.
pub struct Terminal {
    id: Id,
    approved: Point,
    viewer: Viewer,
    seq: u64,
    pending: Option<Record>,
    last_reply: Duration,
    next_pull: Duration,
    next_input: Duration,
}

impl Terminal {
    /// Start at epoch zero on the authenticated welcome binding.
    pub fn new(session: Id, binding: Hash, now: Duration) -> Self {
        Self {
            id: session,
            approved: Point { binding, epoch: 0 },
            viewer: Viewer::default(),
            seq: 1,
            pending: None,
            last_reply: now,
            next_pull: now,
            next_input: now,
        }
    }

    fn scope(&self) -> Scope {
        Scope {
            id: self.id,
            epoch: self.approved.epoch,
        }
    }

    /// Pass the packet's authenticated binding and the current local binding
    /// sampled after receipt. Delayed messages cannot release pending input.
    pub fn accept(
        &mut self,
        now: Duration,
        received: Hash,
        local: Option<Hash>,
        message: Msg<'_>,
    ) -> Result<Event<'_>> {
        if received != self.approved.binding || local != Some(received) {
            return Ok(Event::None);
        }
        let scope = self.scope();
        let mut event = Event::None;
        match message {
            Msg::Frame(s, part) if s == scope => {
                let delay = if let Some(screen) = self.viewer.accept_at(part, now) {
                    event = Event::Screen(screen);
                    32
                } else {
                    // Pull again promptly for the rest of a multi-packet screen.
                    10
                };
                self.next_pull = now.saturating_add(Duration::from_millis(delay));
            }
            Msg::Current(s) if s == scope => {
                self.next_pull = now.saturating_add(Duration::from_millis(50));
            }
            Msg::Ack(s, ack) if s == scope && self.pending.is_some() && ack == self.seq => {
                self.pending = None;
                self.seq = self
                    .seq
                    .checked_add(1)
                    .context("input sequence exhausted")?;
                self.next_pull = now;
            }
            Msg::Closed(s, accepted) if s == scope => {
                ensure!(
                    self.pending.is_none() || accepted == self.seq,
                    "session ended with unconfirmed input"
                );
                return Ok(Event::Closed);
            }
            Msg::Unavailable(s) if s == scope => {
                ensure!(
                    self.pending.is_none(),
                    "attachment unavailable with unconfirmed input, check sg sessions before reconnecting"
                );
                bail!("attachment unavailable, check sg sessions before reconnecting");
            }
            _ => return Ok(Event::None),
        }
        self.last_reply = now;
        Ok(event)
    }

    /// Call after processing arrivals, including on turns without a packet.
    pub fn poll(&mut self, now: Duration, local: Option<Hash>) -> Result<Action> {
        ensure!(
            now.saturating_sub(self.last_reply) < Duration::from_secs(24 * 60 * 60),
            "session timed out"
        );
        Ok(match local {
            Some(binding) if binding == self.approved.binding => Action::Ready,
            Some(target) => Action::Handover {
                from: self.approved,
                target,
            },
            None if now >= self.next_pull => {
                self.next_pull = now.saturating_add(RETRY);
                Action::Probe(self.approved.binding)
            }
            None => Action::Wait,
        })
    }

    /// Apply the point confirmed by [`crate::continuity::Handover`].
    /// Keep the outstanding input and its sequence, but discard old images.
    pub fn moved(&mut self, confirmed: Point, now: Duration) {
        self.approved = confirmed;
        self.viewer = Viewer::default();
        self.last_reply = now;
        self.next_pull = now;
        self.next_input = now;
    }

    /// Leave further input at its source while one record awaits an ACK.
    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Submit a record for delivery and retry on the next turn.
    pub fn queue(&mut self, record: Record) -> Result<()> {
        ensure!(!self.pending(), "input already pending");
        match &record {
            Record::Keys(bytes) => ensure!(
                (1..=MAX_INPUT).contains(&bytes.len()),
                "invalid input length"
            ),
            Record::Resize(cols, rows) => {
                ensure!(valid_size(*cols, *rows), "invalid terminal dimensions")
            }
        }
        self.pending = Some(record);
        self.next_input = Duration::ZERO;
        Ok(())
    }

    /// After [`Action::Ready`], send due input and pulls. Check each actual
    /// sending batch against the supplied binding before encrypting.
    pub fn transmit(
        &mut self,
        now: Duration,
        mut send: impl FnMut(Hash, Msg<'_>) -> Result<Delivery>,
    ) -> Result<()> {
        let scope = self.scope();
        let binding = self.approved.binding;
        if let Some(record) = &self.pending
            && now >= self.next_input
        {
            if send(binding, record.message(scope, self.seq))? == Delivery::BindingChanged {
                return Ok(());
            }
            self.next_input = now.saturating_add(RETRY);
        }
        if now >= self.next_pull {
            send(binding, Msg::Pull(scope, self.viewer.request_at(now)))?;
            self.next_pull = now.saturating_add(RETRY);
        }
        Ok(())
    }

    /// Retire local access. Never move a possibly retired attachment to recover a receipt.
    pub fn detach(self, now: Duration) -> Result<Detach> {
        ensure!(!self.pending(), "cannot detach with unconfirmed input");
        Ok(Detach {
            scope: self.scope(),
            binding: self.approved.binding,
            start: now,
            next: now,
        })
    }
}

/// A pending detach can only recover its receipt on the original binding.
pub struct Detach {
    scope: Scope,
    binding: Hash,
    start: Duration,
    next: Duration,
}

const UNCONFIRMED: &str = "detach unconfirmed, check sg sessions before reconnecting";

impl Detach {
    /// Retry for up to three seconds without moving the request.
    pub fn transmit(
        &mut self,
        now: Duration,
        send: impl FnOnce(Hash, Msg<'_>) -> Result<Delivery>,
    ) -> Result<()> {
        ensure!(
            now.saturating_sub(self.start) < Duration::from_secs(3),
            UNCONFIRMED
        );
        if now >= self.next {
            ensure!(
                send(self.binding, Msg::Detach(self.scope))? != Delivery::BindingChanged,
                UNCONFIRMED
            );
            self.next = now.saturating_add(RETRY);
        }
        Ok(())
    }

    /// Only a matching Detached receipt confirms success.
    pub fn accept(&self, received: Hash, message: Msg<'_>) -> Result<bool> {
        if received != self.binding {
            return Ok(false);
        }
        match message {
            Msg::Detached(scope) if scope == self.scope => Ok(true),
            Msg::Closed(scope, _) | Msg::Unavailable(scope) if scope == self.scope => {
                bail!(UNCONFIRMED)
            }
            _ => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use shellguard_protocol::Chunk;

    const ID: Id = [1; 16];
    const A: Hash = [2; 32];
    const B: Hash = [3; 32];
    const START: Duration = Duration::from_secs(7);
    const FIRST: Scope = Scope { id: ID, epoch: 0 };
    const NEXT: Scope = Scope { id: ID, epoch: 1 };

    #[test]
    fn move_resets_the_viewer_without_releasing_input() -> Result<()> {
        let mut shell = Terminal::new(ID, A, START);
        let part = Chunk {
            id: 1,
            base: 0,
            prefix: 0,
            suffix: 0,
            length: 1,
            offset: 0,
            bytes: b"x",
        };
        assert!(matches!(
            shell.accept(START, A, Some(A), Msg::Frame(FIRST, part))?,
            Event::Screen(b"x")
        ));
        shell.queue(Record::Keys(Zeroizing::new(vec![42])))?;
        assert!(shell.queue(Record::Resize(90, 24)).is_err());
        let mut sent = 0;
        shell.transmit(START, |binding, msg| {
            assert_eq!(binding, A);
            assert!(matches!(msg, Msg::Input(FIRST, 1, [42])));
            sent += 1;
            Ok(Delivery::Sent(A))
        })?;
        assert_eq!(sent, 1);
        shell.accept(START, A, Some(B), Msg::Ack(FIRST, 1))?;
        assert!(matches!(
            shell.poll(START, Some(B))?,
            Action::Handover { target: B, .. }
        ));
        shell.moved(
            Point {
                binding: B,
                epoch: 1,
            },
            START,
        );
        shell.accept(START, A, Some(B), Msg::Ack(NEXT, 1))?;
        shell.accept(START, B, Some(B), Msg::Ack(FIRST, 1))?;
        shell.accept(START, B, Some(B), Msg::Ack(NEXT, 2))?;
        assert!(shell.pending());
        shell.transmit(START, |binding, msg| {
            assert_eq!(binding, B);
            match msg {
                Msg::Input(NEXT, 1, [42]) => sent += 1,
                Msg::Pull(NEXT, request) => {
                    assert_eq!(request.seen, 0);
                    sent += 1;
                }
                _ => panic!("unexpected message after handover"),
            }
            Ok(Delivery::Sent(B))
        })?;
        assert_eq!(sent, 3);
        shell.accept(START, B, Some(B), Msg::Ack(NEXT, 1))?;
        assert!(!shell.pending());
        shell.queue(Record::Resize(90, 24))?;
        assert!(
            shell
                .accept(START, B, Some(B), Msg::Closed(NEXT, 1))
                .is_err()
        );
        assert!(matches!(
            shell.accept(START, B, Some(B), Msg::Closed(NEXT, 2))?,
            Event::Closed
        ));
        Ok(())
    }

    #[test]
    fn only_detached_on_the_original_binding_and_scope_confirms_detach() -> Result<()> {
        let mut detach = Terminal::new(ID, A, START).detach(START)?;
        detach.transmit(START, |binding, msg| {
            assert_eq!(binding, A);
            assert!(matches!(msg, Msg::Detach(FIRST)));
            Ok(Delivery::Sent(A))
        })?;
        assert!(!detach.accept(B, Msg::Detached(FIRST))?);
        assert!(!detach.accept(A, Msg::Detached(NEXT))?);
        assert!(detach.accept(A, Msg::Closed(FIRST, 0)).is_err());
        assert!(detach.accept(A, Msg::Unavailable(FIRST)).is_err());
        assert!(detach.accept(A, Msg::Detached(FIRST))?);
        assert!(
            detach
                .transmit(START + RETRY, |_, _| Ok(Delivery::BindingChanged))
                .is_err()
        );
        Ok(())
    }
}
