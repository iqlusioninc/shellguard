//! Drive an interactive shell with ordered input and replaceable screens.
//!
//! Suppose a compiler prints a thousand progress lines while your laptop
//! is asleep. The next complete screen can show the current prompt without
//! replaying each redraw. Now consider typing a command. Losing even one
//! character could change its meaning. These two directions need different
//! rules for acknowledging progress.
//!
//! 1. Pass arrivals to [`Terminal::accept`]. A complete [`Event::Screen`]
//!    needs validation before display. See the [allowed repaint format](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#repaint-format).
//! 2. Call [`Terminal::poll`] even on turns with no arrivals. Follow the
//!    returned [`Action`] before reading local input.
//! 3. On [`Action::Ready`], [queue](Terminal::queue) at most one record
//!    if none is [pending](Terminal::pending). [Transmit](Terminal::transmit)
//!    on each ready turn, even without new input, so screen pulls continue.
//!
//! # What if an acknowledgment is lost?
//!
//! Here a local resize and a screen pull leave in the same turn. Simulate
//! losing the resize acknowledgment. Seeing the right screen alone cannot
//! release the input slot. The next send uses the original sequence number.
//!
//! ```
//! use core::time::Duration;
//! use shellguard_client::{
//!     RETRY, protocol::{Delivery, Msg, Scope},
//!     terminal::{Action, Record, Terminal},
//! };
//!
//! // Stand-ins for the attachment ID and binding from the welcome.
//! let scope = Scope { id: [1; 16], epoch: 0 };
//! let binding = [2; 32];
//! let mut shell = Terminal::new(scope.id, binding, Duration::ZERO);
//! let mut sequences = Vec::new();
//! for now in [Duration::ZERO, RETRY] {
//!     assert!(matches!(shell.poll(now, Some(binding))?, Action::Ready));
//!     if !shell.pending() {
//!         shell.queue(Record::Resize(100, 30))?;
//!     }
//!     shell.transmit(now, |channel, msg| {
//!         if let Msg::Resize(_, seq, 100, 30) = msg {
//!             sequences.push(seq);
//!         }
//!         Ok(Delivery::Sent(channel))
//!     })?;
//! }
//! assert_eq!(sequences, [1, 1]);
//! assert!(shell.pending());
//! shell.accept(RETRY, binding, Some(binding), Msg::Ack(scope, 1))?;
//! assert!(!shell.pending());
//! # Ok::<(), anyhow::Error>(())
//! ```

mod scrollback;

pub use scrollback::{Row, Scrollback};

use crate::RETRY;
use alloc::{boxed::Box, vec::Vec};
use anyhow::{Context, Result, bail, ensure};
use core::time::Duration;
use shellguard_protocol::{
    Delivery, Hash, Id, MAX_INPUT, Msg, Scope, display::Viewer, handover::Point,
    signals::TerminalSignals, valid_size,
};
use zeroize::Zeroizing;

const IDLE: Duration = Duration::from_secs(24 * 60 * 60);
const DETACH_TIMEOUT: Duration = Duration::from_secs(3);

/// Resizes share the sequence space and backpressure of keyboard input.
pub enum Record {
    /// One read of 1 to [`MAX_INPUT`] bytes. The buffer is wiped on drop.
    Keys(Zeroizing<Vec<u8>>),
    /// New width in columns and height in rows. A resize must arrive in
    /// order so later keystrokes apply to the intended layout.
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
    /// Suspend application traffic until a handover from this point succeeds.
    Handover {
        /// Last confirmed handshake and epoch.
        from: Point,
        /// The newly observed local sending handshake.
        target: Hash,
    },
}

/// A complete screen still requires validation before writing it to a TTY.
pub enum Event<'a> {
    /// No display change or closure. An input acknowledgment may still
    /// have freed the pending slot.
    None,
    /// Reconstructed repaint, borrowed until the next mutable use of the
    /// terminal. Check all control sequences before writing any of it.
    Screen(&'a [u8]),
    /// Untrusted display and resume hints. Shell descendants can supply these
    /// strings. Never use them for authorization, execution or raw TTY output.
    Signals(Box<TerminalSignals>),
    /// The server closed this shell and accounted for outstanding input.
    Closed,
}

/// Drive a single shell. Drop it after a close, an error, or an uncertain move.
/// Input may follow a confirmed handover but must never follow a new login.
pub struct Terminal {
    id: Id,
    approved: Point,
    viewer: Viewer,
    history: Scrollback,
    seq: u64,
    pending: Option<Record>,
    signal_rev: u64,
    pending_signal_ack: Option<u64>,
    last_reply: Duration,
    next_pull: Duration,
    next_input: Duration,
}

impl Terminal {
    /// Start at epoch zero on the authenticated welcome binding.
    pub fn new(session: Id, binding: Hash, now: Duration) -> Self {
        Self::with_scrollback(session, binding, now, 0)
    }

    /// Subscribe to at most `lines` primary history rows. A zero limit
    /// leaves the ordinary terminal wire traffic unchanged. Call
    /// [Self::request_scrollback] to fetch the portion needed for display.
    pub fn with_scrollback(session: Id, binding: Hash, now: Duration, lines: u16) -> Self {
        Self {
            id: session,
            approved: Point { binding, epoch: 0 },
            viewer: Viewer::default(),
            history: Scrollback::new(lines),
            seq: 1,
            pending: None,
            signal_rev: 0,
            pending_signal_ack: None,
            last_reply: now,
            next_pull: now,
            next_input: now,
        }
    }

    /// Borrow the cache associated with this attachment only.
    pub fn scrollback(&self) -> &Scrollback {
        &self.history
    }

    /// Set the desired depth beneath the live grid, within the local limit.
    pub fn request_scrollback(&mut self, depth: u16) {
        self.history.request(depth);
    }

    /// Check whether the host should refresh its view, including after a clear.
    /// A confirmed handover invalidates local views even at a zero line limit.
    pub fn scrollback_changed(&mut self) -> bool {
        self.history.take_changed()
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
        // During a rekey, a late ACK can still authenticate on the old
        // channel. Require that channel to be current for sending too,
        // then compare the attachment ID and epoch inside the message.
        if received != self.approved.binding || local != Some(received) {
            return Ok(Event::None);
        }

        let scope = self.scope();
        let mut event = Event::None;
        match message {
            Msg::HistoryFrame(s, frame) if s == scope => {
                // Background reads never acknowledge input, count as live
                // screen contact or alter the current repaint schedule.
                self.history.accept(frame);
                return Ok(Event::None);
            }
            Msg::Frame(s, part) if s == scope => {
                // The viewer needs a complete image before the host can
                // validate a repaint. A chunk boundary can fall inside
                // one UTF-8 character or terminal control sequence.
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
                // The server still has our image. Poll less often while
                // idle and let the next input ACK trigger an earlier pull.
                self.next_pull = now.saturating_add(Duration::from_millis(50));
            }
            Msg::Signals(s, sigs) if s == scope && sigs.valid() => {
                let rev = sigs.rev;
                if rev >= self.signal_rev {
                    self.pending_signal_ack = Some(rev);
                }
                if rev > self.signal_rev {
                    self.signal_rev = rev;
                    event = Event::Signals(Box::new(sigs));
                }
            }
            Msg::Ack(s, ack) if s == scope && self.pending.is_some() && ack == self.seq => {
                // Exactly one outstanding record means equality suffices.
                // The PTY accepted the record. The process reading the PTY
                // may still be busy with earlier input.
                self.pending = None;
                self.seq = self
                    .seq
                    .checked_add(1)
                    .context("input sequence exhausted")?;
                self.next_pull = now;
            }
            Msg::Closed(s, accepted) if s == scope => {
                // A final ACK may have been lost. The close receipt can
                // still establish PTY acceptance of the pending record.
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

        // Only a reply handled above counts as contact. Packets for a
        // previous attachment cannot keep this one alive.
        self.last_reply = now;
        Ok(event)
    }

    /// Next wake in the clock used by [Self::poll]. Sample after processing
    /// this turn. Only [Action::Ready] enables input retries. While waiting
    /// for a binding, an overdue key must not keep the host awake.
    pub fn deadline(&self, ready: bool) -> Duration {
        let next = self.next_pull.min(self.last_reply.saturating_add(IDLE));
        if !ready {
            next
        } else if self.pending() {
            next.min(self.next_input)
        } else {
            next.min(self.history.deadline())
        }
    }

    /// Call after processing arrivals, including on turns without a packet.
    /// The client gives up after 24 hours without a qualifying reply.
    /// The server separately tracks keyboard activity and job lifetime.
    pub fn poll(&mut self, now: Duration, local: Option<Hash>) -> Result<Action> {
        ensure!(
            now.saturating_sub(self.last_reply) < IDLE,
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
        // A fresh viewer asks for a full image. Retry any input at once
        // so the server can finish its pending write or repeat its ACK.
        self.approved = confirmed;
        self.viewer = Viewer::default();
        self.history.moved();
        // The same PTY survives. A repeated snapshot on the new epoch
        // merits another ACK, but must not replay a notification.
        self.pending_signal_ack = None;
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
        if let Some(rev) = self.pending_signal_ack {
            match send(binding, Msg::SignalsAck(scope, rev))? {
                Delivery::Sent(_) => self.pending_signal_ack = None,
                Delivery::BindingChanged => return Ok(()),
                Delivery::Retry => {}
            }
        }
        if now >= self.next_pull {
            let sent = send(binding, Msg::Pull(scope, self.viewer.request_at(now)))?;
            self.next_pull = now.saturating_add(RETRY);
            if sent != Delivery::Sent(binding) {
                return Ok(());
            }
        }
        // Input and live repaints have priority. Retrieve at most one
        // history page per turn and never queue it behind a blocked key.
        if !self.pending()
            && let Some(pull) = self.history.pull(now)
        {
            send(binding, Msg::HistoryPull(scope, pull))?;
        }
        Ok(())
    }

    /// Retire local access. Never move a possibly retired attachment to recover a receipt.
    /// This consumes the terminal. The caller must wait until input is
    /// confirmed before detaching and discard any unread local typeahead
    /// before restoring control to the invoking shell.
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
/// Only [`Self::accept`] returning `Ok(true)` confirms the detach. A lost
/// receipt leaves the outcome uncertain. Ask for a signed session listing
/// to see whether the shell is available for resume.
pub struct Detach {
    scope: Scope,
    binding: Hash,
    start: Duration,
    next: Duration,
}

const UNCONFIRMED: &str = "detach unconfirmed, check sg sessions before reconnecting";

impl Detach {
    /// Next retry or the end of the original receipt window.
    pub fn deadline(&self) -> Duration {
        self.next.min(self.start.saturating_add(DETACH_TIMEOUT))
    }

    /// Retry for up to three seconds without moving the request.
    pub fn transmit(
        &mut self,
        now: Duration,
        send: impl FnOnce(Hash, Msg<'_>) -> Result<Delivery>,
    ) -> Result<()> {
        ensure!(now.saturating_sub(self.start) < DETACH_TIMEOUT, UNCONFIRMED);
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

#[cfg(kani)]
mod detach_proofs;
#[cfg(kani)]
mod input_proofs;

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
    fn handover_invalidates_a_live_selection_without_enabling_history() -> Result<()> {
        let mut shell = Terminal::new(ID, A, START);
        assert!(!shell.scrollback_changed());
        shell.moved(
            Point {
                binding: B,
                epoch: 1,
            },
            START,
        );
        assert!(shell.scrollback_changed());
        assert!(!shell.scrollback_changed());
        assert_eq!(shell.scrollback().generation(), 0);
        shell.request_scrollback(1);
        let mut pulls = 0;
        shell.transmit(START, |binding, msg| {
            assert_eq!(binding, B);
            assert!(matches!(msg, Msg::Pull(NEXT, _)));
            pulls += 1;
            Ok(Delivery::Sent(binding))
        })?;
        assert_eq!(pulls, 1);
        Ok(())
    }

    #[test]
    fn history_needs_both_bindings_and_the_live_scope() -> Result<()> {
        use shellguard_protocol::history::{Frame, Window};

        let mut shell = Terminal::with_scrollback(ID, A, START, 3);
        let frame = Frame {
            window: Window {
                generation: 1,
                first: 0,
                end: 1,
            },
            ..Frame::default()
        };
        shell.request_scrollback(1);
        shell.transmit(START, |_, _| Ok(Delivery::Sent(A)))?;
        for (received, local, scope) in [(B, A, FIRST), (A, B, FIRST), (A, A, NEXT)] {
            shell.accept(
                START,
                received,
                Some(local),
                Msg::HistoryFrame(scope, frame),
            )?;
            assert!(!shell.scrollback_changed());
        }
        shell.accept(START, A, Some(A), Msg::HistoryFrame(FIRST, frame))?;
        assert!(shell.scrollback_changed());
        assert_eq!(shell.scrollback().available(), 0..1);

        shell.moved(
            Point {
                binding: B,
                epoch: 1,
            },
            START,
        );
        assert!(shell.scrollback_changed());
        shell.accept(START, B, Some(B), Msg::HistoryFrame(FIRST, frame))?;
        assert_eq!(shell.scrollback().generation(), 0);
        Ok(())
    }

    #[test]
    fn only_an_approved_path_wakes_for_pending_input() -> Result<()> {
        let mut shell = Terminal::new(ID, A, START);
        shell.transmit(START, |_, _| Ok(Delivery::Sent(A)))?;
        assert_eq!(shell.deadline(true), START + RETRY);
        shell.queue(Record::Resize(90, 24))?;
        assert_eq!(shell.deadline(true), Duration::ZERO);
        assert_eq!(shell.deadline(false), START + RETRY);
        shell.transmit(START, |_, _| Ok(Delivery::Sent(A)))?;
        let later = START + RETRY - Duration::from_millis(1);
        shell.accept(later, A, Some(A), Msg::Current(FIRST))?;
        assert_eq!(shell.deadline(true), START + RETRY);
        assert_eq!(shell.deadline(false), later + Duration::from_millis(50));
        shell.accept(later, A, Some(A), Msg::Ack(FIRST, 1))?;
        assert_eq!(shell.deadline(true), later);
        shell.transmit(later, |_, _| Ok(Delivery::Sent(A)))?;
        assert_eq!(shell.deadline(true), later + RETRY);
        Ok(())
    }

    #[test]
    fn retries_cannot_hide_terminal_or_detach_expiry() -> Result<()> {
        let mut shell = Terminal::new(ID, A, START);
        let idle = START + IDLE;
        assert!(matches!(
            shell.poll(idle - RETRY / 2, None)?,
            Action::Probe(A)
        ));
        assert_eq!(shell.deadline(false), idle);
        assert!(shell.poll(idle, None).is_err());

        let mut detach = Terminal::new(ID, A, START).detach(START)?;
        let end = START + DETACH_TIMEOUT;
        assert_eq!(detach.deadline(), START);
        detach.transmit(end - RETRY / 2, |_, _| Ok(Delivery::Retry))?;
        assert_eq!(detach.deadline(), end);
        assert!(detach.transmit(end, |_, _| unreachable!()).is_err());
        Ok(())
    }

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
    fn status_and_clear_survive_retries_and_handover_without_replaying_events() -> Result<()> {
        use shellguard_protocol::{
            MAX_PAYLOAD, parse,
            signals::{ResumeContext, SignalParser, osc7577_mac_hex},
        };

        let mut shell = Terminal::new(ID, A, START);
        let mut parser = SignalParser::new();
        let token = "a".repeat(64);
        let ctx = ResumeContext {
            token: &token,
            allow: &|id| id == "demo",
        };
        let report = |parser: &mut SignalParser, body: &str| {
            let tag = osc7577_mac_hex(body, &token);
            for byte in alloc::format!("\x1b]7577;{body}:mac={tag}\x07").bytes() {
                parser.feed_byte_with_resume(byte, 100, &ctx);
            }
        };
        assert!(parser.feed(b"\x1b]7501;state=blocked:kind=auth\x07"));
        report(&mut parser, "time=100:seq=1:program=demo");
        let status = parser.signals().clone();
        assert_eq!(status.resume.as_ref().unwrap().program, "demo");
        let mut buf = [0; MAX_PAYLOAD];
        let wire = Msg::Signals(FIRST, status.clone()).encode(&mut buf)?;
        for (received, local) in [(B, Some(B)), (A, Some(B)), (A, None)] {
            assert!(matches!(
                shell.accept(START, received, local, parse(wire).unwrap())?,
                Event::None
            ));
        }
        assert_eq!(shell.pending_signal_ack, None);
        assert!(matches!(
            shell.accept(START, A, Some(A), parse(wire).unwrap())?,
            Event::Signals(s) if *s == status
        ));
        shell.transmit(START, |binding, msg| {
            assert_eq!(binding, A);
            assert!(matches!(msg, Msg::SignalsAck(FIRST, 2)));
            Ok(Delivery::BindingChanged)
        })?;
        shell.moved(
            Point {
                binding: B,
                epoch: 1,
            },
            START,
        );
        assert_eq!(shell.pending_signal_ack, None);
        assert!(matches!(
            shell.accept(START, B, Some(B), parse(wire).unwrap())?,
            Event::None
        ));
        assert_eq!(shell.pending_signal_ack, None);
        assert!(matches!(
            shell.accept(START, B, Some(B), Msg::Signals(NEXT, status.clone()))?,
            Event::None
        ));
        assert_eq!(shell.pending_signal_ack, Some(2));

        assert!(parser.feed(b"\x1b]7501;state=clear\x07"));
        report(&mut parser, "time=100:seq=2:clear=1");
        let wire = Msg::Signals(NEXT, parser.signals().clone()).encode(&mut buf)?;
        assert!(matches!(
            shell.accept(START, B, Some(B), parse(wire).unwrap())?,
            Event::Signals(s) if s.status.is_none() && s.resume.is_none() && s.rev == 4 && s.notification.is_some()
        ));
        assert!(matches!(
            shell.accept(START, B, Some(B), Msg::Signals(NEXT, status))?,
            Event::None
        ));
        let mut acks = 0;
        shell.transmit(START, |binding, msg| {
            assert_eq!(binding, B);
            if let Msg::SignalsAck(scope, rev) = msg {
                assert_eq!((scope, rev), (NEXT, 4));
                acks += 1;
            }
            Ok(Delivery::Sent(B))
        })?;
        assert_eq!(acks, 1);
        assert_eq!(shell.pending_signal_ack, None);
        assert!(matches!(
            shell.accept(START, B, Some(B), parse(wire).unwrap())?,
            Event::None
        ));
        assert_eq!(shell.pending_signal_ack, Some(4));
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
