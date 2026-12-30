//! A terminal host supplies one ordered input source and receives complete,
//! validated repaints. It never needs the socket, credentials or handover key.
use super::{Cancellation, Decision, Link, random, session::Attachment};
use crate::{
    client::{
        activity::Activity,
        terminal::{Action, Detach, Event as Update, Record, Scrollback, Terminal},
    },
    protocol::{Hash, Msg, SessionRequest, jobs::Request, parse},
    render,
};
use anyhow::{Context, Result, ensure};
use std::time::{Duration, Instant};

/// One local decision, in order. Split large pastes into bounded records.
pub enum Input {
    /// A key frame or a resize in the same sequence space.
    Record(Record),
    /// Request detach after all preceding records have been acknowledged.
    Detach,
}

/// These events have no authority to launch work or choose a target.
pub enum Event {
    /// A complete validated repaint, suitable for replacing a pending image.
    Screen(String),
    /// A display hint, including the initial interactive state.
    Activity(Activity),
    /// Acknowledged geometry, even if the image did not change.
    Resized((u16, u16)),
}

/// Only a matching receipt can produce either outcome.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// The remote shell closed.
    Closed,
    /// The server confirmed the detach request.
    Detached,
}

/// One host per fresh attachment. Use a bounded input queue and discard
/// unread input when the driver returns. Keep callbacks short. Only
/// [Host::ready] can be cancelled and it must preserve unconsumed input.
pub trait Host {
    /// Called on the approved binding with no outstanding record.
    /// A GUI can return None until it receives the first repaint.
    fn input(&mut self) -> Result<Option<Input>>;
    /// Consume a complete update or replace an older pending screen.
    fn event(&mut self, event: Event) -> Result<()>;
    /// Maximum rows to cache. Sampled once at login. Zero sends no requests.
    fn scrollback_lines(&self) -> u16 {
        0
    }
    /// Desired depth from the live grid. Wake the driver via [Host::ready]
    /// when it changes. Zero subscribes to bounds without fetching text.
    fn scrollback_depth(&self) -> u16 {
        0
    }
    /// Borrow the current window after a change. Invalidate local copies
    /// on generation changes, eviction, and when [Shell::run] returns.
    /// A handover supplies an empty window even if history is disabled.
    /// Treat this as display data, never as terminal commands.
    fn scrollback(&mut self, _view: &Scrollback) -> Result<()> {
        Ok(())
    }
    /// Wake for possible input or a local resize. A host with no
    /// independent input wakes can rely on protocol timers.
    fn ready(&mut self) -> impl Future<Output = Result<()>> + Send {
        std::future::pending()
    }
}

/// A single authenticated terminal. Dropping it abandons local access.
pub struct Shell(Attachment);

impl Link {
    /// Authorize one new shell, resume or jobs attachment. The signer
    /// belongs only to login and can capture an exact local permit.
    pub async fn terminal(
        self,
        request: SessionRequest,
        size: (u16, u16),
        stop: Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Decision<Shell>> {
        ensure!(
            matches!(
                request,
                SessionRequest::New(_)
                    | SessionRequest::Resume(_)
                    | SessionRequest::Jobs(Request::Attach(_))
            ),
            "expected a terminal request"
        );
        self.attach(request, size, stop, sign, Shell).await
    }
}

impl Shell {
    /// Server-assigned shell slot. A fresh login is required to resume it.
    pub fn number(&self) -> u8 {
        self.0.number
    }

    /// Drive input, repaint, detach and recovery on one task. A failed
    /// handover consumes the attachment, including any ambiguous input.
    pub async fn run(self, host: &mut impl Host) -> Result<End> {
        let Self(mut a) = self;
        let start = Instant::now();
        let mut shell = Terminal::with_scrollback(
            a.id,
            a.point.binding,
            Duration::ZERO,
            host.scrollback_lines(),
        );
        let mut resize = None;
        a.stop.check()?;
        host.event(Event::Activity(Activity::interactive()))?;
        loop {
            a.stop.check()?;
            a.link.tick()?;
            for _ in 0..32 {
                let Some((received, packet)) = a.link.try_recv()? else {
                    break;
                };
                let Some(msg) = parse(&packet) else { continue };
                a.stop.check()?;
                let local = a.link.sending_binding();
                match shell.accept(start.elapsed(), received, local, msg)? {
                    Update::Screen(bytes) => {
                        let image = render::screen(bytes)?;
                        a.stop.check()?;
                        host.event(Event::Screen(image))?;
                    }
                    Update::Signals(s) => host.event(Event::Activity(Activity::terminal(&s)))?,
                    Update::Closed => return Ok(End::Closed),
                    Update::None => {
                        if !shell.pending()
                            && let Some(size) = resize.take()
                        {
                            host.event(Event::Resized(size))?;
                        }
                    }
                }
            }

            a.stop.check()?;
            let action = shell.poll(start.elapsed(), a.link.sending_binding())?;
            let ready = matches!(action, Action::Ready);
            match action {
                Action::Wait => {}
                Action::Probe(binding) => {
                    a.link.send_on(binding, &Msg::Ping(random()?))?;
                }
                Action::Handover { from, target } => {
                    debug_assert!(from == a.point);
                    let moved = a.handover(target).await;
                    if shell.pending() {
                        moved.context("rekey failed with unconfirmed input")?;
                    } else {
                        moved?;
                    }
                    shell.moved(a.point, start.elapsed());
                    a.stop.check()?;
                    if shell.scrollback_changed() {
                        host.scrollback(shell.scrollback())?;
                    }
                    continue;
                }
                Action::Ready => {
                    if shell.scrollback_changed() {
                        host.scrollback(shell.scrollback())?;
                    }
                    shell.request_scrollback(host.scrollback_depth());
                    if !shell.pending()
                        && let Some(input) = host.input()?
                    {
                        a.stop.check()?;
                        match input {
                            Input::Record(record) => {
                                if let Record::Resize(cols, rows) = record {
                                    resize = Some((cols, rows));
                                }
                                shell.queue(record)?;
                            }
                            Input::Detach => return detach(a, shell.detach(Duration::ZERO)?).await,
                        }
                    }
                    shell.transmit(start.elapsed(), |binding, msg| {
                        a.stop.check()?;
                        a.link.send_on(binding, &msg)
                    })?;
                }
            }
            // Race hints only. Neither branch dequeues input or sends a
            // record. The next turn checks the binding before either effect.
            let until = start + shell.deadline(ready);
            tokio::select! {
                result = a.link.wait_until(until, &a.stop) => result?,
                result = host.ready(), if ready && !shell.pending() => result?,
            }
        }
    }
}

// Never move a possibly retired attachment to recover a receipt.
async fn detach(mut a: Attachment, mut request: Detach) -> Result<End> {
    let start = Instant::now();
    loop {
        a.stop.check()?;
        a.link.tick()?;
        request.transmit(start.elapsed(), |binding, msg| {
            a.link.send_on(binding, &msg)
        })?;
        if let Some((received, bytes)) = a.link.try_recv()?
            && let Some(msg) = parse(&bytes)
            && request.accept(received, msg)?
        {
            return Ok(End::Detached);
        }
        a.link
            .wait_until(start + request.deadline(), &a.stop)
            .await?;
    }
}
