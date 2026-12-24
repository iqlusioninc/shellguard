//! Unix terminal ownership for the shared Tokio shell driver.
//! Install the signal guard before borrowing the TTY, and restore
//! terminal settings before restoring the previous signal mask.

#[path = "client/input.rs"]
pub(crate) mod input;

use anyhow::{Result, bail, ensure};
use crossterm::terminal;
use nix::{
    errno::Errno,
    sys::signal::{SigSet, SigmaskHow, Signal},
    sys::termios::{LocalFlags, SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr},
};
use shellguard::{
    client::{
        RETRY,
        login::{Admission, LOGIN_TIMEOUT},
        terminal::Record,
    },
    tokio::{
        Cancellation, Decision, Link,
        terminal::{End, Event, Host, Input, ViewerHost, ViewerInput},
    },
};
use shellguard_protocol::{
    Delivery, HandshakeProtocol, LoginReply, MAX_COLS, MAX_INPUT, MAX_ROWS, Msg, SessionRequest,
    auth::Identity, keys::random, parse,
};
use std::{
    io::{self, IsTerminal, Write},
    net::SocketAddr,
    os::fd::{AsFd, BorrowedFd},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Test the device pairing without loading a signing identity.
pub async fn ping(mut link: Link, addr: SocketAddr, protocol: HandshakeProtocol) -> Result<()> {
    let id = random()?;
    let start = Instant::now();
    let end = start + LOGIN_TIMEOUT;
    let mut next = None;
    let mut sent = false;

    while Instant::now() < end {
        link.tick()?;
        if let Some((_, bytes)) = link.try_recv()?
            && matches!(parse(&bytes), Some(Msg::Pong(echo)) if echo == id)
        {
            println!(
                "pong from {addr} via WireGuard in {:.1} ms (including handshake)",
                start.elapsed().as_secs_f64() * 1000.
            );
            return Ok(());
        }
        if next.is_none_or(|at| Instant::now() >= at) {
            if matches!(link.begin(&Msg::Ping(id))?, Delivery::Sent(_)) {
                sent = true;
                next = Some(Instant::now() + RETRY);
            } else {
                // An initial handshake may finish on the next UDP
                // wake. A full local send queue also needs a retry.
                next = None;
            }
        }
        let retry = next.unwrap_or_else(|| Instant::now() + RETRY);
        link.wait(end.min(retry)).await?;
    }
    Err(ping_timeout(addr, protocol, sent))
}

fn ping_timeout(addr: SocketAddr, protocol: HandshakeProtocol, sent: bool) -> anyhow::Error {
    let seconds = LOGIN_TIMEOUT.as_secs();
    match (protocol, sent) {
        #[cfg(feature = "ml-kem")]
        (HandshakeProtocol::TailscaleHybrid, false) => anyhow::anyhow!(
            "no encrypted ping sent to {addr} within {seconds} seconds. \
             Check that sgd uses --ml-kem and the path MTU allows a {}-byte UDP payload",
            protocol.response_size()
        ),
        #[cfg(feature = "ml-kem")]
        (HandshakeProtocol::TailscaleHybrid, true) => anyhow::anyhow!(
            "hybrid handshake with {addr} completed, but no matching pong arrived within {seconds} seconds"
        ),
        _ => anyhow::anyhow!("no authenticated reply from {addr} within {seconds} seconds"),
    }
}

fn print_sessions(sessions: shellguard_protocol::SessionList) {
    if sessions.iter().all(Option::is_none) {
        println!("No sessions");
        return;
    }
    println!("SLOT  STATE     NAME");
    for entry in sessions.iter().flatten() {
        let name = entry.name.as_ref().map_or("-", |n| n.as_str());
        let state = if entry.attached {
            "attached"
        } else {
            "detached"
        };
        println!("{:>4}  {state:8}  {name}", entry.number);
    }
}

fn size() -> Result<(u16, u16)> {
    let (cols, rows) = terminal::size()?;
    Ok((cols.clamp(1, MAX_COLS), rows.clamp(1, MAX_ROWS)))
}

/// Block termination before changing terminal settings. The CLI has just one
/// thread at this point. Its new waiter inherits the mask, so a process
/// signal wakes sigwait and cleanup runs on the normal terminal owner.
pub(crate) struct Shutdown {
    previous: SigSet,
    pub(crate) stop: Cancellation,
    #[cfg(test)]
    waiter: thread::JoinHandle<nix::Result<Signal>>,
}

impl Shutdown {
    pub(crate) fn listen() -> Result<Self> {
        use Signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

        let signals = SigSet::from_iter([SIGHUP, SIGINT, SIGQUIT, SIGTERM]);
        let previous = signals.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        let stop = Cancellation::default();
        let interrupt = stop.clone();
        let waiter = thread::Builder::new()
            .name("sg-signal".into())
            .spawn(move || {
                let result = signals.wait();
                interrupt.cancel();
                result
            });
        match waiter {
            Ok(_waiter) => Ok(Self {
                previous,
                stop,
                #[cfg(test)]
                waiter: _waiter,
            }),
            Err(error) => {
                previous.thread_set_mask()?;
                Err(error.into())
            }
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        // A failed waiter must also restore the terminal.
        ensure!(!self.stop.is_cancelled(), "terminal session interrupted");
        Ok(())
    }
}

impl Drop for Shutdown {
    fn drop(&mut self) {
        // Declared before Tty, this guard restores the mask after the TTY.
        // sg runs one command per process. If no signal arrived, the waiter
        // owns no TTY handles and exits with the process.
        let _ = self.previous.thread_set_mask();
    }
}

/// Borrow the local terminal for one attempt. Suppress echo while waiting
/// for admission. Only an interactive shell then switches to raw input so
/// control bytes such as Ctrl-C reach the remote line discipline.
///
/// On return, restoring the settings and flushing unread bytes are one
/// operation. This also covers a paste larger than our one-record window.
pub(crate) struct Tty<'a> {
    input: BorrowedFd<'a>,
    original: Termios,
}

impl<'a> Tty<'a> {
    pub(crate) fn enter(input: BorrowedFd<'a>) -> Result<Self> {
        let original = tcgetattr(input)?;

        // Typeahead during authentication belongs to this attempt. Suppress
        // echo but retain the caller's line discipline and Ctrl-C handling.
        let mut pending = original.clone();
        pending
            .local_flags
            .remove(LocalFlags::ECHO | LocalFlags::ECHONL);
        tcsetattr(input, SetArg::TCSANOW, &pending)?;
        Ok(Self { input, original })
    }

    fn raw(&self) -> Result<()> {
        let mut raw = self.original.clone();
        cfmakeraw(&mut raw);
        tcsetattr(self.input, SetArg::TCSANOW, &raw)?;
        Ok(())
    }
}

impl Drop for Tty<'_> {
    fn drop(&mut self) {
        // Also covers a denied or timed-out login. The invoking shell
        // could otherwise read the tail of a paste queued during the wait.
        while tcsetattr(self.input, SetArg::TCSAFLUSH, &self.original) == Err(Errno::EINTR) {}
    }
}

/// Pair the temporary screen with the modes a remote repaint can change.
/// Restore attributes, cursor visibility, normal cursor keys and keypad,
/// and disable bracketed paste before returning to the local screen.
struct AlternateScreen;

impl Drop for AlternateScreen {
    fn drop(&mut self) {
        let _ = io::stdout().write_all(b"\x1b[0m\x1b[?25h\x1b[?1l\x1b>\x1b[?2004l\x1b[?1049l");
        let _ = io::stdout().flush();
    }
}

struct Console {
    input: input::Input,
    dimensions: (u16, u16),
    sample: Instant,
}

impl Host for Console {
    fn input(&mut self) -> Result<Option<Input>> {
        if Instant::now() >= self.sample {
            self.sample = Instant::now() + Duration::from_millis(150);
            let dimensions = size()?;
            if dimensions != self.dimensions {
                self.dimensions = dimensions;
                return Ok(Some(Input::Record(Record::Resize(
                    dimensions.0,
                    dimensions.1,
                ))));
            }
        }
        let mut bytes = Zeroizing::new(vec![0; MAX_INPUT]);
        let Some(len) = self.input.read(&mut bytes)? else {
            return Ok(None);
        };
        ensure!(len > 0, "terminal closed");
        bytes.truncate(len);
        // A literal Ctrl-] inside a larger paste stays in that record.
        Ok(Some(if bytes.as_slice() == [0x1d] {
            Input::Detach
        } else {
            Input::Record(Record::Keys(bytes))
        }))
    }

    fn event(&mut self, event: Event) -> Result<()> {
        if let Event::Screen(screen) = event {
            let mut out = io::stdout().lock();
            out.write_all(screen.as_bytes())?;
            out.flush()?;
        }
        Ok(())
    }

    async fn ready(&mut self) -> Result<()> {
        tokio::select! {
            result = self.input.ready() => result,
            () = tokio::time::sleep_until(self.sample.into()) => Ok(()),
        }
    }
}

struct ReadOnlyConsole {
    input: input::Input,
}

impl ViewerHost for ReadOnlyConsole {
    fn input(&mut self) -> Result<Option<ViewerInput>> {
        let mut bytes = Zeroizing::new(vec![0; MAX_INPUT]);
        for _ in 0..16 {
            let Some(len) = self.input.read(&mut bytes)? else {
                return Ok(None);
            };
            ensure!(len > 0, "terminal closed");
            if len == 1 && bytes[0] == 0x1d {
                return Ok(Some(ViewerInput::Detach));
            }
        }
        Ok(None)
    }

    fn event(&mut self, event: Event) -> Result<()> {
        if let Event::Screen(screen) = event {
            let mut out = io::stdout().lock();
            out.write_all(screen.as_bytes())?;
            out.flush()?;
        }
        Ok(())
    }

    async fn ready(&mut self) -> Result<()> {
        self.input.ready().await
    }
}

/// List the user's shells or attach a local terminal to one shell.
///
/// `sg sessions` also works from a pipeline. Entering the alternate
/// screen and taking over the keyboard require both a local terminal
/// and a confirmed attachment.
pub async fn login(
    mut link: Link,
    user: &str,
    identity: Identity,
    request: SessionRequest,
) -> Result<()> {
    let interactive = request != SessionRequest::List;
    let is_view = matches!(request, SessionRequest::View(_));
    let input = io::stdin();
    let dimensions = if interactive && !is_view {
        ensure!(
            input.is_terminal() && io::stdout().is_terminal(),
            "sg requires an interactive terminal"
        );
        size()?
    } else if is_view {
        ensure!(
            input.is_terminal() && io::stdout().is_terminal(),
            "sg requires an interactive terminal"
        );
        (0, 0)
    } else {
        (0, 0)
    };

    // Install the signal guard first. On early return Rust drops the
    // terminal guard before restoring the previous signal mask.
    let shutdown = interactive.then(Shutdown::listen).transpose()?;
    let tty = interactive.then(|| Tty::enter(input.as_fd())).transpose()?;

    let sign =
        move |binding: &_, nonce: &_, operation| identity.sign(binding, nonce, user, operation);
    if let SessionRequest::View(target) = request {
        let (Some(shutdown), Some(tty)) = (shutdown.as_ref(), tty) else {
            bail!("missing terminal guard for viewer");
        };
        let viewer = match link.view(target, shutdown.stop.clone(), sign).await? {
            Decision::Attached(viewer) => viewer,
            Decision::Reply(reply) => match reply {
                LoginReply::Sessions(sessions) => {
                    print_sessions(sessions);
                    bail!("multiple sessions, use -x --read-only -S NAME or -S NUMBER");
                }
                LoginReply::Full => bail!("shared viewer limit reached"),
                LoginReply::Unavailable => {
                    bail!("session unavailable, use sg sessions to list shells")
                }
                LoginReply::Denied => bail!("viewer refused"),
                _ => bail!("unexpected viewer reply"),
            },
        };
        shutdown.check()?;
        let number = viewer.number();
        eprintln!("sg: viewing session {number} (read-only, Ctrl-] to detach)");
        tty.raw()?;
        let alternate = AlternateScreen;
        let mut out = io::stdout().lock();
        out.write_all(b"\x1b[?1049h\x1b[2J\x1b[H")?;
        out.flush()?;
        drop(out);
        let end = viewer
            .run(&mut ReadOnlyConsole {
                input: input::Input::default(),
            })
            .await?;
        if end == End::Detached {
            drop(alternate);
            drop(tty);
            eprintln!("sg: detached viewer from session {number}");
        }
        return Ok(());
    }
    let result = match &shutdown {
        Some(guard) => {
            link.terminal(request, dimensions, guard.stop.clone(), sign)
                .await?
        }
        None => match link
            .control(request, &Cancellation::default(), sign)
            .await?
        {
            Admission::Reply(reply) => Decision::Reply(reply),
            _ => bail!("unexpected attachment while listing sessions"),
        },
    };
    let shell = match result {
        Decision::Attached(shell) => shell,
        Decision::Reply(reply) if matches!(request, SessionRequest::Jobs(_)) => match reply {
            LoginReply::Busy => bail!("listener busy, inspect the job before trying again"),
            LoginReply::Unavailable => {
                bail!("shell unavailable, inspect the job to check its state")
            }
            _ => bail!("job attachment denied"),
        },
        Decision::Reply(reply) => match reply {
            LoginReply::Sessions(sessions) => {
                print_sessions(sessions);
                if request == SessionRequest::List {
                    return Ok(());
                }
                bail!("multiple detached sessions, use -r -S NAME or -r -S NUMBER");
            }
            LoginReply::Full => bail!("session limit reached, use -r to resume an existing shell"),
            LoginReply::Unavailable => bail!("session unavailable, use sg sessions to list shells"),
            LoginReply::Exists => bail!("session already exists, use -r -S NAME to resume"),
            LoginReply::Busy => bail!(
                "listener busy. Use `sg sessions HOST` to list shells or `sg -r HOST` to resume a detached shell"
            ),
            LoginReply::Denied => bail!("login refused"),
            LoginReply::Jobs(_) => bail!("unexpected jobs reply"),
        },
    };

    let (Some(shutdown), Some(tty)) = (shutdown.as_ref(), tty) else {
        bail!("unexpected attachment while listing sessions");
    };
    shutdown.check()?;
    let number = shell.number();
    let action = if matches!(request, SessionRequest::New(_)) {
        "started"
    } else {
        "resumed"
    };
    eprintln!("sg: {action} session {number} (Ctrl-] to detach)");

    // Install the screen guard before the first write. Even a partial
    // write can switch screens, so an early error must attempt restoration.
    tty.raw()?;
    let alternate = AlternateScreen;
    let mut out = io::stdout().lock();
    out.write_all(b"\x1b[?1049h\x1b[2J\x1b[H")?;
    out.flush()?;

    drop(out);
    let end = shell
        .run(&mut Console {
            input: input::Input::default(),
            dimensions,
            sample: Instant::now(),
        })
        .await?;
    if end == End::Detached {
        drop(alternate);
        drop(tty);
        eprintln!("sg: detached session {number}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::poll::{PollFd, PollFlags, poll};
    use nix::unistd::read;
    use nix::{pty::openpty, sys::pthread::pthread_kill, unistd::write};
    use std::os::fd::AsRawFd;
    use std::os::unix::thread::JoinHandleExt;

    #[test]
    fn classical_ping_timeout_is_unchanged() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 51821));
        for sent in [false, true] {
            assert_eq!(
                ping_timeout(addr, HandshakeProtocol::WireGuard, sent).to_string(),
                "no authenticated reply from 127.0.0.1:51821 within 15 seconds"
            );
        }
    }

    #[cfg(feature = "ml-kem")]
    #[test]
    fn hybrid_mtu_hint_only_before_sending_a_ping() {
        let addr = SocketAddr::from(([0u16; 8], 51821));
        let hybrid = HandshakeProtocol::TailscaleHybrid;
        let before = ping_timeout(addr, hybrid, false).to_string();
        assert!(before.contains("--ml-kem") && before.contains("1196-byte UDP payload"));
        let after = ping_timeout(addr, hybrid, true).to_string();
        assert!(after.contains("no matching pong") && !after.contains("MTU"));
    }

    #[test]
    fn termination_restores_tty_and_signal_mask() -> Result<()> {
        let pair = openpty(None, None)?;
        let tty = pair.slave.as_fd();
        let original = tcgetattr(tty)?;
        let mask = SigSet::thread_get_mask()?;
        let interrupted = || -> Result<()> {
            let shutdown = Shutdown::listen()?;
            let terminal = Tty::enter(tty)?;
            terminal.raw()?;
            assert_ne!(tcgetattr(tty)?, original);

            // Only the dedicated waiter receives this signal. Other tests
            // retain their original masks and never receive a process signal.
            pthread_kill(shutdown.waiter.as_pthread_t() as _, Signal::SIGTERM)?;
            let deadline = Instant::now() + Duration::from_secs(2);
            while !shutdown.waiter.is_finished() {
                assert!(Instant::now() < deadline, "signal waiter did not stop");
                thread::yield_now();
            }
            shutdown.check()?;
            Ok(())
        };
        let error = interrupted().unwrap_err();
        assert_eq!(error.to_string(), "terminal session interrupted");
        assert_eq!(tcgetattr(tty)?, original);
        assert_eq!(SigSet::thread_get_mask()?, mask);
        Ok(())
    }

    #[test]
    fn terminal_handoff_discards_login_typeahead() -> Result<()> {
        check_terminal_handoff(false)
    }

    #[test]
    fn terminal_handoff_discards_remote_typeahead() -> Result<()> {
        check_terminal_handoff(true)
    }

    fn check_terminal_handoff(authenticated: bool) -> Result<()> {
        // Give each handoff a fresh PTY. Once echo is restored, the local
        // line below leaves output on the unread master. On macOS a second
        // TCSAFLUSH would wait for that output to drain before returning.
        let pair = openpty(None, None)?;
        let tty = pair.slave.as_fd();
        let original = tcgetattr(tty)?;
        let readable = || poll(&mut [PollFd::new(tty, PollFlags::POLLIN)], 1000u16);

        let terminal = Tty::enter(tty)?;
        let pending = tcgetattr(tty)?;
        assert!(
            !pending
                .local_flags
                .intersects(LocalFlags::ECHO | LocalFlags::ECHONL)
        );
        let discipline = LocalFlags::ISIG | LocalFlags::ICANON;
        assert_eq!(
            pending.local_flags & discipline,
            original.local_flags & discipline
        );
        if authenticated {
            terminal.raw()?;
        }
        assert_eq!(write(&pair.master, b"remote\n")?, 7);
        assert_eq!(readable()?, 1, "remote input was never queued");
        drop(terminal);

        assert_eq!(tcgetattr(tty)?, original);
        assert_eq!(write(&pair.master, b"local\n")?, 6);
        assert_eq!(readable()?, 1, "local input was never queued");
        let mut bytes = [0; 32];
        let len = read(tty.as_raw_fd(), &mut bytes)?;
        assert_eq!(&bytes[..len], b"local\n");
        Ok(())
    }
}
