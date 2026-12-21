//! Interactive client. Retransmit the oldest unacknowledged input independently
//! of display progress. Never concatenate intermediate frames after a stall.

use std::{
    io::{self, IsTerminal, Write},
    net::SocketAddr,
    os::fd::{AsFd, AsRawFd, BorrowedFd},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use crossterm::terminal;
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, poll},
    sys::signal::{SigSet, SigmaskHow, Signal},
    sys::termios::{LocalFlags, SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr},
    unistd::read,
};
use zeroize::Zeroizing;

pub(crate) use shellguard_client::{RETRY, login::Admission};
use shellguard_client::{
    login::{LOGIN_TIMEOUT, Login},
    terminal::{Action, Detach, Event, Record, Terminal},
};
use shellguard_protocol::{
    Delivery, HandshakeProtocol, Link, LoginReply, MAX_COLS, MAX_INPUT, MAX_ROWS, Msg,
    SessionRequest, auth::Identity, keys::random, parse, parse_jobs,
};

#[path = "client/continuity.rs"]
pub(crate) mod continuity;

pub(crate) const TURN: Duration = Duration::from_millis(3);

pub fn ping(mut link: Link, addr: SocketAddr, protocol: HandshakeProtocol) -> Result<()> {
    let id = random()?;
    let start = Instant::now();
    // A successful send requires a completed handshake. Until then the
    // transport drives initiation retries and there is no ping to retry.
    let mut next = None;
    while start.elapsed() < LOGIN_TIMEOUT {
        link.tick()?;
        if next.is_none_or(|deadline| Instant::now() >= deadline)
            && Msg::Ping(id).send(&mut link)?.is_some()
        {
            next = Some(Instant::now() + RETRY);
        }
        if let Some((_, bytes)) = link.recv()?
            && matches!(parse(&bytes), Some(Msg::Pong(echo)) if echo == id)
        {
            println!(
                "pong from {addr} via WireGuard in {:.1} ms (including handshake)",
                start.elapsed().as_secs_f64() * 1000.
            );
            return Ok(());
        }
        thread::sleep(TURN);
    }
    Err(ping_timeout(addr, protocol, next.is_some()))
}

fn ping_timeout(addr: SocketAddr, protocol: HandshakeProtocol, sent: bool) -> anyhow::Error {
    let seconds = LOGIN_TIMEOUT.as_secs();
    match (protocol, sent) {
        #[cfg(feature = "ml-kem")]
        (HandshakeProtocol::TailscaleHybrid, false) => anyhow::anyhow!(
            "no encrypted ping sent to {addr} within {seconds} seconds. \
             Check that sgd uses --ml-kem and the path MTU allows a {}-byte UDP payload",
            protocol.initiation_size()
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

pub(crate) fn authenticate(
    link: &mut Link,
    user: &str,
    identity: &Identity,
    size: (u16, u16),
    request: SessionRequest,
    shutdown: Option<&Shutdown>,
) -> Result<Admission> {
    let decode = if matches!(request, SessionRequest::Jobs(_)) {
        parse_jobs
    } else {
        parse
    };
    let mut login = Login::new(random()?, size, request, Duration::ZERO)?;
    let start = Instant::now();
    loop {
        if let Some(shutdown) = shutdown {
            shutdown.check()?;
        }
        link.tick()?;
        let packet = link.recv()?;
        login.refresh_query(|| link.sending_binding(), random)?;
        if let Some((received, bytes)) = packet
            && let Some(message) = decode(&bytes)
            && let Some(admission) = login.accept(
                start.elapsed(),
                received,
                message,
                || link.sending_binding(),
                |binding, nonce, request| identity.sign(binding, nonce, user, request),
            )?
        {
            return Ok(admission);
        }
        login.transmit(start.elapsed(), |binding, message| match binding {
            Some(binding) => message.send_on(link, binding),
            None => Ok(message.send(link)?.map_or(Delivery::Retry, Delivery::Sent)),
        })?;
        thread::sleep(TURN);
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
    waiter: thread::JoinHandle<nix::Result<Signal>>,
}

impl Shutdown {
    pub(crate) fn listen() -> Result<Self> {
        use Signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

        let signals = SigSet::from_iter([SIGHUP, SIGINT, SIGQUIT, SIGTERM]);
        let previous = signals.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        let waiter = thread::Builder::new()
            .name("sg-signal".into())
            .spawn(move || signals.wait());
        match waiter {
            Ok(waiter) => Ok(Self { previous, waiter }),
            Err(error) => {
                previous.thread_set_mask()?;
                Err(error.into())
            }
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        // A failed waiter must also restore the terminal.
        ensure!(!self.waiter.is_finished(), "terminal session interrupted");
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

struct AlternateScreen;

impl Drop for AlternateScreen {
    fn drop(&mut self) {
        let _ = io::stdout().write_all(b"\x1b[0m\x1b[?25h\x1b[?1l\x1b>\x1b[?2004l\x1b[?1049l");
        let _ = io::stdout().flush();
    }
}

fn keyboard() -> Result<Option<Record>> {
    let input = io::stdin();
    let mut fds = [PollFd::new(input.as_fd(), PollFlags::POLLIN)];
    match poll(&mut fds, 0u16) {
        Ok(0) | Err(Errno::EINTR) => return Ok(None),
        Err(e) => return Err(e.into()),
        _ => {}
    }
    let mut bytes = Zeroizing::new(vec![0; MAX_INPUT]);
    let len = read(input.as_raw_fd(), &mut bytes)?;
    ensure!(len > 0, "terminal closed");
    bytes.truncate(len);
    Ok(Some(Record::Keys(bytes)))
}

fn detach(link: &mut Link, mut detach: Detach, shutdown: &Shutdown) -> Result<()> {
    let start = Instant::now();
    loop {
        shutdown.check()?;
        link.tick()?;
        detach.transmit(start.elapsed(), |binding, msg| msg.send_on(link, binding))?;
        if let Some((received, bytes)) = link.recv()?
            && let Some(msg) = parse(&bytes)
            && detach.accept(received, msg)?
        {
            return Ok(());
        }
        thread::sleep(TURN);
    }
}

pub fn login(
    mut link: Link,
    user: &str,
    identity: Identity,
    request: SessionRequest,
) -> Result<()> {
    let interactive = request != SessionRequest::List;
    let input = io::stdin();
    let mut dimensions = if interactive {
        ensure!(
            input.is_terminal() && io::stdout().is_terminal(),
            "sg requires an interactive terminal"
        );
        size()?
    } else {
        (0, 0)
    };
    let shutdown = interactive.then(Shutdown::listen).transpose()?;
    let tty = interactive.then(|| Tty::enter(input.as_fd())).transpose()?;
    // Drop the user identity when authentication returns. Only this fresh
    // attachment key can authorize future transport changes.
    let result = authenticate(
        &mut link,
        user,
        &identity,
        dimensions,
        request,
        shutdown.as_ref(),
    )?;
    drop(identity);
    let (binding, session, number, key) = match result {
        Admission::Attached {
            binding,
            session,
            number,
            key,
        } => (binding, session, number, key),
        Admission::Jobs { .. } => bail!("unexpected jobs reply"),
        Admission::Reply(reply) if matches!(request, SessionRequest::Jobs(_)) => match reply {
            LoginReply::Busy => bail!("listener busy, inspect the job before trying again"),
            LoginReply::Unavailable => {
                bail!("shell unavailable, inspect the job to check its state")
            }
            _ => bail!("job attachment denied"),
        },
        Admission::Reply(reply) => match reply {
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
    let action = if matches!(request, SessionRequest::New(_)) {
        "started"
    } else {
        "resumed"
    };
    eprintln!("sg: {action} session {number} (Ctrl-] to detach)");
    tty.raw()?;
    let alternate = AlternateScreen;
    let mut out = io::stdout().lock();
    out.write_all(b"\x1b[?1049h\x1b[2J\x1b[H")?;
    out.flush()?;

    let start = Instant::now();
    let mut shell = Terminal::new(session, binding, Duration::ZERO);
    let mut check_size = Duration::ZERO;
    loop {
        shutdown.check()?;
        link.tick()?;
        let now = start.elapsed();
        for _ in 0..32 {
            let Some((received, packet)) = link.recv()? else {
                break;
            };
            let Some(message) = parse(&packet) else {
                continue;
            };
            // A receive can itself advance the transport.
            match shell.accept(now, received, link.sending_binding(), message)? {
                Event::Screen(screen) => {
                    out.write_all(crate::render::screen(screen)?.as_bytes())?;
                    out.flush()?;
                }
                Event::Closed => return Ok(()),
                Event::None => {}
            }
        }

        let local = link.sending_binding();
        match shell.poll(start.elapsed(), local)? {
            Action::Wait => {
                thread::sleep(TURN);
                continue;
            }
            Action::Probe(binding) => {
                Msg::Ping(random()?).send_on(&mut link, binding)?;
                thread::sleep(TURN);
                continue;
            }
            Action::Handover { from, target } => {
                let moved = continuity::handover(&mut link, session, from, target, &key, shutdown);
                let confirmed = if shell.pending() {
                    moved.context("rekey failed with unconfirmed input")?
                } else {
                    moved?
                };
                shell.moved(confirmed, start.elapsed());
                continue;
            }
            Action::Ready => {}
        }

        // Leave input in the TTY until the previous record has been accepted.
        if !shell.pending() && now >= check_size {
            check_size = now + Duration::from_millis(150);
            let new_size = size()?;
            if dimensions != new_size {
                dimensions = new_size;
                shell.queue(Record::Resize(dimensions.0, dimensions.1))?;
            }
        }
        if !shell.pending()
            && let Some(record) = keyboard()?
        {
            if matches!(&record, Record::Keys(keys) if keys.as_slice() == [0x1d]) {
                detach(&mut link, shell.detach(Duration::ZERO)?, shutdown)?;
                drop(out);
                drop(alternate);
                drop(tty);
                eprintln!("sg: detached session {number}");
                return Ok(());
            }
            shell.queue(record)?;
        }
        shell.transmit(start.elapsed(), |binding, msg| {
            msg.send_on(&mut link, binding)
        })?;
        thread::sleep(TURN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::{pty::openpty, sys::pthread::pthread_kill, unistd::write};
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
        assert!(before.contains("--ml-kem") && before.contains("1348-byte UDP payload"));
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
                thread::sleep(TURN);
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
