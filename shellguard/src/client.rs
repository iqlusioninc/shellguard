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

use shellguard_protocol::{
    Delivery, Hash, Id, Link, LoginReply, MAX_COLS, MAX_INPUT, MAX_ROWS, Msg, Scope,
    SessionRequest,
    auth::Identity,
    display::Viewer,
    handover::{HandoverKey, Point},
    keys::random,
    parse, proof,
};

#[path = "client/continuity.rs"]
pub(crate) mod continuity;

const LOGIN_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const RETRY: Duration = Duration::from_millis(180);
pub(crate) const TURN: Duration = Duration::from_millis(3);

pub fn ping(mut link: Link, addr: SocketAddr) -> Result<()> {
    let id = random()?;
    let start = Instant::now();
    let mut next = start;
    while start.elapsed() < LOGIN_TIMEOUT {
        link.tick()?;
        if Instant::now() >= next && Msg::Ping(id).send(&mut link)?.is_some() {
            next = Instant::now() + RETRY;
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
    bail!("no authenticated reply from {addr} within 15 seconds")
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

pub(crate) enum Admission {
    Attached {
        binding: Hash,
        session: Id,
        number: u8,
        key: HandoverKey,
    },
    Reply(LoginReply),
}

pub(crate) fn authenticate(
    link: &mut Link,
    user: &str,
    identity: Identity,
    size: (u16, u16),
    request: SessionRequest,
    shutdown: Option<&Shutdown>,
) -> Result<Admission> {
    let command = matches!(
        request,
        SessionRequest::Exec(_) | SessionRequest::Recover(..)
    );
    let changed = if command {
        "WireGuard changed during command login"
    } else {
        "WireGuard changed during login, check sg sessions before retrying"
    };
    let attempt = random()?;
    let start = Instant::now();
    let mut next = start;
    let mut proof = None;
    let mut acked = 0;
    while start.elapsed() < LOGIN_TIMEOUT {
        if let Some(shutdown) = shutdown {
            shutdown.check()?;
        }
        link.tick()?;
        if let Some((binding, bytes)) = link.recv()? {
            match parse(&bytes) {
                Some(Msg::Challenge(id, nonce)) if id == attempt && proof.is_none() => {
                    proof = Some((binding, identity.sign(&binding, &nonce, user, request)?));
                    next = Instant::now();
                }
                Some(Msg::ProofAck(id, mask))
                    if id == attempt
                        && proof.as_ref().is_some_and(|(hash, _)| *hash == binding) =>
                {
                    // ACKs may arrive in any order. Never forget a received piece.
                    acked |= mask;
                }
                Some(Msg::Welcome(id, session, number, secret))
                    if id == attempt
                        && request != SessionRequest::List
                        && proof.as_ref().is_some_and(|(hash, _)| *hash == binding) =>
                {
                    ensure!(link.can_reply_on(binding), changed);
                    ensure!(command == (number == 0), "unexpected attachment type");
                    let key = HandoverKey::from_welcome(secret)?;
                    return Ok(Admission::Attached {
                        binding,
                        session,
                        number,
                        key,
                    });
                }
                Some(Msg::Login(id, reply))
                    if id == attempt
                        && proof.as_ref().is_some_and(|(hash, _)| *hash == binding) =>
                {
                    return Ok(Admission::Reply(reply));
                }
                _ => {}
            }
        }
        if Instant::now() >= next {
            if let Some((binding, body)) = &proof {
                for part in proof::missing(attempt, body, acked) {
                    // Never move an old signature or its fragments to new
                    // keys. A lost Welcome may already have created a shell.
                    if part.send_on(link, *binding)? == Delivery::BindingChanged {
                        bail!(changed);
                    }
                }
                next = Instant::now() + RETRY;
            } else if Msg::Hello(attempt, size.0, size.1, request)
                .send(link)?
                .is_some()
            {
                next = Instant::now() + RETRY;
            }
        }
        thread::sleep(TURN);
    }
    bail!("login timed out after 15 seconds")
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

enum Record {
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

// A lost request or receipt must not turn a detach into an ambiguous logout.
fn detach(link: &mut Link, scope: Scope, binding: Hash, shutdown: &Shutdown) -> Result<()> {
    let start = Instant::now();
    let mut next = start;
    while start.elapsed() < Duration::from_secs(3) {
        shutdown.check()?;
        link.tick()?;
        if Instant::now() >= next {
            // Detach may already have committed. Never move a possibly
            // retired attachment just to recover the receipt.
            if Msg::Detach(scope).send_on(link, binding)? == Delivery::BindingChanged {
                break;
            }
            next = Instant::now() + RETRY;
        }
        if let Some((received, bytes)) = link.recv()?
            && received == binding
        {
            match parse(&bytes) {
                Some(Msg::Detached(s)) if s == scope => return Ok(()),
                // Neither response proves that our detach committed.
                Some(Msg::Closed(s, _) | Msg::Unavailable(s)) if s == scope => break,
                _ => {}
            }
        }
        thread::sleep(TURN);
    }
    bail!("detach unconfirmed, check sg sessions before reconnecting")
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
        identity,
        dimensions,
        request,
        shutdown.as_ref(),
    )?;
    let (binding, session, number, key) = match result {
        Admission::Attached {
            binding,
            session,
            number,
            key,
        } => (binding, session, number, key),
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

    let mut approved = Point { binding, epoch: 0 };
    let mut viewer = Viewer::default();
    let mut seq = 1;
    let mut pending: Option<Record> = None;
    let mut last_reply = Instant::now();
    let mut next_pull = last_reply;
    let mut next_input = last_reply;
    let mut check_size = last_reply;
    loop {
        shutdown.check()?;
        link.tick()?;
        let now = Instant::now();
        let scope = Scope {
            id: session,
            epoch: approved.epoch,
        };
        for _ in 0..32 {
            let Some((received, packet)) = link.recv()? else {
                break;
            };
            // recv can itself advance the transport. Ignore delayed replies
            // before they can affect the viewer, input sequence or timeout.
            if received != approved.binding || link.sending_binding() != Some(approved.binding) {
                continue;
            }
            match parse(&packet) {
                Some(Msg::Frame(s, part)) if s == scope => {
                    if let Some(screen) = viewer.accept(part, now) {
                        out.write_all(crate::render::screen(screen)?.as_bytes())?;
                        out.flush()?;
                        next_pull = now + Duration::from_millis(32);
                    } else {
                        // Pull again promptly for the rest of a multi-packet screen.
                        next_pull = now + Duration::from_millis(10);
                    }
                }
                Some(Msg::Current(s)) if s == scope => {
                    next_pull = now + Duration::from_millis(50);
                }
                Some(Msg::Ack(s, ack)) if s == scope && pending.is_some() && ack == seq => {
                    pending = None;
                    seq += 1;
                    next_pull = now;
                }
                Some(Msg::Closed(s, accepted)) if s == scope => {
                    ensure!(
                        pending.is_none() || accepted == seq,
                        "session ended with unconfirmed input"
                    );
                    return Ok(());
                }
                Some(Msg::Unavailable(s)) if s == scope => {
                    // The attachment may have expired while the job survived.
                    ensure!(
                        pending.is_none(),
                        "attachment unavailable with unconfirmed input, check sg sessions before reconnecting"
                    );
                    bail!("attachment unavailable, check sg sessions before reconnecting");
                }
                _ => continue,
            }
            last_reply = now;
        }

        ensure!(
            last_reply.elapsed() < Duration::from_secs(24 * 60 * 60),
            "session timed out"
        );
        let Some(local) = link.sending_binding() else {
            // A failed handshake may need another initiation. Use a probe
            // with no attachment state and leave keyboard input queued.
            if now >= next_pull {
                Msg::Ping(random()?).send_on(&mut link, approved.binding)?;
                next_pull = now + RETRY;
            }
            thread::sleep(TURN);
            continue;
        };
        if local != approved.binding {
            let moved = continuity::handover(&mut link, session, approved, local, &key, shutdown);
            approved = if pending.is_some() {
                moved.context("rekey failed with unconfirmed input")?
            } else {
                moved?
            };
            // Sequence and pending bytes belong to the attachment. A
            // partially reconstructed screen belongs to the old channel.
            viewer = Viewer::default();
            last_reply = Instant::now();
            next_pull = last_reply;
            next_input = last_reply;
            continue;
        }

        // Keep the retry queue bounded. Backpressure reaches the local TTY if
        // the connection is lost. A resize shares the input sequence space.
        if pending.is_none() {
            if now >= check_size {
                check_size = now + Duration::from_millis(150);
                let new_size = size()?;
                if dimensions != new_size {
                    dimensions = new_size;
                    pending = Some(Record::Resize(dimensions.0, dimensions.1));
                }
            }
            if pending.is_none() {
                pending = keyboard()?;
                if matches!(&pending, Some(Record::Keys(keys)) if keys.as_slice() == [0x1d]) {
                    detach(&mut link, scope, approved.binding, shutdown)?;
                    drop(out);
                    drop(alternate);
                    drop(tty);
                    eprintln!("sg: detached session {number}");
                    return Ok(());
                }
            }
            next_input = now;
        }
        if let Some(record) = &pending
            && now >= next_input
        {
            if record
                .message(scope, seq)
                .send_on(&mut link, approved.binding)?
                == Delivery::BindingChanged
            {
                continue;
            }
            next_input = now + RETRY;
        }
        if now >= next_pull {
            Msg::Pull(scope, viewer.request(now)).send_on(&mut link, approved.binding)?;
            next_pull = now + RETRY;
        }
        thread::sleep(TURN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::{pty::openpty, sys::pthread::pthread_kill, unistd::write};
    use std::os::unix::thread::JoinHandleExt;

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
