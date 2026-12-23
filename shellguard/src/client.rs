//! Share one login procedure across the CLI and drive an interactive shell.
//!
//! Imagine typing `make` and pressing Return just as the network stalls.
//! The terminal might have received Return even if its acknowledgment
//! never came back. Keep that record and its sequence number. A retry
//! lets the server acknowledge it again without injecting another Return.
//! The acknowledgment tells us the PTY accepted the record. The build
//! itself might still be waiting to start.
//!
//! A successful build might scroll past a thousand lines in the same
//! interval. The next [screen](crate::render) can show the prompt and
//! the final lines immediately. The viewer needs a complete current
//! image and can skip the intervening repaints.
//!
//! Follow [authentication](authenticate) into the [event loop](login).
//! The [terminal state machine](Terminal) decides what can advance. This
//! module polls the local keyboard, owns the terminal settings, and
//! supplies elapsed time even on turns when no packets arrive.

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

use crate::transport::ClientLink;
pub(crate) use shellguard_client::{RETRY, login::Admission};
use shellguard_client::{
    login::{LOGIN_TIMEOUT, Login},
    terminal::{Action, Detach, Event, Record, Terminal},
};
use shellguard_protocol::{
    Delivery, HandshakeProtocol, LoginReply, MAX_COLS, MAX_INPUT, MAX_ROWS, Msg, SessionRequest,
    auth::Identity, keys::random, parse, parse_all, parse_jobs,
};

#[path = "client/continuity.rs"]
pub(crate) mod continuity;

/// Sleep between polls of the nonblocking socket. The state machines
/// keep their own retry deadlines, which usually span many polls.
pub(crate) const TURN: Duration = Duration::from_millis(3);

/// Test device pairing and reachability without loading a user identity.
/// Match a fresh random echo so a late reply to another probe cannot
/// complete this one. A successful ping still leaves user login untested.
pub fn ping(
    link: impl Into<ClientLink>,
    addr: SocketAddr,
    protocol: HandshakeProtocol,
) -> Result<()> {
    let mut link = link.into();
    let id = random()?;
    let start = Instant::now();
    // A successful send requires a completed handshake. Until then the
    // transport drives initiation retries and there is no ping to retry.
    let mut next = None;
    while start.elapsed() < LOGIN_TIMEOUT {
        link.tick()?;
        if next.is_none_or(|deadline| Instant::now() >= deadline)
            && link.send(&Msg::Ping(id))?.is_some()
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
        link.wait(TURN)?;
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

/// Ask the server to authorize one operation over a paired link.
///
/// Supply terminal dimensions only for a shell attachment. The returned
/// [admission](Admission) distinguishes a one-shot answer (such as a list)
/// from a live attachment with its own handover key. An application can
/// lose the reply after the server acts. Let [`Login`] retry the same
/// exchange instead of issuing another launch on timeout.
pub(crate) fn authenticate(
    link: &mut ClientLink,
    user: &str,
    identity: &Identity,
    size: (u16, u16),
    request: SessionRequest,
    shutdown: Option<&Shutdown>,
) -> Result<Admission> {
    // Only an explicit jobs or forward request accepts those envelopes.
    // All modes still use the ordinary challenge and proof packets.
    let decode = match request {
        SessionRequest::Jobs(_) => parse_jobs,
        SessionRequest::Forward(_) => parse_all,
        SessionRequest::Control(_) => shellguard_protocol::parse_control,
        _ => parse,
    };

    let mut login = Login::new(random()?, size, request, Duration::ZERO)?;
    let start = Instant::now();
    loop {
        if let Some(shutdown) = shutdown {
            shutdown.check()?;
        }

        // Processing a handshake can change the usable sending keys.
        // Only lookup, inspect, and status can start one fresh exchange
        // after such a change, within the original deadline.
        link.tick()?;
        let packet = link.recv()?;
        login.refresh_query(|| link.sending_binding(), random)?;

        // Keep the binding of the packet that carried the challenge.
        // Login calls the signer for that binding and checks the current
        // sending binding separately when deciding whether to attach.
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

        // A hello can go over the first available handshake. Every proof
        // fragment, including a retry, must use the channel we signed for.
        login.transmit(start.elapsed(), |binding, message| match binding {
            Some(binding) => link.send_on(&message, binding),
            None => Ok(link.send(&message)?.map_or(Delivery::Retry, Delivery::Sent)),
        })?;
        link.wait(TURN)?;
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

/// Read one available chunk without waiting for another keystroke.
/// A record can span several keys or only part of a pasted line.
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

/// Wait for a matching receipt on the current attachment. A lost reply
/// may mean the server already retired it. On uncertainty, check
/// `sg sessions HOST` before trying to resume.
fn detach(link: &mut ClientLink, mut detach: Detach, shutdown: &Shutdown) -> Result<()> {
    let start = Instant::now();
    loop {
        shutdown.check()?;
        link.tick()?;
        detach.transmit(start.elapsed(), |binding, msg| link.send_on(&msg, binding))?;
        if let Some((received, bytes)) = link.recv()?
            && let Some(msg) = parse(&bytes)
            && detach.accept(received, msg)?
        {
            return Ok(());
        }
        link.wait(TURN)?;
    }
}

/// Options for interactive shell and shared-viewer sessions.
#[derive(Default)]
pub(crate) struct ClientOptions {
    pub forwards: Vec<crate::forward::ForwardSpec>,
    pub shared_read_only: bool,
    pub allow_clipboard: bool,
    pub allow_open_url: bool,
    pub url_opener: Option<std::path::PathBuf>,
}

/// List the user's shells or attach a local terminal to one shell.
///
/// `sg sessions` also works from a pipeline. Entering the alternate
/// screen and taking over the keyboard require both a local terminal
/// and a confirmed attachment.
pub fn login(
    link: impl Into<ClientLink>,
    user: &str,
    identity: Identity,
    request: SessionRequest,
) -> Result<()> {
    login_with_options(link, user, identity, request, ClientOptions::default())
}

/// Like [`login`], also enabling port forwards, shared read-only viewing,
/// or opt-in clipboard/URL-open handling.
pub(crate) fn login_with_options(
    link: impl Into<ClientLink>,
    user: &str,
    identity: Identity,
    request: SessionRequest,
    opts: ClientOptions,
) -> Result<()> {
    let mut link = link.into();
    let is_shared = matches!(
        request,
        SessionRequest::Control(shellguard_protocol::control::ControlRequest::AttachShared { .. })
    );
    let interactive = request != SessionRequest::List;
    let input = io::stdin();
    let mut dimensions = if interactive && !is_shared {
        ensure!(
            input.is_terminal() && io::stdout().is_terminal(),
            "sg requires an interactive terminal"
        );
        size()?
    } else if interactive {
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

    // Authenticate any requested port forwards before dropping the identity.
    let mut tunnels = if opts.forwards.is_empty() {
        None
    } else {
        Some(crate::forward::TunnelSet::authenticate_all(
            &mut link,
            user,
            &identity,
            &opts.forwards,
            shutdown.as_ref(),
        )?)
    };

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

    // A list can also answer an ambiguous resume. In that case show the
    // choices and return an error so a script cannot mistake it for success.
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
            LoginReply::Jobs(_) | LoginReply::Control(_) => bail!("unexpected login reply"),
        },
    };

    let (Some(shutdown), Some(tty)) = (shutdown.as_ref(), tty) else {
        bail!("unexpected attachment while listing sessions");
    };
    shutdown.check()?;
    let action = if is_shared {
        if opts.shared_read_only {
            "attached (shared, read-only)"
        } else {
            "attached (shared)"
        }
    } else if matches!(request, SessionRequest::New(_)) {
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

    let start = Instant::now();
    let mut shell = Terminal::new(session, binding, Duration::ZERO);
    let mut check_size = Duration::ZERO;
    let mut clip_asm = crate::control::ClipboardAssembler::default();
    let mut applied_clipboard = 0u64;
    let mut applied_open_url = 0u64;
    let run_result: Result<()> = loop {
        if let Err(e) = shutdown.check() {
            break Err(e);
        }
        if let Err(e) = link.tick() {
            break Err(e);
        }
        let now = start.elapsed();

        // Drain a burst of screen chunks, leaving time for the keyboard
        // and retransmission timers even if the socket stays readable.
        for _ in 0..32 {
            let Some((received, packet)) = link.recv()? else {
                break;
            };
            let current = link.sending_binding();
            if let Some(ref mut set) = tunnels
                && set.handle_packet(&mut link, received, current, &packet)?
            {
                continue;
            }
            let Some(message) = shellguard_protocol::parse_all(&packet) else {
                continue;
            };
            if let Msg::Control(scope, ctrl) = message {
                use shellguard_protocol::control::ControlMsg;
                if scope == shell.scope() && received == shell.binding() {
                    match ctrl {
                        ControlMsg::Clipboard {
                            seq,
                            offset,
                            total,
                            bytes,
                        } => {
                            if let Some(text) = clip_asm.push(seq, offset, total, bytes) {
                                let _ = link.send_on(
                                    &Msg::Control(scope, ControlMsg::ClipboardAck(seq)),
                                    received,
                                );
                                if opts.allow_clipboard && seq > applied_clipboard {
                                    applied_clipboard = seq;
                                    let _ = crate::control::apply_clipboard(&text);
                                }
                            }
                        }
                        ControlMsg::OpenUrl { seq, url } => {
                            let _ = link.send_on(
                                &Msg::Control(scope, ControlMsg::OpenUrlAck(seq)),
                                received,
                            );
                            if opts.allow_open_url && seq > applied_open_url {
                                applied_open_url = seq;
                                let _ =
                                    crate::control::apply_open_url(url, opts.url_opener.as_deref());
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }

            // A receive can itself advance the transport. Check the
            // packet's channel and the one we could send on now before
            // letting an acknowledgment release the next keystroke.
            match shell.accept(now, received, link.sending_binding(), message)? {
                Event::Screen(screen) => {
                    // Screen assembly can finish in the middle of a burst.
                    // Validate each complete image before writing any of it.
                    out.write_all(crate::render::screen(screen)?.as_bytes())?;
                    out.flush()?;
                }
                Event::Signals(_) => {}
                Event::Closed => {
                    if let Some(ref mut set) = tunnels {
                        set.close_all(&mut link);
                    }
                    return Ok(());
                }
                Event::None => {}
            }
        }

        if let Some(ref mut set) = tunnels {
            let _ = set.step(&mut link, shutdown);
        }

        // Without a usable handshake, wait or probe. With a different
        // handshake, keep the pending input frozen until the peer confirms
        // the handover. Only Ready lets us consume more of the local TTY.
        let local = link.sending_binding();
        match shell.poll(start.elapsed(), local)? {
            Action::Wait => {
                link.wait(TURN)?;
                continue;
            }
            Action::Probe(binding) => {
                link.send_on(&Msg::Ping(random()?), binding)?;
                link.wait(TURN)?;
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

        // A resize shares the same sequence as a keystroke. Sample the
        // latest dimensions when the slot is free. A queued resize takes
        // the slot, leaving the next key in the TTY until its ACK arrives.
        if !opts.shared_read_only && !is_shared && !shell.pending() && now >= check_size {
            check_size = now + Duration::from_millis(150);
            let new_size = size()?;
            if dimensions != new_size {
                dimensions = new_size;
                shell.queue(Record::Resize(dimensions.0, dimensions.1))?;
            }
        }

        // Ctrl-] on its own is the local escape. Keep a literal 0x1d
        // inside a larger read intact, including in a pasted command.
        if !shell.pending()
            && let Some(record) = keyboard()?
        {
            if matches!(&record, Record::Keys(keys) if keys.as_slice() == [0x1d]) {
                detach(&mut link, shell.detach(Duration::ZERO)?, shutdown)?;
                if let Some(ref mut set) = tunnels {
                    set.close_all(&mut link);
                }
                drop(out);
                drop(alternate);
                drop(tty);
                eprintln!("sg: detached session {number}");
                return Ok(());
            }
            if !opts.shared_read_only {
                shell.queue(record)?;
            }
        }

        // Input and display run on separate timers. Keep pulling images
        // during a lost input ACK and retry input even on a quiet screen.
        shell.transmit(start.elapsed(), |binding, msg| link.send_on(&msg, binding))?;
        link.wait(TURN)?;
    };
    if let Some(ref mut set) = tunnels {
        set.close_all(&mut link);
    }
    run_result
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
