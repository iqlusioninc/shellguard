//! Unix signals, terminal settings and standard descriptors.

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    sys::signal::{SigSet, SigmaskHow, Signal},
    sys::termios::{LocalFlags, SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr},
};
use shellguard::tokio::Cancellation;
use shellguard_protocol::pipe::Output;
pub(crate) use std::os::fd::AsFd as Stream;
use std::{
    fs::{File, OpenOptions},
    io,
    os::{fd::BorrowedFd, unix::fs::OpenOptionsExt},
    path::Path,
    thread,
};

pub(crate) fn size() -> Result<(u16, u16)> {
    Ok(crossterm::terminal::size()?)
}

/// Let a helper thread write without borrowing a standard descriptor.
pub(crate) fn duplicate(fd: impl Stream) -> io::Result<File> {
    Ok(File::from(fd.as_fd().try_clone_to_owned()?))
}

/// Close our last writer on one standard output, so that a downstream
/// reader sees EOF. Keep the descriptor number occupied.
pub(crate) fn release_output(stream: Output) -> Result<()> {
    let null = File::create("/dev/null")?;
    match stream {
        Output::Stdout => rustix::stdio::dup2_stdout(null)?,
        Output::Stderr => rustix::stdio::dup2_stderr(null)?,
    }
    Ok(())
}

pub(crate) fn release_input() -> Result<()> {
    Ok(rustix::stdio::dup2_stdin(File::open("/dev/null")?)?)
}

/// True if another job in the invoking shell owns the terminal.
pub(crate) fn in_background(stdin: &io::Stdin) -> bool {
    nix::unistd::tcgetpgrp(stdin).is_ok_and(|pg| pg != nix::unistd::getpgrp())
}

/// Send local diagnostics to a file. Return the original stderr.
pub(crate) fn redirect_stderr(path: &Path) -> Result<File> {
    let log = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
        .context("open diagnostic log")?;
    let stderr = duplicate(io::stderr())?;
    rustix::stdio::dup2_stderr(log)?;
    Ok(stderr)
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
    pub(crate) fn stdin(input: &'a io::Stdin) -> Result<Self> {
        Self::enter(input.as_fd())
    }

    fn enter(input: BorrowedFd<'a>) -> Result<Self> {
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

    pub(crate) fn raw(&self) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use nix::poll::{PollFd, PollFlags, poll};
    use nix::unistd::read;
    use nix::{pty::openpty, sys::pthread::pthread_kill, unistd::write};
    use std::os::fd::AsRawFd;
    use std::os::unix::thread::JoinHandleExt;
    use std::time::{Duration, Instant};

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
