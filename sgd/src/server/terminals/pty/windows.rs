//! Run the account's shell on a Windows pseudoconsole.
//!
//! `conhost.exe` plays the part of the kernel's terminal driver. It draws
//! what programs print and sends the result as terminal bytes. The shell and
//! everything it starts share one job object.

use crate::{
    handshake::Validity,
    pipe_worker::pipe_token,
    reactor::{Descriptor, Interests},
    slot::Slot,
    worker::Reaper,
};
use anyhow::{Context, Result, ensure};
use shellguard_winpal::{
    pipe::{Reader, Writer},
    process::{Environment, Job, Process, Stdio},
    pty::PseudoConsole,
};
use std::{
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Wait this long for the final output of a shell that has exited.
pub(crate) const FINAL_OUTPUT: Duration = Duration::from_secs(2);

/// Every job starts with this account's login environment, in its home
/// directory. Nothing from the listener's own environment is passed on.
pub(crate) fn configure() -> Result<(Environment, PathBuf)> {
    let mut environment = Environment::login().context("read the login environment")?;
    // The account's own settings can include options for this daemon.
    environment.retain(|name| !name.starts_with("SHELLGUARD_") && name != "OSC7577_TOKEN");
    let home = environment
        .get("USERPROFILE")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .context("no home directory for this account")?;
    Ok((environment, home))
}

/// Use an absolute path from SHELL if the operator set one for the daemon,
/// and otherwise the system command processor.
pub(crate) fn shell(environment: &Environment) -> Result<PathBuf> {
    let program = std::env::var_os("SHELL")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| environment.get("COMSPEC").map(PathBuf::from))
        .context("no shell for this account")?;
    ensure!(
        program.is_absolute()
            && program
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe")),
        "the shell must be an absolute path to a native program"
    );
    Ok(program)
}

pub(super) struct Shell {
    worker: Worker,
    exited: Option<Instant>,
}

enum Worker {
    Local(Local),
    /// The login account's worker owns the console and the job object.
    Split(Box<Slot>),
}

struct Local {
    process: Process,
    job: Job,
    console: Option<PseudoConsole>,
    reaper: Reaper,
}

impl Drop for Local {
    /// The terminal closes its pipes right after this, which releases a
    /// console that is still writing.
    fn drop(&mut self) {
        let _ = self.job.terminate();
        if let Some(console) = self.console.take() {
            self.reaper.close(console);
        }
    }
}

impl Shell {
    pub(super) fn start(
        cols: u16,
        rows: u16,
        reaper: &Reaper,
        grant: &Validity,
        token: Option<&str>,
    ) -> Result<(Self, Descriptor)> {
        if reaper.split() {
            ensure!(token.is_none(), "resume hints unavailable in privsep");
            let (slot, pipes) = reaper.take_slot()?.shell((cols, rows), grant)?;
            let shell = Self {
                worker: Worker::Split(Box::new(slot)),
                exited: None,
            };
            return Ok((shell, pipes));
        }
        reaper.admit()?;
        let (mut environment, home) = configure()?;
        let program = shell(&environment)?;
        environment.set("TERM", "xterm-256color");
        if let Some(token) = token {
            environment.set("OSC7577_TOKEN", token);
        }
        Self::launch(
            (cols, rows),
            reaper,
            grant,
            &environment,
            &home,
            &program,
            &[],
        )
    }

    fn launch(
        (cols, rows): (u16, u16),
        reaper: &Reaper,
        grant: &Validity,
        environment: &Environment,
        home: &Path,
        program: &Path,
        args: &[&OsStr],
    ) -> Result<(Self, Descriptor)> {
        let (writer, input) = Writer::pair(&pipe_token()?)?;
        let (reader, output) = Reader::pair(&pipe_token()?)?;
        let job = Job::new()?;
        let console = PseudoConsole::new(cols, rows, input, output)?;
        ensure!(grant.live(), "expired shell grant");
        let stdio = Stdio::Console(&console);
        let process = Process::spawn(program, args, environment, home, stdio, &job);
        let process = match process.context("start the shell") {
            Ok(process) => process,
            Err(e) => {
                // Close our pipe ends first so the console cannot block.
                drop((reader, writer));
                reaper.close(console);
                return Err(e);
            }
        };
        let shell = Self {
            worker: Worker::Local(Local {
                process,
                job,
                console: Some(console),
                reaper: reaper.clone(),
            }),
            exited: None,
        };
        Ok((shell, Descriptor::new(Some(reader), Some(writer))))
    }

    pub(super) fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        match &self.worker {
            Worker::Local(Local {
                console: Some(console),
                ..
            }) => console.resize(cols, rows)?,
            Worker::Split(slot) if self.exited.is_none() => slot.resize(cols, rows)?,
            _ => {}
        }
        Ok(())
    }

    /// Windows has no foreground process group. Treat the prompt as idle only
    /// while the shell is alone. A background program also counts as busy.
    pub(super) fn alone(&self) -> Option<bool> {
        match &self.worker {
            Worker::Local(local) => local.job.active().ok().map(|n| n <= 1),
            Worker::Split(slot) => slot.alone(),
        }
    }

    /// Older versions of Windows keep the output open until the console
    /// closes. Close it as soon as the shell exits, while the caller drains.
    pub(super) fn exited(&mut self) -> Result<bool> {
        if self.exited.is_none() {
            let exited = match &mut self.worker {
                Worker::Local(local) => local.process.try_wait()?.is_some(),
                Worker::Split(slot) => slot.try_wait()?.is_some(),
            };
            if exited {
                self.exited = Some(Instant::now());
                if let Worker::Local(local) = &mut self.worker
                    && let Some(console) = local.console.take()
                {
                    local.reaper.close(console);
                }
            }
        }
        Ok(self.exited.is_some())
    }

    /// All output has arrived, or the console took too long to send it.
    pub(super) fn drained(&self, hung_up: bool) -> bool {
        hung_up || self.exited.is_some_and(|at| at.elapsed() >= FINAL_OUTPUT)
    }

    pub(super) fn interests(&self, wait: &mut Interests) -> io::Result<()> {
        match (&self.worker, self.exited) {
            (_, Some(at)) => wait.within(FINAL_OUTPUT.saturating_sub(at.elapsed())),
            (Worker::Local(local), None) => wait.signaled(local.process.waitable()),
            (Worker::Split(slot), None) => wait.slot(slot)?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ResumePrograms, Terminal};
    use super::*;

    fn wait(what: &str, mut done: impl FnMut() -> Result<bool>) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(20);
        while !done()? {
            ensure!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    #[test]
    fn a_shell_draws_resizes_and_exits() -> Result<()> {
        let reaper = Reaper::default();
        let grant = Validity(0..u64::MAX);
        let programs = ResumePrograms::default();
        let mut term = Terminal::spawn(80, 24, &reaper, &grant, &programs, 0)?;
        let started = Instant::now();
        let contents = |term: &mut Terminal| -> Result<String> {
            ensure!(!term.exited()?, "shell exited early");
            let mut screen = vt100::Parser::default();
            screen.process(&term.snapshot()?);
            Ok(screen.screen().contents())
        };
        wait("no prompt", || Ok(contents(&mut term)?.contains('>')))?;
        eprintln!("prompt after {:?}", started.elapsed());
        assert_eq!(term.shell_in_foreground(), Some(true));

        assert!(term.input(b"set /a 1200+34\r")? > 0);
        wait("no result", || Ok(contents(&mut term)?.contains("1234")))?;
        term.resize(100, 30)?;

        // The job can contain ping before it handles Ctrl-C. Wait for its
        // first reply, counting the address in the echo, header and reply
        // so this does not depend on the language of the Windows console.
        let ping = b"ping -n 60 127.0.0.1\r";
        assert_eq!(term.input(ping)?, ping.len());
        wait("no ping reply", || {
            Ok(contents(&mut term)?.matches("127.0.0.1").count() >= 3
                && term.shell_in_foreground() == Some(false))
        })?;
        assert_eq!(term.input(b"\x03")?, 1);
        wait("Ctrl-C did not stop ping", || {
            term.exited()?;
            Ok(term.shell_in_foreground() == Some(true))
        })?;
        // Late input must not cut off the last output.
        term.input(b"exit\r")?;
        wait("no exit", || {
            term.input(b"x")?;
            term.exited()
        })?;
        term.input(b"x")?;
        Ok(())
    }

    #[test]
    fn an_expired_grant_starts_nothing() {
        let programs = ResumePrograms::default();
        let grant = Validity(0..1);
        assert!(Terminal::spawn(80, 24, &Reaper::default(), &grant, &programs, 0).is_err());
    }

    #[test]
    fn dropping_a_terminal_kills_its_shell_and_frees_its_slot() -> Result<()> {
        let reaper = Reaper::default();
        let grant = Validity(0..u64::MAX);
        for _ in 0..2 {
            let (shell, pipes) = Shell::start(80, 24, &reaper, &grant, None)?;
            let Worker::Local(local) = &shell.worker else {
                panic!("expected a local shell");
            };
            let process = local.process.waitable().clone();
            drop((shell, pipes));
            wait("shell survived", || Ok(process.is_signaled()?))?;
        }
        Ok(())
    }
}
