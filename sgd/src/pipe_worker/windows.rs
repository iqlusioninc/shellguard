//! Run one command in its own process tree without a console.
//!
//! The listener starts the command directly. `CreateProcessW` reports a
//! failed launch before anything has run, so no startup exchange is needed.
//! A guard thread kills the tree at the deadline, independently of how busy
//! the listener is. Dropping [`Pipes`] cancels the command and everything
//! that it started.

use crate::{
    handshake::Validity,
    reactor::{Descriptor, Interests},
    server::configure,
    slot::Slot,
    worker,
};
use anyhow::{Result, ensure};
use shellguard_protocol::{
    keys::random,
    pipe::{self, Exit},
};
use shellguard_winpal::{
    pipe::{Reader, Writer},
    process::{Job, Process, Stdio, resolve},
    wait::{self, Event},
};
use std::{
    ffi::OsStr,
    io,
    os::windows::io::OwnedHandle,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// A refusal rules out execution. An error leaves the outcome uncertain.
pub(crate) enum Startup<T> {
    Started(T),
    Failed,
}

/// The reservation clock. Sleep and hibernation consume the budget too.
pub(crate) fn now() -> Result<Duration> {
    Ok(wait::now())
}

/// An unpredictable name for one new pipe.
pub(crate) fn pipe_token() -> Result<String> {
    Ok(base16ct::lower::encode_string(&random::<16>()?))
}

/// The process tree and its deadline.
struct Guard {
    job: Job,
    expired: AtomicBool,
    stop: Event,
}

impl Guard {
    /// Start the deadline before the command so it can never run without one.
    fn start(end: Duration) -> Result<Arc<Self>> {
        let guard = Arc::new(Self {
            job: Job::new()?,
            expired: AtomicBool::new(false),
            stop: Event::new()?,
        });
        let watch = guard.clone();
        std::thread::Builder::new()
            .name("sgd-deadline".into())
            .spawn(move || watch.watch(end))?;
        Ok(guard)
    }

    fn watch(&self, end: Duration) {
        // On an error, end the command early instead of losing its deadline.
        while let Some(left) = end.checked_sub(wait::now()).filter(|left| !left.is_zero()) {
            let Ok(alarm) = wait::alarm(left) else { break };
            match wait::any(&[self.stop.waitable(), &alarm], Some(left)) {
                Ok(Some(0)) => return,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        // Publish the reason before the exit it causes.
        self.expired.store(true, Ordering::SeqCst);
        let _ = self.job.terminate();
    }
}

enum Worker {
    Local {
        child: Process,
        guard: Arc<Guard>,
        exit: Option<Exit>,
    },
    Slot(Box<Slot>),
}

/// Start the named program in `job` if `live` still holds after the search
/// for it. `None` means that nothing ran.
pub(crate) fn launch(
    spec: pipe::Command,
    argv: &[u8],
    stdio: [OwnedHandle; 3],
    job: &Job,
    live: impl FnOnce() -> Result<bool>,
) -> Result<Option<Process>> {
    let argv: Vec<&OsStr> = spec.decode(argv)?.collect();
    let (environment, home) = configure()?;
    let path = environment.get("PATH").unwrap_or_default();
    let Some((program, args)) = argv.split_first() else {
        return Ok(None);
    };
    let program = resolve(program, path, &home);
    ensure!(live()?, "expired command grant");
    let Ok(program) = program else {
        return Ok(None);
    };
    let stdio = Stdio::Pipes(stdio);
    Ok(Process::spawn(&program, args, &environment, &home, stdio, job).ok())
}

/// The listener's three independently closable pipe ends and the process
/// tree on the other side.
pub struct Pipes {
    worker: Worker,
    pub stdin: Option<Descriptor>,
    pub stdout: Option<Descriptor>,
    pub stderr: Option<Descriptor>,
}

impl Pipes {
    pub fn start(
        reaper: &worker::Reaper,
        spec: pipe::Command,
        argv: &[u8],
        grant: &Validity,
        deadline: Duration,
    ) -> Result<Startup<Self>> {
        ensure!(spec.valid(), "invalid command");
        if reaper.split() {
            let _ = spec.decode(argv)?;
            ensure!(grant.live() && now()? < deadline, "expired command grant");
            let slot = reaper.take_slot()?;
            let Startup::Started((slot, [stdin, stdout, stderr])) =
                slot.command(spec, argv, grant, deadline)?
            else {
                return Ok(Startup::Failed);
            };
            return Ok(Startup::Started(Self {
                worker: Worker::Slot(Box::new(slot)),
                stdin: Some(stdin),
                stdout: Some(stdout),
                stderr: Some(stderr),
            }));
        }
        reaper.local()?;
        let (stdin, input) = Writer::pair(&pipe_token()?)?;
        let (stdout, output) = Reader::pair(&pipe_token()?)?;
        let (stderr, errors) = Reader::pair(&pipe_token()?)?;
        let guard = Guard::start(deadline)?;
        let started = launch(spec, argv, [input, output, errors], &guard.job, || {
            Ok(grant.live() && now()? < deadline)
        });
        let Ok(Some(child)) = started else {
            guard.stop.set();
            return started.map(|_| Startup::Failed);
        };
        Ok(Startup::Started(Self {
            worker: Worker::Local {
                child,
                guard,
                exit: None,
            },
            stdin: Some(Descriptor::new(None, Some(stdin))),
            stdout: Some(Descriptor::new(Some(stdout), None)),
            stderr: Some(Descriptor::new(Some(stderr), None)),
        }))
    }

    /// Wake the listener once when the command exits.
    pub fn watch_exit(&self, wait: &mut Interests) -> io::Result<()> {
        match &self.worker {
            Worker::Local {
                child, exit: None, ..
            } => wait.signaled(child.waitable()),
            Worker::Local { .. } => {}
            Worker::Slot(slot) => wait.slot(slot)?,
        }
        Ok(())
    }

    /// The pipes may still hold output. Like on Unix, the exit of the command
    /// itself counts, not that of a descendant.
    pub fn try_wait(&mut self) -> Result<Option<Exit>> {
        let (child, guard, result) = match &mut self.worker {
            Worker::Slot(slot) => return slot.try_wait(),
            Worker::Local { child, guard, exit } => (child, guard, exit),
        };
        if result.is_none()
            && let Some(code) = child.try_wait()?
        {
            *result = Some(if guard.expired.load(Ordering::SeqCst) {
                Exit::TimedOut
            } else {
                exit(code)
            });
        }
        Ok(*result)
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        if let Worker::Local { guard, .. } = &self.worker {
            let _ = guard.job.terminate();
            guard.stop.set();
        }
    }
}

/// Fit a 32-bit exit code into the wire's single byte. A failure must never
/// turn into success because its low byte is zero.
pub(crate) fn exit(code: u32) -> Exit {
    const CONTROL_C: u32 = 0xc000_013a;
    match code {
        CONTROL_C => Exit::Signal(2),
        0 => Exit::Code(0),
        _ => Exit::Code((code as u8).max(1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{ErrorKind, Read, Write},
        time::Instant,
    };

    const LIMIT: Duration = Duration::from_secs(20);

    fn child(pipes: &Pipes) -> &wait::Waitable {
        match &pipes.worker {
            Worker::Local { child, .. } => child.waitable(),
            Worker::Slot(_) => panic!("only local commands belong to this process"),
        }
    }

    fn start(args: &[&str], budget: Duration) -> Result<Startup<Pipes>> {
        let args: Vec<_> = args.iter().map(Into::into).collect();
        let (spec, argv) = pipe::Command::encode("test".parse().unwrap(), &args, 60)?;
        let grant = Validity(0..u64::MAX);
        Pipes::start(
            &worker::Reaper::default(),
            spec,
            &argv,
            &grant,
            now()? + budget,
        )
    }

    fn started(args: &[&str], budget: Duration) -> Result<Pipes> {
        match start(args, budget)? {
            Startup::Started(pipes) => Ok(pipes),
            Startup::Failed => anyhow::bail!("launch failed"),
        }
    }

    fn finish(pipes: &mut Pipes) -> Result<(Exit, Vec<u8>)> {
        let (mut all, mut buf, end) = (Vec::new(), [0; 256], Instant::now() + LIMIT);
        loop {
            assert!(Instant::now() < end, "command did not finish");
            match pipes.stdout.as_mut().unwrap().read(&mut buf) {
                Ok(0) => break,
                Ok(n) => all.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e.into()),
            }
        }
        loop {
            assert!(Instant::now() < end, "command did not exit");
            if let Some(exit) = pipes.try_wait()? {
                return Ok((exit, all));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn exit_codes_never_hide_a_failure() {
        assert_eq!(exit(0), Exit::Code(0));
        assert_eq!(exit(3), Exit::Code(3));
        assert_eq!(exit(256), Exit::Code(1));
        assert_eq!(exit(0xc000_0005), Exit::Code(5));
        assert_eq!(exit(0xc000_013a), Exit::Signal(2));
    }

    #[test]
    fn a_command_reads_stdin_and_reports_its_code() -> Result<()> {
        let mut pipes = started(&["cmd", "/d", "/c", "findstr x& exit 7"], LIMIT)?;
        pipes.stdin.as_mut().unwrap().write_all(b"axb\r\nno\r\n")?;
        pipes.stdin = None;
        assert_eq!(finish(&mut pipes)?, (Exit::Code(7), b"axb\r\n".to_vec()));
        Ok(())
    }

    #[test]
    fn the_deadline_kills_the_tree_without_the_listener() -> Result<()> {
        let mut pipes = started(
            &["cmd", "/d", "/c", "ping -n 60 127.0.0.1"],
            Duration::from_millis(300),
        )?;
        // Nothing polls here. Only the guard thread can act.
        assert!(wait::any(&[child(&pipes)], Some(LIMIT))?.is_some());
        assert_eq!(finish(&mut pipes)?.0, Exit::TimedOut);
        Ok(())
    }

    #[test]
    fn dropping_the_pipes_cancels_the_tree() -> Result<()> {
        let pipes = started(&["ping", "-n", "60", "127.0.0.1"], LIMIT)?;
        let child = child(&pipes).clone();
        drop(pipes);
        assert!(wait::any(&[&child], Some(Duration::from_secs(5)))?.is_some());
        Ok(())
    }

    #[test]
    fn a_failed_launch_and_an_expired_grant_run_nothing() -> Result<()> {
        assert!(matches!(
            start(&["no-such-program-here"], LIMIT)?,
            Startup::Failed
        ));
        assert!(start(&["cmd", "/c", "exit 0"], Duration::ZERO).is_err());
        Ok(())
    }
}
