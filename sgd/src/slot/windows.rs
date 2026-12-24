//! Single-use slot for Windows. `sgd supervise` supplies three identities,
//! two private channels and the job's three data pipes.
//!
//! This is the same exchange as on Unix, with these differences:
//!
//! - A record names no sender. Each role trusts the handles that it got from
//!   the [supervisor](crate::supervisor), which created both ends and gave
//!   each to one process. The names of the pipes are random and closed to
//!   every account but the supervisor's.
//! - The worker holds the job's pipe ends from the start. The listener sends
//!   nothing through them, and the worker starts nothing, before the monitor
//!   has armed the deadline and the launch record has arrived.
//! - A console belongs to the process that creates it. So the worker creates
//!   it, `conhost.exe` runs under the login account, and the listener sends
//!   window sizes as records.
//!
//! The supervisor owns the job object that holds the worker and everything
//! it starts. It ends them all when the monitor or the listener goes away.

use crate::{
    handshake::Validity,
    pipe_worker::{self, Startup, now},
    reactor::Descriptor,
    server::{FINAL_OUTPUT, configure, shell},
};
use anyhow::{Context, Result, ensure};
use shellguard_protocol::pipe::{self, Exit};
use shellguard_winpal::{
    channel,
    identity::account,
    pipe::{Reader, Writer},
    process::{Job, Process, Stdio, inherited},
    pty::PseudoConsole,
    wait::{self, Waitable},
};
use std::{
    cell::{Cell, RefCell},
    convert::Infallible,
    ffi::OsStr,
    io,
    ops::Range,
    os::windows::io::OwnedHandle,
    time::Duration,
};
use zeroize::Zeroizing;

pub(crate) mod monitor;
#[cfg(test)]
pub(crate) mod status;

const VERSION: u8 = 4;
const REGISTER: u8 = 1;
const READY: u8 = 2;
const LAUNCH: u8 = 3;
const STARTED: u8 = 4;
const FINISHED: u8 = 5;
const LAUNCH_FAILED: u8 = 6;
// 7 to 9 belong to the monitor. These two exist only on Windows.
const RESIZE: u8 = 10;
const ALONE: u8 = 11;
const STARTUP: Duration = Duration::from_secs(2);
const REGISTRATION: Duration = Duration::from_secs(10);
const MAX_RECORD: usize = pipe::MAX_ARGS + 256;
type Id = [u8; 16];
type Header = (u8, u8, Id);
type Size = (u16, u16);
type Request<'a> = (
    Header,
    Range<u64>,
    Duration,
    Size,
    Option<(pipe::Command, Duration)>,
    &'a [u8],
);

/// The same interface as the Unix channels. No record carries a handle.
struct Channel(RefCell<channel::Channel>);

impl Channel {
    fn new(pipe: OwnedHandle) -> Result<Self> {
        Ok(Self(RefCell::new(channel::Channel::new(pipe)?)))
    }

    fn send(&self, record: &[u8], _: &[Infallible; 0]) -> Result<()> {
        ensure!(record.len() <= MAX_RECORD, "invalid slot record");
        Ok(self.0.borrow().send(record)?)
    }

    fn recv(&self, out: &mut [u8], _: Option<usize>) -> Result<(usize, ())> {
        Ok((self.0.borrow_mut().recv(out)?, ()))
    }
}

fn readable(channel: &Channel, timeout: Option<Duration>) -> Result<bool> {
    Ok(channel.0.borrow_mut().readable(timeout)?)
}

/// The listener's ends of the job's input, output and errors.
type Data = [Descriptor; 3];

fn data([stdin, stdout, stderr]: [OwnedHandle; 3]) -> io::Result<Data> {
    Ok([
        Descriptor::new(None, Some(Writer::new(stdin))),
        Descriptor::new(Some(Reader::new(stdout)?), None),
        Descriptor::new(Some(Reader::new(stderr)?), None),
    ])
}

/// One endpoint of the single-use worker connection. Only the listener has
/// the monitor's channel and the service ends of the data pipes.
pub struct Slot {
    monitor: Option<monitor::Monitor>,
    channel: Channel,
    id: Id,
    data: Option<Data>,
    exit: Option<Exit>,
    // The last answer to "is the shell alone?", used once.
    alone: Cell<Option<bool>>,
}

impl Slot {
    fn new(channel: Channel, id: Id) -> Self {
        Self {
            monitor: None,
            channel,
            id,
            data: None,
            exit: None,
            alone: Cell::new(None),
        }
    }

    fn header(&self, kind: u8) -> Header {
        (VERSION, kind, self.id)
    }

    fn send(&self, record: &impl serde::Serialize) -> Result<()> {
        self.channel
            .send(postcard::to_slice(record, &mut [0; 128])?, &[])
    }

    /// Register with the handles that the supervisor passed to a listener.
    pub fn connect(login: &str) -> Result<Self> {
        let [worker, monitor, stdin, stdout, stderr] = inherited()?;
        Self::register(worker, monitor, [stdin, stdout, stderr], login)
    }

    pub(crate) fn register(
        worker: OwnedHandle,
        monitor: OwnedHandle,
        pipes: [OwnedHandle; 3],
        login: &str,
    ) -> Result<Self> {
        let (monitor, id) = monitor::Monitor::register(Channel::new(monitor)?)?;
        let mut slot = Self::new(Channel::new(worker)?, id);
        slot.monitor = Some(monitor);
        slot.data = Some(data(pipes)?);
        slot.send(&(slot.header(REGISTER), login))?;
        ensure!(
            readable(&slot.channel, Some(REGISTRATION))?,
            "worker registration timed out"
        );
        let mut buf = [0; 128];
        let (n, ()) = slot.channel.recv(&mut buf, None)?;
        let (reply, tail) = postcard::take_from_bytes::<Header>(&buf[..n])?;
        ensure!(
            reply == slot.header(READY) && tail.is_empty(),
            "wrong worker registration"
        );
        Ok(slot)
    }

    pub fn covers(&self, end: Duration) -> bool {
        self.monitor
            .as_ref()
            .is_some_and(|monitor| monitor.covers(end))
    }

    pub fn shell(self, size: Size, grant: &Validity) -> Result<(Self, Descriptor)> {
        match self.dispatch(grant, size, None, &[])? {
            Startup::Started((slot, [stdin, stdout, _])) => Ok((slot, stdin.join(stdout))),
            Startup::Failed => anyhow::bail!("shell launch failed"),
        }
    }

    pub fn command(
        self,
        spec: pipe::Command,
        argv: &[u8],
        grant: &Validity,
        deadline: Duration,
    ) -> Result<Startup<(Self, Data)>> {
        self.dispatch(grant, (0, 0), Some((spec, deadline)), argv)
    }

    /// Consume the listener's slot. The startup deadline bounds the
    /// exchange with the monitor and worker. The command's own deadline
    /// remains absolute, including time already spent staging arguments.
    fn dispatch(
        mut self,
        grant: &Validity,
        size: Size,
        command: Option<(pipe::Command, Duration)>,
        argv: &[u8],
    ) -> Result<Startup<(Self, Data)>> {
        let data = self.data.take().context("missing data pipes")?;
        let start = now()?.checked_add(STARTUP).context("startup overflow")?;

        // The slot is already spent. Send nothing to the worker until the
        // independent monitor has armed the exact deadline and replied.
        ensure!(grant.live(), "expired before arming");
        let launch_by = self.monitor.as_ref().context("missing slot monitor")?.arm(
            self.id,
            command.map(|(_, end)| end),
            start,
        )?;
        let request: Request<'_> = (
            self.header(LAUNCH),
            grant.0.clone(),
            launch_by,
            size,
            command,
            argv,
        );
        let mut record = Zeroizing::new(vec![0; MAX_RECORD]);
        let record = postcard::to_slice(&request, &mut record)?;
        ensure!(grant.live() && now()? < launch_by, "expired slot launch");
        self.channel.send(record, &[])?;

        let wait = launch_by.saturating_sub(now()?);
        ensure!(
            readable(&self.channel, Some(wait))?,
            "worker startup timed out"
        );
        let mut buf = [0; 64];
        let (n, ()) = self.channel.recv(&mut buf, None)?;
        let (h, tail) = postcard::take_from_bytes::<Header>(&buf[..n])?;
        ensure!(tail.is_empty(), "invalid startup record");

        // This is account-local status only. Even an explicit refusal
        // permanently consumes the slot and can never authorize a retry.
        let startup = if command.is_some() && h == self.header(LAUNCH_FAILED) {
            Startup::Failed
        } else {
            ensure!(h == self.header(STARTED), "missing startup record");
            Startup::Started((self, data))
        };
        ensure!(grant.live() && now()? < launch_by, "expired slot grant");
        Ok(startup)
    }

    pub fn awaiting_exit(&self) -> bool {
        self.exit.is_none()
    }

    pub fn readiness(&self) -> io::Result<Option<Waitable>> {
        self.channel.0.borrow_mut().readiness()
    }

    pub fn try_wait(&mut self) -> Result<Option<Exit>> {
        while self.exit.is_none() && readable(&self.channel, Some(Duration::ZERO))? {
            let mut buf = [0; 64];
            let (n, ()) = self.channel.recv(&mut buf, None)?;
            let (h, body) = postcard::take_from_bytes::<Header>(&buf[..n])?;
            let tail = if h == self.header(ALONE) {
                let (alone, tail) = postcard::take_from_bytes(body)?;
                self.alone.set(Some(alone));
                tail
            } else {
                let (exit, tail) = postcard::take_from_bytes(body)?;
                ensure!(
                    h == self.header(FINISHED) && exit != Exit::LaunchFailed,
                    "invalid slot exit record"
                );
                self.exit = Some(exit);
                tail
            };
            ensure!(tail.is_empty(), "invalid slot record");
        }
        Ok(self.exit)
    }

    /// Ask the worker and use the answer at the next idle check, a second
    /// later. Input in between resets the idle clock.
    pub fn alone(&self) -> Option<bool> {
        let answer = self.alone.take();
        self.send(&self.header(ALONE)).ok()?;
        answer
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        self.send(&(self.header(RESIZE), (cols, rows)))
    }

    fn started(&self) -> Result<()> {
        self.send(&self.header(STARTED))
    }

    fn finished(&self, exit: Exit) -> Result<()> {
        self.send(&(self.header(FINISHED), exit))
    }
}

/// Wait for the process or for the listener. A record or a closed channel
/// wins, so a cancellation cannot lose to a busy job.
fn wait(slot: &Slot, process: &Process, timeout: Option<Duration>) -> Result<Woken> {
    let Some(control) = slot.readiness()? else {
        return Ok(Woken::Control);
    };
    Ok(match wait::any(&[&control, process.waitable()], timeout)? {
        Some(0) => Woken::Control,
        Some(_) => Woken::Exit,
        None => Woken::Timeout,
    })
}

enum Woken {
    Control,
    Exit,
    Timeout,
}

/// Register from the login worker, then wait for one launch.
pub fn run() -> Result<()> {
    let [control, stdin, stdout, stderr] = inherited()?;
    serve(control, [stdin, stdout, stderr])
}

fn serve(control: OwnedHandle, pipes: [OwnedHandle; 3]) -> Result<()> {
    let channel = Channel::new(control)?;
    ensure!(
        readable(&channel, Some(REGISTRATION))?,
        "listener registration timed out"
    );
    let mut buf = [0; 512];
    let (n, ()) = channel.recv(&mut buf, None)?;
    let (((version, kind, id), login), tail) =
        postcard::take_from_bytes::<(Header, &str)>(&buf[..n])?;
    ensure!(
        version == VERSION && kind == REGISTER && tail.is_empty() && login == account()?,
        "wrong slot registration"
    );
    let slot = Slot::new(channel, id);
    slot.send(&slot.header(READY))?;
    // The monitor bounds the idle worker's lifetime.
    readable(&slot.channel, None)?;
    run_job(slot, pipes)
}

/// Consume one launch record.
fn run_job(slot: Slot, pipes: [OwnedHandle; 3]) -> Result<()> {
    let mut record = Zeroizing::new(vec![0; MAX_RECORD]);
    let (n, ()) = slot.channel.recv(&mut record, None)?;
    let ((h, interval, launch_by, size, command, argv), tail) =
        postcard::take_from_bytes::<Request<'_>>(&record[..n])?;
    let grant = Validity(interval);
    ensure!(
        h == slot.header(LAUNCH) && tail.is_empty() && grant.live() && now()? < launch_by,
        "invalid slot launch"
    );
    match command {
        None => {
            ensure!(argv.is_empty(), "invalid shell launch");
            let [input, output, _] = pipes;
            run_shell(&slot, size, (input, output), &grant, launch_by)
        }
        Some((spec, end)) => {
            ensure!(
                launch_by <= end && spec.valid() && argv.len() == spec.length as usize,
                "invalid command launch"
            );
            run_command(&slot, spec, argv, &grant, (launch_by, end), pipes)
        }
    }
}

/// The inner job covers the command's tree. Closing it on any return ends
/// what is left. The supervisor's job covers this worker as well.
fn run_command(
    slot: &Slot,
    spec: pipe::Command,
    argv: &[u8],
    grant: &Validity,
    (launch_by, end): (Duration, Duration),
    pipes: [OwnedHandle; 3],
) -> Result<()> {
    let job = Job::new()?;
    let child = pipe_worker::launch(spec, argv, pipes, &job, || {
        Ok(grant.live() && now()? < launch_by && !readable(&slot.channel, Some(Duration::ZERO))?)
    })?;
    let Some(child) = child else {
        return slot.send(&slot.header(LAUNCH_FAILED));
    };
    slot.started()?;
    loop {
        let left = end.saturating_sub(now()?);
        if left.is_zero() {
            job.terminate()?;
            return slot.finished(Exit::TimedOut);
        }
        // A timeout does not count time asleep. Look at the clock often.
        match wait(slot, &child, Some(left.min(Duration::from_secs(1))))? {
            Woken::Control => return Ok(()),
            Woken::Exit => {
                let code = child.try_wait()?.context("missing exit code")?;
                return slot.finished(pipe_worker::exit(code));
            }
            Woken::Timeout => {}
        }
    }
}

fn run_shell(
    slot: &Slot,
    (cols, rows): Size,
    (input, output): (OwnedHandle, OwnedHandle),
    grant: &Validity,
    launch_by: Duration,
) -> Result<()> {
    let (mut environment, home) = configure()?;
    let program = shell(&environment)?;
    environment.set("TERM", "xterm-256color");
    let job = Job::new()?;
    let console = PseudoConsole::new(cols, rows, input, output)?;
    ensure!(
        grant.live() && now()? < launch_by && !readable(&slot.channel, Some(Duration::ZERO))?,
        "stale shell request"
    );
    let args: [&OsStr; 0] = [];
    let stdio = Stdio::Console(&console);
    let process = Process::spawn(&program, &args, &environment, &home, stdio, &job)
        .context("start the shell")?;
    slot.started()?;
    loop {
        match wait(slot, &process, None)? {
            Woken::Control => {
                let mut buf = [0; 64];
                // A closed channel is an ordinary end of this worker.
                let Ok((n, ())) = slot.channel.recv(&mut buf, None) else {
                    return Ok(());
                };
                let (h, body) = postcard::take_from_bytes::<Header>(&buf[..n])?;
                if h == slot.header(ALONE) && body.is_empty() {
                    slot.send(&(h, job.active()? <= 1))?;
                    continue;
                }
                let ((cols, rows), tail) = postcard::take_from_bytes::<Size>(body)?;
                ensure!(
                    h == slot.header(RESIZE) && tail.is_empty(),
                    "invalid shell request"
                );
                console.resize(cols, rows)?;
            }
            Woken::Exit => break,
            Woken::Timeout => {}
        }
    }
    let code = process.try_wait()?.context("missing exit code")?;
    slot.finished(pipe_worker::exit(code))?;

    // Closing the console flushes its last output, which can block. Keep it
    // alive until the listener has read everything and closed the slot. If
    // that takes too long, exit. The supervisor then ends what is left.
    std::thread::Builder::new().spawn(move || drop(console))?;
    let limit = now()? + 2 * FINAL_OUTPUT;
    while readable(&slot.channel, Some(limit.saturating_sub(now()?)))? {
        // Skip a resize that crossed with the exit.
        if slot.channel.recv(&mut [0; 64], None).is_err() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "windows/tests.rs"]
pub(crate) mod tests;
