//! Provision and supervise privilege-separated slots on Windows.
//!
//! The Windows service manager cannot connect services with private pipes or
//! tie the life of one to another. This small process runs as SYSTEM, for
//! example from the Task Scheduler, and does only that. It parses no network
//! data, opens no keys and accepts no requests.
//!
//! 1. Check that nobody but an administrator can replace this binary. Log on
//!    the three local accounts, which needs no password, and check that they
//!    differ and that none is an administrator.
//! 2. Create the channels and data pipes. Start the monitor, worker and
//!    listener, each under its own account, in its own job object and with
//!    only its own pipe ends.
//! 3. End the worker's job as soon as the listener or the monitor exits, or
//!    the monitor misses its heartbeats. End everything a while after the
//!    lifetime ceiling.
//!
//! Windows ends each job when its last handle closes, so a crash of this
//! process stops all roles too. A program can still ask another service,
//! such as the Task Scheduler or WMI, to start a process outside the job.

use crate::pipe_worker::{now, pipe_token};
use anyhow::{Context, Result, ensure};
use shellguard_winpal::{
    channel,
    fs::open_trusted,
    identity,
    logon::Token,
    pipe::{self, Reader},
    process::{Environment, Job, Process},
    security::Rule,
    stdio, wait,
};
use std::{
    ffi::OsString,
    io::{ErrorKind, Read},
    os::windows::io::{AsHandle, OwnedHandle},
    path::Path,
    time::{Duration, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(4);
/// A listener keeps a finished result for five minutes. Allow for that.
const RETENTION: Duration = Duration::from_secs(330);
const TURN: Duration = Duration::from_millis(500);
/// Do not spin if a listener fails at once, for example on a missing key.
const BACKOFF: Duration = Duration::from_secs(10);

/// Local policy, fixed before anything starts.
pub(crate) struct Plan {
    pub listener: String,
    pub monitor: String,
    pub login: String,
    pub subject: String,
    pub seconds: u32,
    pub repeat: bool,
    pub options: Vec<OsString>,
}

fn account(name: &str) -> Result<Token> {
    let token = Token::local(name).with_context(|| format!("log on account {name}"))?;
    ensure!(
        !token.elevated()?,
        "{name} must be an ordinary account, not an administrator"
    );
    Ok(token)
}

pub(crate) fn run(plan: Plan) -> Result<()> {
    ensure!(
        identity::system()?,
        "supervise must run as SYSTEM, normally from the Task Scheduler"
    );
    let program = std::env::current_exe()?;
    // Keep it open. Windows then refuses to rename, delete or replace it.
    let _program = open_trusted(&program, Rule::ReadOnly)
        .context("only administrators may be able to replace sgd.exe")?;
    loop {
        let start = Instant::now();
        let result = slot(&program, &plan);
        if !plan.repeat {
            return result;
        }
        if let Err(e) = result {
            eprintln!("sgd supervise: {e:#}");
        }
        std::thread::sleep(BACKOFF.saturating_sub(start.elapsed()));
    }
}

fn slot(program: &Path, plan: &Plan) -> Result<()> {
    // Look up the accounts for every slot, so that a disabled one stops here.
    let (listener, monitor, login) = (
        account(&plan.listener)?,
        account(&plan.monitor)?,
        account(&plan.login)?,
    );
    let ids = [listener.id()?, monitor.id()?, login.id()?];
    ensure!(
        ids[0] != ids[1] && ids[0] != ids[2] && ids[1] != ids[2],
        "supervise needs three different accounts"
    );
    // The worker reads its environment from the profile. Unload it last.
    let _profile = login.load_profile().context("load the login profile")?;

    let mut args = plan.options.clone();
    for arg in [
        "privsep",
        "--login",
        &login.account()?,
        "--subject",
        &plan.subject,
    ] {
        args.push(arg.into());
    }
    let limits = Limits {
        watchdog: WATCHDOG,
        lifetime: Duration::from_secs(plan.seconds.into()) + RETENTION,
    };
    let wiring = Wiring::new()?;
    let (helpers, heartbeat) = helpers(
        program,
        [&monitor, &login],
        plan.seconds,
        wiring.monitor,
        wiring.worker,
    )?;
    let listener = Role::start("listener", &listener, program, &args, wiring.listener)?;
    supervise(listener, helpers, heartbeat, limits)
}

/// The pipe ends of each role. A role gets its own and never sees another's.
pub(crate) struct Wiring {
    pub listener: Vec<OwnedHandle>,
    pub monitor: OwnedHandle,
    pub worker: Vec<OwnedHandle>,
}

impl Wiring {
    pub fn new() -> Result<Self> {
        let (guard, worker) = channel::pair(&pipe_token()?)?;
        let (clock, monitor) = channel::pair(&pipe_token()?)?;
        let (stdin, input) = pipe::input(&pipe_token()?)?;
        let (stdout, output) = pipe::output(&pipe_token()?)?;
        let (stderr, errors) = pipe::output(&pipe_token()?)?;
        Ok(Self {
            listener: vec![guard, clock, stdin, stdout, stderr],
            monitor,
            worker: vec![worker, input, output, errors],
        })
    }
}

/// Start the two roles that never see the network. The monitor goes first,
/// so that its ceiling covers the worker's whole life.
pub(crate) fn helpers(
    program: &Path,
    [monitor, login]: [&Token; 2],
    seconds: u32,
    clock: OwnedHandle,
    slot: Vec<OwnedHandle>,
) -> Result<([Role; 2], Reader)> {
    let (heartbeat, beat) = Reader::pair(&pipe_token()?)?;
    let args = ["slot-monitor", "--max-seconds", &seconds.to_string()].map(OsString::from);
    let monitor = Role::start("monitor", monitor, program, &args, vec![clock, beat])?;
    let args = ["slot-worker"].map(OsString::from);
    let worker = Role::start("worker", login, program, &args, slot)?;
    Ok(([monitor, worker], heartbeat))
}

struct Limits {
    watchdog: Duration,
    lifetime: Duration,
}

/// One child and everything that it starts. Dropping this ends them all.
pub(crate) struct Role {
    name: &'static str,
    process: Process,
    job: Job,
    running: bool,
}

impl Role {
    fn start(
        name: &'static str,
        account: &Token,
        program: &Path,
        args: &[OsString],
        handles: Vec<OwnedHandle>,
    ) -> Result<Self> {
        let job = Job::new()?;
        // Service roles may write to our own log. The login account may not,
        // because its other processes could reach that handle.
        let errors = std::io::stderr();
        let errors = (name != "worker" && stdio::kind(&errors) != stdio::Kind::Console)
            .then(|| errors.as_handle().try_clone_to_owned().ok())
            .flatten();
        let environment = Environment::system()?;
        let process = Process::spawn_as(account, program, args, environment, handles, errors, &job)
            .with_context(|| format!("start {name}"))?;
        Ok(Self {
            name,
            process,
            job,
            running: true,
        })
    }

    pub fn exited(&self) -> Result<bool> {
        Ok(!self.running || self.process.try_wait()?.is_some())
    }

    /// End the whole job and wait until Windows has removed its processes.
    pub fn stop(&mut self) {
        if !std::mem::take(&mut self.running) {
            return;
        }
        let code = self.process.try_wait().ok().flatten();
        let _ = self.job.terminate();
        let end = Instant::now() + Duration::from_secs(5);
        while self.job.active().is_ok_and(|n| n > 0) {
            if Instant::now() >= end {
                eprintln!("sgd supervise: {} still has processes", self.name);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        match code {
            Some(code) => eprintln!("sgd supervise: {} ended, code {code:#x}", self.name),
            None => eprintln!("sgd supervise: {} stopped", self.name),
        }
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        self.stop();
    }
}

fn supervise(
    mut listener: Role,
    [mut monitor, mut worker]: [Role; 2],
    mut heartbeat: Reader,
    limits: Limits,
) -> Result<()> {
    // The lifetime counts sleep. The watchdog must not, or every monitor
    // would look stalled right after the machine wakes.
    let end = now()? + limits.lifetime;
    let mut last_beat = wait::awake();
    loop {
        loop {
            match heartbeat.read(&mut [0; 64]) {
                Ok(0) => break,
                Ok(_) => last_beat = wait::awake(),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        let stalled = wait::awake().saturating_sub(last_beat) >= limits.watchdog;
        let over = now()? >= end || listener.exited()?;
        let unguarded = over || stalled || monitor.exited()?;
        if unguarded || worker.exited()? {
            worker.stop();
        }
        if unguarded {
            if stalled && monitor.running {
                eprintln!("sgd supervise: monitor missed its heartbeats");
            }
            monitor.stop();
        }
        // The listener outlives its worker to deliver buffered results.
        if over {
            listener.stop();
            return Ok(());
        }
        let mut handles = vec![listener.process.waitable()];
        for role in [&monitor, &worker] {
            if role.running {
                handles.push(role.process.waitable());
            }
        }
        // A heartbeat needs no wake of its own. Collect them every turn.
        wait::any(&handles, Some(TURN))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_winpal::process::resolve;

    fn cmd(name: &'static str, script: &str, handles: Vec<OwnedHandle>) -> Result<Role> {
        let env = Environment::login()?;
        let shell = resolve(
            "cmd".as_ref(),
            env.get("PATH").context("path")?,
            Path::new(r"C:\"),
        )?;
        let args = ["/d", "/c", script].map(OsString::from);
        Role::start(name, &Token::current()?, &shell, &args, handles)
    }

    fn sleep(seconds: u32) -> String {
        format!("ping -n {} 127.0.0.1 >nul", seconds + 1)
    }

    /// The worker starts a grandchild. Report how long the supervisor ran,
    /// and require that both jobs are empty afterwards.
    fn case(listener: u32, monitor: u32, watchdog: u64) -> Result<Duration> {
        let (heartbeat, beat) = Reader::pair(&pipe_token()?)?;
        // Nothing beats here, so the watchdog is always due in the end.
        let monitor = cmd("monitor", &sleep(monitor), vec![beat])?;
        let worker = cmd("worker", &format!("start /b {0} & {0}", sleep(60)), vec![])?;
        let listener = cmd("listener", &sleep(listener), vec![])?;
        let start = Instant::now();
        supervise(
            listener,
            [monitor, worker],
            heartbeat,
            Limits {
                watchdog: Duration::from_secs(watchdog),
                lifetime: Duration::from_secs(30),
            },
        )?;
        Ok(start.elapsed())
    }

    #[test]
    fn every_loss_ends_the_worker_and_the_listener_may_finish() -> Result<()> {
        // The listener exits, the monitor exits, and the monitor stalls.
        assert!(case(1, 60, 20)? < Duration::from_secs(15));
        assert!(case(3, 1, 20)? >= Duration::from_secs(2));
        assert!(case(4, 60, 1)? >= Duration::from_secs(3));
        Ok(())
    }

    #[test]
    fn stopping_a_role_ends_its_whole_tree() -> Result<()> {
        let mut role = cmd("worker", &format!("start /b {0} & {0}", sleep(60)), vec![])?;
        let end = Instant::now() + Duration::from_secs(20);
        while role.job.active()? < 2 {
            ensure!(Instant::now() < end, "no grandchild");
            std::thread::sleep(Duration::from_millis(10));
        }
        role.stop();
        assert_eq!(role.job.active()?, 0);
        assert!(role.exited()?);
        Ok(())
    }

    #[test]
    fn an_ordinary_account_cannot_supervise() {
        let plan = Plan {
            listener: "a".into(),
            monitor: "b".into(),
            login: "c".into(),
            subject: String::new(),
            seconds: 1,
            repeat: false,
            options: vec![],
        };
        if !identity::system().unwrap() {
            let error = run(plan).unwrap_err().to_string();
            assert!(error.contains("must run as SYSTEM"), "{error}");
        }
    }
}
