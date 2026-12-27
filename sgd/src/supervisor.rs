//! Provision and supervise one privilege-separated slot on macOS.
//!
//! On Linux systemd starts the three services, connects them and stops the
//! worker's control group. `launchd` can do none of that for a group of
//! processes. This small root process takes its place. It parses no network
//! data, opens no keys and accepts no requests. `launchd` starts it again
//! for a fresh slot after it exits.
//!
//! 1. Check the accounts and that nobody but root can replace this binary.
//! 2. Create the two private socket pairs and a heartbeat pipe. Start the
//!    monitor, worker and listener, each under its own account.
//! 3. Stop the worker's processes as soon as the listener or the monitor
//!    exits, or the monitor misses its heartbeats. Stop everything a while
//!    after the lifetime ceiling, or on SIGTERM.
//!
//! macOS has no control groups. [`Tree`] freezes every process in the
//! worker's session and every descendant before it kills them. A program
//! that already detached into its own session with no living ancestor
//! escapes. `--dedicated-login` closes this gap by also killing every other
//! process of the login account.

use crate::worker::{self, ChildEvents};
use anyhow::{Context, Result, ensure};
use nix::{
    sys::signal::{Signal, kill},
    unistd::{Pid, User, getsid},
};
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::{FdFlags, fcntl_setfd},
    net::{AddressFamily, SocketFlags, SocketType, socketpair},
    process::{WaitId, WaitIdOptions, waitid},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::File,
    io::{ErrorKind, Read},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(4);
/// A listener keeps a finished result for five minutes. Allow for that.
const RETENTION: Duration = Duration::from_secs(330);
const TURN: Duration = Duration::from_millis(500);

/// Local policy, fixed before anything starts.
pub(crate) struct Plan {
    pub listener: String,
    pub monitor: String,
    pub login: String,
    pub tty_gid: u32,
    pub subject: String,
    pub seconds: u32,
    pub dedicated: bool,
    pub options: Vec<OsString>,
}

struct Account {
    uid: u32,
    gid: u32,
}

fn account(name: &str) -> Result<Account> {
    let user = User::from_name(name)?.with_context(|| format!("unknown account {name}"))?;
    ensure!(
        user.name == name && !user.uid.is_root() && user.gid.as_raw() != 0,
        "{name} must be an unprivileged account"
    );
    Ok(Account {
        uid: user.uid.as_raw(),
        gid: user.gid.as_raw(),
    })
}

/// Everything here runs as root or under another account. Refuse a binary
/// that a login user could have replaced, for example one built by Cargo.
fn trusted_program() -> Result<PathBuf> {
    let program = std::env::current_exe()?.canonicalize()?;
    for path in program.ancestors() {
        let m = path.metadata()?;
        ensure!(
            m.uid() == 0 && m.mode() & 0o022 == 0,
            "{} must belong to root and be writable only by root",
            path.display()
        );
    }
    Ok(program)
}

/// `chroot` is part of the system. With `/` as the new root it only drops
/// privileges: first the group list, then the group, then the user.
fn drop_to(program: &Path, account: &Account, group: Option<u32>) -> Command {
    let mut cmd = Command::new("/usr/sbin/chroot");
    let mut groups = account.gid.to_string();
    if let Some(extra) = group {
        groups.push_str(&format!(",{extra}"));
    }
    cmd.args(["-u", &account.uid.to_string()])
        .args(["-g", &account.gid.to_string()])
        .args(["-G", &groups, "/"])
        .arg(program)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    cmd
}

fn sockets() -> Result<(OwnedFd, OwnedFd)> {
    let pair = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::empty(),
        None,
    )?;
    for fd in [&pair.0, &pair.1] {
        fcntl_setfd(fd, FdFlags::CLOEXEC)?;
    }
    Ok(pair)
}

pub(crate) fn run(plan: Plan) -> Result<()> {
    use nix::unistd::Uid;
    ensure!(
        Uid::effective().is_root() && Uid::current().is_root(),
        "supervise must run as root, normally from launchd"
    );
    worker::keep_exit_status()?;
    worker::close_on_exec()?;
    let program = trusted_program()?;
    let (listener, monitor, login) = (
        account(&plan.listener)?,
        account(&plan.monitor)?,
        account(&plan.login)?,
    );
    let uids = BTreeSet::from([listener.uid, monitor.uid, login.uid]);
    let gids = BTreeSet::from([listener.gid, monitor.gid, login.gid, plan.tty_gid]);
    ensure!(
        uids.len() == 3 && gids.len() == 4 && plan.tty_gid != 0,
        "supervise needs three accounts with distinct primary groups and a separate tty group"
    );
    let tty = plan.tty_gid.to_string();

    let (guard, slot) = sockets()?;
    let (clock, timer) = sockets()?;
    let (heartbeat, beat) = std::io::pipe()?;
    let mut monitor_cmd = drop_to(&program, &monitor, None);
    monitor_cmd
        .args(["slot-monitor", "--listener", &plan.listener])
        .args(["--max-seconds", &plan.seconds.to_string()])
        .stdin(timer)
        .stdout(beat);
    let mut worker_cmd = drop_to(&program, &login, Some(plan.tty_gid));
    worker_cmd
        .args(["slot-worker", "--listener", &plan.listener])
        .args(["--tty-gid", &tty])
        .stdin(slot);
    let mut listener_cmd = drop_to(&program, &listener, Some(plan.tty_gid));
    listener_cmd
        .args(&plan.options)
        .args(["privsep", "--login", &plan.login, "--tty-gid", &tty])
        .args(["--monitor", &plan.monitor, "--subject", &plan.subject])
        .stdin(guard)
        .stdout(clock);

    let limits = Limits {
        watchdog: WATCHDOG,
        lifetime: Duration::from_secs(plan.seconds.into()) + RETENTION,
        dedicated: plan.dedicated.then_some(login),
    };
    supervise(
        [listener_cmd, monitor_cmd, worker_cmd],
        heartbeat.into(),
        limits,
    )
}

struct Limits {
    watchdog: Duration,
    lifetime: Duration,
    dedicated: Option<Account>,
}

/// One direct child. Keep an exited one unreaped until its cleanup is
/// done, so that its process and session IDs cannot be reused meanwhile.
struct Role {
    name: &'static str,
    child: Option<Child>,
}

impl Role {
    fn pid(&self) -> Option<Pid> {
        self.child
            .as_ref()
            .map(|child| Pid::from_raw(child.id() as i32))
    }

    /// On macOS this is also true for a stopped child. `waitid` reports one
    /// there even when asked only for exited children. Treat it as lost. A
    /// stopped role cannot do its part, and the caller kills it at once.
    fn exited(&self) -> Result<bool> {
        let Some(child) = &self.child else {
            return Ok(true);
        };
        let pid = rustix::process::Pid::from_child(child);
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        Ok(waitid(WaitId::Pid(pid), options)?.is_some())
    }

    /// Kill and collect a role that has no children of its own.
    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            match child.wait() {
                Ok(status) => eprintln!("sgd supervise: {} ended, {status}", self.name),
                Err(e) => eprintln!("sgd supervise: {} lost, {e}", self.name),
            }
        }
    }
}

/// Dropping this on any error path stops all three roles.
struct Roles {
    listener: Role,
    monitor: Role,
    worker: Role,
    dedicated: Option<Account>,
}

impl Roles {
    fn stop_worker(&mut self) {
        if let Some(pid) = self.worker.pid() {
            if let Err(e) = Tree::new(pid).kill() {
                eprintln!("sgd supervise: incomplete worker cleanup, {e:#}");
            }
            self.worker.stop();
            if let Some(login) = &self.dedicated {
                let result = Command::new("/bin/kill")
                    .args(["-KILL", "-1"])
                    .uid(login.uid)
                    .gid(login.gid)
                    .stderr(Stdio::null())
                    .status();
                if let Err(e) = result {
                    eprintln!("sgd supervise: could not clear the login account, {e}");
                }
            }
        }
    }
}

impl Drop for Roles {
    fn drop(&mut self) {
        self.listener.stop();
        self.stop_worker();
        self.monitor.stop();
    }
}

fn supervise(commands: [Command; 3], heartbeat: OwnedFd, limits: Limits) -> Result<()> {
    let terminated = Arc::new(AtomicBool::new(false));
    for signal in [Signal::SIGTERM, Signal::SIGINT] {
        signal_hook::flag::register(signal as i32, terminated.clone())?;
    }
    let events = ChildEvents::new()?;
    fcntl_setfl(&heartbeat, fcntl_getfl(&heartbeat)? | OFlags::NONBLOCK)?;
    let mut heartbeat = Some(File::from(heartbeat));
    let role = |name| Role { name, child: None };
    let mut roles = Roles {
        listener: role("listener"),
        monitor: role("monitor"),
        worker: role("worker"),
        dedicated: limits.dedicated,
    };
    // The monitor starts its ceiling first. Dropping each command closes
    // our copies of its channel ends, so a peer's exit is visible as EOF.
    let [mut listener, mut monitor, mut worker] = commands;
    roles.monitor.child = Some(monitor.spawn().context("start monitor")?);
    drop(monitor);
    roles.worker.child = Some(worker.spawn().context("start worker")?);
    drop(worker);
    roles.listener.child = Some(listener.spawn().context("start listener")?);
    drop(listener);

    // The lifetime counts sleep. The watchdog must not, or every monitor
    // would look stalled right after the machine wakes.
    let end = crate::pipe_worker::now()? + limits.lifetime;
    let mut last_beat = Instant::now();
    loop {
        let stalled = last_beat.elapsed() >= limits.watchdog;
        let over = terminated.load(Ordering::SeqCst) || crate::pipe_worker::now()? >= end;
        let listener_gone = over || roles.listener.exited()?;
        let monitor_gone = listener_gone || stalled || roles.monitor.exited()?;
        if monitor_gone || roles.worker.exited()? {
            roles.stop_worker();
        }
        if monitor_gone {
            if stalled && roles.monitor.child.is_some() {
                eprintln!("sgd supervise: monitor missed its heartbeats");
            }
            roles.monitor.stop();
            heartbeat = None;
        }
        // The listener outlives its worker to deliver buffered results.
        if listener_gone {
            return Ok(());
        }
        let ready = events.wait(
            heartbeat.as_ref().map(AsFd::as_fd),
            None,
            worker::poll_timeout(TURN),
        )?;
        if ready && let Some(pipe) = &mut heartbeat {
            match pipe.read(&mut [0; 64]) {
                Ok(0) => heartbeat = None,
                Ok(_) => last_beat = Instant::now(),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// The worker's session and all descendants. The caller keeps the worker
/// itself unreaped, which reserves its process and session ID.
struct Tree {
    root: Pid,
    list: fn() -> Result<BTreeMap<i32, i32>>,
}

impl Tree {
    /// A job can exhaust the very resources that a lookup needs.
    const RETRIES: u32 = 20;
    const PAUSE: Duration = Duration::from_millis(50);

    fn new(root: Pid) -> Self {
        Self {
            root,
            list: Self::table,
        }
    }

    /// Process IDs with their parents, straight from the kernel.
    fn table() -> Result<BTreeMap<i32, i32>> {
        let output = Command::new("/bin/ps")
            .args(["-axo", "pid=,ppid="])
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .context("list processes")?;
        ensure!(output.status.success(), "cannot list processes");
        std::str::from_utf8(&output.stdout)?
            .lines()
            .map(|line| {
                let mut ids = line.split_whitespace().map(str::parse);
                let (Some(pid), Some(parent)) = (ids.next(), ids.next()) else {
                    anyhow::bail!("malformed process list");
                };
                Ok((pid?, parent?))
            })
            .collect()
    }

    fn members(&self) -> Result<BTreeSet<i32>> {
        let root = self.root.as_raw();
        let table = (self.list)()?;
        let mut found = BTreeSet::from([root]);
        for &pid in table.keys() {
            if pid > 1 && getsid(Some(Pid::from_raw(pid))) == Ok(self.root) {
                found.insert(pid);
            }
        }
        loop {
            let before = found.len();
            for (&pid, parent) in &table {
                if pid > 1 && found.contains(parent) {
                    found.insert(pid);
                }
            }
            if found.len() == before {
                return Ok(found);
            }
        }
    }

    /// Retry a failed lookup while the known members stay stopped. As a last
    /// resort kill those, which can free what the lookup needs, and try once
    /// more. The unreaped root still identifies the rest of its session.
    fn kill(&self) -> Result<()> {
        let mut stopped = BTreeSet::new();
        for _ in 0..Self::RETRIES {
            if self.sweep(&mut stopped).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Self::PAUSE);
        }
        stopped.insert(self.root.as_raw());
        for &pid in &stopped {
            let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        std::thread::sleep(Self::PAUSE);
        self.sweep(&mut BTreeSet::new())
    }

    /// Stop every member until no new one appears. A stopped process cannot
    /// fork, so the list is then complete. Kill them all together.
    fn sweep(&self, stopped: &mut BTreeSet<i32>) -> Result<()> {
        for _ in 0..50 {
            let members = self.members()?;
            let new: Vec<_> = members.difference(stopped).copied().collect();
            if new.is_empty() {
                break;
            }
            for pid in new {
                let _ = kill(Pid::from_raw(pid), Signal::SIGSTOP);
                stopped.insert(pid);
            }
        }
        // Look up membership again right before the signals.
        for pid in self.members()?.union(&BTreeSet::from([self.root.as_raw()])) {
            let _ = kill(Pid::from_raw(*pid), Signal::SIGKILL);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        cmd
    }

    /// Run three scripts. The worker script writes PIDs to `$1` and gets a
    /// session of its own from its first command, like the real one. The
    /// monitor script can read them there.
    fn case(listener: &str, monitor: &str, watchdog: u64) -> Result<Duration> {
        let temp = tempfile::tempdir()?;
        let log = temp.path().join("pids");
        File::create(&log)?;
        let (heartbeat, beat) = std::io::pipe()?;
        let mut monitor = sh(monitor);
        monitor.arg("sh").arg(&log).stdout(beat);
        let mut worker = sh(
            // An interactive shell puts background jobs in their own groups.
            "set -m; sleep 60 & echo $! >> \"$1\"; (sleep 60 & echo $! >> \"$1\"; wait) & \
             echo $! >> \"$1\"; echo $$ >> \"$1\"; wait",
        );
        worker.arg("sh").arg(&log);
        let start = Instant::now();
        supervise(
            [sh(listener), monitor, worker],
            heartbeat.into(),
            Limits {
                watchdog: Duration::from_secs(watchdog),
                lifetime: Duration::from_secs(30),
                dedicated: None,
            },
        )?;
        let pids = std::fs::read_to_string(&log)?;
        assert_eq!(pids.lines().count(), 4, "{pids:?}");
        for pid in pids.lines() {
            // An orphan is reaped by init, perhaps a moment later.
            let end = Instant::now() + Duration::from_secs(5);
            while running(pid)? {
                ensure!(Instant::now() < end, "process {pid} survived");
                thread::sleep(Duration::from_millis(10));
            }
        }
        Ok(start.elapsed())
    }

    fn running(pid: &str) -> Result<bool> {
        let output = Command::new("/bin/ps")
            .args(["-o", "stat=", "-p", pid])
            .output()?;
        let state = String::from_utf8(output.stdout)?;
        Ok(!state.trim().is_empty() && !state.trim().starts_with('Z'))
    }

    const BEATING: &str = "while echo; do sleep 0.2; done";

    /// A stopped monitor ends the worker at once on macOS and after the
    /// missed heartbeats elsewhere. Neither may wait for the listener.
    #[test]
    fn a_stopped_monitor_is_a_lost_monitor() -> Result<()> {
        let start = Instant::now();
        let mut monitor = Role {
            name: "monitor",
            child: Some(sh("kill -STOP $$; sleep 60").spawn()?),
        };
        let pid = monitor.pid().context("monitor")?.to_string();
        let state = || -> Result<String> {
            let output = Command::new("/bin/ps")
                .args(["-o", "stat=", "-p", &pid])
                .output()?;
            Ok(String::from_utf8(output.stdout)?.trim().to_owned())
        };
        while !state()?.starts_with('T') {
            ensure!(start.elapsed() < Duration::from_secs(5), "not stopped");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(monitor.exited()?, cfg!(target_os = "macos"));
        monitor.stop();
        assert!(monitor.exited()?);

        // Beat until the worker has listed all its processes.
        let monitor = "while echo; [ $(wc -l <\"$1\") -lt 4 ]; do sleep 0.1; done; \
                       kill -STOP $$; sleep 60";
        let took = case("sleep 3", monitor, 1)?;
        assert!(took >= Duration::from_secs(2) && took < Duration::from_secs(15));
        Ok(())
    }

    /// Lookups fail at first, after the first stop, or until members die.
    #[test]
    fn a_failed_process_list_does_not_spare_the_job() -> Result<()> {
        use std::{cell::Cell, os::unix::process::CommandExt};
        thread_local! {
            static CALLS: Cell<u32> = const { Cell::new(0) };
            static FAIL: Cell<(u32, u32)> = const { Cell::new((0, 0)) };
        }
        fn list() -> Result<BTreeMap<i32, i32>> {
            let call = CALLS.replace(CALLS.get() + 1);
            let (from, to) = FAIL.get();
            ensure!(!(from..to).contains(&call), "no process list");
            Tree::table()
        }
        for (fail, works) in [
            ((0, 3), true),
            ((1, 4), true),
            ((1, 1 + Tree::RETRIES), true),
            ((0, u32::MAX), false),
        ] {
            CALLS.set(0);
            FAIL.set(fail);
            let temp = tempfile::tempdir()?;
            let log = temp.path().join("pid");
            let mut root = sh("set -m; sleep 60 & echo $! > \"$1\"; wait");
            // Signals must not reach the test runner's own group.
            root.arg("sh").arg(&log).process_group(0);
            let root = root.spawn()?;
            let pid = Pid::from_raw(root.id() as i32);
            let mut root = Role {
                name: "worker",
                child: Some(root),
            };
            let end = Instant::now() + Duration::from_secs(5);
            let child = loop {
                let text = std::fs::read_to_string(&log).unwrap_or_default();
                if text.ends_with('\n') {
                    break text.trim().to_owned();
                }
                ensure!(Instant::now() < end, "the job did not start");
                thread::sleep(Duration::from_millis(5));
            };
            let result = Tree { root: pid, list }.kill();
            assert_eq!(result.is_ok(), works, "{fail:?}: {result:?}");
            while !root.exited()? {
                ensure!(Instant::now() < end, "{fail:?}: the root survived");
                thread::sleep(Duration::from_millis(5));
            }
            root.stop();
            if !works {
                kill(Pid::from_raw(child.parse()?), Signal::SIGKILL)?;
            }
            while running(&child)? {
                ensure!(Instant::now() < end, "{fail:?}: a descendant survived");
                thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(())
    }

    #[test]
    fn every_loss_stops_the_whole_worker_tree() -> Result<()> {
        // The listener exits, the monitor exits, and the monitor stalls.
        // In the last two the listener stays up to deliver its results.
        assert!(case("sleep 1", BEATING, 10)? < Duration::from_secs(8));
        assert!(case("sleep 3", "sleep 1", 10)? >= Duration::from_secs(3));
        assert!(case("sleep 4", "exec sleep 60", 1)? >= Duration::from_secs(4));
        Ok(())
    }

    #[test]
    fn a_program_that_others_can_replace_is_refused() {
        // The test binary itself lives in a user's build directory.
        if !nix::unistd::Uid::current().is_root() {
            assert!(trusted_program().is_err());
        }
    }
}
