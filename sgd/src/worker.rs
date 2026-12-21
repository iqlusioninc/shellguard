//! Start and reap local workers, or consume a preassigned Linux worker.
//!
//! The PTY worker needs a fresh session and a controlling terminal before the
//! shell starts. Do that in an ordinary process, outside any post-fork hook.
//! The shell then uses Rust's normal exec-error channel. The listener accepts
//! only a complete success record, never EOF or a worker exit, as proof that
//! the worker launched the shell.
//!
//! # Who waits for whom?
//!
//! In ordinary mode the listener spawns a copy of `sgd` and owns its
//! [`Process`]. That worker spawns the shell and owns the shell's
//! [`Child`]. Each parent waits only for its direct child. The four-byte
//! launch record lets the listener recognize a foreground process group.
//! The listener never uses the reported shell PID to signal a process.
//!
//! Dropping a terminal closes the control connection. The worker can
//! then clean up the shell, and [`Reaper`] checks for worker exit on later
//! turns. Waiting synchronously in every destructor could stall unrelated
//! shells. Reaping the worker alone says nothing about its descendants.

use std::{
    cell::RefCell,
    io::{self, Read},
    net::Shutdown,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::PathBuf,
    process::{Child, Command},
    rc::Rc,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, FdFlag, fcntl},
    poll::{PollFd, PollFlags, poll},
    sys::signal::{SigSet, Signal, kill},
    sys::stat::{SFlag, fstat},
    unistd::Pid,
};

/// An inherited SIG_IGN for SIGCHLD can let the kernel reap a child
/// between try_wait and a numeric signal. Install a non-reaping handler
/// before the first spawn. Only Child waits consume status. The flag is
/// deliberately advisory and the handler resets on exec.
pub fn keep_exit_status() -> io::Result<()> {
    static CHANGED: AtomicBool = AtomicBool::new(false);
    signal_hook::flag::register(nix::libc::SIGCHLD, &CHANGED)?;
    Ok(())
}

// Reserve a second set of slots for workers that are still shutting down.
// An uninterruptible wait must exhaust a fixed budget, never grow a thread
// or process queue without bound.
const SLOTS: usize = shellguard_protocol::MAX_SHELLS + 1;
const GRACE: Duration = Duration::from_millis(500);

/// Shared by all local jobs on the listener thread. Cloning this handle
/// shares the cleanup budget and, on Linux, any one-use launch slot.
#[derive(Clone, Default)]
pub struct Reaper(Rc<RefCell<Retired>>);

#[derive(Default)]
struct Retired {
    children: Vec<(Child, Instant)>,
    #[cfg(target_os = "linux")]
    launch: Launch,
}

// Every clone (including a command reservation) shares the same slot.
// Spending it is irreversible, even on a send error or lost startup ACK.
#[cfg(target_os = "linux")]
#[derive(Default)]
enum Launch {
    #[default]
    Local,
    Ready(crate::slot::Slot),
    Spent,
}

impl Retired {
    fn poll(&mut self) {
        self.children.retain_mut(|(child, since)| {
            match child.try_wait() {
                Ok(Some(_)) => return false,
                // Auto-reap or a competing waiter can leave a stale handle.
                // Nothing else can be collected from it.
                Err(e) if e.raw_os_error() == Some(nix::libc::ECHILD) => return false,
                // Escalate only while the child is known to be unreaped.
                Ok(None) if since.elapsed() >= GRACE => {
                    let _ = child.kill();
                }
                _ => {}
            }
            true
        });
    }
}

impl Drop for Retired {
    fn drop(&mut self) {
        // Only the last reference, after all sessions have gone away, can
        // get here. Give workers a bounded chance to reap their children.
        let start = Instant::now();
        while !self.children.is_empty() && start.elapsed() < 2 * GRACE {
            self.poll();
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(target_os = "linux")]
impl Reaper {
    pub fn with_slot(slot: crate::slot::Slot) -> Self {
        let reaper = Self::default();
        reaper.0.borrow_mut().launch = Launch::Ready(slot);
        reaper
    }

    pub fn split(&self) -> bool {
        !matches!(self.0.borrow().launch, Launch::Local)
    }

    pub fn spent(&self) -> bool {
        matches!(self.0.borrow().launch, Launch::Spent)
    }

    pub fn allows_deadline(&self, end: Duration) -> bool {
        match &self.0.borrow().launch {
            Launch::Local => true,
            Launch::Ready(slot) => slot.covers(end),
            Launch::Spent => false,
        }
    }

    /// Move the preassigned worker to its only caller. Every later check
    /// sees a spent slot even if no success record ever comes back.
    pub fn take_slot(&self) -> Result<crate::slot::Slot> {
        let mut state = self.0.borrow_mut();
        match std::mem::replace(&mut state.launch, Launch::Spent) {
            Launch::Ready(slot) => Ok(slot),
            other => {
                state.launch = other;
                anyhow::bail!("no worker slot")
            }
        }
    }
}

impl Reaper {
    #[cfg(not(target_os = "linux"))]
    pub fn spent(&self) -> bool {
        false
    }

    pub fn poll(&self) {
        self.0.borrow_mut().poll();
    }

    /// Start a local helper. Bound the number of unfinished cleanups
    /// before admitting another job that might itself need cleanup.
    pub fn start(&self, mut cmd: Command) -> Result<Process> {
        #[cfg(target_os = "linux")]
        ensure!(!self.split(), "local launch forbidden for privsep listener");
        self.poll();
        ensure!(
            self.0.borrow().children.len() < SLOTS,
            "worker cleanup backlog"
        );

        // Each worker gets a separate socket. A complete startup reply
        // must arrive on the socket paired with this particular spawn.
        let (control, peer) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(2));
        control.set_read_timeout(timeout)?;
        control.set_write_timeout(timeout)?;
        let child = cmd.stdin(OwnedFd::from(peer)).spawn()?;
        Ok(Process {
            child: Some(child),
            control,
            reaper: self.clone(),
        })
    }
}

/// The listener owns the control socket. Closing it requests cleanup even
/// when startup fails before the worker has confirmed a successful exec.
pub struct Process {
    child: Option<Child>,
    pub control: UnixStream,
    reaper: Reaper,
}

impl Process {
    pub fn exited(&mut self) -> io::Result<bool> {
        Ok(!still_running(self.child.as_mut().expect("live worker"))?)
    }

    #[cfg(test)]
    pub fn pid(&self) -> Pid {
        Pid::from_raw(self.child.as_ref().unwrap().id() as i32)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.control.shutdown(Shutdown::Both);
        let Some(mut child) = self.child.take() else {
            return;
        };
        match still_running(&mut child) {
            Ok(false) => return,
            Err(e) if e.raw_os_error() == Some(nix::libc::ECHILD) => return,
            Ok(true) => {
                // Wake a stopped worker to service control EOF and clean up
                // its own group before escalation. Never resume the job.
                let _ = kill(Pid::from_raw(child.id() as i32), Signal::SIGCONT);
            }
            Err(_) => {} // Defer another wait attempt. No signal on error.
        }

        // Transfer the wait itself to the reaper. The timestamp starts
        // the grace period for the worker to notice the closed socket.
        self.reaper
            .0
            .borrow_mut()
            .children
            .push((child, Instant::now()));
    }
}

/// The launcher has already installed and verified its local policy.
/// Propagate an explicit opt-out across our own private re-execs. The
/// irreversible kernel bit alone only propagates the enabled case.
pub fn reexec(role: &str) -> Result<Command> {
    let mut cmd = Command::new(executable()?);
    cmd.arg(role);
    #[cfg(target_os = "linux")]
    if !rustix::thread::no_new_privs()? {
        cmd.arg("--no-new-privs=false");
    }
    Ok(cmd)
}

/// A local PTY worker and the shell PID it reported after launch.
pub struct Worker {
    process: Process,
    shell: u32,
}

impl Worker {
    pub fn command() -> Result<Command> {
        let mut cmd = reexec("pty-worker")?;
        cmd.env_clear();
        Ok(cmd)
    }

    pub fn start(mut cmd: Command, slave: OwnedFd, reaper: &Reaper) -> Result<Self> {
        // fd 0 is a private bidirectional control channel. fd 1 is the PTY.
        // The worker retains the daemon's stderr for setup diagnostics.
        cmd.stdout(slave);
        let mut process = reaper.start(cmd)?;

        // Only the worker can answer on this endpoint. A short record
        // fails startup, which drops Process and requests cleanup.
        let mut record = [0; 4];
        process
            .control
            .read_exact(&mut record)
            .context("PTY worker did not confirm shell launch")?;
        Ok(Self {
            process,
            shell: u32::from_be_bytes(record),
        })
    }

    pub fn exited(&mut self) -> io::Result<bool> {
        self.process.exited()
    }

    pub fn owns_group(&self, group: u32) -> bool {
        // A job-control shell can start its own process group or remain
        // in the foreground group created by the session leader.
        group == self.shell || group == self.process.child.as_ref().expect("live worker").id()
    }
}

/// Call before starting threads or spawning a child. The service manager
/// may have passed descriptors that must never reach a shell or command.
pub fn close_on_exec() -> Result<()> {
    for entry in std::fs::read_dir("/dev/fd")? {
        let name = entry?.file_name();
        let fd: i32 = name.to_str().context("invalid descriptor")?.parse()?;
        if fd > 2 {
            // Some /dev/fd implementations list unused descriptor numbers.
            match fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)) {
                Ok(_) | Err(Errno::EBADF) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

pub fn control() -> Result<io::Stdin> {
    let control = io::stdin();
    let mode = fstat(control.as_raw_fd())?.st_mode;
    ensure!(
        mode & SFlag::S_IFMT.bits() == SFlag::S_IFSOCK.bits(),
        "expected a worker control socket"
    );
    Ok(control)
}

/// Only a successful wait reporting a live child allows numeric signals.
/// This requires normal SIGCHLD handling and sole ownership of the wait.
pub fn still_running(child: &mut Child) -> io::Result<bool> {
    loop {
        match child.try_wait() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result.map(|status| status.is_none()),
        }
    }
}

/// Run inside the local PTY worker. Start a new Unix session before
/// acquiring its controlling terminal. The shell inherits that terminal
/// and can hand it to foreground jobs.
pub fn run(interactive: bool, grant: crate::handshake::Validity) -> Result<()> {
    let control = control()?;
    let tty = io::stdout();
    let shell = std::env::var_os("SHELL").context("missing local shell")?;
    rustix::process::setsid()?;
    rustix::process::ioctl_tiocsctty(&tty)?;

    close_on_exec()?;

    // Replacing fd 0 also keeps the listener's control socket out of the
    // shell. No shell or PTY output can produce a startup acknowledgment.
    let mut cmd = Command::new(shell);
    if interactive {
        cmd.arg("-i");
    }
    cmd.stdin(tty.as_fd().try_clone_to_owned()?)
        .stderr(tty.as_fd().try_clone_to_owned()?);
    ensure!(grant.live(), "expired shell grant");
    let mut child = cmd.spawn().context("exec shell")?;

    let result = supervise(&control, &mut child);
    if still_running(&mut child)? {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn supervise(control: &io::Stdin, child: &mut Child) -> Result<()> {
    // The child initially shares the worker's foreground group. Leave the
    // shell's signal mask intact and shield only its waiting parent from
    // terminal-generated signals once the child has inherited the PTY.
    let mut mask = SigSet::empty();
    for signal in [Signal::SIGINT, Signal::SIGQUIT, Signal::SIGTSTP] {
        mask.add(signal);
    }
    mask.thread_block()?;

    // Complete the launch record only once the worker can safely wait
    // through the first Ctrl-C. The listener reads the whole record.
    let pid = child.id().to_be_bytes();
    ensure!(
        rustix::io::retry_on_intr(|| rustix::io::write(control, &pid))? == pid.len(),
        "short shell startup reply"
    );

    // The listener sends no data. Closure (including daemon exit) or any
    // unexpected input on this socket ends the worker's sole assignment.
    let mut fds = [PollFd::new(control.as_fd(), PollFlags::POLLIN)];
    while child.try_wait()?.is_none() {
        match poll(&mut fds, 25u16) {
            Ok(0) | Err(Errno::EINTR) => continue,
            Ok(_) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(not(test))]
pub fn executable() -> io::Result<PathBuf> {
    std::env::current_exe()
}

// Unit tests run under libtest, so current_exe() is the test harness.
// Build the real worker once, just as the client integration tests do.
#[cfg(test)]
pub fn executable() -> Result<PathBuf> {
    use std::sync::OnceLock;
    static WORKER: OnceLock<PathBuf> = OnceLock::new();
    Ok(WORKER
        .get_or_init(|| {
            if let Some(path) = std::env::var_os("SHELLGUARD_TEST_SGD") {
                return PathBuf::from(path)
                    .canonicalize()
                    .expect("SHELLGUARD_TEST_SGD");
            }
            let harness = std::env::current_exe().expect("test executable");
            let profile = harness
                .ancestors()
                .find(|p| p.ends_with("debug") || p.ends_with("release"))
                .expect("Cargo profile");
            let mut cmd = Command::new(env!("CARGO"));
            cmd.args([
                "build",
                "--locked",
                "-p",
                "sgd",
                "--bin",
                "sgd",
                "--target-dir",
            ])
            .arg(profile.parent().unwrap());
            if profile.ends_with("release") {
                cmd.arg("--release");
            }
            assert!(cmd.status().expect("build sgd").success());
            profile.join("sgd")
        })
        .clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reaped_child_neither_authorizes_signals_nor_occupies_a_slot() -> Result<()> {
        use nix::{sys::wait::waitpid, unistd::Pid};

        let reaper = Reaper::default();
        let mut process = reaper.start(Command::new("true"))?;
        let child = process.child.as_mut().unwrap();
        // Simulate a competing waiter without changing process-wide signal
        // dispositions or ever sending a signal to a stale PID.
        waitpid(Pid::from_raw(child.id() as i32), None)?;
        assert_eq!(
            still_running(child).unwrap_err().raw_os_error(),
            Some(nix::libc::ECHILD)
        );
        // Simulate losing wait ownership after the worker was queued too.
        let stale = process.child.take().unwrap();
        reaper.0.borrow_mut().children.push((stale, Instant::now()));
        reaper.poll();
        assert!(reaper.0.borrow().children.is_empty());
        Ok(())
    }

    #[test]
    fn stalled_workers_have_a_bounded_backlog_and_are_reaped() -> Result<()> {
        let reaper = Reaper::default();
        let slow = || {
            let mut cmd = Command::new("sleep");
            cmd.arg("8");
            cmd
        };
        for _ in 0..SLOTS {
            drop(reaper.start(slow())?);
        }
        assert!(reaper.start(slow()).is_err());
        // Move only the escalation clock. The children ignore socket EOF.
        for (_, since) in &mut reaper.0.borrow_mut().children {
            *since -= GRACE;
        }
        let start = Instant::now();
        while !reaper.0.borrow().children.is_empty() {
            reaper.poll();
            ensure!(
                start.elapsed() < Duration::from_secs(2),
                "workers were not reaped"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
}
