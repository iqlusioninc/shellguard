//! Start an unprivileged PTY worker under the daemon's own UID.
//!
//! The worker needs a fresh session and a controlling terminal before the
//! shell starts. Do that in an ordinary process, outside any post-fork hook.
//! The shell then uses Rust's normal exec-error channel. The listener accepts
//! only a complete success record, never EOF or a worker exit, as proof that
//! the worker launched the shell.

use std::{
    io::{self, Read},
    net::Shutdown,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::PathBuf,
    process::{Child, Command},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, FdFlag, fcntl},
    poll::{PollFd, PollFlags, poll},
    sys::signal::{SigSet, Signal},
    sys::stat::{SFlag, fstat},
};

pub struct Worker {
    process: Child,
    control: UnixStream,
    shell: u32,
}

impl Worker {
    pub fn command() -> Result<Command> {
        let mut cmd = Command::new(executable()?);
        cmd.arg("pty-worker").env_clear();
        Ok(cmd)
    }

    pub fn start(mut cmd: Command, slave: OwnedFd) -> Result<Self> {
        // fd 0 is a private bidirectional control channel. fd 1 is the PTY.
        // The worker retains the daemon's stderr for setup diagnostics.
        let (mut control, peer) = UnixStream::pair()?;
        control.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut process = cmd.stdin(OwnedFd::from(peer)).stdout(slave).spawn()?;
        drop(cmd);

        // A failed exec or incomplete startup must never allocate a slot.
        // Reap a failed worker here, before returning the error to login.
        let mut record = [0; 4];
        if let Err(error) = control.read_exact(&mut record) {
            drop(control);
            let _ = process.kill();
            let _ = process.wait();
            return Err(error).context("PTY worker did not confirm shell launch");
        }
        Ok(Self {
            process,
            control,
            shell: u32::from_be_bytes(record),
        })
    }

    pub fn exited(&mut self) -> io::Result<bool> {
        Ok(self.process.try_wait()?.is_some())
    }

    pub fn owns_group(&self, group: u32) -> bool {
        // A job-control shell can start its own process group or remain
        // in the foreground group created by the session leader.
        group == self.shell || group == self.process.id()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Control EOF tells the worker to stop and reap its direct child.
        let _ = self.control.shutdown(Shutdown::Both);
        let _ = self.process.wait();
    }
}

pub fn run(interactive: bool) -> Result<()> {
    let control = io::stdin();
    let tty = io::stdout();
    let mode = fstat(control.as_raw_fd())?.st_mode;
    ensure!(
        mode & SFlag::S_IFMT.bits() == SFlag::S_IFSOCK.bits(),
        "expected a worker control socket"
    );
    let shell = std::env::var_os("SHELL").context("missing local shell")?;
    rustix::process::setsid()?;
    rustix::process::ioctl_tiocsctty(&tty)?;

    // A service manager could have left unrelated descriptors open.
    // Mark them in this single-threaded worker *before* spawn, so the
    // shell inherits only stdio and we cannot touch Rust's exec pipe.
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

    // Replacing fd 0 also keeps the listener's control socket out of the
    // shell. No shell or PTY output can produce a startup acknowledgment.
    let mut cmd = Command::new(shell);
    if interactive {
        cmd.arg("-i");
    }
    let mut child = cmd
        .stdin(tty.as_fd().try_clone_to_owned()?)
        .stderr(tty.as_fd().try_clone_to_owned()?)
        .spawn()
        .context("exec shell")?;

    let result = supervise(&control, &mut child);
    if !matches!(child.try_wait(), Ok(Some(_))) {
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
    let pid = child.id().to_be_bytes();
    ensure!(
        rustix::io::write(control, &pid)? == pid.len(),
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
fn executable() -> io::Result<PathBuf> {
    std::env::current_exe()
}

// Unit tests run under libtest, so current_exe() is the test harness.
// Build the real worker once, just as the client integration tests do.
#[cfg(test)]
fn executable() -> Result<PathBuf> {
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
