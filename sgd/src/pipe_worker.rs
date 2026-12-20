//! Run one command in a new session without a controlling terminal.
//!
//! The listener sends the signed command description and original limits
//! over a private socket. Only a successful spawn returns three pipe ends.
//! The worker then watches for cancellation and enforces the deadline even
//! while the listener is busy. Neither control record passes through a pipe.

#[cfg(target_os = "linux")]
pub mod launch;

use crate::{handshake::Validity, terminal, worker};
use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, poll},
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::{FdFlags, fcntl_setfd, retry_on_intr},
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    },
    time::{ClockId, clock_gettime},
};
use shellguard_protocol::pipe::{self, Exit};
use std::{
    fs::File,
    io::{IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    ops::Range,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

// These records are private to copies of the same executable. The
// fixed header fits the maximum job name, digest, length, and clock values.
// The argv bytes follow separately, bounded by the signed length.
type Request = (pipe::Command, Range<u64>, Duration);
const HEADER: usize = 128;
const STARTED: u8 = 1;
const RESULT: usize = 2;

fn monotonic() -> Result<Duration> {
    Ok(clock_gettime(ClockId::Monotonic).try_into()?)
}

pub struct Pipes {
    worker: worker::Process,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
}

impl Pipes {
    pub fn start(
        reaper: &worker::Reaper,
        spec: pipe::Command,
        argv: &[u8],
        grant: &Validity,
        deadline: Instant,
    ) -> Result<Self> {
        let mut cmd = Command::new(worker::executable()?);
        cmd.arg("pipe-worker")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        terminal::configure(&mut cmd)?;

        // Instant has no portable representation across processes. Sample
        // the shared clock first so time spent here can only shorten the
        // remaining budget. Never restart the timeout at exec or recovery.
        let end = monotonic()? + deadline.saturating_duration_since(Instant::now());
        let mut header = [0; HEADER];
        postcard::to_slice(&(spec, grant.0.clone(), end), &mut header)?;
        ensure!(
            grant.live() && Instant::now() < deadline,
            "expired command grant"
        );
        let mut worker = reaper.start(cmd)?;
        worker.control.write_all(&header)?;
        worker.control.write_all(argv)?;

        let [stdin, stdout, stderr] = recv_pipes(&worker.control, STARTED)?;
        let pipe = |fd: OwnedFd| -> Result<Option<File>> {
            fcntl_setfl(&fd, fcntl_getfl(&fd)? | OFlags::NONBLOCK)?;
            Ok(Some(File::from(fd)))
        };
        Ok(Self {
            worker,
            stdin: pipe(stdin)?,
            stdout: pipe(stdout)?,
            stderr: pipe(stderr)?,
        })
    }

    pub fn try_wait(&mut self) -> Result<Option<Exit>> {
        if !self.worker.exited()? {
            return Ok(None);
        }
        let mut record = [0; RESULT];
        self.worker.control.read_exact(&mut record)?;
        Ok(Some(postcard::from_bytes(&record)?))
    }
}

pub fn run() -> Result<()> {
    let mut control = File::from(worker::control()?.as_fd().try_clone_to_owned()?);
    rustix::process::setsid()?;
    worker::close_on_exec()?;

    let mut header = [0; HEADER];
    control.read_exact(&mut header)?;
    let (spec, validity, end): Request = postcard::from_bytes(&header)?;
    ensure!(spec.valid(), "invalid command");
    let mut argv = Zeroizing::new(vec![0; spec.length as usize]);
    control.read_exact(&mut argv)?;
    #[cfg(target_os = "linux")]
    let (mut cmd, launch) = {
        let _ = spec.decode(&argv)?;
        launch::command()?
    };
    #[cfg(not(target_os = "linux"))]
    let mut cmd = {
        let mut args = spec.decode(&argv)?;
        let mut cmd = Command::new(args.next().context("empty command")?);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    };
    cmd.process_group(0);

    // The worker is the session leader. The command leads a separate
    // process group so cancellation cannot kill the waiting worker.
    ensure!(!cancelled(&control, 0)?, "cancelled command");
    ensure!(
        Validity(validity).live() && monotonic()? < end,
        "expired command"
    );
    let mut child = cmd.spawn()?;
    drop(cmd);
    // From here on every setup error must also clean up the child.
    let outcome = (|| {
        #[cfg(target_os = "linux")]
        {
            let pipes = launch::start(launch, &control, &header, &argv)?;
            send_pipes(&control, STARTED, pipes.each_ref().map(AsFd::as_fd))?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let stdin = child.stdin.take().context("missing stdin")?;
            let stdout = child.stdout.take().context("missing stdout")?;
            let stderr = child.stderr.take().context("missing stderr")?;
            send_pipes(
                &control,
                STARTED,
                [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()],
            )?;
        }
        // All the worker's pipe copies must be gone before we wait for EOF.
        drop(argv);
        supervise(&control, &mut child, end)
    })();
    if worker::still_running(&mut child)? {
        // Signal only while the unreaped leader still pins the group ID.
        let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut result = [0; RESULT];
    postcard::to_slice(&outcome?, &mut result)?;
    control.write_all(&result)?;
    Ok(())
}

fn recv_pipes(control: &impl AsFd, expected: u8) -> Result<[OwnedFd; 3]> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let mut tag = [0];
    // A fast child can exit while the startup record is in flight.
    // Timed socket calls can return EINTR despite SA_RESTART.
    let reply = retry_on_intr(|| {
        recvmsg(
            control,
            &mut [IoSliceMut::new(&mut tag)],
            &mut ancillary,
            RecvFlags::empty(),
        )
    })?;
    ensure!(
        reply.bytes == 1 && tag == [expected] && !reply.flags.contains(ReturnFlags::CTRUNC),
        "command launch failed"
    );
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = ancillary.drain().next() else {
        anyhow::bail!("missing command pipes");
    };
    let mut next = || fds.next().context("missing pipe");
    let pipes = [next()?, next()?, next()?];
    ensure!(fds.next().is_none(), "extra command pipe");
    for fd in &pipes {
        fcntl_setfd(fd, FdFlags::CLOEXEC)?;
    }
    Ok(pipes)
}

fn send_pipes(control: &impl AsFd, tag: u8, fds: [BorrowedFd<'_>; 3]) -> Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    ensure!(
        ancillary.push(SendAncillaryMessage::ScmRights(&fds)),
        "missing space for pipes"
    );
    ensure!(
        retry_on_intr(|| sendmsg(
            control,
            &[IoSlice::new(&[tag])],
            &mut ancillary,
            SendFlags::empty()
        ))? == 1,
        "short command startup reply"
    );
    Ok(())
}

fn cancelled(control: &File, millis: u16) -> Result<bool> {
    let mut fds = [PollFd::new(control.as_fd(), PollFlags::POLLIN)];
    loop {
        match poll(&mut fds, millis) {
            // An interrupted preflight says nothing about cancellation.
            Err(Errno::EINTR) if millis == 0 => continue,
            Ok(0) | Err(Errno::EINTR) => return Ok(false),
            Ok(_) => return Ok(true),
            Err(e) => return Err(e.into()),
        }
    }
}

fn supervise(control: &File, child: &mut Child, end: Duration) -> Result<Exit> {
    loop {
        let remaining = end.saturating_sub(monotonic()?);
        if remaining.is_zero() {
            return Ok(Exit::TimedOut);
        }
        if let Some(status) = child.try_wait()? {
            return Ok(match status.code() {
                Some(code) => Exit::Code(code as u8),
                None => Exit::Signal(status.signal().context("missing signal")? as u8),
            });
        }
        // Any incoming byte or EOF means cancellation, including listener
        // death. Recompute the absolute deadline after every wakeup.
        ensure!(
            !cancelled(control, remaining.as_millis().min(10) as u16)?,
            "command cancelled"
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nix::{
        sys::{
            signal::kill,
            wait::{WaitPidFlag, WaitStatus, waitpid},
        },
        unistd::Uid,
    };

    // Keep a read end outside Pipes. The single direct sleep process holds
    // its writer open until it dies, independent of the listener's status.
    fn command(reaper: &worker::Reaper) -> Result<Pipes> {
        worker::executable()?;
        let (spec, argv) =
            pipe::Command::encode("guard".parse().unwrap(), &["sleep".into(), "10".into()], 20)?;
        Pipes::start(
            reaper,
            spec,
            &argv,
            &Validity(0..u64::MAX),
            Instant::now() + Duration::from_secs(20),
        )
    }

    pub(crate) fn expect_eof(mut reader: File) -> Result<()> {
        let mut fds = [PollFd::new(reader.as_fd(), PollFlags::POLLIN)];
        ensure!(poll(&mut fds, 2_000u16)? > 0, "command outlived its worker");
        assert_eq!(reader.read(&mut [0])?, 0);
        Ok(())
    }

    // Wait for confirmation so teardown cannot race ahead of SIGSTOP.
    pub(crate) fn stop_worker(pipes: &Pipes) -> Result<()> {
        let pid = pipes.worker.pid();
        kill(pid, Signal::SIGSTOP)?;
        let start = Instant::now();
        loop {
            match waitpid(pid, Some(WaitPidFlag::WUNTRACED | WaitPidFlag::WNOHANG))? {
                WaitStatus::Stopped(_, Signal::SIGSTOP) => return Ok(()),
                WaitStatus::StillAlive if start.elapsed() < Duration::from_secs(2) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                state => anyhow::bail!("worker failed to stop: {state:?}"),
            }
        }
    }

    #[test]
    fn cancellation_wakes_a_stopped_command_worker() -> Result<()> {
        if Uid::effective().is_root() {
            return Ok(());
        }
        let reaper = worker::Reaper::default();
        let mut pipes = command(&reaper)?;
        let stdout = pipes.stdout.take().unwrap();
        stop_worker(&pipes)?;
        drop(pipes);
        // Do not poll the reaper. Escalation must not hide a failed wakeup.
        expect_eof(stdout)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_death_stops_the_direct_command() -> Result<()> {
        if Uid::effective().is_root() {
            return Ok(());
        }
        let reaper = worker::Reaper::default();
        let mut pipes = command(&reaper)?;
        let stdout = pipes.stdout.take().unwrap();
        kill(pipes.worker.pid(), Signal::SIGKILL)?;
        // Hold the control channel and stdin open. Only the kernel's
        // parent-death signal can stop this otherwise independent command.
        expect_eof(stdout)?;
        let start = Instant::now();
        loop {
            match pipes.try_wait() {
                Ok(None) if start.elapsed() < Duration::from_secs(2) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return Ok(()),
                status => anyhow::bail!("expected a failed worker, got {status:?}"),
            }
        }
    }
}
