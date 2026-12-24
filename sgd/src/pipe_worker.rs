//! Run one command in a new session without a controlling terminal.
//!
//! The listener sends the signed command description and original limits
//! over a private socket. In privsep mode only the listener creates pipes.
//! The fixed-UID slot receives the child ends and returns status only.
//! The worker then watches for cancellation and enforces the deadline even
//! while the listener is busy. Neither control record passes through a pipe.
//!
//! # Follow the file descriptors
//!
//! For stdin, the listener writes and the child reads. For stdout and
//! stderr, the child writes and the listener reads. Each pipe has a
//! separate kernel buffer. A reader sees EOF only after the last writer
//! closes and all buffered data has been read. A forgotten copy of the
//! stdin writer could leave a command like `cat` waiting forever.
//!
//! In ordinary mode the worker sends the three listener ends back with
//! its startup reply. A split listener creates all three pairs
//! itself, keeps the service ends, and sends the child ends with the
//! one-use launch request. Both paths produce [`Pipes`], so the
//! [stream adapter](crate::exec) can use the same I/O rules.

pub mod launch;

use crate::{handshake::Validity, reactor::Descriptor, server::configure, worker};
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
    time::{DynamicClockId, clock_gettime_dynamic},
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
    time::Duration,
};
use zeroize::Zeroizing;

// These records are private to copies of the same executable. The
// fixed header fits the maximum job name, digest, length, and clock values.
// The argv bytes follow separately, bounded by the signed length.
type Request = (pipe::Command, Range<u64>, Duration);
const HEADER: usize = 128;
const STARTED: u8 = 1;
// Keep this outside the set of exit record tags.
const LAUNCH_FAILED: u8 = b'F';
const RESULT: usize = 2;

/// A worker must explicitly report a failed launch. A transport error
/// leaves the outcome uncertain and travels separately as `Err`.
pub(crate) enum Startup<T> {
    Started(T),
    Failed,
}

/// All participants use the same clock and time namespace from reservation
/// through exec and supervision. Suspend consumes the budget too, both for
/// Linux `CLOCK_BOOTTIME` and for `CLOCK_MONOTONIC` on macOS.
pub(crate) fn now() -> Result<Duration> {
    #[cfg(target_os = "linux")]
    let clock = DynamicClockId::Boottime;
    #[cfg(not(target_os = "linux"))]
    let clock = DynamicClockId::Known(rustix::time::ClockId::Monotonic);
    Ok(clock_gettime_dynamic(clock)?.try_into()?)
}

/// A one-shot absolute wake in the reservation clock domain. The
/// listener, worker and independent monitor each arm their own descriptor.
#[cfg(target_os = "linux")]
pub(crate) fn timer(end: Duration) -> Result<OwnedFd> {
    use rustix::time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, timerfd_create,
        timerfd_settime,
    };
    ensure!(!end.is_zero(), "a zero timer would disarm the deadline");
    let fd = timerfd_create(
        TimerfdClockId::Boottime,
        TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
    )?;
    timerfd_settime(
        &fd,
        TimerfdTimerFlags::ABSTIME,
        &Itimerspec {
            it_value: end.try_into()?,
            it_interval: Duration::ZERO.try_into()?,
        },
    )?;
    Ok(fd)
}

enum Worker {
    Local(worker::Process),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Slot(crate::slot::Slot),
}

#[cfg(test)]
impl Worker {
    fn pid(&self) -> Pid {
        match self {
            Self::Local(worker) => worker.pid(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Slot(_) => panic!("only local worker tests own a PID"),
        }
    }
}

/// The same wake for macOS. An interval kqueue timer with this flag keeps
/// ticking while the machine sleeps. The caller checks the clock again after
/// every wake, so rounding here can never extend the budget.
#[cfg(target_os = "macos")]
pub(crate) fn timer(end: Duration) -> Result<OwnedFd> {
    use nix::sys::event::{EventFilter, EventFlag, FilterFlag, KEvent, Kqueue};

    let left = end.saturating_sub(now()?).as_nanos().max(1);
    let continuous = FilterFlag::from_bits_retain(nix::libc::NOTE_MACH_CONTINUOUS_TIME);
    let event = KEvent::new(
        0,
        EventFilter::EVFILT_TIMER,
        EventFlag::EV_ADD | EventFlag::EV_ONESHOT,
        FilterFlag::NOTE_NSECONDS | continuous,
        left.try_into().unwrap_or(isize::MAX),
        0,
    );
    let queue = Kqueue::new()?;
    // Only register. Collecting here would consume an immediate expiry.
    queue.kevent(&[event], &mut [], None)?;
    Ok(queue.into())
}

/// Distinct child and service pipe ends in stdin, stdout, stderr order.
fn pipe_pairs() -> std::io::Result<([OwnedFd; 3], [OwnedFd; 3])> {
    let (input, stdin) = std::io::pipe()?;
    let (stdout, output) = std::io::pipe()?;
    let (stderr, errors) = std::io::pipe()?;
    Ok((
        [input.into(), output.into(), errors.into()],
        [stdin.into(), stdout.into(), stderr.into()],
    ))
}

/// Keep kernel backpressure local to one stream. A full stdin pipe
/// must leave the listener free to drain that same command's stdout.
fn service_end(fd: OwnedFd) -> Result<Option<Descriptor>> {
    fcntl_setfl(&fd, fcntl_getfl(&fd)? | OFlags::NONBLOCK)?;
    Ok(Some(Descriptor::new(File::from(fd))?))
}

/// The listener's three independently closable descriptors and the
/// control connection that supervises the worker.
pub struct Pipes {
    worker: Worker,
    pub stdin: Option<Descriptor>,
    pub stdout: Option<Descriptor>,
    pub stderr: Option<Descriptor>,
}

impl Pipes {
    /// Choose the worker from local policy. A consumed slot, timeout, or
    /// malformed reply ends that attempt without a second, local launch.
    pub fn start(
        reaper: &worker::Reaper,
        spec: pipe::Command,
        argv: &[u8],
        grant: &Validity,
        deadline: Duration,
    ) -> Result<Startup<Self>> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if reaper.split() {
            let _ = spec.decode(argv)?;
            let (child, [stdin, stdout, stderr]) = pipe_pairs()?;
            // Complete all fallible FD setup before the one-use dispatch.
            let stdin = service_end(stdin)?;
            let stdout = service_end(stdout)?;
            let stderr = service_end(stderr)?;
            ensure!(grant.live() && now()? < deadline, "expired command grant");
            let Startup::Started(slot) = reaper
                .take_slot()?
                .command(spec, argv, grant, deadline, child)?
            else {
                return Ok(Startup::Failed);
            };
            return Ok(Startup::Started(Self {
                worker: Worker::Slot(slot),
                stdin,
                stdout,
                stderr,
            }));
        }

        // Local workers start with fd 0 reserved for control. Send the
        // signed description and the bytes it commits to separately so
        // the worker can bound its allocation before reading argv.
        let mut cmd = worker::reexec("pipe-worker")?;
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        configure(&mut cmd)?;

        let mut header = [0; HEADER];
        postcard::to_slice(&(spec, grant.0.clone(), deadline), &mut header)?;
        ensure!(grant.live() && now()? < deadline, "expired command grant");
        let mut worker = reaper.start(cmd)?;
        worker.control.write_all(&header)?;
        worker.control.write_all(argv)?;

        let Startup::Started([stdin, stdout, stderr]) = recv_pipes(&worker.control, STARTED)?
        else {
            return Ok(Startup::Failed);
        };
        Ok(Startup::Started(Self {
            worker: Worker::Local(worker),
            stdin: service_end(stdin)?,
            stdout: service_end(stdout)?,
            stderr: service_end(stderr)?,
        }))
    }

    /// A slot sends its result over IPC. Local worker exit wakes the
    /// listener via SIGCHLD instead.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn watch_slot(&self, wait: &mut crate::reactor::Interests) -> std::io::Result<()> {
        if let Worker::Slot(slot) = &self.worker {
            wait.slot(slot)?;
        }
        Ok(())
    }

    /// Read the command's result on the control channel. The worker's
    /// own exit code cannot recover it. The pipes may still hold output.
    pub fn try_wait(&mut self) -> Result<Option<Exit>> {
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "macos")),
            allow(clippy::infallible_destructuring_match)
        )]
        let worker = match &mut self.worker {
            Worker::Local(worker) => worker,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Worker::Slot(slot) => return slot.try_wait(),
        };
        if !worker.exited()? {
            return Ok(None);
        }
        let mut record = [0; RESULT];
        worker.control.read_exact(&mut record)?;
        let exit = postcard::from_bytes(&record)?;
        ensure!(exit != Exit::LaunchFailed, "launch failure after startup");
        Ok(Some(exit))
    }
}

/// Run in the ordinary command worker. Detach from the invoking terminal,
/// check the request, hand off the pipe ends, and supervise one child.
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

    // A helper performs the final checks, then becomes the command on exec.
    let _ = spec.decode(&argv)?;
    let (cmd, launch) = launch::command()?;

    // The caller may have gone away while we were setting up. Only a
    // live grant with time left may reach the process boundary.
    ensure!(!cancelled(&control)?, "cancelled command");
    ensure!(Validity(validity).live() && now()? < end, "expired command");
    let outcome = run_child(cmd, |child| {
        let (child_ends, pipes) = pipe_pairs()?;
        if let Startup::Failed = launch::start(launch, &control, &header, &argv, child_ends)? {
            return Ok(Exit::LaunchFailed);
        }
        send_pipes(&control, STARTED, pipes.each_ref().map(AsFd::as_fd))?;

        // All the worker's pipe copies must be gone before we wait for EOF.
        drop(pipes);
        drop(argv);
        supervise(&control, child, end)
    })?;

    // Keep the refusal record distinct from every program exit code.
    // In particular, a program can successfully start and return 127.
    if outcome == Exit::LaunchFailed {
        control.write_all(&[LAUNCH_FAILED])?;
        return Ok(());
    }
    let mut result = [0; RESULT];
    postcard::to_slice(&outcome, &mut result)?;
    control.write_all(&result)?;
    Ok(())
}

/// Check the child ends before replacing standard I/O. Two descriptors
/// can have different numbers yet point at the same pipe. Compare the
/// device and inode pair to catch aliases and check access flags for
/// the direction of each stream.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_pipes(fds: &[OwnedFd; 3]) -> Result<()> {
    use rustix::fs::{FileType, fstat};
    let mut identities = [(0, 0); 3];
    for (i, fd) in fds.iter().enumerate() {
        let stat = fstat(fd)?;
        let flags = fcntl_getfl(fd)?;
        let access = if i == 0 {
            OFlags::RDONLY
        } else {
            OFlags::WRONLY
        };
        let identity = (stat.st_dev, stat.st_ino);
        #[cfg(target_os = "linux")]
        let allowed = !flags.intersects(OFlags::PATH | OFlags::NONBLOCK);
        #[cfg(target_os = "macos")]
        let allowed = !flags.contains(OFlags::NONBLOCK);
        // macOS can report no identity for a pipe. The directions still
        // keep stdin apart from the outputs.
        let anonymous = cfg!(target_os = "macos") && stat.st_ino == 0;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::Fifo
                && flags & OFlags::ACCMODE == access
                && allowed
                && (anonymous || !identities[..i].contains(&identity)),
            "invalid child pipe"
        );
        identities[i] = identity;
    }
    Ok(())
}

/// The slot is already a session leader under the enrolled account. No
/// listener-side descriptor or service environment goes to the command.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn run_slot(
    slot: &crate::slot::Slot,
    user: &nix::unistd::User,
    spec: pipe::Command,
    argv: &[u8],
    grant: &Validity,
    (launch_by, end): (Duration, Duration),
    fds: [OwnedFd; 3],
) -> Result<()> {
    check_pipes(&fds)?;
    let _ = spec.decode(argv)?;
    let mut header = [0; HEADER];
    // Only the exec helper uses the shorter startup budget. The worker
    // supervises the running command until its original reservation ends.
    postcard::to_slice(&(spec, grant.0.clone(), launch_by), &mut header)?;
    let (mut cmd, launch) = launch::command()?;
    crate::slot::configure_job(&mut cmd, user);
    ensure!(!cancelled(slot)?, "cancelled command");
    ensure!(grant.live() && now()? < launch_by, "expired command");
    let exit = run_child(cmd, |child| {
        if let Startup::Failed = launch::start(launch, slot, &header, argv, fds)? {
            return Ok(Exit::LaunchFailed);
        }
        slot.started(child.id())?;
        supervise(slot, child, end)
    })?;
    if exit == Exit::LaunchFailed {
        slot.launch_failed()
    } else {
        slot.finished(exit)
    }
}

fn run_child(mut cmd: Command, run: impl FnOnce(&mut Child) -> Result<Exit>) -> Result<Exit> {
    // The worker is the session leader. The command leads a separate
    // process group so cancellation cannot kill the waiting worker.
    // This spawns the exec helper. A failure precedes the startup record.
    let Ok(mut child) = cmd.process_group(0).spawn() else {
        return Ok(Exit::LaunchFailed);
    };
    drop(cmd);
    // From here on every setup error must also clean up the child.
    let outcome = run(&mut child);
    if worker::still_running(&mut child)? {
        // Signal only while the unreaped leader still pins the group ID.
        let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
        let _ = child.kill();
        let _ = child.wait();
    }
    outcome
}

// A refusal is the entire response on a private stream. Both callers
// have a read timeout. Truncation, extra bytes and timeouts are errors.
fn check_failure_end(control: &impl AsFd) -> Result<()> {
    ensure!(
        retry_on_intr(|| rustix::io::read(control, &mut [0]))? == 0,
        "trailing data after launch failure"
    );
    Ok(())
}

fn recv_pipes(control: &impl AsFd, expected: u8) -> Result<Startup<[OwnedFd; 3]>> {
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
            #[cfg(target_os = "linux")]
            RecvFlags::CMSG_CLOEXEC,
            #[cfg(not(target_os = "linux"))]
            RecvFlags::empty(),
        )
    })?;
    ensure!(
        reply.bytes == 1 && !reply.flags.contains(ReturnFlags::CTRUNC),
        "missing or truncated pipe record"
    );
    if expected == STARTED && tag == [LAUNCH_FAILED] {
        ensure!(
            ancillary.drain().next().is_none(),
            "unexpected failure descriptors"
        );
        check_failure_end(control)?;
        return Ok(Startup::Failed);
    }
    ensure!(tag == [expected], "unexpected pipe record");
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = ancillary.drain().next() else {
        anyhow::bail!("missing command pipes");
    };
    let mut next = || fds.next().context("missing pipe");
    let pipes = [next()?, next()?, next()?];
    ensure!(fds.next().is_none(), "extra command pipe");
    for fd in &pipes {
        fcntl_setfd(fd, FdFlags::CLOEXEC)?;
    }
    Ok(Startup::Started(pipes))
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

fn cancelled(control: &impl AsFd) -> Result<bool> {
    let mut fds = [PollFd::new(control.as_fd(), PollFlags::POLLIN)];
    loop {
        match poll(&mut fds, nix::poll::PollTimeout::ZERO) {
            // An interrupted preflight says nothing about cancellation.
            Err(Errno::EINTR) => continue,
            Ok(0) => return Ok(false),
            Ok(_) => return Ok(true),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Linux and macOS wake on the reservation timer, including suspend.
/// Elsewhere round the remaining time up to a poll interval. Always
/// check the original deadline again after a wake.
fn supervise(control: &impl AsFd, child: &mut Child, end: Duration) -> Result<Exit> {
    let events = worker::ChildEvents::new()?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let alarm = timer(end)?;
    loop {
        if now()? >= end {
            return Ok(Exit::TimedOut);
        }
        if let Some(status) = worker::try_wait(child)? {
            return Ok(match status.code() {
                Some(code) => Exit::Code(code as u8),
                None => Exit::Signal(status.signal().context("missing signal")? as u8),
            });
        }
        // Any incoming byte or EOF means cancellation, including listener
        // death. A child notification alone only triggers another check.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (timer, timeout) = (Some(alarm.as_fd()), nix::poll::PollTimeout::NONE);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let (timer, timeout) = (None, worker::poll_timeout(end.saturating_sub(now()?)));
        ensure!(
            !events.wait(Some(control.as_fd()), timer, timeout)?,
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
    use std::time::Instant;

    #[test]
    fn local_refusal_requires_a_complete_record_without_pipes() -> Result<()> {
        use std::os::unix::net::UnixStream;
        for reply in [&[][..], &[STARTED], &[0xff], &[LAUNCH_FAILED, 0]] {
            let (mut tx, rx) = UnixStream::pair()?;
            tx.write_all(reply)?;
            drop(tx);
            assert!(recv_pipes(&rx, STARTED).is_err());
        }
        let (tx, rx) = UnixStream::pair()?;
        let (reader, _writer) = std::io::pipe()?;
        send_pipes(&tx, LAUNCH_FAILED, [reader.as_fd(); 3])?;
        drop(tx);
        assert!(recv_pipes(&rx, STARTED).is_err());
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn slot_rejects_wrong_directions_and_duplicate_pipes() -> Result<()> {
        let (mut ends, listener) = pipe_pairs()?;
        check_pipes(&ends)?;
        assert!(check_pipes(&listener).is_err());
        ends[2] = ends[1].try_clone()?;
        assert!(check_pipes(&ends).is_err());
        Ok(())
    }

    // Keep a read end outside Pipes. The single direct sleep process holds
    // its writer open until it dies, independent of the listener's status.
    fn command(reaper: &worker::Reaper) -> Result<Pipes> {
        worker::executable()?;
        let (spec, argv) =
            pipe::Command::encode("guard".parse().unwrap(), &["sleep".into(), "10".into()], 20)?;
        let Startup::Started(pipes) = Pipes::start(
            reaper,
            spec,
            &argv,
            &Validity(0..u64::MAX),
            now()? + Duration::from_secs(20),
        )?
        else {
            anyhow::bail!("test command failed to launch");
        };
        Ok(pipes)
    }

    pub(crate) fn expect_eof(mut reader: impl AsFd + Read) -> Result<()> {
        let mut fds = [PollFd::new(reader.as_fd(), PollFlags::POLLIN)];
        // SIGCHLD can interrupt the wait for the pipe to close. Retrying
        // must not give an orphan a fresh two seconds each time.
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            ensure!(!left.is_zero(), "command outlived its worker");
            match poll(&mut fds, worker::poll_timeout(left)) {
                Ok(0) | Err(Errno::EINTR) => continue,
                Ok(_) => break,
                Err(e) => return Err(e.into()),
            }
        }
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
