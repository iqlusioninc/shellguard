//! Command handoff. Run setup in a fresh single-threaded copy of sgd.
//! Its PID becomes the command PID. The private socket never reaches user code.
//!
//! [`start`] runs in the supervising worker. [`exec`] runs in its child.
//! The child installs the three pipes and reports `READY`. The worker
//! checks that the listener still wants the launch, then sends `EXEC`.
//! The helper checks the grant and deadline as it searches for the
//! program. On success the kernel replaces the helper and closes its
//! private socket. An ordinary exec error returns `FAILED`.
//!
//! Losing the helper after `EXEC` can also close that socket. Treating
//! EOF as startup here lets supervision continue. It does not prove that
//! the program executed any particular instruction.

use super::{HEADER, Request, Startup, cancelled, now, recv_pipes, send_pipes};
use crate::{handshake::Validity, worker};
use anyhow::{Context, Result, ensure};
use nix::{errno::Errno, unistd::execv};
use rustix::{
    io::{read, retry_on_intr},
    process, stdio,
};
use std::{
    env,
    ffi::{CString, OsStr},
    io::{Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{ffi::OsStrExt, net::UnixStream},
    },
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
    time::Duration,
};
use zeroize::Zeroizing;

const READY: u8 = 2;
const EXEC: u8 = 3;
const FAILED: u8 = 4;
const PIPES: u8 = 5;

pub(super) fn command() -> Result<(Command, UnixStream)> {
    let (launch, peer) = UnixStream::pair()?;
    let timeout = Some(Duration::from_secs(2));
    launch.set_read_timeout(timeout)?;
    launch.set_write_timeout(timeout)?;
    let mut cmd = worker::reexec("pipe-exec")?;
    cmd.stdin(OwnedFd::from(peer))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok((cmd, launch))
}

pub(super) fn start(
    mut launch: UnixStream,
    control: &impl AsFd,
    header: &[u8; HEADER],
    argv: &[u8],
    pipes: [OwnedFd; 3],
) -> Result<Startup<()>> {
    launch.write_all(header)?;
    launch.write_all(argv)?;
    send_pipes(&launch, PIPES, pipes.each_ref().map(AsFd::as_fd))?;
    drop(pipes);

    let mut ready = [0];
    launch.read_exact(&mut ready)?;
    ensure!(ready == [READY], "command setup failed");

    // Do not commit a pending launch if the listener closed during setup.
    ensure!(!cancelled(control)?, "cancelled command");
    launch.write_all(&[EXEC])?;

    // Only the helper's explicit refusal after EXEC establishes failure.
    // On exec its last copy closes. EOF before READY is an error above.
    let mut reply = [0];
    let n = retry_on_intr(|| read(&launch, &mut reply))?;
    match &reply[..n] {
        [] => Ok(Startup::Started(())),
        [FAILED] => {
            super::check_failure_end(&launch)?;
            Ok(Startup::Failed)
        }
        _ => anyhow::bail!("invalid exec reply"),
    }
}

pub fn exec() -> Result<()> {
    let mut launch = UnixStream::from(worker::control()?.as_fd().try_clone_to_owned()?);
    // A socketpair records its creator before spawn. On Linux check after
    // arming so a worker lost before prctl cannot leave an unguarded command.
    // macOS has no parent-death signal. A worker lost before EXEC closes the
    // launch socket. After exec, only a live worker can stop the command.
    #[cfg(target_os = "linux")]
    let parent = {
        process::set_parent_process_death_signal(Some(process::Signal::KILL))?;
        Some(rustix::net::sockopt::socket_peercred(&launch)?.pid)
    };
    #[cfg(target_os = "macos")]
    let parent = {
        use nix::sys::socket::{getsockopt, sockopt::LocalPeerPid};
        process::Pid::from_raw(getsockopt(&launch, LocalPeerPid)?)
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    ensure!(
        parent.is_some() && process::getppid() == parent,
        "command worker lost"
    );
    worker::close_on_exec()?;

    let mut header = [0; HEADER];
    launch.read_exact(&mut header)?;
    let (spec, validity, end): Request = postcard::from_bytes(&header)?;
    ensure!(spec.valid(), "invalid command");
    let mut argv = Zeroizing::new(vec![0; spec.length as usize]);
    launch.read_exact(&mut argv)?;
    let args = spec
        .decode(&argv)?
        .map(|s| CString::new(s.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    drop(argv);

    // Rust starts with SIGPIPE ignored. A caught handler resets to the
    // default on exec just as it does for the worker's SIGCHLD handler.
    static PIPE: AtomicBool = AtomicBool::new(false);
    signal_hook::flag::register(nix::libc::SIGPIPE, &PIPE)?;
    let Startup::Started([input, output, errors]) = recv_pipes(&launch, PIPES)? else {
        anyhow::bail!("missing child pipes");
    };
    stdio::dup2_stdin(input)?;
    stdio::dup2_stdout(output)?;
    stdio::dup2_stderr(errors)?;

    // The control socket now survives only in our private descriptor.
    // Reporting readiness gives the parent one last cancellation point.
    launch.write_all(&[READY])?;
    let mut decision = [0];
    launch.read_exact(&mut decision)?;
    ensure!(decision == [EXEC], "command launch cancelled");

    // On success execv closes the socket. Return a distinct failure byte
    // for every ordinary error, including expiration during PATH lookup.
    let result = run(&args, Validity(validity), end);
    launch.write_all(&[FAILED])?;
    result
}

fn run(args: &[CString], grant: Validity, end: Duration) -> Result<()> {
    let program = args.first().context("empty command")?;
    let check = || -> Result<()> {
        ensure!(grant.live() && now()? < end, "expired command");
        Ok(())
    };

    // execvp may interpret an unrecognized executable with /bin/sh.
    // Search the worker's fixed PATH with execv, preserving argv[0].
    if program.as_bytes().contains(&b'/') {
        check()?;
        execv(program, args)?;
    } else {
        let name = OsStr::from_bytes(program.as_bytes());
        for dir in env::split_paths(&env::var_os("PATH").context("missing PATH")?) {
            let file = CString::new(dir.join(name).as_os_str().as_bytes())?;
            check()?;
            match execv(&file, args) {
                Err(Errno::ENOENT | Errno::ENOTDIR | Errno::EACCES) => continue,
                Err(error) => return Err(error.into()),
                Ok(never) => match never {},
            }
        }
    }
    anyhow::bail!("command not found")
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_protocol::pipe;

    #[test]
    fn readiness_alone_cannot_start_a_command_or_extend_its_grant() -> Result<()> {
        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        // A real exec would replace the helper with a successful program.
        // Simulate cancellation at READY, then an expired grant at EXEC.
        for (commit, validity, budget) in [
            (false, 0..u64::MAX, Duration::from_secs(60)),
            (true, 0..1, Duration::from_secs(60)),
            (true, 0..u64::MAX, Duration::ZERO),
        ] {
            let (mut cmd, mut launch) = command()?;
            let mut child = cmd.spawn()?;
            drop(cmd);
            let (spec, argv) =
                pipe::Command::encode("gate".parse().unwrap(), &["true".into()], 60)?;
            let mut header = [0; HEADER];
            postcard::to_slice(&(spec, validity, now()? + budget), &mut header)?;
            launch.write_all(&header)?;
            launch.write_all(&argv)?;
            let (ends, _pipes) = crate::pipe_worker::pipe_pairs()?;
            send_pipes(&launch, PIPES, ends.each_ref().map(AsFd::as_fd))?;
            let mut ready = [0];
            launch.read_exact(&mut ready)?;
            assert_eq!(ready, [READY]);
            if commit {
                launch.write_all(&[EXEC])?;
                let mut reply = [0];
                launch.read_exact(&mut reply)?;
                assert_eq!(reply, [FAILED]);
            }
            drop(launch);
            assert!(!child.wait()?.success());
        }
        Ok(())
    }
}
