//! Single-use slot for Linux and macOS. The host manager supplies three identities and two
//! fresh, private socket pairs. The listener combines transport, authorization,
//! and guard duties. Only the manager can replenish this slot.
//!
//! # Who starts the shell?
//!
//! 1. A service manager starts a listener, a worker running as the login
//!    user, and a [monitor] under separate unprivileged accounts. It
//!    connects the listener to each of the others with a dedicated
//!    [channel]. The two sockets arrive on the listener's stdin and stdout.
//! 2. [`Slot::connect`] checks that registration agrees with local policy.
//!    The monitor supplies a fresh instance ID and the latest time the
//!    service may run. The worker confirms the designated login account.
//! 3. When an authorized request needs a worker, [`Slot::dispatch`] first
//!    waits for the monitor to arm the deadline. Then it sends a PTY slave
//!    or three child pipe ends with the launch record. The listener keeps
//!    the master or the service ends.
//! 4. [`run_job`] is the receiving side. The worker checks the request
//!    against its actual Unix account, starts the child, and reports
//!    status. The manager must enforce teardown of the worker unit.
//!
//! The login account never needs the listener's private key. The listener
//! still controls what runs under that account. See the [service model][privsep]
//! for the trust assumptions and the external supervisor requirements.
//!
//! [privsep]: https://github.com/iqlusioninc/shellguard/blob/main/docs/PRIVSEP.md

#[cfg(target_os = "linux")]
mod channel;
#[cfg(target_os = "macos")]
#[path = "slot/stream.rs"]
mod channel;
pub(crate) mod monitor;
// The framing is portable. Exercise it on the main development platform too.
#[cfg(test)]
mod status;
#[cfg(all(test, target_os = "linux"))]
#[allow(dead_code)]
mod stream;
#[cfg(test)]
mod tests;

use self::channel::Channel;
use crate::{
    handshake::Validity,
    pipe_worker::{self, Startup, now},
    worker,
};
use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, poll},
    sys::signal::{SigSet, Signal},
    unistd::{Gid, Uid, User, getpid, getsid, setsid},
};
use rustix::{
    fs::{Mode, fchmod, fchown, fstat},
    net::{Shutdown, shutdown},
    process::getgroups,
    pty::{self, OpenptFlags},
};
use shellguard_protocol::pipe::{self, Exit};
use std::{
    fs::File,
    io,
    ops::Range,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    process::Command,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

// The worker socket carries one registration, one launch and its status.
// The monitor chooses a fresh ID. This correlates replies, never authorizes
// a launch. Only the launch record may carry descriptors.
const VERSION: u8 = 4;
const REGISTER: u8 = 1;
const READY: u8 = 2;
const LAUNCH: u8 = 3;
const STARTED: u8 = 4;
const FINISHED: u8 = 5;
const LAUNCH_FAILED: u8 = 6;
const STARTUP: Duration = Duration::from_secs(2);
const MAX_RECORD: usize = pipe::MAX_ARGS + 256;
type Id = [u8; 16];
type Header = (u8, u8, Id);
type Request<'a> = (
    Header,
    Range<u64>,
    Duration,
    Option<(pipe::Command, Duration)>,
    &'a [u8],
);

fn readable(fd: &impl AsFd, timeout: Option<Duration>) -> Result<bool> {
    let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
    let start = Instant::now();
    loop {
        let ms = timeout.map(|limit| {
            limit
                .saturating_sub(start.elapsed())
                .as_millis()
                .min(u16::MAX as u128) as u16
        });
        match poll(&mut fds, ms) {
            Err(Errno::EINTR) => continue,
            Ok(n) => return Ok(n != 0),
            Err(e) => return Err(e.into()),
        }
    }
}

fn identity(name: &str) -> Result<User> {
    let user = User::from_name(name)?.context("unknown slot account")?;
    ensure!(
        user.name == name
            && !user.uid.is_root()
            && user.gid.as_raw() != 0
            && User::from_uid(user.uid)?.is_some_and(|u| u.name == name),
        "invalid slot identity"
    );
    Ok(user)
}

fn local_user() -> Result<User> {
    User::from_uid(Uid::effective())?.context("missing local identity")
}

/// Validate one end of the listener-worker pair. The two accounts share
/// a dedicated supplementary group to access the PTY slave. They keep
/// distinct UIDs and primary groups so each record can identify its writer.
fn endpoint(peer: &str, tty_gid: u32) -> Result<(Channel, User)> {
    let me = local_user()?;
    let other = identity(peer)?;
    let groups = getgroups()?;
    let private = Gid::from_raw(tty_gid);
    let contains = |g: Gid| groups.iter().any(|other| other.as_raw() == g.as_raw());
    ensure!(
        me.uid == Uid::effective()
            && me.uid != other.uid
            && me.gid != other.gid
            && me.gid == Gid::effective()
            && me.gid.as_raw() != 0
            && tty_gid != 0
            && private != me.gid
            && private != other.gid
            && contains(private)
            && groups
                .iter()
                .all(|g| [me.gid.as_raw(), tty_gid].contains(&g.as_raw())),
        "slot requires distinct accounts and a dedicated supplementary group"
    );

    // Move the inherited channel out of standard input. Later children
    // get their own streams, and an exec closes our private copy.
    harden()?;
    let socket = io::stdin().as_fd().try_clone_to_owned()?;
    rustix::stdio::dup2_stdin(File::open("/dev/null")?)?;
    let channel = Channel::new(socket, other.uid.as_raw(), other.gid.as_raw())?;
    Ok((channel, me))
}

/// The supervisor drops every privilege before exec. Core files are already
/// disabled for each role at startup.
#[cfg(target_os = "macos")]
fn harden() -> Result<()> {
    worker::close_on_exec()
}

#[cfg(target_os = "linux")]
fn harden() -> Result<()> {
    use rustix::process::{DumpableBehavior, set_dumpable_behavior};
    // Only a manager can install this empty bounding set. The flag on
    // its own would not remove existing capabilities.
    let status = std::fs::read_to_string("/proc/thread-self/status")?;
    ensure!(
        status
            .lines()
            .find_map(|s| s.strip_prefix("CapBnd:"))
            .is_some_and(|s| u64::from_str_radix(s.trim(), 16) == Ok(0)),
        "nonempty capability bounding set"
    );
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    worker::close_on_exec()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn pty_pair() -> Result<(OwnedFd, OwnedFd)> {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = pty::openpt(flags)?;
    pty::grantpt(&master)?;
    pty::unlockpt(&master)?;
    let slave = pty::ioctl_tiocgptpeer(&master, flags)?;
    Ok((master, slave))
}

/// macOS can only open the slave by name. The name comes from our own
/// master, and the system keeps it reserved while that stays open. This
/// process never spawns, so setting close-on-exec afterwards is not a race.
#[cfg(target_os = "macos")]
fn pty_pair() -> Result<(OwnedFd, OwnedFd)> {
    use rustix::{
        fs::{OFlags, open},
        io::{FdFlags, fcntl_setfd},
    };
    let master = pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
    fcntl_setfd(&master, FdFlags::CLOEXEC)?;
    pty::grantpt(&master)?;
    pty::unlockpt(&master)?;
    let name = pty::ptsname(&master, Vec::new())?;
    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let slave = open(name, flags, Mode::empty())?;
    ensure!(rustix::termios::isatty(&slave), "slave is not a terminal");
    Ok((master, slave))
}

/// One endpoint of the single-use worker connection. Only the listener
/// also holds the monitor channel. Registration and launch share an ID
/// so a response from another instance cannot complete this exchange.
pub struct Slot {
    monitor: Option<monitor::Monitor>,
    channel: Channel,
    id: Id,
    tty_gid: u32,
    foreground: [u32; 2],
    exit: Option<Exit>,
}

impl AsFd for Slot {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.channel.as_fd()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // Revoke this endpoint even if the service manager kept a copy.
        let _ = shutdown(self.as_fd(), Shutdown::Both);
    }
}

impl Slot {
    fn new(channel: Channel, id: Id, tty_gid: u32) -> Self {
        Self {
            monitor: None,
            channel,
            id,
            tty_gid,
            foreground: [0; 2],
            exit: None,
        }
    }

    fn header(&self, kind: u8) -> Header {
        (VERSION, kind, self.id)
    }

    pub fn connect(login: &str, tty_gid: u32, no_new_privs: bool, monitor: &str) -> Result<Self> {
        let (channel, me) = endpoint(login, tty_gid)?;
        let (monitor, id) = monitor::Monitor::connect(monitor, &me, &channel, tty_gid)?;
        let mut slot = Self::new(channel, id, tty_gid);
        slot.monitor = Some(monitor);
        let mut buf = [0; 128];
        let request = (slot.header(REGISTER), tty_gid, no_new_privs, login);
        slot.channel
            .send(postcard::to_slice(&request, &mut buf)?, &[])?;
        ensure!(
            readable(&slot, Some(Duration::from_secs(10)))?,
            "worker registration timed out"
        );
        let (n, _) = slot.channel.recv(&mut buf, Some(0))?;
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

    /// Obtain the slave directly from the master. Begin with owner-only
    /// access, grant the dedicated group read/write permission, and
    /// verify the result on the same open object before transferring it.
    pub fn open_pty(&self) -> Result<(File, OwnedFd)> {
        let (master, slave) = pty_pair()?;
        let before = fstat(&slave)?;
        #[cfg(target_os = "linux")]
        ensure!(
            before.st_uid == Uid::effective().as_raw() && before.st_mode & 0o7777 == 0o600,
            "privsep PTYs require private devpts mode=0600"
        );
        // grantpt gives the slave to us and to the system's tty group.
        #[cfg(target_os = "macos")]
        ensure!(
            before.st_uid == Uid::effective().as_raw() && before.st_mode & 0o7777 == 0o620,
            "unexpected initial slave permissions"
        );
        // Use the already open slave. Never accept a path from the worker.
        fchown(
            &slave,
            None,
            Some(rustix::process::Gid::from_raw(self.tty_gid)),
        )?;
        fchmod(&slave, Mode::from_raw_mode(0o660))?;
        let after = fstat(&slave)?;
        ensure!(
            after.st_uid == before.st_uid
                && after.st_gid == self.tty_gid
                && after.st_mode & 0o7777 == 0o660,
            "unexpected slave permissions"
        );
        Ok((master.into(), slave))
    }

    pub fn shell(self, slave: OwnedFd, grant: &Validity) -> Result<Self> {
        match self.dispatch(grant, None, &[], [slave])? {
            Startup::Started(slot) => Ok(slot),
            Startup::Failed => anyhow::bail!("shell launch failed"),
        }
    }

    pub fn command(
        self,
        spec: pipe::Command,
        argv: &[u8],
        grant: &Validity,
        deadline: Duration,
        fds: [OwnedFd; 3],
    ) -> Result<Startup<Self>> {
        self.dispatch(grant, Some((spec, deadline)), argv, fds)
    }

    /// Consume the listener's slot. The startup deadline bounds the
    /// exchange with the monitor and worker. The command's own deadline
    /// remains absolute, including time already spent staging arguments.
    fn dispatch<const N: usize>(
        mut self,
        grant: &Validity,
        command: Option<(pipe::Command, Duration)>,
        argv: &[u8],
        fds: [OwnedFd; N],
    ) -> Result<Startup<Self>> {
        let mut record = Zeroizing::new(vec![0; MAX_RECORD]);
        // A long command budget must never let a stalled worker exec a
        // queued request long after the listener gave up on startup.
        let start = now()?.checked_add(STARTUP).context("startup overflow")?;

        // The slot is already spent. Hold every child FD until the
        // independent monitor has armed the exact deadline and replied.
        ensure!(grant.live(), "expired before arming");
        let launch_by = self.monitor.as_ref().context("missing slot monitor")?.arm(
            self.id,
            command.map(|(_, end)| end),
            start,
        )?;

        // Send metadata and child descriptors in a single record. Drop
        // our copies before waiting, so they cannot delay EOF at the job.
        let request: Request<'_> = (
            self.header(LAUNCH),
            grant.0.clone(),
            launch_by,
            command,
            argv,
        );
        let data = postcard::to_slice(&request, &mut record)?;
        ensure!(grant.live() && now()? < launch_by, "expired slot launch");
        self.channel.send(data, &fds.each_ref().map(AsFd::as_fd))?;
        drop(fds);
        drop(record);

        // The monitor exchange consumed part of the startup interval.
        // Spend only what remains on the worker's response.
        let wait = launch_by.saturating_sub(now()?);
        ensure!(readable(&self, Some(wait))?, "worker startup timed out");
        let mut buf = [0; 64];
        let (n, _) = self.channel.recv(&mut buf, Some(0))?;
        let (h, body) = postcard::take_from_bytes::<Header>(&buf[..n])?;

        // This is account-local status only. Even an explicit refusal
        // permanently consumes the slot and can never authorize a retry.
        let startup = if command.is_some() && h == self.header(LAUNCH_FAILED) && body.is_empty() {
            Startup::Failed
        } else {
            let (groups, tail) = postcard::take_from_bytes::<[u32; 2]>(body)?;
            ensure!(
                tail.is_empty() && h == self.header(STARTED) && !groups.contains(&0),
                "missing startup record"
            );
            self.foreground = groups;
            Startup::Started(self)
        };
        ensure!(grant.live() && now()? < launch_by, "expired slot grant");
        Ok(startup)
    }

    pub fn owns_group(&self, group: u32) -> bool {
        self.foreground.contains(&group)
    }

    pub fn awaiting_exit(&self) -> bool {
        self.exit.is_none()
    }

    pub fn try_wait(&mut self) -> Result<Option<Exit>> {
        if self.exit.is_none() && readable(self, Some(Duration::ZERO))? {
            let mut buf = [0; 64];
            let (n, _) = self.channel.recv(&mut buf, Some(0))?;
            let ((h, exit), tail) = postcard::take_from_bytes::<(Header, Exit)>(&buf[..n])?;
            ensure!(
                h == self.header(FINISHED) && tail.is_empty() && exit != Exit::LaunchFailed,
                "invalid slot exit record"
            );
            self.exit = Some(exit);
        }
        Ok(self.exit)
    }

    // The listener uses these two numeric IDs only for its PTY idle heuristic.
    // A status record never authorizes signaling or slot reuse.
    pub fn started(&self, pid: u32) -> Result<()> {
        let record = (self.header(STARTED), [std::process::id(), pid]);
        self.channel
            .send(postcard::to_slice(&record, &mut [0; 64])?, &[])
    }

    pub fn launch_failed(&self) -> Result<()> {
        self.channel.send(
            postcard::to_slice(&self.header(LAUNCH_FAILED), &mut [0; 64])?,
            &[],
        )
    }

    pub fn finished(&self, exit: Exit) -> Result<()> {
        let record = (self.header(FINISHED), exit);
        self.channel
            .send(postcard::to_slice(&record, &mut [0; 64])?, &[])
    }
}

#[cfg(target_os = "linux")]
const JOB_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
// The default from /etc/paths.
#[cfg(target_os = "macos")]
const JOB_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

pub fn configure_job(cmd: &mut Command, user: &User) {
    cmd.env_clear()
        .current_dir(&user.dir)
        .env("HOME", &user.dir)
        .env("SHELL", &user.shell)
        .env("LOGNAME", &user.name)
        .env("USER", &user.name)
        .env("PATH", JOB_PATH);
}

fn run_shell(
    slot: &Slot,
    user: &User,
    slave: OwnedFd,
    grant: &Validity,
    end: Duration,
) -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    let status = fstat(&slave)?;
    ensure!(
        rustix::termios::isatty(&slave)
            && status.st_uid == slot.channel.peer_uid()
            && status.st_gid == slot.tty_gid
            && status.st_mode & 0o7777 == 0o660,
        "invalid slave"
    );
    rustix::process::ioctl_tiocsctty(&slave)?;
    let mut cmd = Command::new(&user.shell);
    configure_job(&mut cmd, user);
    cmd.arg("-i")
        .env("TERM", "xterm-256color")
        .stdin(slave.try_clone()?)
        .stdout(slave.try_clone()?)
        .stderr(slave);
    ensure!(
        grant.live() && now()? < end && !readable(slot, Some(Duration::ZERO))?,
        "stale shell request"
    );
    let mut child = cmd.spawn().context("exec slot shell")?;
    drop(cmd);
    let result = (|| {
        let mut mask = SigSet::empty();
        for signal in [Signal::SIGINT, Signal::SIGQUIT, Signal::SIGTSTP] {
            mask.add(signal);
        }
        mask.thread_block()?;
        let events = worker::ChildEvents::new()?;
        slot.started(child.id())?;
        if let Some(status) = events.shell(slot, &mut child)? {
            slot.finished(match status.code() {
                Some(c) => Exit::Code(c as u8),
                None => Exit::Signal(status.signal().context("shell signal")? as u8),
            })?;
        }
        Ok(())
    })();
    if worker::still_running(&mut child)? {
        let _ = child.kill();
        child.wait()?;
    }
    result
}

/// Register from the login worker. Confirm the account, shared group,
/// and execution policy before accepting a terminal or command.
pub fn run(listener: &str, tty_gid: u32, no_new_privs: bool) -> Result<()> {
    let (channel, user) = endpoint(listener, tty_gid)?;
    if getsid(None)? != getpid() {
        setsid()?;
    }
    ensure!(
        readable(&channel, Some(Duration::from_secs(10)))?,
        "listener registration timed out"
    );
    let mut buf = [0; 128];
    let (n, _) = channel.recv(&mut buf, Some(0))?;
    let (((version, kind, id), group, required, login), tail) =
        postcard::take_from_bytes::<(Header, u32, bool, &str)>(&buf[..n])?;
    ensure!(
        version == VERSION
            && kind == REGISTER
            && tail.is_empty()
            && group == tty_gid
            && required == no_new_privs
            && login == user.name
            && user.dir.is_absolute()
            && user.shell.is_absolute(),
        "wrong slot registration"
    );

    let slot = Slot::new(channel, id, tty_gid);
    slot.channel
        .send(postcard::to_slice(&slot.header(READY), &mut buf)?, &[])?;
    // The service manager bounds the idle worker's lifetime.
    readable(&slot, None)?;
    run_job(slot, user)
}

/// Consume one launch record. The channel accepted exactly one or three
/// descriptors. Match that count to the decoded request before use.
fn run_job(slot: Slot, user: User) -> Result<()> {
    let mut record = Zeroizing::new(vec![0; MAX_RECORD]);
    let (n, fds) = slot.channel.recv(&mut record, None)?;
    let ((h, interval, launch_by, command, argv), tail) =
        postcard::take_from_bytes::<Request<'_>>(&record[..n])?;
    let grant = Validity(interval);
    ensure!(
        h == slot.header(LAUNCH) && tail.is_empty() && grant.live() && now()? < launch_by,
        "invalid slot launch"
    );

    // Fail closed on a changed local account between registration and use.
    // Use the same snapshot for the executable and its environment.
    ensure!(local_user()? == user, "slot account changed");

    match command {
        None => {
            ensure!(argv.is_empty() && fds.len() == 1, "invalid shell launch");
            run_shell(
                &slot,
                &user,
                fds.into_iter().next().context("missing slave")?,
                &grant,
                launch_by,
            )
        }
        Some((spec, end)) => {
            ensure!(
                launch_by <= end && spec.valid() && argv.len() == spec.length as usize,
                "invalid command launch"
            );
            pipe_worker::run_slot(
                &slot,
                &user,
                spec,
                argv,
                &grant,
                (launch_by, end),
                fds.try_into()
                    .map_err(|_| anyhow::anyhow!("expected three pipe ends"))?,
            )
        }
    }
}
