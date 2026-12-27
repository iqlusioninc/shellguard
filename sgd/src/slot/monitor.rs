//! A third fixed UID owns the timer. It has no worker socket, PID or
//! service-manager control API. The manager binds a single worker unit
//! to this process and stops that unit when the monitor exits or stalls.
//!
//! Two failures need different clocks. A running monitor can observe the
//! job's absolute deadline through a timer descriptor. A stopped
//! monitor cannot observe anything. Its service manager has to notice
//! the missing watchdog heartbeats and stop the associated worker.
//! [`run`] sends those heartbeats from the same loop that polls the timer.

use super::{Channel, Header, Id, VERSION, now, readable};
#[cfg(unix)]
use super::{identity, local_user};
use anyhow::{Context, Result, ensure};
#[cfg(unix)]
use nix::{
    poll::{PollFd, PollFlags, poll},
    unistd::{Gid, User},
};
#[cfg(unix)]
use rustix::{
    net::{Shutdown, shutdown},
    process::getgroups,
};
use std::time::Duration;
#[cfg(unix)]
use std::{
    fs::File,
    io,
    os::fd::{AsFd, OwnedFd},
};

const READY: u8 = 7;
const ARM: u8 = 8;
const ARMED: u8 = 9;
type Record = (Header, Duration);

fn send(channel: &Channel, kind: u8, id: Id, limit: Duration) -> Result<()> {
    let msg: Record = ((VERSION, kind, id), limit);
    channel.send(postcard::to_slice(&msg, &mut [0; 64])?, &[])
}

fn receive(channel: &Channel, kind: u8) -> Result<(Id, Duration)> {
    let mut buf = [0; 64];
    let (n, _) = channel.recv(&mut buf, Some(0))?;
    let (((version, tag, id), limit), tail) = postcard::take_from_bytes::<Record>(&buf[..n])?;
    ensure!(
        version == VERSION && tag == kind && tail.is_empty(),
        "wrong monitor record"
    );
    Ok((id, limit))
}

/// The listener's connection to the deadline monitor. Its `ceiling` is
/// fixed when the monitor starts, before any job arrives.
pub(super) struct Monitor {
    channel: Channel,
    ceiling: Duration,
}

#[cfg(unix)]
impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = shutdown(&self.channel, Shutdown::Both);
    }
}

impl Monitor {
    #[cfg(unix)]
    pub(super) fn connect(
        name: &str,
        me: &User,
        worker: &Channel,
        tty_gid: u32,
    ) -> Result<(Self, Id)> {
        let monitor = identity(name)?;
        ensure!(
            monitor.uid != me.uid
                && monitor.uid.as_raw() != worker.peer_uid()
                && monitor.gid != me.gid
                && monitor.gid.as_raw() != worker.peer_gid()
                && monitor.gid.as_raw() != tty_gid,
            "monitor must have a separate UID and primary group"
        );
        let fd = io::stdout().as_fd().try_clone_to_owned()?;
        rustix::stdio::dup2_stdout(File::options().write(true).open("/dev/null")?)?;
        Self::register(Channel::new(
            fd,
            monitor.uid.as_raw(),
            monitor.gid.as_raw(),
        )?)
    }

    pub(super) fn register(channel: Channel) -> Result<(Self, Id)> {
        ensure!(
            readable(&channel, Some(Duration::from_secs(10)))?,
            "monitor registration timed out"
        );
        let (id, ceiling) = receive(&channel, READY)?;
        ensure!(now()? < ceiling, "expired monitor instance");
        Ok((Self { channel, ceiling }, id))
    }

    pub(super) fn covers(&self, end: Duration) -> bool {
        end <= self.ceiling
    }

    /// Arm exactly the requested command deadline or the site ceiling
    /// for an interactive shell. Return the earlier of that end and the
    /// startup cutoff. For example, if startup has two seconds left and
    /// the command has one, the worker gets at most one second to launch.
    pub(super) fn arm(
        &self,
        id: Id,
        command: Option<Duration>,
        startup: Duration,
    ) -> Result<Duration> {
        let end = command.unwrap_or(self.ceiling);
        let launch_by = startup.min(end);
        ensure!(
            now()? < launch_by && self.covers(end),
            "outside monitor lifetime"
        );

        // Only the fresh channel and its random instance ID name a slot.
        // Match the exact end so both processes enforce the same budget.
        send(&self.channel, ARM, id, end)?;
        ensure!(
            readable(&self.channel, Some(launch_by.saturating_sub(now()?)))?,
            "no arm acknowledgment"
        );
        ensure!(
            receive(&self.channel, ARMED)? == (id, end) && now()? < launch_by,
            "stale or mismatched arm acknowledgment"
        );
        ensure!(
            !readable(&self.channel, Some(Duration::ZERO))?,
            "monitor lost after arm"
        );
        Ok(launch_by)
    }
}

#[cfg(unix)]
/// A one-shot timer on the same suspend-aware clock the worker reads.
/// Using an absolute deadline charges the exchange itself to the budget.
fn timer(end: Duration, ceiling: Duration) -> Result<OwnedFd> {
    ensure!(
        now()? < end && end <= ceiling,
        "deadline outside site limit"
    );
    crate::pipe_worker::timer(end)
}

// Send watchdog heartbeats only while this very loop makes progress.
// Keep manager-supplied notification state out of the listener and jobs.
#[cfg(target_os = "linux")]
struct Heartbeat(std::os::unix::net::UnixDatagram);

#[cfg(target_os = "linux")]
impl Heartbeat {
    fn new() -> Result<Self> {
        watchdog().map(Self)
    }

    fn beat(&self) -> io::Result<()> {
        self.0.send(b"WATCHDOG=1").map(|_| ())
    }
}

/// The supervisor reads one byte per beat from a pipe on our stdout.
#[cfg(target_os = "macos")]
struct Heartbeat(File);

#[cfg(target_os = "macos")]
impl Heartbeat {
    fn new() -> Result<Self> {
        use rustix::fs::{FileType, OFlags, fcntl_getfl, fcntl_setfl, fstat};
        let pipe = io::stdout().as_fd().try_clone_to_owned()?;
        ensure!(
            FileType::from_raw_mode(fstat(&pipe)?.st_mode) == FileType::Fifo,
            "supervisor heartbeat pipe required"
        );
        fcntl_setfl(&pipe, fcntl_getfl(&pipe)? | OFlags::NONBLOCK)?;
        rustix::stdio::dup2_stdout(File::options().write(true).open("/dev/null")?)?;
        Ok(Self(pipe.into()))
    }

    fn beat(&self) -> io::Result<()> {
        match io::Write::write(&mut &self.0, b".") {
            // The supervisor has unread beats. It judges us by those.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            result => result.map(|_| ()),
        }
    }
}

#[cfg(target_os = "linux")]
fn watchdog() -> Result<std::os::unix::net::UnixDatagram> {
    use std::{
        env,
        os::{
            linux::net::SocketAddrExt,
            unix::{
                ffi::OsStrExt,
                net::{SocketAddr, UnixDatagram},
            },
        },
    };
    let micros = env::var("WATCHDOG_USEC")
        .context("manager watchdog required")?
        .parse::<u64>()?;
    ensure!(
        (2_000_000..=10_000_000).contains(&micros),
        "expected a 2-10 second watchdog"
    );
    let name = env::var_os("NOTIFY_SOCKET").context("missing watchdog socket")?;
    let addr = if let Some(bytes) = name.as_bytes().strip_prefix(b"@") {
        SocketAddr::from_abstract_name(bytes)?
    } else {
        SocketAddr::from_pathname(name)?
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.connect_addr(&addr)?;
    Ok(socket)
}

/// On Windows the supervisor passes the channel and a heartbeat pipe. Both
/// the deadline and the next heartbeat bound the same wait. Read the clock
/// again after each one, since a timeout does not count time asleep.
#[cfg(windows)]
pub(crate) fn run(seconds: u32) -> Result<()> {
    use std::io::Write;
    const HEARTBEAT: Duration = Duration::from_millis(250);
    let [control, heartbeat] = shellguard_winpal::process::inherited()?;
    let channel = Channel::new(control)?;
    let mut heartbeat = std::fs::File::from(heartbeat);
    let id = shellguard_protocol::keys::random()?;
    let ceiling = now()?
        .checked_add(Duration::from_secs(seconds.into()))
        .context("deadline overflow")?;
    let (mut end, mut armed) = (ceiling, false);
    send(&channel, READY, id, ceiling)?;
    loop {
        // The supervisor reads far faster than we write.
        heartbeat.write_all(b".")?;
        let left = end.saturating_sub(now()?);
        let ready = readable(&channel, Some(left.min(HEARTBEAT)))?;
        // If the request and the deadline were due together, expiry wins.
        if now()? >= end {
            eprintln!("slot timer expired");
            return Ok(());
        }
        if !ready {
            continue;
        }
        // EOF or any second request stops the slot. It can never rearm it.
        if armed {
            return Ok(());
        }
        let Ok((requested, deadline)) = receive(&channel, ARM) else {
            return Ok(());
        };
        ensure!(requested == id, "stale monitor request");
        ensure!(
            now()? < deadline && deadline <= ceiling,
            "deadline outside site limit"
        );
        (end, armed) = (deadline, true);
        send(&channel, ARMED, id, end)?;
    }
}

#[cfg(unix)]
pub(crate) fn run(listener: &str, seconds: u32) -> Result<()> {
    let me = local_user()?;
    let peer = identity(listener)?;
    ensure!(
        me.uid != peer.uid
            && me.gid != peer.gid
            && me.gid == Gid::effective()
            && me.gid.as_raw() != 0
            && getgroups()?.iter().all(|g| g.as_raw() == me.gid.as_raw()),
        "expected dedicated monitor credentials"
    );
    super::harden()?;
    let channel = Channel::new(
        io::stdin().as_fd().try_clone_to_owned()?,
        peer.uid.as_raw(),
        peer.gid.as_raw(),
    )?;
    rustix::stdio::dup2_stdin(File::open("/dev/null")?)?;
    let heartbeat = Heartbeat::new()?;

    // Bound even an idle slot. Start the timer before advertising the
    // instance and its ceiling to the listener.
    let id = shellguard_protocol::keys::random()?;
    let ceiling = now()?
        .checked_add(Duration::from_secs(seconds.into()))
        .context("deadline overflow")?;
    let mut alarm = timer(ceiling, ceiling)?;
    send(&channel, READY, id, ceiling)?;

    let mut armed = false;
    loop {
        heartbeat.beat()?;
        let mut fds = [
            PollFd::new(alarm.as_fd(), PollFlags::POLLIN),
            PollFd::new(channel.as_fd(), PollFlags::POLLIN),
        ];
        // This timeout schedules the next manager heartbeat. The
        // independent timer and control socket both wake us earlier.
        const HEARTBEAT_MS: u16 = 250;
        poll(&mut fds, HEARTBEAT_MS)?;
        let timer_event = fds[0].revents().context("invalid timer events")?;
        let control = fds[1].revents().context("invalid control events")?;

        // If the request and timer were ready together, expiry wins.
        if !timer_event.is_empty() {
            ensure!(timer_event.contains(PollFlags::POLLIN), "timer lost");
            eprintln!("slot timer expired");
            return Ok(());
        }
        if control.is_empty() {
            continue;
        }

        // EOF or any second request stops the slot. It can never rearm it.
        if armed || control.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
            return Ok(());
        }
        let (requested, end) = receive(&channel, ARM)?;
        ensure!(requested == id, "stale monitor request");

        // Install the new deadline before acknowledging it. This reply
        // permits the listener to release the job's descriptors.
        alarm = timer(end, ceiling)?;
        armed = true;
        ensure!(now()? < end, "expired before acknowledgement");
        send(&channel, ARMED, id, end)?;
    }
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use super::*;
    use crate::slot::{STARTUP, Slot, channel::tests::pair, status::command_status};
    use rustix::net::{RecvFlags, recv};
    use std::thread::{self, JoinHandle};

    fn provision(ceiling: Duration) -> Result<(Slot, Channel, Channel)> {
        let (guard, worker) = pair()?;
        let (listener, clock) = pair()?;
        send(&clock, READY, [7; 16], ceiling)?;
        let (monitor, id) = Monitor::register(listener)?;
        let mut slot = Slot::new(guard, id, 1);
        slot.monitor = Some(monitor);
        Ok((slot, worker, clock))
    }

    // Require EOF. A decoder error could hide a queued launch with FDs.
    fn expect_eof(channel: &Channel) -> Result<()> {
        let (_, n) = recv(channel, &mut [0; 1], RecvFlags::DONTWAIT)?;
        assert_eq!(n, 0);
        Ok(())
    }

    #[test]
    fn impossible_exec_does_not_reserve_a_job_or_spend_the_slot() -> Result<()> {
        use crate::{
            handshake::{Admission, OwnerGrant, OwnerRequest, Validity},
            reply::ReplyPath,
            server::Sessions,
        };
        use shellguard_protocol::{LoginReply, SessionRequest, auth::Owner, pipe};

        // A one-day monitor has already been running for one second.
        let remaining = Duration::from_secs(u64::from(pipe::MAX_SECONDS) - 1);
        let (slot, worker, clock) = provision(now()? + remaining)?;
        let owner = Owner::Sha256([1; 32]);
        let mut sessions = Sessions::split(owner, slot);
        let grant = |owner, seconds| -> Result<OwnerGrant> {
            let (spec, _) =
                pipe::Command::encode("build".parse().unwrap(), &["true".into()], seconds)?;
            Ok(OwnerGrant::fixture(OwnerRequest {
                owner,
                request: SessionRequest::Exec(spec),
                binding: ReplyPath::fixture(1),
                size: (0, 0),
                validity: Validity(0..u64::MAX),
            }))
        };
        // Only the enrolled subject learns whether a reservation fits.
        assert_eq!(
            sessions.login(grant(Owner::Sha256([2; 32]), pipe::MAX_SECONDS)?)?,
            Admission::Reply(LoginReply::Denied)
        );
        assert_eq!(
            sessions.login(grant(owner, pipe::MAX_SECONDS)?)?,
            Admission::Reply(LoginReply::Unavailable)
        );
        assert!(matches!(
            sessions.login(grant(owner, 30)?)?,
            Admission::Welcome(_, 0)
        ));
        // Neither a refusal nor a reservation alone may arm or launch.
        for channel in [&clock, &worker] {
            assert!(!readable(channel, Some(Duration::ZERO))?);
        }
        Ok(())
    }

    #[test]
    fn bypassing_admission_still_cannot_dispatch_beyond_the_ceiling() -> Result<()> {
        use crate::worker::Reaper;
        use shellguard_protocol::pipe::Exit;

        // command_status requests ten seconds. Do not silently shorten it.
        let (slot, worker, clock) = provision(now()? + Duration::from_secs(5))?;
        let reaper = Reaper::with_slot(slot);
        assert_eq!(command_status(&reaper, &["true"])?, Exit::IoError);
        assert!(reaper.spent());
        assert!(reaper.take_slot().is_err());
        expect_eof(&clock)?;
        expect_eof(&worker)
    }

    #[test]
    fn missing_or_wrong_arm_ack_never_releases_the_slave() -> Result<()> {
        use crate::handshake::Validity;
        for fault in 0..3 {
            let ceiling = now()? + Duration::from_secs(20);
            let (slot, worker, clock) = provision(ceiling)?;
            let id = slot.id;
            let response = thread::spawn(move || -> Result<()> {
                ensure!(readable(&clock, Some(STARTUP))?);
                let (requested, deadline) = receive(&clock, ARM)?;
                ensure!(requested == id && deadline == ceiling);
                match fault {
                    0 => return Ok(()),
                    1 => send(&clock, ARMED, [2; 16], deadline)?,
                    _ => send(&clock, ARMED, id, deadline - Duration::from_secs(1))?,
                }
                // Keep the peer open until the listener rejects the bad ACK.
                ensure!(readable(&clock, Some(STARTUP))?);
                Ok(())
            });
            let (_read, write) = std::io::pipe()?;
            ensure!(slot.shell(write.into(), &Validity(0..u64::MAX)).is_err());
            response.join().unwrap()?;
            expect_eof(&worker)?;
        }
        Ok(())
    }

    #[test]
    fn cannot_arm_a_past_or_overlong_timer() -> Result<()> {
        let ceiling = now()? + Duration::from_secs(5);
        ensure!(timer(Duration::ZERO, ceiling).is_err());
        ensure!(timer(ceiling + Duration::from_secs(1), ceiling).is_err());
        Ok(())
    }

    // Run the worker startup tests through the same arm barrier as a real
    // launch. Keep the timer and control channel alive until the worker exits.
    pub(in crate::slot) fn monitored_pair(
        run: impl FnOnce(Slot, Duration) -> Result<()> + Send + 'static,
    ) -> Result<(Slot, JoinHandle<Result<()>>)> {
        let ceiling = now()? + Duration::from_secs(20);
        let (slot, worker, clock) = provision(ceiling)?;
        let id = slot.id;
        let receiver = thread::spawn(move || {
            ensure!(readable(&clock, Some(STARTUP))?);
            let (generation, end) = receive(&clock, ARM)?;
            ensure!(generation == id && !readable(&worker, Some(Duration::ZERO))?);
            let _alarm = timer(end, ceiling)?;
            send(&clock, ARMED, id, end)?;
            ensure!(readable(&worker, Some(STARTUP))?, "no launch");
            run(Slot::new(worker, id, 1), end)
        });
        Ok((slot, receiver))
    }
}
