//! Unix domain socket and gated SSH agent forwarding over the private TCP stack.
//!
//! Host paths are strictly local and never appear on the wire. Ancestor walks
//! reuse [`transfer::select::open_parent`]. Agent forwarding additionally
//! enforces owner-only (`0700`) listener directories, `0600` socket mode, and
//! `SO_PEERCRED` same-UID checks on both accepted and dialed peers.

use super::{Clock, Run, State, forward, stack::LIMIT, transfer};
use anyhow::{Context, Result, ensure};
use cap_std::fs::MetadataExt;
use nix::unistd::Uid;
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketType};
use shellguard_protocol::network::{Connections, Dials, RexLimits};
use smoltcp::{iface::SocketHandle, socket::tcp::Socket};
use std::{
    fs::{self, Permissions},
    future::poll_fn,
    io::{self, ErrorKind},
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    task::{Context as TaskContext, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::Interest,
    net::{UnixListener, UnixStream},
    sync::Notify,
};

pub(super) enum UnixEndpoint {
    Listen {
        path: PathBuf,
        owner_only_dir: bool,
    },
    Connect {
        path: PathBuf,
        require_same_uid: bool,
    },
}

/// A host-selected rendezvous for ordinary interactive shells. The network
/// listener can come and go while the shell keeps the same environment.
/// Retain the directory to detect replacement even if its name is reused.
pub struct ShellAgentSocket {
    path: PathBuf,
    parent: cap_std::fs::Dir,
}

impl ShellAgentSocket {
    /// Select a local path without creating or connecting to the socket.
    pub fn select(path: PathBuf) -> Result<Self> {
        ensure!(path.is_absolute(), "expected an absolute agent socket path");
        SocketAddrUnix::new(&path).context("invalid agent socket path")?;
        let parent = Self::checked_parent(&path)?;
        Ok(Self { path, parent })
    }

    /// Recheck the full path immediately before setting a new PTY's environment.
    pub fn path(&self) -> Result<&Path> {
        let current = Self::checked_parent(&self.path)?.dir_metadata()?;
        let pinned = self.parent.dir_metadata()?;
        ensure!(
            (current.dev(), current.ino()) == (pinned.dev(), pinned.ino()),
            "agent socket directory was replaced"
        );
        Ok(&self.path)
    }

    fn checked_parent(path: &Path) -> Result<cap_std::fs::Dir> {
        let (dir, leaf) = transfer::select::open_parent(path)?;
        let meta = dir.dir_metadata()?;
        let uid = Uid::effective().as_raw();
        ensure!(
            meta.uid() == uid && meta.mode() & 0o777 == 0o700,
            "expected a private agent directory owned by the current user (0700)"
        );
        match dir.symlink_metadata(leaf) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(m) => ensure!(
                m.uid() == uid && m.mode() & 0o170777 == 0o140600,
                "expected a private agent socket owned by the current user (0600)"
            ),
        }
        Ok(dir)
    }
}

/// Limits on one Unix forward. Closing sockets keep their buffers until TCP
/// finishes, so `sockets` bounds them together with the active relays.
pub(super) struct Budget {
    connections: Connections,
    active: u16,
    sockets: usize,
}

impl From<Connections> for Budget {
    fn from(connections: Connections) -> Self {
        Self {
            connections,
            active: LIMIT,
            sockets: usize::from(connections.get()),
        }
    }
}

impl From<RexLimits> for Budget {
    fn from(limits: RexLimits) -> Self {
        let active = u16::from(limits.active());
        Self {
            connections: limits.total(),
            active,
            sockets: 2 * usize::from(active),
        }
    }
}

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn unix_socket() -> io::Result<std::os::fd::OwnedFd> {
    #[cfg(target_os = "linux")]
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        net::SocketFlags::CLOEXEC,
        None,
    )?;
    #[cfg(not(target_os = "linux"))]
    let fd = {
        let fd = net::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        fd
    };
    Ok(fd)
}

fn bind_listener(path: &Path, owner_only_dir: bool) -> Result<(UnixListener, SocketGuard)> {
    let (dir, leaf) = transfer::select::open_parent(path)?;
    let meta = dir.dir_metadata()?;
    let euid = Uid::effective().as_raw();
    ensure!(
        meta.uid() == euid,
        "socket directory must be owned by current user"
    );
    if owner_only_dir {
        ensure!(
            meta.mode() & 0o077 == 0,
            "agent socket directory must be owner-only (0700)"
        );
    } else {
        ensure!(
            meta.mode() & 0o022 == 0,
            "socket directory must not be group- or world-writable"
        );
    }
    match dir.symlink_metadata(&leaf) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Ok(_) => anyhow::bail!("socket path already exists"),
        Err(e) => return Err(e.into()),
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    let guard = SocketGuard(path.to_owned());
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_socket(),
        "bound path is not a Unix socket"
    );
    listener.set_nonblocking(true)?;
    Ok((UnixListener::from_std(listener)?, guard))
}

fn dial_unix(path: &Path, require_same_uid: bool) -> Result<(UnixStream, bool)> {
    let (dir, leaf) = transfer::select::open_parent(path)?;
    let meta = dir.symlink_metadata(&leaf)?;
    ensure!(
        meta.mode() & 0o170000 == 0o140000,
        "target path is not a Unix socket"
    );
    if require_same_uid {
        let euid = Uid::effective().as_raw();
        ensure!(
            meta.uid() == euid,
            "agent socket must be owned by current user"
        );
    }
    let fd = unix_socket()?;
    let stream = std::os::unix::net::UnixStream::from(fd);
    stream.set_nonblocking(true)?;
    let addr = SocketAddrUnix::new(path)?;
    let in_progress = match net::connect(&stream, &addr) {
        Ok(()) => false,
        Err(rustix::io::Errno::INPROGRESS | rustix::io::Errno::AGAIN) => true,
        Err(e) => return Err(e.into()),
    };
    Ok((UnixStream::from_std(stream)?, in_progress))
}

fn check_peer_uid(stream: &UnixStream) -> Result<()> {
    let euid = Uid::effective().as_raw();
    let cred = stream.peer_cred()?;
    ensure!(cred.uid() == euid, "unix peer UID mismatch");
    Ok(())
}

struct Relay {
    handle: SocketHandle,
    host: Option<UnixStream>,
    pending: Option<Instant>,
    read_closed: bool,
    write_closed: bool,
    retired: bool,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.retire();
    }
}

impl Relay {
    fn new(handle: SocketHandle, host: Option<UnixStream>) -> Self {
        Self {
            handle,
            host,
            pending: None,
            read_closed: false,
            write_closed: false,
            retired: false,
        }
    }

    fn retire(&mut self) {
        let _ = self.host.take();
        self.retired = true;
    }

    fn pump(
        &mut self,
        sock: &mut Socket<'_>,
        clock: &Clock,
        connector: Option<(&Path, bool, &mut Dials)>,
    ) -> Result<()> {
        match sock.state() {
            State::Listen | State::SynSent | State::SynReceived => return Ok(()),
            State::Closed => {
                self.retire();
                return Ok(());
            }
            _ => {}
        }
        let require_same_uid = connector.as_ref().is_some_and(|(_, same, _)| *same);
        if self.host.is_none() {
            ensure!(
                matches!(sock.state(), State::Established | State::CloseWait),
                "closed service connection"
            );
            let (target, _, dials) = connector.context("missing connector grant")?;
            let source = sock.remote_endpoint().context("missing TCP endpoint")?.port;
            ensure!(dials.claim(source), "unavailable source port");
            clock.check()?;
            let (stream, in_progress) = dial_unix(target, require_same_uid)?;
            if in_progress {
                self.pending = Some(Instant::now() + Duration::from_secs(5));
            } else if require_same_uid {
                check_peer_uid(&stream)?;
            }
            self.host = Some(stream);
        }
        let stream = self.host.as_ref().context("missing host stream")?;
        if let Some(deadline) = self.pending {
            ensure!(Instant::now() < deadline, "connect timed out");
            match stream.try_io(Interest::WRITABLE, || {
                if let Some(err) = stream.take_error()? {
                    return Err(err);
                }
                match stream.peer_addr() {
                    Err(e)
                        if e.kind() == ErrorKind::NotConnected
                            || e.raw_os_error()
                                == Some(rustix::io::Errno::INPROGRESS.raw_os_error()) =>
                    {
                        Err(ErrorKind::WouldBlock.into())
                    }
                    result => result,
                }
            }) {
                Ok(_) => {
                    if require_same_uid {
                        check_peer_uid(stream)?;
                    }
                    self.pending = None;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
        if sock.can_recv() {
            clock.check()?;
            sock.recv(|data| match stream.try_write(data) {
                Ok(0) => (0, Err(io::Error::from(ErrorKind::WriteZero))),
                Ok(n) => (n, Ok(())),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    (0, Ok(()))
                }
                Err(e) => (0, Err(e)),
            })??;
        }
        if !sock.may_recv() && !self.write_closed {
            clock.check()?;
            net::shutdown(stream, net::Shutdown::Write)?;
            self.write_closed = true;
        }
        if !self.read_closed && sock.can_send() {
            clock.check()?;
            self.read_closed = sock.send(|space| match stream.try_read(space) {
                Ok(n) => (n, Ok(n == 0)),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    (0, Ok(false))
                }
                Err(e) => (0, Err(e)),
            })??;
        }
        if self.read_closed && (sock.state() != State::CloseWait || self.write_closed) {
            sock.close();
        }
        if sock.state() == State::TimeWait && self.write_closed {
            self.retire();
        }
        Ok(())
    }
}

#[derive(Default)]
struct AcceptReady(Notify);

impl Wake for AcceptReady {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

#[derive(Default)]
struct HostWait<'a> {
    reads: Vec<&'a UnixStream>,
    writes: Vec<&'a UnixStream>,
    until: Option<Instant>,
}

impl HostWait<'_> {
    async fn ready(&self) -> io::Result<()> {
        poll_fn(|cx| {
            for stream in &self.reads {
                if let Poll::Ready(result) = stream.poll_read_ready(cx) {
                    return Poll::Ready(result);
                }
            }
            for stream in &self.writes {
                if let Poll::Ready(result) = stream.poll_write_ready(cx) {
                    return Poll::Ready(result);
                }
            }
            Poll::Pending
        })
        .await
    }
}

pub(super) async fn serve(
    run: &mut Run,
    endpoint: UnixEndpoint,
    budget: Budget,
    ready_at: impl FnOnce(&Path),
) -> Result<()> {
    run.check()?;
    ensure!(run.stream().state() == State::Established, "setup closed");
    let (listen_spec, connect_spec) = match endpoint {
        UnixEndpoint::Listen {
            path,
            owner_only_dir,
        } => (Some((path, owner_only_dir)), None),
        UnixEndpoint::Connect {
            path,
            require_same_uid,
        } => (None, Some((path, require_same_uid))),
    };
    run.write(b"ready").await?;
    let mut ready = [0; 5];
    run.read(&mut ready).await?;
    ensure!(&ready == b"ready", "setup failed");
    forward::live(run)?;

    let Budget {
        connections,
        active,
        sockets,
    } = budget;
    let mut relays = Vec::with_capacity(usize::from(active));
    // A slot is reusable, but a source port never is. Each endpoint
    // allocates at most the signed number of private TCP sockets in all.
    let mut allocated = 0;
    let mut closing = Vec::new();
    run.stack
        .start_unix(listen_spec.is_some(), connections, active)?;
    let mut _guard = None;
    let mut host = if let Some((path, owner_only_dir)) = listen_spec {
        forward::live(run)?;
        let (listener, guard) = bind_listener(&path, owner_only_dir)?;
        forward::live(run)?;
        ready_at(&path);
        _guard = Some(guard);
        Some(listener)
    } else {
        None
    };

    let accept = Arc::new(AcceptReady::default());
    let waker = Waker::from(accept.clone());
    loop {
        relays.retain(|relay: &Relay| {
            if relay.retired {
                closing.push(relay.handle);
            }
            !relay.retired
        });
        while connect_spec.is_some()
            && relays.len() < usize::from(active)
            && relays.len() + closing.len() < sockets
            && allocated < connections.get()
        {
            relays.push(Relay::new(run.stack.forward(allocated)?, None));
            allocated += 1;
        }
        run.step().await?;
        forward::live(run)?;
        closing.retain(|&h| !run.stack.reap(h));
        if let Some(socket) = &host
            && relays.len() < usize::from(active)
            && relays.len() + closing.len() < sockets
            && let Poll::Ready(result) = socket.poll_accept(&mut TaskContext::from_waker(&waker))
        {
            accept.0.notify_one();
            match result {
                Ok((stream, _)) => {
                    forward::live(run)?;
                    if check_peer_uid(&stream).is_err() {
                        continue;
                    }
                    let handle = run.stack.forward(allocated)?;
                    allocated += 1;
                    relays.push(Relay::new(handle, Some(stream)));
                    if allocated == connections.get() {
                        host = None;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock
                            | ErrorKind::Interrupted
                            | ErrorKind::ConnectionAborted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut wait = HostWait::default();
        for relay in &mut relays {
            forward::live(run)?;
            let (sock, dials) = run.stack.relay(relay.handle);
            let connector = connect_spec
                .as_ref()
                .map(|(path, same)| (path.as_path(), *same, dials));
            if relay.pump(sock, &run.clock, connector).is_err() {
                sock.abort();
                relay.retire();
            }
            if relay.retired {
                run.check()?;
                // Refill a slot before sleeping, even if the last accept
                // consumed the listener's only readiness notification.
                wait.until = Some(Instant::now());
                continue;
            }
            if let Some(deadline) = relay.pending {
                wait.until = Some(wait.until.map_or(deadline, |at| at.min(deadline)));
                wait.writes.extend(&relay.host);
            } else {
                if !relay.read_closed && sock.can_send() {
                    wait.reads.extend(&relay.host);
                }
                if sock.can_recv() {
                    wait.writes.extend(&relay.host);
                }
            }
        }
        tokio::select! {
            result = run.wait(wait.until) => result?,
            result = wait.ready() => result?,
            () = accept.0.notified(), if host.is_some() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    fn private_root() -> io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
    }

    #[test]
    fn shell_agent_socket_allows_late_bind_but_pins_a_private_directory() -> Result<()> {
        use std::os::unix::{fs::symlink, net::UnixListener};

        let root = private_root()?;
        let base = root.path().canonicalize()?;
        let dir = base.join("private");
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let path = dir.join("agent");
        let selected = ShellAgentSocket::select(path.clone())?;
        assert_eq!(selected.path()?, path);
        assert!(!path.exists());
        assert!(ShellAgentSocket::select("agent".into()).is_err());
        assert!(ShellAgentSocket::select(dir.join("../private/agent")).is_err());
        assert!(ShellAgentSocket::select(dir.join("x".repeat(150))).is_err());
        symlink(&dir, base.join("alias"))?;
        assert!(ShellAgentSocket::select(base.join("alias/agent")).is_err());
        symlink(dir.join("missing"), &path)?;
        assert!(selected.path().is_err());
        fs::remove_file(&path)?;
        fs::write(&path, b"")?;
        assert!(selected.path().is_err());
        fs::remove_file(&path)?;

        let _listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        assert_eq!(selected.path()?, path);
        fs::set_permissions(&path, Permissions::from_mode(0o660))?;
        assert!(selected.path().is_err());
        fs::remove_file(&path)?;
        fs::set_permissions(&dir, Permissions::from_mode(0o755))?;
        assert!(selected.path().is_err());
        fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
        assert_eq!(selected.path()?, path);
        fs::rename(&dir, base.join("old"))?;
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        assert!(selected.path().is_err());
        Ok(())
    }

    #[tokio::test]
    async fn bind_and_dial_enforce_directory_mode_socket_type_and_cleanup() -> Result<()> {
        let root = private_root()?;
        let base = root.path().canonicalize()?;
        let open_dir = base.join("open");
        let priv_dir = base.join("priv");
        fs::DirBuilder::new().mode(0o755).create(&open_dir)?;
        fs::DirBuilder::new().mode(0o700).create(&priv_dir)?;

        // Agent mode rejects 0755 parent directory.
        let bad_agent = open_dir.join("agent.sock");
        assert!(bind_listener(&bad_agent, true).is_err());

        // Agent mode succeeds in 0700 dir, sets 0600, and removes on drop.
        let good_agent = priv_dir.join("agent.sock");
        let (listener, guard) = bind_listener(&good_agent, true)?;
        assert_eq!(
            fs::symlink_metadata(&good_agent)?.permissions().mode() & 0o777,
            0o600
        );
        // Existing path is never overwritten.
        assert!(bind_listener(&good_agent, true).is_err());
        drop(listener);
        drop(guard);
        assert!(!good_agent.exists());

        // Dial rejects symlink and regular file.
        let regular = priv_dir.join("file");
        fs::write(&regular, b"x")?;
        assert!(dial_unix(&regular, true).is_err());
        let link = priv_dir.join("link.sock");
        std::os::unix::fs::symlink(&regular, &link)?;
        assert!(dial_unix(&link, true).is_err());
        Ok(())
    }
}
