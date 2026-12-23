//! Client TCP port forwarding (`sg -L`/`-R`/`-N` and `sg forward`).
//!
//! Each forwarding specification opens one authenticated `SGT` tunnel
//! attachment with its own `Scope` and `HandoverKey`. Live WireGuard rekeys
//! move every active tunnel seamlessly without dropping TCP connections.

use crate::{
    client::{self, Admission, RETRY, Shutdown, TURN, continuity},
    transport::ClientLink,
};
use anyhow::{Context, Result, bail, ensure};
use shellguard_client::tunnel::ClientTunnel;
use shellguard_protocol::{
    Delivery, Hash, Id, LoginReply, Msg, Scope, SessionRequest,
    auth::Identity,
    handover::{HandoverKey, Point},
    parse_all, parse_tunnel,
    tunnel::{
        DEFAULT_STREAM_WINDOW, Event, ForwardKind, ForwardRequest, MAX_STREAMS, MAX_TUNNEL_DATA,
        Message, OpenError, SocketPath,
    },
};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::{ErrorKind, Read, Write},
    net::{
        IpAddr, Ipv4Addr, Shutdown as NetShutdown, SocketAddr, TcpListener, TcpStream,
        ToSocketAddrs,
    },
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// Local endpoint dialed by `-R` / `RemoteUnix` / `Agent`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LocalTarget {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

/// Parsed forwarding specification (`-L`, `-R`, or `-A`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ForwardSpec {
    Local {
        bind: SocketAddr,
        target: SocketAddr,
    },
    Remote {
        bind: SocketAddr,
        local_target: SocketAddr,
    },
    LocalUnix {
        bind_tcp: Option<SocketAddr>,
        bind_unix: Option<PathBuf>,
        target: SocketPath,
    },
    RemoteUnix {
        bind: SocketPath,
        local_target: LocalTarget,
    },
    Agent {
        agent_socket: PathBuf,
    },
}

impl ForwardSpec {
    pub(crate) fn request(&self) -> ForwardRequest {
        match self {
            Self::Local { target, .. } => ForwardRequest {
                kind: ForwardKind::Local {
                    target: (*target).into(),
                },
                max_streams: MAX_STREAMS as u16,
            },
            Self::Remote { bind, .. } => ForwardRequest {
                kind: ForwardKind::Remote {
                    bind: (*bind).into(),
                },
                max_streams: MAX_STREAMS as u16,
            },
            Self::LocalUnix { target, .. } => ForwardRequest {
                kind: ForwardKind::LocalUnix { path: *target },
                max_streams: MAX_STREAMS as u16,
            },
            Self::RemoteUnix { bind, .. } => ForwardRequest {
                kind: ForwardKind::RemoteUnix { path: *bind },
                max_streams: MAX_STREAMS as u16,
            },
            Self::Agent { .. } => ForwardRequest {
                kind: ForwardKind::Agent,
                max_streams: MAX_STREAMS as u16,
            },
        }
    }

    pub(crate) fn description(&self) -> String {
        match self {
            Self::Local { bind, target } => format!("-L {bind} -> {target}"),
            Self::Remote { bind, local_target } => format!("-R {bind} -> {local_target}"),
            Self::LocalUnix {
                bind_tcp: Some(b),
                target,
                ..
            } => format!("-L {b} -> {target}"),
            Self::LocalUnix {
                bind_unix: Some(b),
                target,
                ..
            } => format!("-L {} -> {target}", b.display()),
            Self::LocalUnix { target, .. } => format!("-L -> {target}"),
            Self::RemoteUnix {
                bind,
                local_target: LocalTarget::Tcp(t),
            } => format!("-R {bind} -> {t}"),
            Self::RemoteUnix {
                bind,
                local_target: LocalTarget::Unix(p),
            } => format!("-R {bind} -> {}", p.display()),
            Self::Agent { .. } => "-A (ssh-agent)".to_owned(),
        }
    }
}

fn split_forward_parts(spec: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_bracket = false;
    for ch in spec.chars() {
        match ch {
            '[' => {
                in_bracket = true;
            }
            ']' => {
                in_bracket = false;
            }
            ':' if !in_bracket => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    parts.push(cur);
    ensure!(
        !in_bracket && matches!(parts.len(), 3 | 4),
        "expected [bind_addr:]port:host:hostport, got {spec:?}"
    );
    Ok(parts)
}

fn parse_host_ip(host: &str) -> Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut addrs = (host, 0).to_socket_addrs()?;
    addrs
        .next()
        .map(|a| a.ip())
        .with_context(|| format!("could not resolve {host}"))
}

fn parse_port(s: &str) -> Result<u16> {
    let p: u16 = s.parse().with_context(|| format!("invalid port {s:?}"))?;
    ensure!(p != 0, "port must be nonzero");
    Ok(p)
}

/// Parse OpenSSH `-L [bind_addr:]local_port:target_host:target_port`,
/// `local_port:/remote.sock`, `/local.sock:target_host:target_port`, or
/// `/local.sock:/remote.sock`.
pub(crate) fn parse_local_spec(spec: &str) -> Result<ForwardSpec> {
    if let Some((left, right)) = spec.split_once(':')
        && right.starts_with('/')
    {
        let target: SocketPath = right.parse().map_err(|e| anyhow::anyhow!("{e}"))?;
        if left.starts_with('/') || left.starts_with("./") {
            return Ok(ForwardSpec::LocalUnix {
                bind_tcp: None,
                bind_unix: Some(PathBuf::from(left)),
                target,
            });
        }
        let port = parse_port(left)?;
        return Ok(ForwardSpec::LocalUnix {
            bind_tcp: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
            bind_unix: None,
            target,
        });
    }
    let parts = split_forward_parts(spec)?;
    let (bind_ip, lport, thost, tport) = if parts.len() == 4 {
        (
            parse_host_ip(&parts[0])?,
            parse_port(&parts[1])?,
            &parts[2],
            parse_port(&parts[3])?,
        )
    } else {
        (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            parse_port(&parts[0])?,
            &parts[1],
            parse_port(&parts[2])?,
        )
    };
    let target_ip = parse_host_ip(thost)?;
    Ok(ForwardSpec::Local {
        bind: SocketAddr::new(bind_ip, lport),
        target: SocketAddr::new(target_ip, tport),
    })
}

/// Parse OpenSSH `-R [bind_addr:]remote_port:local_host:local_port`,
/// `/remote.sock:local_host:local_port`, or `/remote.sock:/local.sock`.
pub(crate) fn parse_remote_spec(spec: &str) -> Result<ForwardSpec> {
    if spec.starts_with('/')
        && let Some((left, right)) = spec.split_once(':')
    {
        let bind: SocketPath = left.parse().map_err(|e| anyhow::anyhow!("{e}"))?;
        let local_target = if right.starts_with('/') || right.starts_with("./") {
            LocalTarget::Unix(PathBuf::from(right))
        } else {
            LocalTarget::Tcp(parse_local_endpoint(right)?)
        };
        return Ok(ForwardSpec::RemoteUnix { bind, local_target });
    }
    let parts = split_forward_parts(spec)?;
    let (bind_ip, rport, lhost, lport) = if parts.len() == 4 {
        (
            parse_host_ip(&parts[0])?,
            parse_port(&parts[1])?,
            &parts[2],
            parse_port(&parts[3])?,
        )
    } else {
        (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            parse_port(&parts[0])?,
            &parts[1],
            parse_port(&parts[2])?,
        )
    };
    let local_ip = parse_host_ip(lhost)?;
    Ok(ForwardSpec::Remote {
        bind: SocketAddr::new(bind_ip, rport),
        local_target: SocketAddr::new(local_ip, lport),
    })
}

pub(crate) fn parse_local_endpoint(local: &str) -> Result<SocketAddr> {
    match local.rsplit_once(':') {
        Some((host, port)) => Ok(SocketAddr::new(parse_host_ip(host)?, parse_port(port)?)),
        None => Ok(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            parse_port(local)?,
        )),
    }
}

enum StreamSock {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl StreamSock {
    fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_nonblocking(nonblocking),
            Self::Unix(s) => s.set_nonblocking(nonblocking),
        }
    }

    fn shutdown_write(&self) {
        match self {
            Self::Tcp(s) => {
                let _ = s.shutdown(NetShutdown::Write);
            }
            Self::Unix(s) => {
                let _ = s.shutdown(NetShutdown::Write);
            }
        }
    }
}

impl Read for StreamSock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for StreamSock {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Unix(s) => s.flush(),
        }
    }
}

enum LocalListener {
    Tcp(TcpListener),
    Unix(UnixListener, PathBuf),
}

impl LocalListener {
    fn accept(&self) -> std::io::Result<StreamSock> {
        match self {
            Self::Tcp(l) => l.accept().map(|(s, _)| StreamSock::Tcp(s)),
            Self::Unix(l, _) => l.accept().map(|(s, _)| StreamSock::Unix(s)),
        }
    }
}

impl Drop for LocalListener {
    fn drop(&mut self) {
        if let Self::Unix(_, path) = self {
            let _ = fs::remove_file(path);
        }
    }
}

fn bind_local_unix(path: &Path) -> Result<LocalListener> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        ensure!(
            meta.file_type().is_socket(),
            "refusing to replace non-socket at {}",
            path.display()
        );
        let _ = fs::remove_file(path);
    }
    let l = UnixListener::bind(path).with_context(|| format!("bind {}", path.display()))?;
    l.set_nonblocking(true)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(LocalListener::Unix(l, path.to_path_buf()))
}

struct LocalStream {
    sock: StreamSock,
    write_buf: VecDeque<u8>,
    read_fin_sent: bool,
    write_fin_pending: bool,
    write_shut: bool,
}

impl LocalStream {
    fn new(sock: StreamSock) -> Result<Self> {
        sock.set_nonblocking(true)?;
        if let StreamSock::Tcp(ref tcp) = sock {
            let _ = tcp.set_nodelay(true);
        }
        Ok(Self {
            sock,
            write_buf: VecDeque::new(),
            read_fin_sent: false,
            write_fin_pending: false,
            write_shut: false,
        })
    }
}

struct ActiveTunnel {
    scope_id: Id,
    approved: Point,
    key: HandoverKey,
    tunnel: ClientTunnel,
    listener: Option<LocalListener>,
    local_target: Option<LocalTarget>,
    streams: BTreeMap<u32, LocalStream>,
    dial_tx: mpsc::Sender<(u32, std::io::Result<StreamSock>)>,
    dial_rx: mpsc::Receiver<(u32, std::io::Result<StreamSock>)>,
    start: Instant,
    closed: bool,
}

impl ActiveTunnel {
    fn scope(&self) -> Scope {
        Scope {
            id: self.scope_id,
            epoch: self.approved.epoch,
        }
    }
}

/// Collection of one or more authenticated port-forwarding tunnels sharing a
/// single [`ClientLink`]. Can run standalone or alongside an interactive shell.
pub(crate) struct TunnelSet {
    tunnels: Vec<ActiveTunnel>,
}

impl TunnelSet {
    pub(crate) fn authenticate_all(
        link: &mut ClientLink,
        user: &str,
        identity: &Identity,
        specs: &[ForwardSpec],
        shutdown: Option<&Shutdown>,
    ) -> Result<Self> {
        let mut tunnels = Vec::with_capacity(specs.len());
        for spec in specs {
            let req = spec.request();
            let (binding, session, key) = match client::authenticate(
                link,
                user,
                identity,
                (0, 0),
                SessionRequest::Forward(req),
                shutdown,
            )? {
                Admission::Attached {
                    binding,
                    session,
                    key,
                    ..
                } => (binding, session, key),
                Admission::Reply(LoginReply::Full) => bail!("server tunnel limit reached"),
                Admission::Reply(LoginReply::Unavailable) => {
                    bail!("server could not open forward (port already in use?)")
                }
                _ => bail!("port forward denied by server policy or certificate"),
            };
            let (listener, local_target) = match spec {
                ForwardSpec::Local { bind, target } => {
                    let l = TcpListener::bind(bind)
                        .with_context(|| format!("bind local forward {bind}"))?;
                    l.set_nonblocking(true)?;
                    let bound = l.local_addr()?;
                    eprintln!("sg: forwarding http://{bound} -> {target}");
                    (Some(LocalListener::Tcp(l)), None)
                }
                ForwardSpec::Remote { bind, local_target } => {
                    eprintln!("sg: reverse forwarding {bind} -> {local_target}");
                    (None, Some(LocalTarget::Tcp(*local_target)))
                }
                ForwardSpec::LocalUnix {
                    bind_tcp: Some(bind),
                    target,
                    ..
                } => {
                    let l = TcpListener::bind(bind)
                        .with_context(|| format!("bind local forward {bind}"))?;
                    l.set_nonblocking(true)?;
                    let bound = l.local_addr()?;
                    eprintln!("sg: forwarding http://{bound} -> {target}");
                    (Some(LocalListener::Tcp(l)), None)
                }
                ForwardSpec::LocalUnix {
                    bind_unix: Some(path),
                    target,
                    ..
                } => {
                    let l = bind_local_unix(path)?;
                    eprintln!("sg: forwarding {} -> {target}", path.display());
                    (Some(l), None)
                }
                ForwardSpec::LocalUnix { .. } => bail!("missing local listener for Unix forward"),
                ForwardSpec::RemoteUnix { bind, local_target } => {
                    eprintln!("sg: reverse forwarding {bind}");
                    (None, Some(local_target.clone()))
                }
                ForwardSpec::Agent { agent_socket } => {
                    eprintln!("sg: forwarding ssh-agent from {}", agent_socket.display());
                    (None, Some(LocalTarget::Unix(agent_socket.clone())))
                }
            };
            link.register_forward(session, spec.description());
            let (dial_tx, dial_rx) = mpsc::channel();
            tunnels.push(ActiveTunnel {
                scope_id: session,
                approved: Point { binding, epoch: 0 },
                key,
                tunnel: ClientTunnel::new(req),
                listener,
                local_target,
                streams: BTreeMap::new(),
                dial_tx,
                dial_rx,
                start: Instant::now(),
                closed: false,
            });
        }
        Ok(Self { tunnels })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tunnels.is_empty()
    }

    /// Route an authenticated packet to the matching tunnel.
    /// Returns `true` if consumed by a tunnel.
    pub(crate) fn handle_packet(
        &mut self,
        _link: &mut ClientLink,
        received: Hash,
        current: Option<Hash>,
        packet: &[u8],
    ) -> Result<bool> {
        let Some(msg) = parse_all(packet) else {
            return Ok(false);
        };
        match msg {
            Msg::Tunnel(scope, inner) => {
                let Some(t) = self.tunnels.iter_mut().find(|t| t.scope_id == scope.id) else {
                    return Ok(false);
                };
                if scope != t.scope() || received != t.approved.binding || current != Some(received)
                {
                    return Ok(true);
                }
                let elapsed = t.start.elapsed();
                let events = t.tunnel.receive(elapsed, inner);
                for ev in events {
                    match ev {
                        Event::OpenRequested { id } => {
                            if let Some(target) = t.local_target.clone() {
                                let tx = t.dial_tx.clone();
                                let _ = thread::Builder::new().spawn(move || {
                                    let res = match target {
                                        LocalTarget::Tcp(addr) => TcpStream::connect_timeout(
                                            &addr,
                                            Duration::from_secs(5),
                                        )
                                        .map(StreamSock::Tcp),
                                        LocalTarget::Unix(path) => {
                                            UnixStream::connect(&path).map(StreamSock::Unix)
                                        }
                                    };
                                    let _ = tx.send((id, res));
                                });
                            } else {
                                t.tunnel.accept_open(id, Err(OpenError::PolicyDenied));
                            }
                        }
                        Event::Opened { .. } | Event::Readable { .. } => {}
                        Event::RemoteFin { id } => {
                            if let Some(ls) = t.streams.get_mut(&id) {
                                ls.write_fin_pending = true;
                            }
                        }
                        Event::OpenFailed { id, .. } | Event::Reset { id } => {
                            t.streams.remove(&id);
                        }
                        Event::CloseRequested => {
                            t.closed = true;
                        }
                    }
                }
                Ok(true)
            }
            Msg::Unavailable(scope) | Msg::Closed(scope, _) => {
                if let Some(t) = self.tunnels.iter_mut().find(|t| t.scope_id == scope.id)
                    && scope == t.scope()
                    && received == t.approved.binding
                {
                    t.closed = true;
                    return Ok(true);
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// Drive local TCP I/O, keepalives, handovers, and outbound frames.
    pub(crate) fn step(&mut self, link: &mut ClientLink, shutdown: &Shutdown) -> Result<()> {
        while let Some(close_id) = link.take_close_forward() {
            if let Some(t) = self.tunnels.iter_mut().find(|t| t.scope_id == close_id) {
                t.closed = true;
            }
        }
        let local = link.sending_binding();
        let mut i = 0;
        while i < self.tunnels.len() {
            let remove = {
                let t = &mut self.tunnels[i];
                if t.closed {
                    true
                } else {
                    if let Some(cur) = local
                        && cur != t.approved.binding
                    {
                        let confirmed = continuity::handover(
                            link, t.scope_id, t.approved, cur, &t.key, shutdown,
                        )?;
                        t.approved = confirmed;
                        t.tunnel.resend();
                        i += 1;
                        continue;
                    }

                    let elapsed = t.start.elapsed();
                    // Finish pending reverse-forward local dials.
                    while let Ok((id, res)) = t.dial_rx.try_recv() {
                        match res {
                            Ok(sock) => match LocalStream::new(sock) {
                                Ok(ls) => {
                                    t.streams.insert(id, ls);
                                    t.tunnel.accept_open(id, Ok(()));
                                }
                                Err(_) => t.tunnel.accept_open(id, Err(OpenError::IoError)),
                            },
                            Err(e) => {
                                let reason = if e.kind() == ErrorKind::ConnectionRefused {
                                    OpenError::Refused
                                } else {
                                    OpenError::IoError
                                };
                                t.tunnel.accept_open(id, Err(reason));
                            }
                        }
                    }

                    // Accept new local connections (for -L).
                    if let Some(ref listener) = t.listener {
                        loop {
                            match listener.accept() {
                                Ok(sock) => match t.tunnel.open_stream(elapsed) {
                                    Ok(id) => {
                                        if let Ok(ls) = LocalStream::new(sock) {
                                            t.streams.insert(id, ls);
                                        } else {
                                            t.tunnel.reset_stream(id);
                                        }
                                    }
                                    Err(_) => {
                                        drop(sock);
                                        break;
                                    }
                                },
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        ErrorKind::WouldBlock | ErrorKind::Interrupted
                                    ) =>
                                {
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                    }

                    // Move bytes between TCP streams and the multiplexed tunnel.
                    let mut read_buf = [0u8; MAX_TUNNEL_DATA];
                    let mut dead = Vec::new();
                    for (&id, ls) in &mut t.streams {
                        let _ = t.tunnel.drain_recv(id, |bytes| {
                            if ls.write_buf.len() >= DEFAULT_STREAM_WINDOW as usize {
                                return Ok(false);
                            }
                            ls.write_buf.extend(bytes);
                            Ok(true)
                        });
                        if t.tunnel.remote_fin_drained(id) {
                            ls.write_fin_pending = true;
                        }
                        while !ls.write_buf.is_empty() {
                            let (head, _) = ls.write_buf.as_slices();
                            match ls.sock.write(head) {
                                Ok(0) => {
                                    t.tunnel.reset_stream(id);
                                    dead.push(id);
                                    break;
                                }
                                Ok(n) => {
                                    ls.write_buf.drain(..n);
                                    t.tunnel.written_recv(id, n);
                                }
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        ErrorKind::WouldBlock | ErrorKind::Interrupted
                                    ) =>
                                {
                                    break;
                                }
                                Err(_) => {
                                    t.tunnel.reset_stream(id);
                                    dead.push(id);
                                    break;
                                }
                            }
                        }
                        if dead.last() == Some(&id) {
                            continue;
                        }
                        if ls.write_fin_pending && ls.write_buf.is_empty() && !ls.write_shut {
                            ls.sock.shutdown_write();
                            ls.write_shut = true;
                        }
                        if !ls.read_fin_sent && t.tunnel.can_send(id) {
                            for _ in 0..4 {
                                if !t.tunnel.can_send(id) {
                                    break;
                                }
                                match ls.sock.read(&mut read_buf) {
                                    Ok(0) => {
                                        ls.read_fin_sent = true;
                                        t.tunnel.close_send(id);
                                        break;
                                    }
                                    Ok(n) => {
                                        if t.tunnel.push_send(id, &read_buf[..n]).is_err() {
                                            break;
                                        }
                                    }
                                    Err(e)
                                        if matches!(
                                            e.kind(),
                                            ErrorKind::WouldBlock | ErrorKind::Interrupted
                                        ) =>
                                    {
                                        break;
                                    }
                                    Err(_) => {
                                        t.tunnel.reset_stream(id);
                                        dead.push(id);
                                        break;
                                    }
                                }
                            }
                        }
                        if ls.read_fin_sent && ls.write_shut {
                            dead.push(id);
                        }
                    }
                    for id in dead {
                        t.streams.remove(&id);
                    }

                    // Send keepalive & pump tunnel frames.
                    if let Some(cur) = local
                        && cur == t.approved.binding
                    {
                        let scope = t.scope();
                        if t.tunnel.ping_due(elapsed) {
                            let _ = link.send_on(&Msg::Tunnel(scope, Message::Ping), cur);
                        }
                        t.tunnel.pump(elapsed, |message| {
                            Ok(matches!(
                                link.send_on(&Msg::Tunnel(scope, message), cur)?,
                                Delivery::Sent(_)
                            ))
                        })?;
                    }
                    false
                }
            };
            if remove {
                self.tunnels.remove(i);
            } else {
                i += 1;
            }
        }
        Ok(())
    }

    pub(crate) fn close_all(&mut self, link: &mut ClientLink) {
        let start = Instant::now();
        let mut next = start;
        let mut pending: Vec<(Hash, Scope)> = self
            .tunnels
            .drain(..)
            .map(|t| {
                link.unregister_forward(t.scope_id);
                (t.approved.binding, t.scope())
            })
            .collect();
        while !pending.is_empty() && start.elapsed() < Duration::from_millis(400) {
            if link.tick().is_err() {
                break;
            }
            if Instant::now() >= next {
                for &(binding, scope) in &pending {
                    let _ = link.send_on(&Msg::Tunnel(scope, Message::Close), binding);
                }
                next = Instant::now() + RETRY;
            }
            if let Ok(Some((src, pkt))) = link.recv()
                && let Some(Msg::Closed(scope, _)) = parse_tunnel(&pkt)
            {
                pending.retain(|&(b, s)| !(b == src && s == scope));
            } else {
                let _ = link.wait(TURN);
            }
        }
    }
}

/// Standalone forwarding event loop (`sg -N -L/-R` and `sg forward`).
pub(crate) fn run_forward(
    mut link: ClientLink,
    user: &str,
    identity: Identity,
    specs: Vec<ForwardSpec>,
) -> Result<()> {
    let shutdown = Shutdown::listen()?;
    let mut tunnels =
        TunnelSet::authenticate_all(&mut link, user, &identity, &specs, Some(&shutdown))?;
    drop(identity);
    while !tunnels.is_empty() {
        if shutdown.check().is_err() {
            break;
        }
        link.tick()?;
        for _ in 0..64 {
            let Some((received, pkt)) = link.recv()? else {
                break;
            };
            let current = link.sending_binding();
            tunnels.handle_packet(&mut link, received, current, &pkt)?;
        }
        tunnels.step(&mut link, &shutdown)?;
        link.wait(TURN)?;
    }
    tunnels.close_all(&mut link);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_local_and_remote_specs() {
        assert_eq!(
            parse_local_spec("8080:127.0.0.1:3000").unwrap(),
            ForwardSpec::Local {
                bind: "127.0.0.1:8080".parse().unwrap(),
                target: "127.0.0.1:3000".parse().unwrap(),
            }
        );
        assert_eq!(
            parse_local_spec("[::1]:8080:[::1]:3000").unwrap(),
            ForwardSpec::Local {
                bind: "[::1]:8080".parse().unwrap(),
                target: "[::1]:3000".parse().unwrap(),
            }
        );
        assert_eq!(
            parse_remote_spec("9000:127.0.0.1:4000").unwrap(),
            ForwardSpec::Remote {
                bind: "127.0.0.1:9000".parse().unwrap(),
                local_target: "127.0.0.1:4000".parse().unwrap(),
            }
        );
        assert!(parse_local_spec("0:127.0.0.1:3000").is_err());
        assert!(parse_local_spec("bad").is_err());
    }
}
