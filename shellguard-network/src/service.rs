//! An opt-in, single-service experiment. Each operator selects one
//! operation. The device pin and the certified user have distinct roles.
mod admission;
mod continuity;
mod forward;
mod reactor;
mod stack;
#[cfg(test)]
mod tests;
mod transfer;
mod unix_forward;
pub use unix_forward::ShellAgentSocket;

use crate::udp::{send, transient};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use reactor::Stop;
use shellguard_protocol::auth::{
    Authority, Identity,
    service::{Operation, ServiceRequest, UnixOperation, UnixServiceRequest},
};
use shellguard_protocol::{
    Delivery, HandshakeProtocol, MAX_DATAGRAM, Msg, Peer, Timestamp, keys, network, parse,
};
use smoltcp::socket::tcp::{Socket, State};
use stack::Stack;
use std::{
    io::ErrorKind,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

const DEFAULT_LEASE: u64 = 90;

/// Locally selected service and account. Both ends must explicitly agree.
#[derive(Parser)]
#[command(group(clap::ArgGroup::new("operation").required(true).args([
    "local", "remote", "upload", "download", "unix_local", "unix_remote", "agent", "rex",
    "local_tcp_to_unix", "remote_tcp_to_unix", "local_unix_to_tcp", "remote_unix_to_tcp",
])))]
pub struct Service {
    /// Account authorized by the client certificate, agreed on both ends.
    #[arg(long)]
    user: String,
    /// Both operators must name the same service or file.
    #[arg(long)]
    name: String,
    /// Local lifetime including setup and handovers (default 90, required with
    /// --rex). The peer cannot extend it.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
    lease_seconds: Option<u64>,
    /// Client listens. Both ends specify 127.0.0.1:PORT:127.0.0.1:PORT.
    #[arg(short='L', value_parser=forward::ports)]
    local: Option<forward::Ports>,
    /// Server listens. Use the same format as -L.
    #[arg(short='R', value_parser=forward::ports)]
    remote: Option<forward::Ports>,
    /// Local path. Client sends, server receives.
    #[arg(long, requires = "bytes")]
    upload: Option<PathBuf>,
    /// Local path. Server sends, client receives.
    #[arg(long, requires = "bytes")]
    download: Option<PathBuf>,
    /// Local Unix socket path. Client listens, server connects to its own path.
    #[arg(long, value_name = "PATH")]
    unix_local: Option<PathBuf>,
    /// Local Unix socket path. Server listens, client connects to its own path.
    #[arg(long, value_name = "PATH")]
    unix_remote: Option<PathBuf>,
    /// Client listens on loopback. The server connects to its --unix-path.
    #[arg(long, group = "mixed", value_name = "127.0.0.1:PORT", value_parser = forward::loopback)]
    local_tcp_to_unix: Option<u16>,
    /// Server listens on loopback. The client connects to its --unix-path.
    #[arg(long, group = "mixed", value_name = "127.0.0.1:PORT", value_parser = forward::loopback)]
    remote_tcp_to_unix: Option<u16>,
    /// Client listens at --unix-path. The server connects to loopback.
    #[arg(long, group = "mixed", value_name = "127.0.0.1:PORT", value_parser = forward::backend)]
    local_unix_to_tcp: Option<u16>,
    /// Server listens at --unix-path. The client connects to loopback.
    #[arg(long, group = "mixed", value_name = "127.0.0.1:PORT", value_parser = forward::backend)]
    remote_unix_to_tcp: Option<u16>,
    /// Supply only at the Unix end of a mixed forward. Both ends specify the TCP address.
    #[arg(long, value_name = "PATH", requires = "mixed", conflicts_with_all = [
        "local", "remote", "upload", "download", "unix_local", "unix_remote", "agent", "rex",
    ])]
    unix_path: Option<PathBuf>,
    /// Local SSH agent socket path. Server listens (0700 dir, 0600 socket), client connects.
    #[arg(long, value_name = "PATH")]
    agent: Option<PathBuf>,
    /// Lifetime agent connection limit agreed by both ends (1 to 256, default 8).
    #[arg(long, requires = "agent", value_name = "COUNT", value_parser = agent_connections,
        conflicts_with_all = ["local", "remote", "upload", "download", "unix_local", "unix_remote", "mixed"])]
    agent_connections: Option<network::Connections>,
    /// Local Rex server socket path. Client listens (0700 dir, 0600 socket), server
    /// connects. Rex can run programs, so this needs a login certificate.
    #[arg(long, value_name = "PATH", requires = "lease_seconds")]
    rex: Option<PathBuf>,
    /// Lifetime Rex connection limit agreed by both ends (1 to 1024, default 1024).
    #[arg(long, requires = "rex", value_name = "COUNT")]
    rex_connections: Option<u16>,
    /// Rex connections open at once, agreed by both ends (1 to 64, default 32).
    #[arg(long, requires = "rex", value_name = "COUNT")]
    rex_active: Option<u8>,
    /// Exact file length agreed in advance.
    #[arg(long, conflicts_with_all = ["local", "remote", "unix_local", "unix_remote", "agent", "rex", "mixed"])]
    bytes: Option<u64>,
}

fn agent_connections(count: &str) -> Result<network::Connections> {
    network::Connections::new(count.parse()?).context("expected 1 to 256 agent connections")
}

pub(super) enum ServiceSelection<'a> {
    Tcp(ServiceRequest<'a>),
    Unix(UnixServiceRequest<'a>),
}

impl ServiceSelection<'_> {
    pub(super) fn operation_bytes(&self) -> Vec<u8> {
        match self {
            Self::Tcp(r) => r.operation_bytes(),
            Self::Unix(r) => r.operation_bytes(),
        }
    }
}

impl Service {
    // Only local values enter the signed selection. No host path appears
    // on the wire. The local owner retains it through consuming dispatch.
    fn request(&self, client: bool) -> Result<ServiceSelection<'_>> {
        // Clap checks a single parse. Its public update API can also
        // combine selectors from separate parses. Reject ambiguity before
        // signing or approving an operation.
        ensure!(
            self.agent_connections.is_none() || self.agent.is_some(),
            "--agent-connections requires --agent"
        );
        ensure!(
            self.rex.is_some() || (self.rex_connections.is_none() && self.rex_active.is_none()),
            "--rex-connections and --rex-active require --rex"
        );
        ensure!(
            self.rex.is_none() || self.lease_seconds.is_some(),
            "--rex requires an explicit --lease-seconds"
        );
        let rex = network::RexLimits::new(
            self.rex_connections.unwrap_or(1024),
            self.rex_active.unwrap_or_else(|| {
                // Lowering the total alone must still give a valid pair.
                self.rex_connections
                    .map_or(32, |n| u8::try_from(n).unwrap_or(32).min(32))
            }),
        )
        .context("expected 1 to 1024 Rex connections with 1 to 64 of them active")?;
        ensure!(
            self.bytes.is_some() == (self.upload.is_some() || self.download.is_some()),
            "--bytes requires a transfer and every transfer requires --bytes"
        );
        let mixed = match (
            self.local_tcp_to_unix,
            self.remote_tcp_to_unix,
            self.local_unix_to_tcp,
            self.remote_unix_to_tcp,
        ) {
            (Some(port), None, None, None) => Some(UnixOperation::TcpToUnix {
                client_listens: true,
                port,
            }),
            (None, Some(port), None, None) => Some(UnixOperation::TcpToUnix {
                client_listens: false,
                port,
            }),
            (None, None, Some(port), None) => Some(UnixOperation::UnixToTcp {
                client_listens: true,
                port,
            }),
            (None, None, None, Some(port)) => Some(UnixOperation::UnixToTcp {
                client_listens: false,
                port,
            }),
            (None, None, None, None) => None,
            _ => anyhow::bail!("expected only one mixed forward"),
        };
        let needs_path = mixed.is_some_and(|op| op.tcp_endpoint(client).is_none());
        ensure!(
            self.unix_path.is_some() == needs_path,
            "supply --unix-path only on the Unix side of a mixed forward"
        );
        let tcp = |operation| {
            ServiceSelection::Tcp(ServiceRequest {
                user: &self.user,
                name: &self.name,
                operation,
            })
        };
        let unix = |operation| {
            ServiceSelection::Unix(UnixServiceRequest {
                user: &self.user,
                name: &self.name,
                operation,
            })
        };
        let mut proposals = [
            self.local
                .map(|p| tcp(Operation::Local(p.listen, p.target))),
            self.remote
                .map(|p| tcp(Operation::Remote(p.listen, p.target))),
            self.upload
                .as_ref()
                .and(self.bytes)
                .map(|n| tcp(Operation::Upload(n))),
            self.download
                .as_ref()
                .and(self.bytes)
                .map(|n| tcp(Operation::Download(n))),
            self.unix_local.as_ref().map(|_| unix(UnixOperation::Local)),
            self.unix_remote
                .as_ref()
                .map(|_| unix(UnixOperation::Remote)),
            self.agent.as_ref().map(|_| {
                unix(UnixOperation::Agent(
                    self.agent_connections.unwrap_or_default(),
                ))
            }),
            self.rex.as_ref().map(|_| unix(UnixOperation::Rex(rex))),
            mixed.map(unix),
        ]
        .into_iter()
        .flatten();
        match (proposals.next(), proposals.next()) {
            (Some(choice), None) => Ok(choice),
            _ => anyhow::bail!("expected exactly one complete local selection"),
        }
    }
}

// Both entry points run a single operation in a dedicated process. There
// is no login listener, process dispatch or raw packet API in this adapter.
impl Service {
    /// Initiate a service on a numeric UDP endpoint.
    pub fn connect(
        self,
        dir: &Path,
        remote: SocketAddr,
        private_key: &Path,
        certificate: &Path,
        protocol: HandshakeProtocol,
    ) -> Result<()> {
        ensure!(
            !remote.ip().is_unspecified() && remote.port() != 0,
            "invalid UDP destination"
        );
        let bind = if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        self.run(dir, bind.parse()?, Some(remote), protocol, || {
            let identity = Identity::load_network(private_key, certificate)?;
            Ok(Credential::Client(Box::new(identity)))
        })
    }

    /// Serve one operation under the current unprivileged Unix identity.
    pub fn listen(
        self,
        dir: &Path,
        bind: SocketAddr,
        user_ca: &Path,
        protocol: HandshakeProtocol,
    ) -> Result<()> {
        self.run(dir, bind, None, protocol, || {
            Ok(Credential::Server(Authority::load(user_ca)?))
        })
    }

    fn run(
        self,
        dir: &Path,
        bind: SocketAddr,
        remote: Option<SocketAddr>,
        protocol: HandshakeProtocol,
        load: impl FnOnce() -> Result<Credential>,
    ) -> Result<()> {
        ensure!(
            tokio::runtime::Handle::try_current().is_err(),
            "run this dedicated network service outside an existing Tokio runtime"
        );
        use nix::unistd::{Gid, Uid};
        ensure!(
            !Uid::effective().is_root()
                && Uid::effective() == Uid::current()
                && Gid::effective() == Gid::current(),
            "network requires an unprivileged Unix account"
        );
        #[cfg(target_os = "linux")]
        {
            let uid = nix::unistd::getresuid()?;
            let gid = nix::unistd::getresgid()?;
            let caps = rustix::thread::capabilities(None)?;
            ensure!(
                uid.real == uid.saved
                    && gid.real == gid.saved
                    && caps.effective.is_empty()
                    && caps.permitted.is_empty()
                    && caps.inheritable.is_empty(),
                "network refuses saved privileges"
            );
            rustix::thread::set_no_new_privs(true)?;
        }
        ensure!(
            !self.name.is_empty() && self.name.len() <= 128,
            "invalid service name"
        );
        // Reject a path on the wrong host before loading keys or binding UDP.
        self.request(remote.is_some())?;
        // Only the checked Unix account may open the SSH identity or CA pin.
        let credential = load()?;
        // Only this dedicated service creates a runtime or changes process
        // policy. One task owns all authority and one worker handles disk I/O.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .max_blocking_threads(1)
            .build()?;
        let result = runtime.block_on(async {
            let run = Run::open(
                dir,
                UdpSocket::bind(bind).await?,
                remote,
                protocol,
                Stop::signals()?,
                Duration::from_secs(self.lease_seconds.unwrap_or(DEFAULT_LEASE)),
            )
            .await?;
            run.authorize(self, credential).await?.execute().await
        });
        // A running private write may survive cancellation.
        runtime.shutdown_background();
        result
    }
}

enum Credential {
    Client(Box<Identity>),
    Server(Authority),
}

struct Clock {
    validity: Option<std::ops::Range<u64>>,
    stop: Stop,
    start: Instant,
    wall: SystemTime,
    lease: Duration,
}
impl Clock {
    // Cap the original elapsed-time budget once. Checking UTC as well
    // prevents forward clock corrections from prolonging an expired grant.
    fn restrict(&mut self, validity: std::ops::Range<u64>) -> Result<()> {
        let until = Duration::from_secs(validity.end);
        let start = self.wall.duration_since(SystemTime::UNIX_EPOCH)?;
        self.lease = self.lease.min(until.saturating_sub(start));
        self.validity = Some(validity);
        self.check()
    }
    fn check(&self) -> Result<()> {
        Self::check_bounds(
            &self.validity,
            self.start,
            self.wall,
            self.lease,
            self.stop.cancelled(),
        )
    }

    // Only the original, already restricted time bounds and the shared
    // revocation flag may follow a descriptor onto a blocking thread.
    fn check_on_start(&self) -> impl Fn() -> Result<()> + use<> {
        let validity = self.validity.clone();
        let (start, wall, lease) = (self.start, self.wall, self.lease);
        let stop = self.stop.observer();
        move || Self::check_bounds(&validity, start, wall, lease, stop())
    }

    fn check_bounds(
        validity: &Option<std::ops::Range<u64>>,
        start: Instant,
        wall: SystemTime,
        lease: Duration,
        cancelled: bool,
    ) -> Result<()> {
        if let Some(interval) = validity {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs();
            ensure!(
                interval.contains(&now),
                "service certificate is no longer valid"
            );
        }
        ensure!(!cancelled, "service revoked");
        ensure!(
            start.elapsed() < lease && wall.elapsed()? < lease,
            "service lease expired"
        );
        Ok(())
    }

    // smoltcp's clock starts at the same monotonic instant as the lease.
    // The maximum service lifetime is one day, well within i64 microseconds.
    fn tcp_now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.start.elapsed().as_micros() as i64)
    }
}

struct Run {
    more_udp: bool,
    udp: UdpSocket,
    peer: Box<Peer>,
    clock: Clock,
    stack: Stack,
    continuity: Option<continuity::Continuity>,
}

impl Run {
    async fn open(
        dir: &Path,
        udp: UdpSocket,
        remote: Option<SocketAddr>,
        protocol: HandshakeProtocol,
        stop: Stop,
        lease: Duration,
    ) -> Result<Self> {
        let clock = Clock {
            validity: None,
            stop,
            start: Instant::now(),
            wall: SystemTime::now(),
            lease,
        };
        clock.check()?;
        let mut peer = Box::new(Peer::new_with_protocol(
            remote,
            keys::secret(dir)?,
            keys::peer(dir)?,
            Zeroizing::new(keys::random()?),
            Timestamp::now(),
            protocol,
        )?);
        eprintln!("UDP bound {}", udp.local_addr()?);
        // Wait for initial Tokio registration before the synchronous
        // handshake callback attempts its first nonblocking send.
        tokio::select! {
            ready = udp.writable() => ready?,
            wake = clock.stop.revoked() => { wake?; anyhow::bail!("service revoked") },
            () = tokio::time::sleep(lease.saturating_sub(clock.start.elapsed())) => anyhow::bail!("service lease expired"),
        }
        clock.check()?;
        let client = remote.is_some();
        if client {
            clock.check()?;
            // Surface a local MTU refusal on the initial handshake.
            peer.connect(|p, d| crate::udp::initiate(&udp, p, d))?;
        }
        let emit = |p: &[u8], d| send(&udp, p, d);
        // A V0.1 ping confirms the responder's keys. It grants no service
        // access. The private TCP handshake can retransmit a lost SYN.
        let nonce = keys::random()?;
        let mut probe = None;
        let mut buf = [0; MAX_DATAGRAM + 1];
        let binding = loop {
            tokio::task::consume_budget().await;
            clock.check()?;
            peer.tick(Timestamp::now(), emit)?;
            if client && probe.is_none_or(|at| Instant::now() >= at) {
                // Without a send key only WireGuard has a timer. Checking
                // the sending binding itself touches the transport timers,
                // so do it here rather than while computing the poll timeout.
                probe = if peer.sending_binding().is_some() {
                    peer.transmit(&Msg::Ping(nonce), None, emit)?;
                    Some(Instant::now() + Duration::from_millis(250))
                } else {
                    None
                };
            }
            match udp.try_recv_from(&mut buf) {
                Ok((n, src)) => {
                    if let Some((binding, packet)) = peer.receive(src, &buf[..n], emit)? {
                        match parse(&packet) {
                            Some(Msg::Ping(id)) if !client && peer.can_reply_on(binding) => {
                                peer.transmit(&Msg::Pong(id), Some(binding), emit)?;
                                break binding;
                            }
                            Some(Msg::Pong(id)) if client && id == nonce => break binding,
                            _ => {}
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    reactor::wait(&clock, &peer, &udp, probe).await?;
                }
                Err(e) if transient(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        };
        Ok(Self {
            more_udp: false,
            udp,
            peer,
            clock,
            stack: Stack::new(client, binding)?,
            continuity: None,
        })
    }

    fn check(&mut self) -> Result<()> {
        self.clock.check()?;
        let observed = self.peer.sending_binding();
        let elapsed = self.clock.start.elapsed().max(self.clock.wall.elapsed()?);
        ensure!(
            network::live(
                &self.stack.binding,
                observed.as_ref(),
                self.clock.stop.cancelled(),
                elapsed.as_millis().try_into()?,
                self.clock.lease.as_millis() as u64
            ),
            "service binding ended, expired or revoked"
        );
        Ok(())
    }

    async fn step(&mut self) -> Result<()> {
        self.progress(None).await
    }

    // Wait only after the caller has exhausted its local work. A read may
    // have freed a TCP window or a write may have queued data since poll.
    // Recompute the private deadline here, after those changes.
    async fn wait(&mut self, until: Option<Instant>) -> Result<()> {
        let tcp = self
            .stack
            .next_poll(self.clock.tcp_now())
            .map(|at| self.clock.start + Duration::from_micros(at.total_micros() as u64));
        let next = if self.more_udp {
            Some(Instant::now())
        } else {
            tcp.into_iter().chain(until).min()
        };
        reactor::wait(&self.clock, &self.peer, &self.udp, next).await
    }

    // Only enrollment reads Welcome. A handover blocks this single owner
    // before polling TCP, exposing a host socket, or touching a file.
    async fn progress(
        &mut self,
        mut enrollment: Option<&mut continuity::Enrollment>,
    ) -> Result<()> {
        tokio::task::consume_budget().await;
        self.clock.check()?;
        let emit = |p: &[u8], d| send(&self.udp, p, d);
        self.peer.tick(Timestamp::now(), emit)?;
        let mut buf = [0; MAX_DATAGRAM + 1];
        // A full burst may leave datagrams queued with no new readiness
        // edge. Yield to TCP and the host, then continue without blocking.
        self.more_udp = true;
        for _ in 0..stack::BURST {
            let (n, src) = match self.udp.try_recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    self.more_udp = false;
                    break;
                }
                Err(e) if transient(&e) => continue,
                Err(e) => return Err(e.into()),
            };
            self.clock.check()?;
            if let Some((binding, packet)) =
                self.peer
                    .receive_network(src, &buf[..n], emit, |b, ip| self.stack.input(b, ip))?
                && self.peer.can_reply_on(binding)
                && let Some(msg) = parse(&packet)
            {
                match msg {
                    Msg::Ping(id) => {
                        self.peer.transmit(&Msg::Pong(id), Some(binding), emit)?;
                    }
                    Msg::Welcome(attempt, id, 0, key) if binding == self.stack.binding => {
                        if let Some(invite) = enrollment.as_deref_mut() {
                            invite.accept(attempt, id, key)?;
                        }
                    }
                    // The first hello can itself confirm a transport rekey.
                    // After resumption a peer may still need its receipt.
                    Msg::MoveHello(..) | Msg::MovePart(..) => {
                        if let Some(c) = &mut self.continuity {
                            c.control(&self.clock, &mut self.peer, &self.udp, binding, msg)?;
                        }
                    }
                    _ => {}
                }
            }
            if !self.peer.can_reply_on(self.stack.binding) {
                break;
            }
        }
        if !self.peer.can_reply_on(self.stack.binding) {
            self.stack.discard_packets();
            let c = self
                .continuity
                .as_mut()
                .context("rekey during service authorization")?;
            self.stack.binding = c.resume(&self.clock, &mut self.peer, &self.udp).await?;
            // The final receipt can share its readiness edge with the
            // first data on the successor binding. Drain it next turn.
            self.more_udp = true;
            eprintln!("Network handover confirmed");
        }
        self.check()?;
        self.stack.poll(self.clock.tcp_now());
        // A setup FIN or reset in this poll revokes queued data before
        // the first packet can leave, even with a still-live binding.
        if self.stack.listener.is_some() {
            forward::live(self)?;
        }
        while let Some(ip) = self.stack.output() {
            self.check()?;
            ensure!(
                self.peer
                    .transmit_tcp(&ip, self.stack.binding, |p, d| send(&self.udp, p, d))?
                    != Delivery::BindingChanged,
                "service binding changed"
            );
        }
        self.check()
    }

    fn stream(&mut self) -> &mut Socket<'static> {
        self.stack.tcp(self.stack.setup)
    }

    async fn write(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            self.step().await?;
            ensure!(self.stream().may_send(), "stream closed while writing");
            let n = self.stream().send_slice(data)?;
            if n == 0 {
                self.wait(None).await?;
            }
            data = &data[n..];
        }
        Ok(())
    }

    async fn read(&mut self, mut data: &mut [u8]) -> Result<()> {
        while !data.is_empty() {
            self.step().await?;
            ensure!(self.stream().may_recv(), "incomplete stream");
            let n = self.stream().recv_slice(data)?;
            if n == 0 {
                self.wait(None).await?;
            }
            data = &mut data[n..];
        }
        Ok(())
    }
}
