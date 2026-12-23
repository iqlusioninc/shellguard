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

use anyhow::{Context, Result, ensure};
use clap::Parser;
use mio::net::UdpSocket;
use reactor::{Reactor, Stop};
use shellguard_protocol::auth::{
    Authority, Identity,
    service::{Operation, ServiceRequest},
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
use zeroize::Zeroizing;

const DEFAULT_LEASE: u64 = 90;

/// Locally selected service and account. Both ends must explicitly agree.
#[derive(Parser)]
#[command(group(clap::ArgGroup::new("operation").required(true).args(["local","remote","upload","download"])))]
pub struct Service {
    /// Account authorized by the client certificate, agreed on both ends.
    #[arg(long)]
    user: String,
    /// Both operators must name the same service or file.
    #[arg(long)]
    name: String,
    /// Local lifetime including setup and handovers. The peer cannot extend it.
    #[arg(long, default_value_t = DEFAULT_LEASE, value_parser = clap::value_parser!(u64).range(1..=86400))]
    lease_seconds: u64,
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
    /// Exact file length agreed in advance.
    #[arg(long,conflicts_with_all=["local","remote"])]
    bytes: Option<u64>,
}

impl Service {
    // Only local values enter the signed selection. No host path appears
    // on the wire. The local owner retains it through consuming dispatch.
    fn request(&self) -> Result<ServiceRequest<'_>> {
        let operation = if let Some(p) = self.local {
            Operation::Local(p.listen, p.target)
        } else if let Some(p) = self.remote {
            Operation::Remote(p.listen, p.target)
        } else if self.upload.is_some() {
            Operation::Upload(self.bytes.context("missing length")?)
        } else {
            Operation::Download(self.bytes.context("missing length")?)
        };
        Ok(ServiceRequest {
            user: &self.user,
            name: &self.name,
            operation,
        })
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
        // Only the checked Unix account may open the SSH identity or CA pin.
        let credential = load()?;
        let run = Run::open(
            dir,
            UdpSocket::bind(bind)?,
            remote,
            protocol,
            Stop::signals()?,
            Duration::from_secs(self.lease_seconds),
        )?;
        run.authorize(self, credential)?.execute()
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
        if let Some(interval) = &self.validity {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs();
            ensure!(
                interval.contains(&now),
                "service certificate is no longer valid"
            );
        }
        ensure!(!self.stop.cancelled(), "service revoked");
        ensure!(
            self.start.elapsed() < self.lease && self.wall.elapsed()? < self.lease,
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
    reactor: Reactor,
    more_udp: bool,
    udp: UdpSocket,
    peer: Peer,
    clock: Clock,
    stack: Stack,
    continuity: Option<continuity::Continuity>,
}

// A laptop can briefly lose its route during a network change. Treat
// transient UDP errors as loss while the TCP and grant clocks keep running.
// Configuration errors and broken descriptors still end the service.
fn transient(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::AddrNotAvailable
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::TimedOut
    )
}

fn send(udp: &UdpSocket, packet: &[u8], dst: SocketAddr) -> Result<bool> {
    match udp.send_to(packet, dst) {
        Ok(n) => Ok(n == packet.len()),
        Err(e) if transient(e.kind()) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

impl Run {
    fn open(
        dir: &Path,
        mut udp: UdpSocket,
        remote: Option<SocketAddr>,
        protocol: HandshakeProtocol,
        stop: Stop,
        lease: Duration,
    ) -> Result<Self> {
        let mut clock = Clock {
            validity: None,
            stop,
            start: Instant::now(),
            wall: SystemTime::now(),
            lease,
        };
        let mut peer = Peer::new_with_protocol(
            remote,
            keys::secret(dir)?,
            keys::peer(dir)?,
            Zeroizing::new(keys::random()?),
            Timestamp::now(),
            protocol,
        )?;
        let mut reactor = Reactor::new(&mut udp, &mut clock.stop)?;
        eprintln!("UDP bound {}", udp.local_addr()?);
        let emit = |p: &[u8], d| send(&udp, p, d);
        let client = remote.is_some();
        if client {
            peer.connect(emit)?;
        }
        // A V0.1 ping confirms the responder's keys. It grants no service
        // access. The private TCP handshake can retransmit a lost SYN.
        let nonce = keys::random()?;
        let mut probe = None;
        let mut buf = [0; MAX_DATAGRAM + 1];
        let binding = loop {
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
            match udp.recv_from(&mut buf) {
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
                    reactor.wait(&clock, &peer, probe)?;
                }
                Err(e) if transient(e.kind()) => continue,
                Err(e) => return Err(e.into()),
            }
        };
        Ok(Self {
            reactor,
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

    fn step(&mut self) -> Result<()> {
        self.progress(None)
    }

    // Wait only after the caller has exhausted its local work. A read may
    // have freed a TCP window or a write may have queued data since poll.
    // Recompute the private deadline here, after those changes.
    fn wait(&mut self, until: Option<Instant>) -> Result<()> {
        let tcp = self
            .stack
            .next_poll(self.clock.tcp_now())
            .map(|at| self.clock.start + Duration::from_micros(at.total_micros() as u64));
        let next = if self.more_udp {
            Some(Instant::now())
        } else {
            tcp.into_iter().chain(until).min()
        };
        self.reactor.wait(&self.clock, &self.peer, next)
    }

    // Only enrollment reads Welcome. A handover blocks this single owner
    // before polling TCP, exposing a host socket, or touching a file.
    fn progress(&mut self, mut enrollment: Option<&mut continuity::Enrollment>) -> Result<()> {
        self.clock.check()?;
        let emit = |p: &[u8], d| send(&self.udp, p, d);
        self.peer.tick(Timestamp::now(), emit)?;
        let mut buf = [0; MAX_DATAGRAM + 1];
        // A full burst may leave datagrams queued with no new readiness
        // edge. Yield to TCP and the host, then continue without blocking.
        self.more_udp = true;
        for _ in 0..stack::BURST {
            let (n, src) = match self.udp.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    self.more_udp = false;
                    break;
                }
                Err(e) if transient(e.kind()) => continue,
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
            self.stack.binding =
                c.resume(&self.clock, &mut self.peer, &self.udp, &mut self.reactor)?;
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

    fn write(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            self.step()?;
            ensure!(self.stream().may_send(), "stream closed while writing");
            let n = self.stream().send_slice(data)?;
            if n == 0 {
                self.wait(None)?;
            }
            data = &data[n..];
        }
        Ok(())
    }

    fn read(&mut self, mut data: &mut [u8]) -> Result<()> {
        while !data.is_empty() {
            self.step()?;
            ensure!(self.stream().may_recv(), "incomplete stream");
            let n = self.stream().recv_slice(data)?;
            if n == 0 {
                self.wait(None)?;
            }
            data = &mut data[n..];
        }
        Ok(())
    }
}
