//! Mirror a fixed loopback forward by swapping the two host roles.
use super::{Clock, Reactor, Run, State, stack::LIMIT};
use anyhow::{Context, Result, ensure};
use mio::net::{TcpListener, TcpStream};
use rustix::net::{self, AddressFamily, SocketType};
use shellguard_protocol::network::{Dials, Endpoint};
use smoltcp::{iface::SocketHandle, socket::tcp::Socket};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4},
    os::fd::OwnedFd,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub(super) struct Ports {
    pub(super) listen: u16,
    pub(super) target: u16,
}

pub(super) fn ports(spec: &str) -> Result<Ports> {
    let Some((listen, target)) = spec
        .strip_prefix("127.0.0.1:")
        .and_then(|rest| rest.split_once(":127.0.0.1:"))
    else {
        anyhow::bail!("expected 127.0.0.1:port:127.0.0.1:port");
    };
    let target = target.parse()?;
    ensure!(target != 0, "missing backend port");
    Ok(Ports {
        listen: listen.parse()?,
        target,
    })
}

fn socket() -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    let fd = net::socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        net::SocketFlags::CLOEXEC,
        None,
    )?;
    #[cfg(not(target_os = "linux"))]
    let fd = {
        // Platforms including macOS lack SOCK_CLOEXEC. This worker never spawns.
        let fd = net::socket(AddressFamily::INET, SocketType::STREAM, None)?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        fd
    };
    Ok(fd)
}

// bind alone reserves the port. TcpListener::bind would also let the
// kernel complete connections and queue requests before peer readiness.
fn reserve(port: u16) -> io::Result<TcpListener> {
    let fd = socket()?;
    net::bind(&fd, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
    let listener = std::net::TcpListener::from(fd);
    listener.set_nonblocking(true)?;
    Ok(TcpListener::from_std(listener))
}

struct Relay {
    handle: SocketHandle,
    host: Option<TcpStream>,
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
    fn new(handle: SocketHandle, host: Option<TcpStream>) -> Self {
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
        // A private reset, timeout or revoked grant can truncate a request.
        // Ask the kernel for an abortive close in that case. Preserve FIN
        // once the complete private stream has reached the host socket.
        if let Some(stream) = self.host.take()
            && !self.write_closed
        {
            let _ = net::sockopt::set_socket_linger(&stream, Some(Duration::ZERO));
        }
        self.retired = true;
    }

    fn pump(
        &mut self,
        sock: &mut Socket<'_>,
        clock: &Clock,
        connector: Option<(u16, &mut Dials)>,
        reactor: &mut Reactor,
        slot: usize,
    ) -> Result<bool> {
        match sock.state() {
            State::Listen | State::SynSent | State::SynReceived => return Ok(false),
            State::Closed => {
                self.retired = true;
                return Ok(false);
            }
            _ => {}
        }
        if self.host.is_none() {
            ensure!(
                matches!(sock.state(), State::Established | State::CloseWait),
                "closed service connection"
            );
            let (target, dials) = connector.context("missing connector grant")?;
            let source = sock.remote_endpoint().context("missing TCP endpoint")?.port;
            // Spend once even on refusal. A new SYN on the same private
            // tuple must never give the service a second backend dial.
            ensure!(dials.claim(source), "unavailable source port");
            let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, target);
            clock.check()?;
            let mut stream = TcpStream::connect(addr.into())?;
            self.pending = Some(Instant::now() + Duration::from_secs(5));
            reactor.host(slot, &mut stream)?;
            self.host = Some(stream);
        }
        let ready = &mut reactor.hosts[slot];
        let stream = self.host.as_mut().context("missing host stream")?;
        if let Some(deadline) = self.pending {
            ensure!(Instant::now() < deadline, "connect timed out");
            // Read SO_ERROR only after the kernel reports completion. A
            // writable socket can also mean the connection was refused.
            if !ready.write {
                return Ok(false);
            }
            if let Some(err) = stream.take_error()? {
                return Err(err.into());
            }
            match stream.try_io(|| match stream.peer_addr() {
                Err(e)
                    if e.kind() == ErrorKind::NotConnected
                        || e.raw_os_error()
                            == Some(rustix::io::Errno::INPROGRESS.raw_os_error()) =>
                {
                    Err(ErrorKind::WouldBlock.into())
                }
                result => result,
            }) {
                Ok(_) => self.pending = None,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    ready.write = false;
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            }
        }
        // One nonblocking write and read per turn. Leave any unwritten
        // suffix in TCP's bounded receive window to propagate pressure.
        let mut more = false;
        if ready.write && sock.can_recv() {
            clock.check()?;
            sock.recv(|data| match stream.write(data) {
                Ok(0) => (0, Err(io::Error::from(ErrorKind::WriteZero))),
                Ok(n) => (n, Ok(())),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    ready.write = false;
                    (0, Ok(()))
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => (0, Ok(())),
                Err(e) => (0, Err(e)),
            })??;
            more |= ready.write && sock.can_recv();
        }
        if !sock.may_recv() && !self.write_closed {
            clock.check()?;
            stream.shutdown(Shutdown::Write)?;
            self.write_closed = true;
        }
        if ready.read && !self.read_closed && sock.can_send() {
            clock.check()?;
            self.read_closed = sock.send(|space| match stream.read(space) {
                Ok(n) => (n, Ok(n == 0)),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    ready.read = false;
                    (0, Ok(false))
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => (0, Ok(false)),
                Err(e) => (0, Err(e)),
            })??;
            more |= ready.read && !self.read_closed && sock.can_send();
        }
        // In CLOSE-WAIT, defer LAST-ACK until the host has received
        // every byte preceding the FIN. Remember EOF across backpressure
        // because the host need not produce another read event.
        if self.read_closed && (sock.state() != State::CloseWait || self.write_closed) {
            sock.close();
        }
        if sock.state() == State::TimeWait && self.write_closed {
            self.retired = true;
        }
        Ok(more)
    }
}

pub(super) fn live(run: &mut Run) -> Result<()> {
    run.check()?;
    let setup = run.stream();
    ensure!(
        setup.state() == State::Established && !setup.can_recv(),
        "setup connection ended or sent unexpected data"
    );
    Ok(())
}

pub(super) fn serve(
    run: &mut Run,
    endpoint: Endpoint,
    ready_at: impl FnOnce(SocketAddr),
) -> Result<()> {
    run.check()?;
    ensure!(run.stream().state() == State::Established, "setup closed");
    let (mut host, target) = match endpoint {
        Endpoint::Listen(port) => (Some(reserve(port)?), None),
        Endpoint::Connect(port) => (None, Some(port)),
    };
    let listener = host.is_some();
    run.write(b"ready")?;
    let mut ready = [0; 5];
    run.read(&mut ready)?;
    ensure!(&ready == b"ready", "setup failed");
    live(run)?;

    // An early service SYN is dropped by the setup-only policy. TCP can
    // retransmit after both ends have processed the readiness exchange.
    let mut relays = Vec::with_capacity(usize::from(LIMIT));
    let mut dials = Dials::default();
    run.stack.listener = Some(listener);
    if let Some(socket) = &mut host {
        net::listen(&*socket, i32::from(LIMIT))?;
        run.reactor.listen(socket)?;
        let addr = socket.local_addr()?;
        live(run)?;
        ready_at(addr);
    } else {
        for index in 0..LIMIT {
            relays.push(Relay::new(run.stack.forward(index)?, None));
        }
    }

    loop {
        run.step()?;
        live(run)?;
        if let Some(socket) = &mut host
            && run.reactor.accept
        {
            match socket.accept() {
                Ok((mut stream, addr)) if addr.ip().is_loopback() => {
                    live(run)?;
                    run.reactor.host(relays.len(), &mut stream)?;
                    let handle = run.stack.forward(relays.len() as u16)?;
                    relays.push(Relay::new(handle, Some(stream)));
                    if relays.len() == usize::from(LIMIT) {
                        run.reactor.remove(socket)?;
                        host = None;
                    }
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => run.reactor.accept = false,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Interrupted | ErrorKind::ConnectionAborted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut more = host.is_some() && run.reactor.accept;
        for (slot, relay) in relays.iter_mut().enumerate() {
            if relay.retired {
                continue;
            }
            live(run)?;
            let sock = run.stack.tcp(relay.handle);
            let connector = target.map(|port| (port, &mut dials));
            match relay.pump(sock, &run.clock, connector, &mut run.reactor, slot) {
                Ok(pending) => more |= pending,
                Err(_) => {
                    sock.abort();
                    relay.retired = true;
                }
            }
            if relay.retired {
                if let Some(stream) = &mut relay.host {
                    run.reactor.remove(stream)?;
                }
                relay.retire();
                run.check()?;
            }
        }
        // Keep every relay's share bounded. If we stopped before draining
        // a ready source, collect fresh events without sleeping first.
        let until = if more {
            Some(Instant::now())
        } else {
            relays
                .iter()
                .filter(|r| !r.retired)
                .filter_map(|r| r.pending)
                .min()
        };
        run.wait(until)?;
    }
}

#[test]
fn reserved_port_is_not_listening() -> Result<()> {
    use std::net::TcpStream;
    let socket = reserve(0)?;
    let addr = socket.local_addr()?;
    assert_eq!(
        TcpStream::connect(addr).unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );
    net::listen(&socket, 1)?;
    let _client = TcpStream::connect(addr)?;
    Ok(())
}
