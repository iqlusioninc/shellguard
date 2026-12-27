//! Mirror a fixed loopback forward by swapping the two host roles.
use super::{Clock, Run, State, stack::LIMIT};
use anyhow::{Context, Result, ensure};
use rustix::net::{self, AddressFamily, SocketType};
use shellguard_protocol::network::{Dials, Endpoint};
use smoltcp::{iface::SocketHandle, socket::tcp::Socket};
use std::{
    future::poll_fn,
    io::{self, ErrorKind},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener},
    os::fd::OwnedFd,
    sync::Arc,
    task::{Context as TaskContext, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::Interest,
    net::{TcpListener as Listener, TcpStream},
    sync::Notify,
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
    let listener = TcpListener::from(fd);
    listener.set_nonblocking(true)?;
    Ok(listener)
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
        if let Some(stream) = &host {
            // The caller may already have gone away. The first read reports
            // that and ends this relay alone.
            let _ = stream.set_nodelay(true);
        }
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
    ) -> Result<()> {
        match sock.state() {
            State::Listen | State::SynSent | State::SynReceived => return Ok(()),
            State::Closed => {
                self.retire();
                return Ok(());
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
            // Start the dial under the grant check. The relay owns the
            // in-flight socket across wakeups, timeouts, and handover.
            let stream = std::net::TcpStream::from(socket()?);
            stream.set_nonblocking(true)?;
            stream.set_nodelay(true)?;
            clock.check()?;
            match net::connect(&stream, &addr) {
                Ok(()) => {}
                Err(rustix::io::Errno::INPROGRESS) => {
                    self.pending = Some(Instant::now() + Duration::from_secs(5));
                }
                Err(e) => return Err(e.into()),
            }
            self.host = Some(TcpStream::from_std(stream)?);
        }
        let stream = self.host.as_ref().context("missing host stream")?;
        if let Some(deadline) = self.pending {
            ensure!(Instant::now() < deadline, "connect timed out");
            // Read SO_ERROR only after the kernel reports completion. A
            // writable socket can also mean the connection was refused.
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
                Ok(_) => self.pending = None,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
        // One nonblocking write and read per turn. Leave any unwritten
        // suffix in TCP's bounded receive window to propagate pressure.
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
        // In CLOSE-WAIT, defer LAST-ACK until the host has received
        // every byte preceding the FIN. Remember EOF across backpressure
        // because the host need not produce another read event.
        if self.read_closed && (sock.state() != State::CloseWait || self.write_closed) {
            sock.close();
        }
        if sock.state() == State::TimeWait && self.write_closed {
            self.retire();
        }
        Ok(())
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

// poll_accept combines registering a waker with accepting a connection.
// Poll it only on an authorized turn. A wake during a handover leaves a
// permit for the owner, without accepting a connection in the meantime.
#[derive(Default)]
struct AcceptReady(Notify);

impl Wake for AcceptReady {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

// The sole owner can register one waker per direction on every stream.
// Only observe readiness here. Accepts and stream I/O must wait for step
// to finish any handover and live to recheck the grant.
#[derive(Default)]
struct HostWait<'a> {
    reads: [Option<&'a TcpStream>; LIMIT as usize],
    writes: [Option<&'a TcpStream>; LIMIT as usize],
    until: Option<Instant>,
}

impl HostWait<'_> {
    async fn ready(&self) -> io::Result<()> {
        poll_fn(|cx| {
            for stream in self.reads.iter().flatten() {
                if let Poll::Ready(result) = stream.poll_read_ready(cx) {
                    return Poll::Ready(result);
                }
            }
            for stream in self.writes.iter().flatten() {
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
    endpoint: Endpoint,
    ready_at: impl FnOnce(SocketAddr),
) -> Result<()> {
    run.check()?;
    ensure!(run.stream().state() == State::Established, "setup closed");
    let (host, target) = match endpoint {
        Endpoint::Listen(port) => (Some(reserve(port)?), None),
        Endpoint::Connect(port) => (None, Some(port)),
    };
    run.write(b"ready").await?;
    let mut ready = [0; 5];
    run.read(&mut ready).await?;
    ensure!(&ready == b"ready", "setup failed");
    live(run)?;

    // An early service SYN is dropped by the setup-only policy. TCP can
    // retransmit after both ends have processed the readiness exchange.
    let mut relays = Vec::with_capacity(usize::from(LIMIT));
    let mut dials = Dials::default();
    run.stack.listener = Some(host.is_some());
    let mut host = if let Some(socket) = host {
        live(run)?;
        net::listen(&socket, i32::from(LIMIT))?;
        let socket = Listener::from_std(socket)?;
        let addr = socket.local_addr()?;
        live(run)?;
        ready_at(addr);
        Some(socket)
    } else {
        for index in 0..LIMIT {
            relays.push(Relay::new(run.stack.forward(index)?, None));
        }
        None
    };

    let accept = Arc::new(AcceptReady::default());
    let waker = Waker::from(accept.clone());
    loop {
        run.step().await?;
        live(run)?;
        if let Some(socket) = &host
            && let Poll::Ready(result) = socket.poll_accept(&mut TaskContext::from_waker(&waker))
        {
            // A successful accept may leave more connections queued. The
            // next turn either accepts one or arms the waker again.
            accept.0.notify_one();
            match result {
                Ok((stream, addr)) if addr.ip().is_loopback() => {
                    live(run)?;
                    let handle = run.stack.forward(relays.len() as u16)?;
                    relays.push(Relay::new(handle, Some(stream)));
                    if relays.len() == usize::from(LIMIT) {
                        host = None;
                    }
                }
                Ok(_) => {}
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
        for (slot, relay) in relays.iter_mut().enumerate() {
            if relay.retired {
                continue;
            }
            live(run)?;
            let sock = run.stack.tcp(relay.handle);
            let connector = target.map(|port| (port, &mut dials));
            if relay.pump(sock, &run.clock, connector).is_err() {
                sock.abort();
                relay.retire();
            }
            if relay.retired {
                run.check()?;
                continue;
            }
            // Tokio retains readiness until WouldBlock, so only wait on
            // directions where private TCP can actually make progress.
            if let Some(deadline) = relay.pending {
                wait.until = Some(wait.until.map_or(deadline, |at| at.min(deadline)));
                wait.writes[slot] = relay.host.as_ref();
            } else {
                if !relay.read_closed && sock.can_send() {
                    wait.reads[slot] = relay.host.as_ref();
                }
                if sock.can_recv() {
                    wait.writes[slot] = relay.host.as_ref();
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

#[tokio::test]
async fn readiness_does_not_accept_a_connection() -> Result<()> {
    let socket = reserve(0)?;
    net::listen(&socket, 1)?;
    let listener = Listener::from_std(socket)?;
    let accept = Arc::new(AcceptReady::default());
    let waker = Waker::from(accept.clone());
    assert!(
        listener
            .poll_accept(&mut TaskContext::from_waker(&waker))
            .is_pending()
    );
    let client = TcpStream::connect(listener.local_addr()?).await?;
    // A competing transport wake or handover can delay the owner even
    // after the readiness future completes. Only the owner may accept.
    tokio::time::timeout(Duration::from_secs(2), accept.0.notified()).await?;
    let (_stream, addr) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
    assert_eq!(addr, client.local_addr()?);
    Ok(())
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

#[tokio::test]
async fn relayed_host_sockets_do_not_wait_for_an_ack() -> Result<()> {
    use super::{Stop, stack::Stack};

    // Establish one private connection from the listening to the dialing end.
    let mut listen = Stack::new(true, [1; 32])?;
    let mut connect = Stack::new(false, [1; 32])?;
    listen.listener = Some(true);
    connect.listener = Some(false);
    let near = listen.forward(0)?;
    let far = connect.forward(0)?;
    let now = smoltcp::time::Instant::from_secs(5);
    for _ in 0..4 {
        listen.poll(now);
        while let Some(ip) = listen.output() {
            connect.input(listen.binding, &ip);
        }
        connect.poll(now);
        while let Some(ip) = connect.output() {
            listen.input(connect.binding, &ip);
        }
    }

    // The kernel's own Nagle would hold back the second of two small writes
    // until the application at that end sent its delayed ACK.
    let host = Listener::bind("127.0.0.1:0").await?;
    let caller = TcpStream::connect(host.local_addr()?).await?;
    let (accepted, _) = host.accept().await?;
    let relay = Relay::new(near, Some(accepted));
    assert!(relay.host.as_ref().context("accepted")?.nodelay()?);
    drop(caller);

    let clock = Clock {
        validity: None,
        stop: Stop::new()?,
        start: Instant::now(),
        wall: std::time::SystemTime::now(),
        lease: Duration::from_secs(60),
    };
    let mut relay = Relay::new(far, None);
    let mut dials = Dials::default();
    let target = host.local_addr()?.port();
    relay.pump(connect.tcp(far), &clock, Some((target, &mut dials)))?;
    assert!(relay.host.as_ref().context("dialed")?.nodelay()?);
    Ok(())
}
