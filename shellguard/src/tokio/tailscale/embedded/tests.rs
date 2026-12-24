use super::{Inbox, QUEUE, Socket};
use crate::tokio::{Datagram, Link, Network};
use anyhow::{Result, ensure};
use nix::sys::signal::{SigSet, Signal::*};
use sanstun::{PublicKey, StaticSecret};
use shellguard_protocol::{
    Delivery, HandshakeProtocol, MAX_DATAGRAM, MAX_PAYLOAD, Msg, Peer, Scope, Timestamp, pipe,
};
use std::{
    future::{pending, poll_fn},
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::{Context, Wake, Waker},
    time::{Duration, Instant},
};
use tailscale::netstack::UdpSocket;
use tokio::{sync::oneshot, time::timeout};
use ts_netstack_smoltcp::{CreateSocket, HasChannel, netcore::NetstackControl, piped_pair};
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn denied_service_never_opens_the_auth_key() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let target = super::Target::parse("app01", Some(42))?;
    let error = target
        .connect_on(Network::single_service(43), dir.path())
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        ErrorKind::PermissionDenied
    );
    Ok(())
}

#[test]
fn queue_pressure_is_transient_but_worker_exit_is_fatal() -> Result<()> {
    let remote = SocketAddr::from(([100, 64, 0, 2], shellguard_protocol::PORT));
    let (socket, mut worker) = Socket::pair(remote);
    let other = SocketAddr::new(remote.ip(), remote.port() + 1);
    assert_eq!(
        socket.try_send_to(b"x", other).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        socket
            .try_send_to(&[0; MAX_DATAGRAM + 1], remote)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    for _ in 0..QUEUE {
        assert_eq!(socket.try_send_to(b"x", remote)?, 1);
        Inbox::push(&worker.incoming, b"ab");
    }
    Inbox::push(&worker.incoming, b"lost");
    assert_eq!(
        socket.try_send_to(b"lost", remote).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let mut buf = [0; 1];
    for _ in 0..QUEUE {
        assert_eq!(socket.try_recv_from(&mut buf)?, (1, remote));
        assert_eq!(&buf, b"a");
        assert_eq!(worker.outgoing.try_recv()?, b"x");
    }
    assert_eq!(
        socket.try_recv_from(&mut buf).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(socket.try_send_to(b"y", remote)?, 1);
    assert_eq!(worker.outgoing.try_recv()?, b"y");
    drop(worker);
    assert_eq!(
        socket.try_send_to(b"x", remote).unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        socket.try_recv_from(&mut buf).unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    Ok(())
}

#[test]
fn readiness_survives_cancellation_and_wakes_on_close() -> Result<()> {
    #[derive(Default)]
    struct Flag(AtomicBool);
    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let remote = SocketAddr::from(([100, 64, 0, 2], shellguard_protocol::PORT));
    let (socket, worker) = Socket::pair(remote);
    let flag = Arc::new(Flag::default());
    let waker = Waker::from(flag.clone());
    let poll = |w| socket.poll_recv_ready(&mut Context::from_waker(w));
    assert!(poll(Waker::noop()).is_pending());
    assert!(poll(&waker).is_pending());
    Inbox::push(&worker.incoming, b"ok");
    assert!(flag.0.swap(false, Ordering::SeqCst));
    for _ in 0..2 {
        assert!(matches!(poll(&waker), std::task::Poll::Ready(Ok(()))));
    }
    let mut buf = [0; 2];
    assert_eq!(socket.try_recv_from(&mut buf)?, (2, remote));
    assert_eq!(&buf, b"ok");
    assert!(poll(&waker).is_pending());
    drop(worker);
    assert!(flag.0.load(Ordering::SeqCst));
    assert!(
        matches!(poll(&waker), std::task::Poll::Ready(Err(e)) if e.kind() == ErrorKind::BrokenPipe)
    );
    Ok(())
}

#[tokio::test]
async fn startup_failure_restores_signal_mask() -> Result<()> {
    let original = SigSet::thread_get_mask()?;
    let network = Network::single_service(shellguard_protocol::PORT);
    let result = Socket::start(super::STARTUP, network.clone(), async {
        anyhow::bail!("registration denied")
    })
    .await;
    assert_eq!(result.err().unwrap().to_string(), "registration denied");
    let stalled = Socket::start(Duration::ZERO, network, pending()).await;
    assert_eq!(
        stalled.err().unwrap().to_string(),
        "Tailscale startup timed out"
    );
    assert_eq!(SigSet::thread_get_mask()?, original);
    Ok(())
}

#[tokio::test]
async fn host_timeout_does_not_depend_on_the_worker_clock() -> Result<()> {
    // Model a stalled SDK call that fails to yield to its own timer.
    // Bound the test double independently in case the host guard breaks.
    let (release, gate) = mpsc::channel();
    let network = Network::single_service(shellguard_protocol::PORT);
    let result = Socket::start(Duration::ZERO, network, async move {
        gate.recv_timeout(LIMIT)?;
        anyhow::bail!("worker resumed before host timeout")
    })
    .await;
    release.send(())?;
    assert_eq!(
        result.err().unwrap().to_string(),
        "Tailscale worker startup timed out"
    );
    Ok(())
}

#[tokio::test]
async fn cancelling_startup_drops_the_workers_pending_registration() -> Result<()> {
    let (started, wait) = oneshot::channel();
    let (registration, dropped) = oneshot::channel::<()>();
    let network = Network::single_service(shellguard_protocol::PORT);
    let task = tokio::spawn(Socket::start(super::STARTUP, network, async move {
        let _registration = registration;
        let _ = started.send(());
        pending().await
    }));
    timeout(LIMIT, wait).await??;
    task.abort();
    assert!(task.await.err().unwrap().is_cancelled());
    assert!(timeout(LIMIT, dropped).await?.is_err());
    Ok(())
}

async fn sockets(
    local: SocketAddr,
    remote: SocketAddr,
) -> Result<(UdpSocket, UdpSocket, UdpSocket)> {
    let (a, b) = piped_pair(Default::default());
    let client = a.command_channel();
    let server = b.command_channel();
    a.spawn_tokio();
    b.spawn_tokio();
    client.set_ips([local.ip()]).await?;
    server.set_ips([remote.ip()]).await?;
    let socket = client.udp_bind(local).await?;
    let listener = server.udp_bind(remote).await?;
    let other = server.udp_bind(SocketAddr::new(remote.ip(), 40001)).await?;
    Ok((socket, listener, other))
}

#[tokio::test]
async fn dropping_a_socket_stops_an_idle_worker() -> Result<()> {
    let local = SocketAddr::from(([100, 64, 0, 1], 40000));
    let remote = SocketAddr::from(([100, 64, 0, 2], shellguard_protocol::PORT));
    let (udp, _listener, _other) = sockets(local, remote).await?;
    let (socket, worker) = Socket::pair(remote);
    let pump = worker.pump(udp, remote, Network::single_service(remote.port()));
    tokio::pin!(pump);
    tokio::select! {
        biased;
        () = &mut pump => anyhow::bail!("worker stopped before socket drop"),
        () = std::future::ready(()) => {},
    }
    drop(socket);
    timeout(LIMIT, pump).await?;
    Ok(())
}

#[tokio::test]
async fn replacement_stops_release_on_both_sides_of_the_worker() -> Result<()> {
    use crate::tokio::firewall::{Firewall, Flow, Location, NetworkId, Rule, Zone};

    let local = SocketAddr::from(([100, 64, 0, 1], 40000));
    let remote = SocketAddr::from(([100, 64, 0, 2], shellguard_protocol::PORT));
    let from = Location {
        network: NetworkId(1),
        zone: Zone(1),
    };
    let to = Location {
        network: NetworkId(2),
        zone: Zone(1),
    };
    let port = remote.port();
    let rules = [
        Rule::allow(Flow::send(from, to, port)),
        Rule::allow(Flow::receive(from, to, port)),
    ];
    let firewall = Firewall::new(rules);
    for inbound in [false, true] {
        let network = firewall.network(from, to)?;
        let (udp, listener, _other) = sockets(local, remote).await?;
        let (socket, worker) = Socket::pair(remote);
        if inbound {
            listener.send_to(local, b"in").await?;
        } else {
            socket.try_send_to(b"out", remote)?;
        }
        // Both endpoints retain the same grants, but queued packets
        // still belong to the retired policy. Keep the raw socket open
        // so a worker missing the release check would wait indefinitely.
        firewall.replace(rules)?;
        timeout(LIMIT, worker.pump(udp, remote, network)).await?;
        assert_eq!(
            socket.try_recv_from(&mut [0; 4]).unwrap_err().kind(),
            ErrorKind::BrokenPipe,
        );
    }
    Ok(())
}

#[tokio::test]
async fn encrypted_round_trip_over_sdk_udp() -> Result<()> {
    let local = SocketAddr::from(([100, 64, 0, 1], 40000));
    let remote = SocketAddr::from(([100, 64, 0, 2], shellguard_protocol::PORT));
    round_trip(local, remote, HandshakeProtocol::WireGuard).await
}

#[cfg(feature = "ml-kem")]
#[tokio::test]
async fn fragmented_hybrid_over_sdk_ipv6() -> Result<()> {
    round_trip(
        "[fd7a:115c:a1e0::1]:40000".parse()?,
        "[fd7a:115c:a1e0::2]:51821".parse()?,
        HandshakeProtocol::TailscaleHybrid,
    )
    .await
}

async fn round_trip(
    local: SocketAddr,
    remote: SocketAddr,
    protocol: HandshakeProtocol,
) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    let original = SigSet::thread_get_mask()?;
    let network = Network::single_service(remote.port());
    let socket = Socket::start(super::STARTUP, network.clone(), async move {
        // Only sg's signal waiter may receive these while the terminal is raw.
        let mask = SigSet::thread_get_mask()?;
        for signal in [SIGHUP, SIGINT, SIGQUIT, SIGTERM] {
            ensure!(mask.contains(signal), "worker did not block {signal}");
        }
        let (socket, listener, other) = sockets(local, remote).await?;
        other.send_to(local, b"wrong source").await?;
        listener.send_to(local, &[0; MAX_DATAGRAM + 2]).await?;
        listener.send_to(local, b"ready").await?;
        tx.send(listener)?;
        Ok((remote, socket, None))
    })
    .await?;
    assert_eq!(SigSet::thread_get_mask()?, original);
    let socket = network.bind(socket, remote);
    timeout(
        LIMIT,
        exchange(socket, rx.try_recv()?, local, remote, protocol),
    )
    .await?
}

async fn exchange(
    socket: impl Datagram,
    listener: UdpSocket,
    local: SocketAddr,
    remote: SocketAddr,
    protocol: HandshakeProtocol,
) -> Result<()> {
    let mut buf = [0; MAX_DATAGRAM + 1];
    poll_fn(|cx| socket.poll_recv_ready(cx)).await?;
    let (len, src) = socket.try_recv_from(&mut buf)?;
    assert_eq!(src, remote);
    assert_eq!(&buf[..len], b"ready");

    let key = |i| Zeroizing::new([i; 32]);
    let public = |i| PublicKey::from(&StaticSecret::from(key(i))).to_bytes();
    let mut server =
        Peer::new_with_protocol(None, key(2), public(1), key(3), Timestamp::now(), protocol)?;
    let mut client = Link::initiator_with_datagrams(socket, remote, key(1), public(2), protocol)?;
    client.connect()?;
    let mut wire = Vec::new();
    let fragments = if protocol == HandshakeProtocol::WireGuard {
        1
    } else {
        2
    };
    for _ in 0..fragments {
        let (src, initiation) = listener.recv_from_bytes().await?;
        assert_eq!(src, local);
        let handshake = server.receive(src, &initiation, |packet, dst| {
            assert_eq!(dst, local);
            wire.extend_from_slice(packet);
            Ok(true)
        })?;
        assert!(handshake.is_none());
    }
    assert_eq!(wire.len(), protocol.response_size());
    listener.send_to(local, &wire).await?;
    let deadline = Instant::now() + LIMIT;
    let sent = loop {
        client.wait(deadline).await?;
        client.tick()?;
        assert!(client.try_recv()?.is_none());
        if let Some(binding) = client.sending_binding() {
            break binding;
        }
    };

    // The marker, tags, scope, stream offset and length occupy 26 bytes
    // for output and 25 for input, which has no stream selector.
    let scope = Scope {
        id: [4; 16],
        epoch: 0,
    };
    let request = Msg::Pipe(scope, pipe::Message::Input(0, &[1; MAX_PAYLOAD - 25]));
    assert_eq!(client.send_on(sent, &request)?, Delivery::Sent(sent));
    // A handshake confirmation keepalive can precede the application data.
    let (binding, bytes) = loop {
        let (src, packet) = listener.recv_from_bytes().await?;
        assert_eq!(src, local);
        if let Some(message) = server.receive(src, &packet, |_, _| unreachable!())? {
            break message;
        }
    };
    assert_eq!(sent, binding);
    assert_eq!(bytes.len(), MAX_PAYLOAD);
    assert_eq!(&*bytes, request.encode(&mut [0; MAX_PAYLOAD])?);

    let reply = Msg::Pipe(
        scope,
        pipe::Message::Output(pipe::Output::Stdout, 0, &[2; MAX_PAYLOAD - 26]),
    );
    wire.clear();
    let delivery = server.transmit(&reply, Some(binding), |packet, dst| {
        assert_eq!(dst, local);
        wire.extend_from_slice(packet);
        Ok(true)
    })?;
    assert_eq!(delivery, Delivery::Sent(binding));
    listener.send_to(local, &wire).await?;
    let (received, response) = loop {
        client.wait(deadline).await?;
        client.tick()?;
        if let Some(message) = client.try_recv()? {
            break message;
        }
    };
    assert_eq!(received, binding);
    assert_eq!(response.len(), MAX_PAYLOAD);
    assert_eq!(&*response, reply.encode(&mut [0; MAX_PAYLOAD])?);
    Ok(())
}
