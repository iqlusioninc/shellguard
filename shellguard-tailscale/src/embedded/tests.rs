use super::Socket;
use anyhow::{Result, ensure};
use nix::sys::signal::{SigSet, Signal::*};
use sanstun::{PublicKey, StaticSecret};
use shellguard_protocol::{
    DatagramSocket, Delivery, HandshakeProtocol, Link, MAX_DATAGRAM, MAX_PAYLOAD, Msg, Peer, Scope,
    Timestamp, pipe,
};
use std::{io::ErrorKind, net::SocketAddr, sync::mpsc, time::Duration};
use tailscale::netstack::UdpSocket;
use tokio::time::{sleep, timeout};
use ts_netstack_smoltcp::{CreateSocket, HasChannel, netcore::NetstackControl, piped_pair};
use zeroize::Zeroizing;

#[test]
fn queue_pressure_is_transient_but_worker_exit_is_fatal() -> Result<()> {
    let remote = SocketAddr::from(([100, 64, 0, 2], shellguard_protocol::PORT));
    let (tx, outgoing) = tokio::sync::mpsc::channel(1);
    let (incoming, inbound) = tokio::sync::mpsc::channel(1);
    let mut socket = Socket {
        remote,
        outbound: Some(tx),
        inbound,
        stopped: mpsc::channel().1,
    };
    let other = SocketAddr::new(remote.ip(), remote.port() + 1);
    assert_eq!(
        socket.send_to(b"x", other).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        socket
            .send_to(&[0; MAX_DATAGRAM + 1], remote)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(socket.send_to(b"x", remote)?, 1);
    let mut buf = [0; 1];
    assert_eq!(
        socket.send_to(b"x", remote).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        socket.recv_from(&mut buf).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    drop((incoming, outgoing));
    assert_eq!(
        socket.send_to(b"x", remote).unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(
        socket.recv_from(&mut buf).unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    Ok(())
}

#[test]
fn startup_failure_restores_signal_mask() -> Result<()> {
    let original = SigSet::thread_get_mask()?;
    let result = Socket::start(super::STARTUP, async {
        anyhow::bail!("registration denied")
    });
    assert_eq!(result.err().unwrap().to_string(), "registration denied");
    let stalled = Socket::start(Duration::ZERO, std::future::pending());
    assert_eq!(
        stalled.err().unwrap().to_string(),
        "Tailscale startup timed out"
    );
    assert_eq!(SigSet::thread_get_mask()?, original);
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
    let socket = Socket::start(super::STARTUP, async move {
        // Only sg's signal waiter may receive these while the terminal is raw.
        let mask = SigSet::thread_get_mask()?;
        for signal in [SIGHUP, SIGINT, SIGQUIT, SIGTERM] {
            ensure!(mask.contains(signal), "worker did not block {signal}");
        }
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
        other.send_to(local, b"wrong source").await?;
        listener.send_to(local, &[0; MAX_DATAGRAM + 2]).await?;
        listener.send_to(local, b"ready").await?;
        tx.send(listener)?;
        Ok((remote, socket, None))
    })?;
    assert_eq!(SigSet::thread_get_mask()?, original);
    timeout(
        Duration::from_secs(5),
        exchange(socket, rx.try_recv()?, local, protocol),
    )
    .await?
}

async fn exchange(
    mut socket: Socket,
    listener: UdpSocket,
    local: SocketAddr,
    protocol: HandshakeProtocol,
) -> Result<()> {
    let remote = socket.remote;
    let mut buf = [0; MAX_DATAGRAM + 1];
    loop {
        match socket.recv_from(&mut buf) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => sleep(Duration::from_millis(1)).await,
            result => {
                let (len, src) = result?;
                assert_eq!(src, remote);
                assert_eq!(&buf[..len], b"ready");
                break;
            }
        }
    }

    let key = |i| Zeroizing::new([i; 32]);
    let public = |i| PublicKey::from(&StaticSecret::from(key(i))).to_bytes();
    let mut server =
        Peer::new_with_protocol(None, key(2), public(1), key(3), Timestamp::now(), protocol)?;
    let mut client = Link::with_datagram(socket, remote, key(1), public(2), protocol)?;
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

    let sent = loop {
        client.tick()?;
        assert!(client.recv()?.is_none());
        if let Some(binding) = client.send(&[1; MAX_PAYLOAD])? {
            break binding;
        }
        sleep(Duration::from_millis(1)).await;
    };
    // A handshake confirmation keepalive can precede the application data.
    let (binding, bytes) = loop {
        let (src, request) = listener.recv_from_bytes().await?;
        assert_eq!(src, local);
        if let Some(message) = server.receive(src, &request, |_, _| unreachable!())? {
            break message;
        }
    };
    assert_eq!(sent, binding);
    assert_eq!(&*bytes, &[1; MAX_PAYLOAD]);

    // The marker, tags, scope, stream offset and length occupy 26 bytes.
    let reply = Msg::Pipe(
        Scope {
            id: [4; 16],
            epoch: 0,
        },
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
        client.tick()?;
        if let Some(message) = client.recv()? {
            break message;
        }
        sleep(Duration::from_millis(1)).await;
    };
    assert_eq!(received, binding);
    assert_eq!(response.len(), MAX_PAYLOAD);
    assert_eq!(&*response, reply.encode(&mut [0; MAX_PAYLOAD])?);
    Ok(())
}
