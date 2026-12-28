//! Real UDP peers with fresh device keys and a certified client identity.
use super::*;
use shellguard_protocol::network::Endpoint;
use ssh_key::{LineEnding, PrivateKey, certificate::Builder, private::Ed25519Keypair};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{Arc, atomic::Ordering, mpsc},
};
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    time::timeout,
};

// A fixed window makes it possible to check that a rekey preserves both
// certificate bounds. The server and client keep separate local leases.
const VALIDITY: std::ops::Range<u64> = 1..4_102_444_800;

pub(super) async fn pair(operation: &[&str], mismatch: bool) -> Result<(Run, Run)> {
    pair_with(operation, mismatch, |_| {}).await
}

async fn pair_with(
    operation: &[&str],
    mismatch: bool,
    configure: impl Fn(&mut Peer) + Sync,
) -> Result<(Run, Run)> {
    pair_until(operation, mismatch, VALIDITY.end, configure).await
}

async fn pair_until(
    operation: &[&str],
    mismatch: bool,
    valid_before: u64,
    configure: impl Fn(&mut Peer) + Sync,
) -> Result<(Run, Run)> {
    let root = tempdir()?;
    let local = root.path().canonicalize()?;
    let a = local.join("a");
    let b = local.join("b");
    keys::init(&a)?;
    keys::init(&b)?;
    let server = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>()?).await?;
    let client = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>()?).await?;
    let address = server.local_addr()?;
    for (dir, other) in [(&a, &b), (&b, &a)] {
        fs::copy(dir.join("public.key"), other.join("peer.pub"))?;
    }
    let key: PrivateKey = Ed25519Keypair::from_seed(&[1; 32]).into();
    let ca: PrivateKey = Ed25519Keypair::from_seed(&[2; 32]).into();
    key.write_openssh_file(a.join("sign"), LineEnding::LF)?;
    ca.public_key().write_openssh_file(b.join("ca.pub"))?;
    let mut cert = Builder::new([3; 32], key.public_key(), VALIDITY.start, valid_before)?;
    cert.valid_principal("shellguard-network:alice")?
        .extension("permit-port-forwarding", "")?
        .extension("permit-upload@shellguard.sh", "")?
        .extension("permit-download@shellguard.sh", "")?
        .extension("permit-unix-forwarding@shellguard.sh", "")?
        .extension("permit-agent-forwarding", "")?;
    cert.sign(&ca)?.write_file(&a.join("sign-cert.pub"))?;
    let start = async |dir: PathBuf, udp: UdpSocket, connect: Option<SocketAddr>| {
        let mut args = Service::try_parse_from(
            ["network", "--name", "sample", "--user", "alice"]
                .into_iter()
                .chain(operation.iter().copied()),
        )?;
        if mismatch {
            args.lease_seconds = Some(5);
            if connect.is_some() {
                args.name.push('x');
            }
        }
        let credential = if connect.is_some() {
            Credential::Client(Box::new(Identity::load_network(
                &dir.join("sign"),
                &dir.join("sign-cert.pub"),
            )?))
        } else {
            Credential::Server(Authority::load(&dir.join("ca.pub"))?)
        };
        let mut run = Run::open(
            &dir,
            udp,
            connect,
            HandshakeProtocol::WireGuard,
            Stop::new()?,
            Duration::from_secs(args.lease_seconds.unwrap_or(90)),
        )
        .await?;
        configure(&mut run.peer);
        Ok::<_, anyhow::Error>(run.authorize(args, credential).await?.into_run())
    };
    let (initiator, responder) =
        tokio::join!(start(a, client, Some(address)), start(b, server, None));
    if mismatch {
        assert!(initiator.is_err() && responder.is_err());
    }
    let (mut a, mut b) = (initiator?, responder?);
    // Some tests take over packet delivery and advance a synthetic
    // TCP clock. First drain the setup bytes on the real sockets so
    // a delayed ACK cannot make Nagle hold the first test segment.
    let deadline = Instant::now() + Duration::from_secs(3);
    while a.stream().send_queue() != 0 || b.stream().send_queue() != 0 {
        ensure!(Instant::now() < deadline, "setup ACK timeout");
        tokio::select! {
            ready = a.wait(Some(deadline)) => ready?,
            ready = b.wait(Some(deadline)) => ready?,
        }
        a.step().await?;
        b.step().await?;
    }
    Ok((a, b))
}

#[tokio::test]
async fn welcome_retries_keep_the_same_ids_and_do_not_expose_keys() -> Result<()> {
    use shellguard_protocol::TestAction::*;
    use std::sync::atomic::AtomicUsize;
    let retries = Arc::new(AtomicUsize::new(0));
    let (a, b) = pair_with(&["--upload", "file", "--bytes", "0"], false, |peer| {
        let mut first = None;
        let retried = retries.clone();
        peer.test_filter(move |out, binding, msg| {
            if let (true, Msg::Welcome(attempt, id, 0, secret)) = (out, msg) {
                assert!(secret.is_empty());
                let header = (binding, *attempt, *id);
                if let Some(previous) = first {
                    assert_eq!(previous, header);
                    retried.fetch_add(1, Ordering::Relaxed);
                } else {
                    first = Some(header);
                    return Drop;
                }
            }
            Pass
        });
    })
    .await?;
    assert!(retries.load(Ordering::Relaxed) >= 2);
    assert_eq!(a.stack.binding, b.stack.binding);
    assert_eq!(a.continuity.unwrap().epochs(), (0, 0));
    assert_eq!(b.continuity.unwrap().epochs(), (0, 0));
    Ok(())
}

#[tokio::test]
async fn a_full_udp_burst_reschedules_the_unread_tail() -> Result<()> {
    let (mut a, b) = pair(&["--upload", "file", "--bytes", "0"], false).await?;
    a.step().await?;
    let addr = a.udp.local_addr()?;
    // Queue a whole burst plus one datagram before taking the readiness
    // edge. Even discarded datagrams count against the per-turn budget.
    for _ in 0..=stack::BURST {
        b.udp.try_send_to(&[0], addr)?;
    }
    a.wait(None).await?;
    a.step().await?;
    assert!(a.more_udp);

    // Send nothing further. The next turn must drain the tail and return
    // to waiting for a real event instead of continuously rescheduling.
    a.wait(None).await?;
    a.step().await?;
    assert!(!a.more_udp);
    assert_eq!(a.stream().state(), State::Established);
    Ok(())
}

#[tokio::test]
async fn only_initial_setup_reports_a_local_mtu_refusal() -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let dst = udp.local_addr()?;
    udp.writable().await?;
    // Exceed the IPv4 length field even on loopback, regardless of its MTU.
    let packet = vec![0; 65_536];
    let err = crate::udp::initiate(&udp, &packet, dst).unwrap_err();
    assert_eq!(
        err.downcast_ref::<std::io::Error>().unwrap().raw_os_error(),
        Some(libc::EMSGSIZE)
    );
    assert!(err.to_string().contains("path MTU"));
    assert!(!send(&udp, &packet, dst)?);
    Ok(())
}

#[test]
fn udp_route_errors_are_loss_and_bad_configuration_is_fatal() {
    for kind in [
        ErrorKind::NetworkDown,
        ErrorKind::NetworkUnreachable,
        ErrorKind::HostUnreachable,
        ErrorKind::AddrNotAvailable,
        ErrorKind::Interrupted,
    ] {
        assert!(transient(&kind.into()));
    }
    for kind in [ErrorKind::PermissionDenied, ErrorKind::InvalidInput] {
        assert!(!transient(&kind.into()));
    }
}

#[tokio::test]
async fn policy() {
    for bad in [
        "localhost:80:127.0.0.1:1",
        "0.0.0.0:0:127.0.0.1:1",
        "127.0.0.1:1:192.0.2.1:1",
        "127.0.0.1:2:127.0.0.1:0",
    ] {
        assert!(forward::ports(bad).is_err());
    }
    assert!(
        pair(&["--download", "file", "--bytes", "0"], true)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn upload_and_download() -> Result<()> {
    let temp = tempdir()?;
    for (flag, len) in [
        ("--upload", 65537),
        ("--download", 0),
        ("--download", 19001),
    ] {
        let bytes = vec![0x93; len];
        let (a, b) = pair(&[flag, "file", "--bytes", &len.to_string()], false).await?;
        let (mut tx, mut rx) = if flag == "--upload" { (a, b) } else { (b, a) };
        let src = temp.path().join("source");
        let dst = temp.path().join(len.to_string());
        fs::write(&src, &bytes)?;
        tokio::try_join!(
            transfer::receive(&mut rx, &dst, len as u64),
            transfer::send(&mut tx, &src, len as u64),
        )?;
        assert_eq!(fs::read(&dst)?, bytes);
        assert_eq!(fs::metadata(&dst)?.permissions().mode() & 0o077, 0);
    }
    Ok(())
}

#[tokio::test]
async fn exact_eof_and_no_overwrite() -> Result<()> {
    for (data, exists) in [("a", false), ("abc", false), ("ab", true)] {
        let temp = tempdir()?;
        let path = temp.path().join("out");
        if exists {
            fs::write(&path, b"old")?;
        }
        let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "2"], false).await?;
        a.write(data.as_bytes()).await?;
        a.stream().close();
        for _ in 0..5 {
            a.step().await?;
        }
        assert!(transfer::receive(&mut b, &path, 2).await.is_err());
        assert_eq!(fs::read_dir(temp.path())?.count(), usize::from(exists));
        if exists {
            assert_eq!(fs::read(path)?, b"old");
        }
    }
    Ok(())
}

#[tokio::test]
async fn forward_both_directions() -> Result<()> {
    for flag in ["-L", "-R"] {
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let spec = format!("127.0.0.1:0:{}", backend.local_addr()?);
        let ports = forward::ports(&spec)?;
        let (a, b) = pair(&[flag, &spec], false).await?;
        let (mut listener, mut connector) = if flag == "-L" { (a, b) } else { (b, a) };
        let left = listener.clock.stop.trigger()?;
        let right = connector.clock.stop.trigger()?;
        let (ready, addr) = oneshot::channel();
        let l = forward::serve(&mut listener, Endpoint::Listen(ports.listen), |a| {
            ready.send(a).unwrap()
        });
        let r = forward::serve(&mut connector, Endpoint::Connect(ports.target), |_| {});
        let exercise = async {
            let addr = addr.await?;
            // Stall one stream, then complete another in both directions.
            let mut stalled = TcpStream::connect(addr).await?;
            let (mut first, _) = backend.accept().await?;
            let mut client = TcpStream::connect(addr).await?;
            let (mut second, _) = backend.accept().await?;
            client.write_all(b"hello").await?;
            client.shutdown().await?;
            let mut data = Vec::new();
            second.read_to_end(&mut data).await?;
            assert_eq!(data, b"hello");
            second.write_all(b"world").await?;
            second.shutdown().await?;
            data.clear();
            client.read_to_end(&mut data).await?;
            assert_eq!(data, b"world");
            // Closing the listening socket leaves the first connection alive.
            // A refusal on a third stream must not tear down that connection.
            drop(backend);
            let mut refused = TcpStream::connect(addr).await?;
            let mut probe = [0];
            match refused.read(&mut probe).await {
                Ok(0) => {}
                Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
                other => panic!("expected refusal, got {other:?}"),
            }
            stalled.write_all(b"1").await?;
            let mut byte = [0];
            first.read_exact(&mut byte).await?;
            assert_eq!(byte, *b"1");
            left();
            right();
            // Keep the stalled client open until both relays have stopped.
            Ok::<_, anyhow::Error>((addr, first, stalled))
        };
        let (l, r, host) = timeout(Duration::from_secs(10), async {
            tokio::join!(l, r, exercise)
        })
        .await?;
        let (addr, mut first, _stalled) = host?;
        assert!(l.is_err());
        assert!(r.is_err());
        assert!(TcpStream::connect(addr).await.is_err());
        assert_eq!(
            timeout(Duration::from_secs(5), first.read(&mut [0]))
                .await?
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionReset
        );
    }
    Ok(())
}

#[tokio::test]
async fn lost_publication_result_is_unknown() -> Result<()> {
    let temp = tempdir()?;
    let src = temp.path().join("src");
    let dst = temp.path().join("dst");
    fs::write(&src, b"copy")?;
    let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "4"], false).await?;
    let receiver = async {
        transfer::publish(&mut b, &dst, 4).await?;
        b.stream().abort();
        b.step().await
    };
    let (received, sent) = tokio::join!(receiver, transfer::send(&mut a, &src, 4));
    received?;
    assert!(sent.is_err());
    assert_eq!(fs::read(&dst)?, b"copy");
    Ok(())
}

#[tokio::test]
async fn independent_tcp_and_terminal_delivery() -> Result<()> {
    use shellguard_protocol::Scope;
    use smoltcp::time::Instant as Tick;
    let (mut a, mut b) = pair(&["-L", "127.0.0.1:0:127.0.0.1:8000"], false).await?;
    a.stack.listener = Some(true);
    b.stack.listener = Some(false);
    let x = a.stack.forward(0)?;
    let y = a.stack.forward(1)?;
    let p = b.stack.forward(0)?;
    let q = b.stack.forward(1)?;
    let binding = a.stack.binding;
    let mut wrong = binding;
    wrong[0] ^= 1;

    // Keep the real transport keys. Drive the two stacks with an in-memory
    // datagram queue so loss and reordering are deterministic.
    let seal = |sender: &mut Run| -> Result<Vec<Vec<u8>>> {
        let mut packets = Vec::new();
        while let Some(ip) = sender.stack.output() {
            assert_eq!(
                sender
                    .peer
                    .transmit_tcp(&ip, wrong, |_, _| unreachable!())?,
                Delivery::BindingChanged
            );
            sender.peer.transmit_tcp(&ip, binding, |wire, _| {
                assert!(wire.len() <= 1184);
                packets.push(wire.to_vec());
                Ok(true)
            })?;
        }
        Ok(packets)
    };
    let deliver = |rx: &mut Run, src, packets: Vec<Vec<u8>>| -> Result<()> {
        for datagram in packets {
            assert!(
                rx.peer
                    .receive_network(
                        src,
                        &datagram,
                        |_, _| Ok(true),
                        |hash, packet| {
                            assert_eq!(hash, binding);
                            rx.stack.input(hash, packet);
                        }
                    )?
                    .is_none()
            );
        }
        Ok(())
    };
    let left = a.udp.local_addr()?;
    let right = b.udp.local_addr()?;
    for i in 0..8 {
        let now = Tick::from_millis(1000 + i * 10);
        a.stack.poll(now);
        deliver(&mut b, left, seal(&mut a)?)?;
        b.stack.poll(now);
        deliver(&mut a, right, seal(&mut b)?)?;
    }
    a.stack.tcp(x).send_slice(&[7; 3000])?;
    a.stack.tcp(y).send_slice(b"other")?;
    a.stack.poll(Tick::from_millis(1100));
    let mut packets = seal(&mut a)?;
    assert!(packets.len() >= 3);
    // Drop the first segment from x. Deliver the remaining segments
    // in reverse order. The other socket can deliver immediately.
    packets.remove(0);
    packets.reverse();
    deliver(&mut b, left, packets)?;
    b.stack.poll(Tick::from_millis(1110));
    assert!(!b.stack.tcp(p).can_recv());
    let mut data = [0; 5];
    assert_eq!(b.stack.tcp(q).recv_slice(&mut data)?, 5);
    assert_eq!(&data, b"other");

    let scope = Scope {
        id: [4; 16],
        epoch: 0,
    };
    let mut wire = Vec::new();
    a.peer
        .transmit(&Msg::Input(scope, 0, b"key"), Some(binding), |d, _| {
            wire = d.to_vec();
            Ok(true)
        })?;
    let (hash, plain) = b
        .peer
        .receive_network(left, &wire, |_, _| Ok(true), |_, _| unreachable!())?
        .unwrap();
    assert_eq!(hash, binding);
    assert!(matches!(parse(&plain),Some(Msg::Input(s,0,b"key")) if s==scope));

    // TCP recovers the missing segment with no ShellGuard retry logic.
    for i in 0..60 {
        let now = Tick::from_millis(1200 + i * 100);
        deliver(&mut a, right, seal(&mut b)?)?;
        a.stack.poll(now);
        deliver(&mut b, left, seal(&mut a)?)?;
        b.stack.poll(now);
    }
    let mut recovered = [0; 3000];
    assert_eq!(b.stack.tcp(p).recv_slice(&mut recovered)?, 3000);
    assert_eq!(recovered, [7; 3000]);

    // Deliver all outstanding ACKs before losing the first FIN. This is
    // the case where an ACK for the final byte could be mistaken for EOF.
    for i in 0..10 {
        let now = Tick::from_millis(7300 + i * 20);
        deliver(&mut a, right, seal(&mut b)?)?;
        a.stack.poll(now);
        deliver(&mut b, left, seal(&mut a)?)?;
        b.stack.poll(now);
    }
    assert_eq!(a.stack.tcp(x).send_queue(), 0);
    a.stack.tcp(x).close();
    a.stack.poll(Tick::from_millis(7500));
    let ip = a
        .stack
        .output()
        .expect("a FIN after all data is acknowledged");
    assert_eq!(ip[20..22], stack::FIRST.to_be_bytes());
    assert_eq!(ip[33] & 1, 1);
    // Drop the FIN. Deliver everything else, including retransmissions.
    deliver(&mut b, left, seal(&mut a)?)?;
    assert_eq!(b.stack.tcp(p).state(), State::Established);
    for i in 1..=50 {
        let now = Tick::from_millis(7500 + i * 100);
        deliver(&mut a, right, seal(&mut b)?)?;
        a.stack.poll(now);
        deliver(&mut b, left, seal(&mut a)?)?;
        b.stack.poll(now);
        if b.stack.tcp(p).state() == State::CloseWait {
            break;
        }
    }
    assert_eq!(b.stack.tcp(p).state(), State::CloseWait);
    Ok(())
}

pub(super) fn rotate(run: &mut Run) -> Result<()> {
    run.peer
        .tick(Timestamp::now(), |p, d| send(&run.udp, p, d))?;
    run.peer.connect(|p, d| send(&run.udp, p, d))
}

// Queue the handshake response and let Tokio observe it before A polls
// the old TCP sender. Its queued packet must still be pending at rekey.
async fn queue_response(a: &mut Run, b: &mut Run) -> Result<()> {
    rotate(a)?;
    timeout(Duration::from_secs(3), b.udp.readable()).await??;
    b.step().await?;
    timeout(Duration::from_secs(3), a.udp.readable()).await??;
    Ok(())
}

// Keep the private TCP sender moving until its peer observes the last byte.
// Only the readiness wait can be interrupted, since step can own a handover.
pub(super) async fn pump_until(run: &mut Run, mut done: oneshot::Receiver<()>) -> Result<()> {
    loop {
        run.step().await?;
        tokio::select! {
            result = &mut done => return Ok(result?),
            ready = run.wait(None) => ready?,
        }
    }
}

#[tokio::test]
async fn rekey_preserves_tcp_through_loss_and_an_uncertain_move() -> Result<()> {
    use shellguard_protocol::TestAction::*;
    for (proof, again) in [(true, false), (false, false), (true, true), (false, true)] {
        let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "7"], false).await?;
        let old = a.stack.binding;
        let start = a.clock.start;
        let (lost, log) = mpsc::channel();
        let mut dropped = None;
        // Lose either the client's proof or its incoming receipt. On
        // retarget, never let a retry on B undo this loss.
        a.peer.test_filter(move |out, binding, msg| {
            if matches!(
                (proof, out, msg),
                (true, true, Msg::MovePart(..)) | (false, false, Msg::Moved(..))
            ) {
                if dropped.is_none() {
                    lost.send(binding).unwrap();
                    dropped = Some(binding);
                    return if again { DropAndRekey } else { Drop };
                }
                if again && dropped == Some(binding) {
                    return Drop;
                }
            }
            Pass
        });
        for run in [&mut a, &mut b] {
            run.clock.lease = Duration::from_secs(8);
        }
        // Force TCP to own unacknowledged data while its raw IP packet
        // is still queued on A. Lose that packet at the move.
        assert_eq!(a.stream().send_slice(b"pending")?, 7);
        a.stack.poll(smoltcp::time::Instant::from_millis(
            start.elapsed().as_millis() as i64,
        ));
        queue_response(&mut a, &mut b).await?;
        let (ready, moved) = oneshot::channel();
        let responder = async {
            let mut data = [0; 7];
            b.read(&mut data).await?;
            assert_eq!(&data, b"pending");
            b.write(b"result").await?;
            pump_until(&mut b, moved).await
        };
        let initiator = async {
            let mut data = [0; 6];
            a.read(&mut data).await?;
            assert_eq!(&data, b"result");
            ready.send(()).unwrap();
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(responder, initiator)?;
        let intermediate = log.try_recv()?;
        assert_ne!(old, intermediate);
        assert_eq!(a.stack.binding, b.stack.binding);
        assert_ne!(old, a.stack.binding);
        assert_eq!(a.stack.binding != intermediate, again);
        assert_eq!(a.clock.start, start);
        assert_eq!(a.clock.lease, Duration::from_secs(8));
        assert_eq!(a.clock.validity, Some(VALIDITY));
        assert_eq!(b.clock.validity, Some(VALIDITY));
        let (tx, rx) = a.continuity.as_ref().unwrap().epochs();
        assert_eq!((rx, tx), b.continuity.as_ref().unwrap().epochs());
        assert_eq!(tx, if again && !proof { 2 } else { 1 });
        assert!(!a.peer.can_reply_on(old));
        assert!(!b.stream().can_recv());

        // Advance past the certificate boundary independently of the
        // service lease. A successful move cannot extend the certificate.
        for run in [&mut a, &mut b] {
            run.check()?;
            run.clock.validity.as_mut().unwrap().end = 2;
            assert!(run.clock.check().is_err());
            assert!(run.check().is_err());
            assert!(run.step().await.is_err());
        }
    }
    Ok(())
}

#[tokio::test]
async fn one_sided_confirmation_cannot_release_queued_data() -> Result<()> {
    let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "7"], false).await?;
    a.clock.lease = Duration::from_secs(2);
    b.clock.lease = Duration::from_secs(2);
    stall_handover(a, b).await
}

#[tokio::test]
async fn certificate_expires_while_waiting_for_the_peer_proof() -> Result<()> {
    // The signed interval ends well before either the default 90-second
    // lease or the 30-second handover timeout. Leave both clocks untouched.
    let end = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs()
        + 5;
    let (a, b) = pair_until(&["--upload", "file", "--bytes", "7"], false, end, |_| {}).await?;
    let deadline = SystemTime::UNIX_EPOCH + Duration::from_secs(end);
    for run in [&a, &b] {
        assert_eq!(run.clock.validity, Some(VALIDITY.start..end));
        assert_eq!(run.clock.lease, deadline.duration_since(run.clock.wall)?);
    }
    stall_handover(a, b).await
}

async fn stall_handover(mut a: Run, mut b: Run) -> Result<()> {
    use shellguard_protocol::TestAction::*;
    let old = a.stack.binding;
    // B can verify and acknowledge A. Suppress all proofs from B.
    let (sent, receipts) = mpsc::channel();
    b.peer.test_filter(move |out, binding, msg| {
        if out && matches!(msg, Msg::Moved(..)) {
            let _ = sent.send(binding);
        }
        if out && matches!(msg, Msg::MovePart(..)) {
            Drop
        } else {
            Pass
        }
    });
    assert_eq!(a.stream().send_slice(b"pending")?, 7);
    queue_response(&mut a, &mut b).await?;
    async fn pump(run: &mut Run) -> Result<()> {
        loop {
            run.step().await?;
            run.wait(None).await?;
        }
    }
    let (left, right) = tokio::join!(pump(&mut a), pump(&mut b));
    for error in [left.unwrap_err(), right.unwrap_err()] {
        assert!(
            matches!(
                error.to_string().as_str(),
                "service lease expired" | "service certificate is no longer valid"
            ),
            "{error}"
        );
    }
    assert_ne!(receipts.try_recv()?, old);
    assert_eq!(a.stack.binding, old);
    assert_eq!(b.stack.binding, old);
    assert_eq!(a.continuity.as_ref().unwrap().epochs(), (0, 0));
    assert!(!b.stream().can_recv());
    Ok(())
}

#[tokio::test]
async fn ordinary_receivers_ignore_private_tcp() -> Result<()> {
    let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "7"], false).await?;
    a.stream().send_slice(b"pending")?;
    a.stack.poll(smoltcp::time::Instant::from_millis(1000));
    let ip = a.stack.output().context("missing private TCP segment")?;
    assert!(ip.ends_with(b"pending"));
    let mut wire = Vec::new();
    a.peer.transmit_tcp(&ip, a.stack.binding, |data, _| {
        wire = data.to_vec();
        Ok(true)
    })?;
    assert!(
        b.peer
            .receive(a.udp.local_addr()?, &wire, |_, _| Ok(true))?
            .is_none()
    );
    for (index, value) in [(0, 0x46), (6, 0x20), (7, 1), (9, 17)] {
        let mut invalid = ip.clone();
        invalid[index] = value;
        assert!(
            a.peer
                .transmit_tcp(&invalid, a.stack.binding, |_, _| unreachable!())
                .is_err()
        );
    }
    let mut large = vec![0; shellguard_protocol::IP_MTU + 1];
    large[..20].copy_from_slice(&ip[..20]);
    let size = large.len() as u16;
    large[2..4].copy_from_slice(&size.to_be_bytes());
    assert!(
        a.peer
            .transmit_tcp(&large, a.stack.binding, |_, _| unreachable!())
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn bind_failure_and_expired_queue() -> Result<()> {
    let busy = TcpListener::bind("127.0.0.1:0").await?;
    let spec = format!("{}:127.0.0.1:8000", busy.local_addr()?);
    let (mut a, mut b) = pair(&["-L", &spec], false).await?;
    let error = forward::serve(
        &mut a,
        Endpoint::Listen(forward::ports(&spec)?.listen),
        |_| unreachable!(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        ErrorKind::AddrInUse
    );
    b.stream().send_slice(b"pending")?;
    b.clock.start -= b.clock.lease;
    assert!(b.step().await.is_err());
    a.step().await?;
    assert!(!a.stream().can_recv());
    Ok(())
}

#[test]
fn only_one_operation_and_exact_signed_intent() -> Result<()> {
    let parse = |flags: &[&str]| {
        Service::try_parse_from(
            ["network", "--name", "abc", "--user", "alice"]
                .into_iter()
                .chain(flags.iter().copied()),
        )
    };
    let spec = "127.0.0.1:8080:127.0.0.1:3000";
    for bad in [
        &[][..],
        &["-L", spec, "-R", spec],
        &["--upload", "path"],
        &["-R", spec, "--bytes", "9"],
        &["--upload", "u", "--download", "d", "--bytes", "9"],
        &["-R", spec, "--agent-connections", "16"],
        &["--unix-remote", "u", "--agent-connections", "8"],
        &["--agent", "a", "--agent-connections", "0"],
        &["--agent", "a", "--agent-connections", "257"],
    ] {
        assert!(parse(bad).is_err(), "accepted {bad:?}");
    }
    let mut changed = parse(&["--upload", "u", "--bytes", "5"])?;
    changed.try_update_from(["network", "-L", spec])?;
    assert!(changed.request(true).is_err());
    let mut changed = parse(&["--agent", "a", "--agent-connections", "16"])?;
    changed.unix_remote = changed.agent.take();
    assert!(changed.request(true).is_err());
    for lease in ["0", "86401"] {
        assert!(parse(&["-L", spec, "--lease-seconds", lease]).is_err());
    }
    assert_eq!(parse(&["-L", spec])?.lease_seconds, None);
    assert_eq!(
        parse(&["-L", spec, "--lease-seconds", "86400"])?.lease_seconds,
        Some(86400)
    );
    for (args, expected) in [
        (&["-L", spec][..], &b"L\x1f\x90\x0b\xb8abc"[..]),
        (&["-R", spec], &b"R\x1f\x90\x0b\xb8abc"[..]),
        (&["--agent", "a"], b"Aabc"),
        (&["--agent", "a", "--agent-connections", "8"], b"Aabc"),
        (&["--agent", "a", "--agent-connections", "1"], b"B\0\x01abc"),
        (
            &["--agent", "a", "--agent-connections", "256"],
            b"B\x01\0abc",
        ),
        (
            &["--upload", "u", "--bytes", "5"],
            &b"U\0\0\0\0\0\0\0\x05abc"[..],
        ),
        (
            &["--download", "d", "--bytes", "5"],
            &b"D\0\0\0\0\0\0\0\x05abc"[..],
        ),
    ] {
        let op = parse(args)?;
        assert_eq!(op.request(true)?.operation_bytes(), expected);
    }
    Ok(())
}

#[test]
fn mixed_requires_the_exact_tcp_address_and_only_a_local_unix_path() -> Result<()> {
    let parse = |flags: &[&str]| {
        Service::try_parse_from(
            ["network", "--name", "sock", "--user", "alice"]
                .into_iter()
                .chain(flags.iter().copied()),
        )
    };
    let address = "127.0.0.1:8080";
    for (flag, tag, unix_client) in [
        ("--local-tcp-to-unix", b'T', false),
        ("--remote-tcp-to-unix", b't', true),
        ("--local-unix-to-tcp", b'S', true),
        ("--remote-unix-to-tcp", b's', false),
    ] {
        let tcp = parse(&[flag, address])?;
        let unix = parse(&[flag, address, "--unix-path", "local.sock"])?;
        assert!(tcp.request(unix_client).is_err());
        assert!(unix.request(!unix_client).is_err());
        let mut expected = vec![tag];
        expected.extend(b"\x1f\x90sock");
        assert_eq!(tcp.request(!unix_client)?.operation_bytes(), expected);
        assert_eq!(unix.request(unix_client)?.operation_bytes(), expected);
        assert_eq!(
            parse(&[flag, "127.0.0.1:0"]).is_ok(),
            matches!(tag, b'T' | b't')
        );
        for bad in [
            "0.0.0.0:1",
            "127.0.0.2:1",
            "localhost:1",
            "[::1]:1",
            "127.0.0.1:65536",
            "127.0.0.1:80:unix",
            "80",
        ] {
            assert!(parse(&[flag, bad]).is_err());
        }
        for (other, value) in [
            ("--agent-connections", "8"),
            ("--agent", "a"),
            ("--unix-remote", "a"),
            ("--remote-tcp-to-unix", address),
            ("--bytes", "1"),
        ] {
            assert!(parse(&[flag, address, other, value]).is_err());
        }
    }
    assert!(parse(&["--agent", "a", "--unix-path", "b"]).is_err());
    let mut changed = parse(&["--local-tcp-to-unix", address])?;
    changed.try_update_from(["network", "--remote-unix-to-tcp", address])?;
    assert!(changed.request(true).is_err());
    let mut changed = parse(&["--agent", "a"])?;
    changed.try_update_from(["network", "--local-tcp-to-unix", address])?;
    assert!(changed.request(true).is_err());
    Ok(())
}

#[test]
fn signer_walk_refuses_redirects_and_nonregular_keys() -> Result<()> {
    use std::os::unix::fs::symlink;
    let temp = tempdir()?;
    let path = temp.path().canonicalize()?;
    let id = path.join("id");
    let key: PrivateKey = Ed25519Keypair::from_seed(&[7; 32]).into();
    key.write_openssh_file(&id, LineEnding::LF)?;
    assert!(keys::service_identity(&id).is_ok());
    let link = path.join("link");
    symlink(&id, &link)?;
    assert!(keys::service_identity(&link).is_err());
    fs::set_permissions(&id, fs::Permissions::from_mode(0o644))?;
    assert!(keys::service_identity(&id).is_err());
    let fifo = path.join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR)?;
    assert!(keys::service_identity(&fifo).is_err());
    Ok(())
}

#[tokio::test]
async fn invalid_readiness_never_publishes_a_listener() -> Result<()> {
    let spec = "127.0.0.1:0:127.0.0.1:3000";
    for fin in [false, true] {
        let (mut a, mut b) = pair(&["-L", spec], false).await?;
        b.write(if fin { b"ready" } else { b"readyX" }).await?;
        if fin {
            b.stream().close();
        }
        for _ in 0..3 {
            b.step().await?;
        }
        let err = forward::serve(
            &mut a,
            Endpoint::Listen(forward::ports(spec)?.listen),
            |_| panic!("early ready"),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().starts_with("setup connection ended"),
            "{err}"
        );
        assert!(a.stack.listener.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn cancellation_stops_uncommitted_file_and_queued_packets() -> Result<()> {
    let temp = tempdir()?;
    let dst = temp.path().join("out");
    let (mut a, mut b) = pair(&["--upload", "src", "--bytes", "4"], false).await?;
    a.stream().send_slice(b"data")?;
    a.clock.stop.trigger()?();
    assert!(a.step().await.is_err());
    b.step().await?;
    assert!(!b.stream().can_recv());
    let cancel = b.clock.stop.trigger()?;
    // Poll publication first so the owner creates the staging file and
    // blocks on the empty stream before cancellation wakes it.
    let (received, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(biased; transfer::publish(&mut b, &dst, 4), async {
            while fs::read_dir(temp.path()).unwrap().next().is_none() { tokio::task::yield_now().await; }
            cancel();
        })
    })
    .await?;
    assert!(received.is_err());
    assert_eq!(fs::read_dir(temp.path())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn trailing_receipt_bytes_cannot_confirm_a_copy() -> Result<()> {
    let temp = tempdir()?;
    let src = temp.path().join("src");
    fs::write(&src, b"")?;
    let (mut a, mut b) = pair(&["--upload", "src", "--bytes", "0"], false).await?;
    let receiver = async {
        while b.stream().state() == State::Established {
            b.wait(None).await?;
            b.step().await?;
        }
        assert_eq!(b.stream().state(), State::CloseWait);
        b.write(b"published\nextra").await?;
        b.stream().close();
        b.step().await
    };
    let (received, sent) = tokio::join!(receiver, transfer::send(&mut a, &src, 0));
    received?;
    let e = sent.unwrap_err();
    assert!(e.to_string().contains("trailing publication data"), "{e}");
    Ok(())
}

#[tokio::test]
async fn file_paths_cannot_follow_a_redirected_parent() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().canonicalize()?;
    fs::create_dir(dir.join("real"))?;
    std::os::unix::fs::symlink("real", dir.join("alias"))?;
    fs::write(dir.join("real/in"), b"")?;
    let (mut a, mut b) = pair(&["--upload", "in", "--bytes", "0"], false).await?;
    assert!(
        transfer::send(&mut a, &dir.join("alias/in"), 0)
            .await
            .is_err()
    );
    assert!(
        transfer::publish(&mut b, &dir.join("alias/out"), 0)
            .await
            .is_err()
    );
    assert!(!dir.join("real/out").exists());
    Ok(())
}

#[tokio::test]
async fn rekey_keeps_one_partially_written_file() -> Result<()> {
    let temp = tempdir()?;
    let dst = temp.path().join("out");
    let (mut a, mut b) = pair(
        &[
            "--upload",
            "in",
            "--bytes",
            "16385",
            "--lease-seconds",
            "10",
        ],
        false,
    )
    .await?;
    let old = a.stack.binding;
    let (done, published) = oneshot::channel();
    let rx = async {
        transfer::publish(&mut b, &dst, 16385).await?;
        done.send(()).unwrap();
        Ok::<_, anyhow::Error>(())
    };
    let tx = async {
        a.write(&[0x42; 16384]).await?;
        // Wait for a complete first disk write, with no public name yet.
        loop {
            a.step().await?;
            assert!(!dst.exists());
            if let Some(stage) = fs::read_dir(temp.path())?.next()
                && stage?.metadata()?.len() == 16384
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        rotate(&mut a)?;
        while a.stack.binding == old {
            a.wait(None).await?;
            a.step().await?;
        }
        assert!(!dst.exists());
        a.write(b"!").await?;
        a.stream().close();
        pump_until(&mut a, published).await
    };
    tokio::try_join!(rx, tx)?;
    assert_eq!(a.stack.binding, b.stack.binding);
    assert_eq!(fs::read_dir(temp.path())?.count(), 1);
    let bytes = fs::read(dst)?;
    assert_eq!(bytes.len(), 16385);
    assert_eq!(&bytes[..16384], &[0x42; 16384]);
    assert_eq!(bytes[16384], b'!');
    Ok(())
}

#[test]
fn unix_and_agent_cli_options_reject_conflicts() {
    for bad in [
        &[
            "network",
            "--user",
            "alice",
            "--name",
            "s",
            "--unix-local",
            "a",
            "--agent",
            "b",
        ][..],
        &[
            "network",
            "--user",
            "alice",
            "--name",
            "s",
            "--unix-local",
            "a",
            "-L",
            "127.0.0.1:0:127.0.0.1:80",
        ],
        &[
            "network", "--user", "alice", "--name", "s", "--agent", "a", "--bytes", "5",
        ],
        &[
            "network",
            "--user",
            "alice",
            "--name",
            "s",
            "--unix-remote",
            "a",
            "--unix-local",
            "b",
        ],
    ] {
        assert!(Service::try_parse_from(bad).is_err(), "{bad:?}");
    }
    assert!(
        Service::try_parse_from([
            "network",
            "--user",
            "alice",
            "--name",
            "s",
            "--unix-local",
            "/tmp/a.sock"
        ])
        .is_ok()
    );
    assert!(
        Service::try_parse_from([
            "network",
            "--user",
            "alice",
            "--name",
            "s",
            "--agent",
            "/tmp/agent.sock"
        ])
        .is_ok()
    );
}

#[tokio::test]
async fn unix_local_remote_and_agent_relay_over_private_tcp() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use tokio::net::{UnixListener, UnixStream};
    use unix_forward::UnixEndpoint;

    let root = tempdir()?;
    let base = root.path().canonicalize()?;
    let dir = base.join("socks");
    fs::DirBuilder::new().mode(0o700).create(&dir)?;

    // --unix-local: client listens, server connects to backend socket.
    let backend_path = dir.join("backend.sock");
    let listen_path = dir.join("front.sock");
    let backend = UnixListener::bind(&backend_path)?;
    let (mut client_run, mut server_run) =
        pair(&["--unix-local", listen_path.to_str().unwrap()], false).await?;
    let (ready_tx, ready_rx) = oneshot::channel();
    let client_task = async {
        unix_forward::serve(
            &mut client_run,
            UnixEndpoint::Listen {
                path: listen_path.clone(),
                owner_only_dir: false,
            },
            network::Connections::default().into(),
            |_| {
                let _ = ready_tx.send(());
            },
        )
        .await
    };
    let server_task = async {
        unix_forward::serve(
            &mut server_run,
            UnixEndpoint::Connect {
                path: backend_path.clone(),
                require_same_uid: false,
            },
            network::Connections::default().into(),
            |_| {},
        )
        .await
    };
    let test_io = async {
        ready_rx.await?;
        let mut front = UnixStream::connect(&listen_path).await?;
        let (mut back, _) = backend.accept().await?;
        front.write_all(b"unix-ping").await?;
        front.shutdown().await?;
        let mut got = Vec::new();
        back.read_to_end(&mut got).await?;
        ensure!(got == b"unix-ping");
        back.write_all(b"unix-pong").await?;
        back.shutdown().await?;
        let mut reply = Vec::new();
        front.read_to_end(&mut reply).await?;
        ensure!(reply == b"unix-pong");
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        res = test_io => res?,
        res = client_task => res?,
        res = server_task => res?,
    }

    // --unix-remote: server listens, client connects; drain > 64 KiB across windows.
    let remote_backend_path = dir.join("remote-backend.sock");
    let remote_listen_path = dir.join("remote-front.sock");
    let remote_backend = UnixListener::bind(&remote_backend_path)?;
    let (mut client_run, mut server_run) = pair(
        &["--unix-remote", remote_listen_path.to_str().unwrap()],
        false,
    )
    .await?;
    let (ready_tx, ready_rx) = oneshot::channel();
    let client_task = async {
        unix_forward::serve(
            &mut client_run,
            UnixEndpoint::Connect {
                path: remote_backend_path.clone(),
                require_same_uid: false,
            },
            network::Connections::default().into(),
            |_| {},
        )
        .await
    };
    let server_task = async {
        unix_forward::serve(
            &mut server_run,
            UnixEndpoint::Listen {
                path: remote_listen_path.clone(),
                owner_only_dir: false,
            },
            network::Connections::default().into(),
            |_| {
                let _ = ready_tx.send(());
            },
        )
        .await
    };
    let payload: Vec<u8> = (0u8..=250).cycle().take(80 * 1024 + 3).collect();
    let test_io = async {
        ready_rx.await?;
        let mut front = UnixStream::connect(&remote_listen_path).await?;
        let (mut back, _) = remote_backend.accept().await?;
        let writer = async {
            front.write_all(&payload).await?;
            front.shutdown().await?;
            let mut ack = [0u8; 2];
            front.read_exact(&mut ack).await?;
            ensure!(&ack == b"ok");
            Ok::<_, anyhow::Error>(())
        };
        let reader = async {
            let mut got = Vec::new();
            back.read_to_end(&mut got).await?;
            ensure!(got == payload);
            back.write_all(b"ok").await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(writer, reader)?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        res = test_io => res?,
        res = client_task => res?,
        res = server_task => res?,
    }

    // --agent: server listens in 0700 dir with 0600 socket, relays SSH agent wire frame.
    let real_agent_path = dir.join("real-agent.sock");
    let fwd_agent_path = dir.join("fwd-agent.sock");
    let real_agent = UnixListener::bind(&real_agent_path)?;
    let (mut client_run, mut server_run) =
        pair(&["--agent", fwd_agent_path.to_str().unwrap()], false).await?;
    let (ready_tx, ready_rx) = oneshot::channel();
    let client_task = async {
        unix_forward::serve(
            &mut client_run,
            UnixEndpoint::Connect {
                path: real_agent_path.clone(),
                require_same_uid: true,
            },
            network::Connections::default().into(),
            |_| {},
        )
        .await
    };
    let server_task = async {
        unix_forward::serve(
            &mut server_run,
            UnixEndpoint::Listen {
                path: fwd_agent_path.clone(),
                owner_only_dir: true,
            },
            network::Connections::default().into(),
            |_| {
                let _ = ready_tx.send(());
            },
        )
        .await
    };
    let test_io = async {
        ready_rx.await?;
        assert_eq!(
            fs::symlink_metadata(&fwd_agent_path)?.permissions().mode() & 0o777,
            0o600
        );
        let mut caller = UnixStream::connect(&fwd_agent_path).await?;
        let (mut agent, _) = real_agent.accept().await?;
        // SSH_AGENTC_REQUEST_IDENTITIES
        let req = [0u8, 0, 0, 1, 11];
        caller.write_all(&req).await?;
        let mut got_req = [0u8; 5];
        agent.read_exact(&mut got_req).await?;
        ensure!(got_req == req);
        // SSH_AGENT_IDENTITIES_ANSWER (0 keys)
        let resp = [0u8, 0, 0, 5, 12, 0, 0, 0, 0];
        agent.write_all(&resp).await?;
        let mut got_resp = [0u8; 9];
        caller.read_exact(&mut got_resp).await?;
        ensure!(got_resp == resp);
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        res = test_io => res?,
        res = client_task => res?,
        res = server_task => res?,
    }
    Ok(())
}

#[tokio::test]
async fn agent_handover_preserves_the_approved_window_and_spent_ports() -> Result<()> {
    use smoltcp::iface::SocketHandle;

    async fn drive(run: &mut Run, h: SocketHandle, receiving: bool) -> Result<()> {
        loop {
            run.step().await?;
            let socket = run.stack.tcp(h);
            if socket.state() == State::Established && (!receiving || socket.can_recv()) {
                return Ok(());
            }
            run.wait(None).await?;
        }
    }

    let (mut client, mut server) =
        pair(&["--agent", "sock", "--agent-connections", "10"], false).await?;
    let approved = network::Connections::new(10).unwrap();
    client.stack.start_unix(false, approved, network::LIMIT)?;
    server.stack.start_unix(true, approved, network::LIMIT)?;
    let connector = client.stack.forward(0)?;
    let listener = server.stack.forward(8)?;
    let old = client.stack.binding;
    let start = client.clock.start;
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            drive(&mut client, connector, false),
            drive(&mut server, listener, false)
        )?;
        let (socket, dials) = client.stack.relay(connector);
        let source = socket.remote_endpoint().unwrap().port;
        assert_eq!(source, network::FIRST + 8);
        assert!(dials.claim(source));
        // Leave data on the ninth stream across a genuine binding change.
        queue_response(&mut client, &mut server).await?;
        assert_eq!(server.stack.tcp(listener).send_slice(b"after")?, 5);
        let (tx, rx) = oneshot::channel();
        tokio::try_join!(pump_until(&mut server, rx), async {
            drive(&mut client, connector, true).await?;
            let (socket, dials) = client.stack.relay(connector);
            let mut buf = [0; 5];
            assert_eq!(socket.recv_slice(&mut buf)?, 5);
            assert_eq!(&buf, b"after");
            assert!(!dials.claim(source));
            assert!(dials.claim(source + 1));
            assert!(!dials.claim(source + 2));
            tx.send(()).unwrap();
            Ok::<_, anyhow::Error>(())
        })?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert_ne!(client.stack.binding, old);
    assert_eq!(client.stack.binding, server.stack.binding);
    assert_eq!(client.clock.start, start);
    assert!(server.stack.forward(10).is_err());
    Ok(())
}

#[test]
fn rex_requires_a_lease_and_signs_both_limits() -> Result<()> {
    let parse = |args: &[&str]| {
        Service::try_parse_from(
            ["network", "--user", "alice", "--name", "abc"]
                .iter()
                .chain(args),
        )
    };
    let rex = ["--rex", "r", "--lease-seconds", "3600"];
    for (extra, selection) in [
        (&[][..], &b"M\x04\0\x20abc"[..]),
        (&["--rex-connections", "9"], b"M\0\x09\x09abc"),
        (&["--rex-connections", "300"], b"M\x01\x2c\x20abc"),
        (&["--rex-active", "64"], b"M\x04\0\x40abc"),
    ] {
        let args = parse(&[&rex, extra].concat())?;
        for client in [false, true] {
            assert_eq!(args.request(client)?.operation_bytes(), selection);
        }
    }
    for bad in [
        &["--rex", "r"][..],
        &["--unix-local", "u", "--rex-connections", "9"],
        &["--unix-local", "u", "--rex-active", "9"],
        &["--rex", "r", "--lease-seconds", "9", "--agent", "a"],
        &["--rex", "r", "--lease-seconds", "9", "--bytes", "1"],
        &["--rex", "r", "--lease-seconds", "9", "--unix-path", "u"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    for bad in [
        &["--rex-connections", "0"][..],
        &["--rex-connections", "1025"],
        &["--rex-active", "0"],
        &["--rex-active", "65"],
        &["--rex-connections", "8", "--rex-active", "9"],
    ] {
        let args = parse(&[&rex, bad].concat())?;
        assert!(args.request(true).is_err(), "{bad:?}");
    }
    // The public update API can combine options that one parse refuses.
    let mut changed = parse(&rex)?;
    changed.lease_seconds = None;
    assert!(changed.request(true).is_err());
    let mut changed = parse(&["--unix-local", "u"])?;
    changed.rex_active = Some(8);
    assert!(changed.request(true).is_err());
    Ok(())
}
