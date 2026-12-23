//! Real UDP peers with fresh device keys and a certified client identity.
use super::*;
use shellguard_protocol::network::Endpoint;
use ssh_key::{LineEnding, PrivateKey, certificate::Builder, private::Ed25519Keypair};
use std::{
    fs,
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    sync::{Arc, atomic::Ordering, mpsc},
    thread::{self, sleep},
};
use tempfile::tempdir;

// A fixed window makes it possible to check that a rekey preserves both
// certificate bounds. The server and client keep separate local leases.
const VALIDITY: std::ops::Range<u64> = 1..4_102_444_800;

fn pair(operation: &[&str], mismatch: bool) -> Result<(Run, Run)> {
    pair_with(operation, mismatch, |_| {})
}

fn pair_with(
    operation: &[&str],
    mismatch: bool,
    configure: impl Fn(&mut Peer) + Sync,
) -> Result<(Run, Run)> {
    pair_until(operation, mismatch, VALIDITY.end, configure)
}

fn pair_until(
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
    let server = UdpSocket::bind("127.0.0.1:0".parse()?)?;
    let client = UdpSocket::bind("127.0.0.1:0".parse()?)?;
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
        .extension("permit-download@shellguard.sh", "")?;
    cert.sign(&ca)?.write_file(&a.join("sign-cert.pub"))?;
    let start = |dir: PathBuf, udp, connect: Option<SocketAddr>| {
        let mut args = Service::try_parse_from(
            ["network", "--name", "sample", "--user", "alice"]
                .into_iter()
                .chain(operation.iter().copied()),
        )?;
        if mismatch {
            args.lease_seconds = 5;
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
            Duration::from_secs(args.lease_seconds),
        )?;
        configure(&mut run.peer);
        Ok::<_, anyhow::Error>(run.authorize(args, credential)?.into_run())
    };
    thread::scope(|s| {
        let responder = s.spawn(|| start(b, server, None));
        let initiator = start(a, client, Some(address));
        let responder = responder.join().unwrap();
        if mismatch {
            assert!(initiator.is_err() && responder.is_err());
        }
        let (mut a, mut b) = (initiator?, responder?);
        // Some tests take over packet delivery and advance a synthetic
        // TCP clock. First drain the setup bytes on the real sockets so
        // a delayed ACK cannot make Nagle hold the first test segment.
        let start = Instant::now();
        while a.stream().send_queue() != 0 || b.stream().send_queue() != 0 {
            ensure!(
                start.elapsed() < Duration::from_secs(3),
                "setup ACK timeout"
            );
            a.step()?;
            b.step()?;
        }
        Ok((a, b))
    })
}

#[test]
fn welcome_retries_keep_the_same_ids_and_do_not_expose_keys() -> Result<()> {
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
    })?;
    assert!(retries.load(Ordering::Relaxed) >= 2);
    assert_eq!(a.stack.binding, b.stack.binding);
    assert_eq!(a.continuity.unwrap().epochs(), (0, 0));
    assert_eq!(b.continuity.unwrap().epochs(), (0, 0));
    Ok(())
}

#[test]
fn a_full_udp_burst_reschedules_the_unread_tail() -> Result<()> {
    let (mut a, b) = pair(&["--upload", "file", "--bytes", "0"], false)?;
    a.step()?;
    let addr = a.udp.local_addr()?;
    // Queue a whole burst plus one datagram before taking the readiness
    // edge. Even discarded datagrams count against the per-turn budget.
    for _ in 0..=stack::BURST {
        b.udp.send_to(&[0], addr)?;
    }
    a.wait(None)?;
    a.step()?;
    assert!(a.more_udp);

    // Send nothing further. The next turn must drain the tail and return
    // to waiting for a real event instead of continuously rescheduling.
    a.wait(None)?;
    a.step()?;
    assert!(!a.more_udp);
    assert_eq!(a.stream().state(), State::Established);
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
        assert!(transient(kind));
    }
    for kind in [ErrorKind::PermissionDenied, ErrorKind::InvalidInput] {
        assert!(!transient(kind));
    }
}

#[test]
fn policy() {
    for bad in [
        "localhost:80:127.0.0.1:1",
        "0.0.0.0:0:127.0.0.1:1",
        "127.0.0.1:1:192.0.2.1:1",
        "127.0.0.1:2:127.0.0.1:0",
    ] {
        assert!(forward::ports(bad).is_err());
    }
    assert!(pair(&["--download", "file", "--bytes", "0"], true).is_err());
}

#[test]
fn upload_and_download() -> Result<()> {
    let temp = tempdir()?;
    for (flag, len) in [
        ("--upload", 65537),
        ("--download", 0),
        ("--download", 19001),
    ] {
        let bytes = vec![0x93; len];
        let (a, b) = pair(&[flag, "file", "--bytes", &len.to_string()], false)?;
        let (mut tx, mut rx) = if flag == "--upload" { (a, b) } else { (b, a) };
        let src = temp.path().join("source");
        let dst = temp.path().join(len.to_string());
        fs::write(&src, &bytes)?;
        thread::scope(|s| {
            let receiving = s.spawn(|| transfer::receive(&mut rx, &dst, len as u64));
            transfer::send(&mut tx, &src, len as u64)?;
            receiving.join().unwrap()
        })?;
        assert_eq!(fs::read(&dst)?, bytes);
        assert_eq!(fs::metadata(&dst)?.permissions().mode() & 0o077, 0);
    }
    Ok(())
}

#[test]
fn exact_eof_and_no_overwrite() -> Result<()> {
    for (data, exists) in [("a", false), ("abc", false), ("ab", true)] {
        let temp = tempdir()?;
        let path = temp.path().join("out");
        if exists {
            fs::write(&path, b"old")?;
        }
        let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "2"], false)?;
        a.write(data.as_bytes())?;
        a.stream().close();
        for _ in 0..5 {
            a.step()?;
        }
        assert!(transfer::receive(&mut b, &path, 2).is_err());
        assert_eq!(fs::read_dir(temp.path())?.count(), usize::from(exists));
        if exists {
            assert_eq!(fs::read(path)?, b"old");
        }
    }
    Ok(())
}

#[test]
fn forward_both_directions() -> Result<()> {
    for flag in ["-L", "-R"] {
        let backend = TcpListener::bind("127.0.0.1:0")?;
        backend.set_nonblocking(true)?;
        let spec = format!("127.0.0.1:0:{}", backend.local_addr()?);
        let ports = forward::ports(&spec)?;
        let (a, b) = pair(&[flag, &spec], false)?;
        let (mut listener, mut connector) = if flag == "-L" { (a, b) } else { (b, a) };
        let left = listener.clock.stop.trigger()?;
        let right = connector.clock.stop.trigger()?;
        let (ready, addr) = mpsc::channel();
        let l = thread::spawn(move || {
            forward::serve(&mut listener, Endpoint::Listen(ports.listen), |a| {
                ready.send(a).unwrap()
            })
        });
        let r = thread::spawn(move || {
            forward::serve(&mut connector, Endpoint::Connect(ports.target), |_| {})
        });
        let timeout = Duration::from_secs(5);
        let addr = addr.recv_timeout(timeout)?;
        // Stall one stream, then complete another in both directions.
        let accept = || -> Result<TcpStream> {
            let start = Instant::now();
            loop {
                match backend.accept() {
                    Ok((s, _)) => {
                        s.set_read_timeout(Some(timeout))?;
                        return Ok(s);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock && start.elapsed() < timeout => {
                        sleep(Duration::from_millis(2))
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        };
        let mut stalled = TcpStream::connect(addr)?;
        let mut first = accept()?;
        let mut client = TcpStream::connect(addr)?;
        client.set_read_timeout(Some(timeout))?;
        let mut second = accept()?;
        client.write_all(b"hello")?;
        client.shutdown(Shutdown::Write)?;
        let mut data = Vec::new();
        second.read_to_end(&mut data)?;
        assert_eq!(data, b"hello");
        second.write_all(b"world")?;
        second.shutdown(Shutdown::Write)?;
        data.clear();
        client.read_to_end(&mut data)?;
        assert_eq!(data, b"world");
        // Closing the listening socket leaves the first connection alive.
        // A refusal on a third stream must not tear down that connection.
        drop(backend);
        let mut refused = TcpStream::connect(addr)?;
        refused.set_read_timeout(Some(timeout))?;
        let mut probe = [0];
        match refused.read(&mut probe) {
            Ok(0) => {}
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
            other => panic!("expected refusal, got {other:?}"),
        }
        stalled.write_all(b"1")?;
        let mut byte = [0];
        first.read_exact(&mut byte)?;
        assert_eq!(byte, *b"1");
        left();
        right();
        assert!(l.join().unwrap().is_err());
        assert!(r.join().unwrap().is_err());
        assert!(TcpStream::connect(addr).is_err());
        assert_eq!(
            first.read(&mut byte).unwrap_err().kind(),
            ErrorKind::ConnectionReset
        );
    }
    Ok(())
}

#[test]
fn lost_publication_result_is_unknown() -> Result<()> {
    let temp = tempdir()?;
    let src = temp.path().join("src");
    let dst = temp.path().join("dst");
    fs::write(&src, b"copy")?;
    let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "4"], false)?;
    thread::scope(|s| -> Result<()> {
        let receiver = s.spawn(|| -> Result<()> {
            transfer::publish(&mut b, &dst, 4)?;
            b.stream().abort();
            b.step()
        });
        assert!(transfer::send(&mut a, &src, 4).is_err());
        receiver.join().unwrap()
    })?;
    assert_eq!(fs::read(&dst)?, b"copy");
    Ok(())
}

#[test]
fn independent_tcp_and_terminal_delivery() -> Result<()> {
    use shellguard_protocol::Scope;
    use smoltcp::time::Instant as Tick;
    let (mut a, mut b) = pair(&["-L", "127.0.0.1:0:127.0.0.1:8000"], false)?;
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

fn rotate(run: &mut Run) -> Result<()> {
    run.peer
        .tick(Timestamp::now(), |p, d| send(&run.udp, p, d))?;
    run.peer.connect(|p, d| send(&run.udp, p, d))
}

#[test]
fn rekey_preserves_tcp_through_loss_and_an_uncertain_move() -> Result<()> {
    use shellguard_protocol::TestAction::*;
    for (proof, again) in [(true, false), (false, false), (true, true), (false, true)] {
        let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "7"], false)?;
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
        rotate(&mut a)?;
        b.step()?; // Queue the handshake response before polling the old TCP sender.
        let (ready, moved) = mpsc::channel();
        thread::scope(|s| -> Result<()> {
            let b = &mut b;
            let other = s.spawn(move || -> Result<()> {
                let mut data = [0; 7];
                b.read(&mut data)?;
                assert_eq!(&data, b"pending");
                b.write(b"result")?;
                while moved.try_recv().is_err() {
                    b.step()?;
                }
                Ok(())
            });
            let mut data = [0; 6];
            a.read(&mut data)?;
            assert_eq!(&data, b"result");
            ready.send(())?;
            other.join().unwrap()
        })?;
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
            assert!(run.step().is_err());
        }
    }
    Ok(())
}

#[test]
fn one_sided_confirmation_cannot_release_queued_data() -> Result<()> {
    let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "7"], false)?;
    a.clock.lease = Duration::from_secs(2);
    b.clock.lease = Duration::from_secs(2);
    stall_handover(a, b)
}

#[test]
fn certificate_expires_while_waiting_for_the_peer_proof() -> Result<()> {
    // The signed interval ends well before either the default 90-second
    // lease or the 30-second handover timeout. Leave both clocks untouched.
    let end = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs()
        + 5;
    let (a, b) = pair_until(&["--upload", "file", "--bytes", "7"], false, end, |_| {})?;
    let deadline = SystemTime::UNIX_EPOCH + Duration::from_secs(end);
    for run in [&a, &b] {
        assert_eq!(run.clock.validity, Some(VALIDITY.start..end));
        assert_eq!(run.clock.lease, deadline.duration_since(run.clock.wall)?);
    }
    stall_handover(a, b)
}

fn stall_handover(mut a: Run, mut b: Run) -> Result<()> {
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
    rotate(&mut a)?;
    b.step()?;
    fn pump(run: &mut Run) -> Result<()> {
        loop {
            run.step()?;
        }
    }
    thread::scope(|s| {
        let worker = s.spawn(|| pump(&mut b));
        let left = pump(&mut a).unwrap_err();
        let right = worker.join().unwrap().unwrap_err();
        for error in [left, right] {
            assert!(
                matches!(
                    error.to_string().as_str(),
                    "service lease expired" | "service certificate is no longer valid"
                ),
                "{error}"
            );
        }
    });
    assert_ne!(receipts.try_recv()?, old);
    assert_eq!(a.stack.binding, old);
    assert_eq!(b.stack.binding, old);
    assert_eq!(a.continuity.as_ref().unwrap().epochs(), (0, 0));
    assert!(!b.stream().can_recv());
    Ok(())
}

#[test]
fn ordinary_receivers_ignore_private_tcp() -> Result<()> {
    let (mut a, mut b) = pair(&["--upload", "file", "--bytes", "7"], false)?;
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

#[test]
fn bind_failure_and_expired_queue() -> Result<()> {
    let busy = TcpListener::bind("127.0.0.1:0")?;
    let spec = format!("{}:127.0.0.1:8000", busy.local_addr()?);
    let (mut a, mut b) = pair(&["-L", &spec], false)?;
    let error = forward::serve(
        &mut a,
        Endpoint::Listen(forward::ports(&spec)?.listen),
        |_| unreachable!(),
    )
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        ErrorKind::AddrInUse
    );
    b.stream().send_slice(b"pending")?;
    b.clock.start -= b.clock.lease;
    assert!(b.step().is_err());
    a.step()?;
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
    ] {
        assert!(parse(bad).is_err());
    }
    for lease in ["0", "86401"] {
        assert!(parse(&["-L", spec, "--lease-seconds", lease]).is_err());
    }
    assert_eq!(parse(&["-L", spec])?.lease_seconds, 90);
    assert_eq!(
        parse(&["-L", spec, "--lease-seconds", "86400"])?.lease_seconds,
        86400
    );
    for (args, expected) in [
        (&["-L", spec][..], &b"L\x1f\x90\x0b\xb8abc"[..]),
        (&["-R", spec], &b"R\x1f\x90\x0b\xb8abc"[..]),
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
        assert_eq!(op.request()?.operation_bytes(), expected);
    }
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

#[test]
fn invalid_readiness_never_publishes_a_listener() -> Result<()> {
    let spec = "127.0.0.1:0:127.0.0.1:3000";
    for fin in [false, true] {
        let (mut a, mut b) = pair(&["-L", spec], false)?;
        b.write(if fin { b"ready" } else { b"readyX" })?;
        if fin {
            b.stream().close();
        }
        for _ in 0..3 {
            b.step()?;
        }
        let err = forward::serve(
            &mut a,
            Endpoint::Listen(forward::ports(spec)?.listen),
            |_| panic!("early ready"),
        )
        .unwrap_err();
        assert!(
            err.to_string().starts_with("setup connection ended"),
            "{err}"
        );
        assert!(a.stack.listener.is_none());
    }
    Ok(())
}

#[test]
fn cancellation_stops_uncommitted_file_and_queued_packets() -> Result<()> {
    let temp = tempdir()?;
    let dst = temp.path().join("out");
    let (mut a, mut b) = pair(&["--upload", "src", "--bytes", "4"], false)?;
    a.stream().send_slice(b"data")?;
    a.clock.stop.trigger()?();
    assert!(a.step().is_err());
    b.step()?;
    assert!(!b.stream().can_recv());
    let cancel = b.clock.stop.trigger()?;
    thread::scope(|s| -> Result<()> {
        let receiver = s.spawn(|| transfer::publish(&mut b, &dst, 4));
        let start = Instant::now();
        while fs::read_dir(temp.path())?.next().is_none()
            && start.elapsed() < Duration::from_secs(3)
        {
            sleep(Duration::from_millis(1));
        }
        let staged = fs::read_dir(temp.path())?.next().is_some();
        cancel();
        assert!(receiver.join().unwrap().is_err());
        assert!(staged);
        Ok(())
    })?;
    assert_eq!(fs::read_dir(temp.path())?.count(), 0);
    Ok(())
}

#[test]
fn trailing_receipt_bytes_cannot_confirm_a_copy() -> Result<()> {
    let temp = tempdir()?;
    let src = temp.path().join("src");
    fs::write(&src, b"")?;
    let (mut a, mut b) = pair(&["--upload", "src", "--bytes", "0"], false)?;
    thread::scope(|s| -> Result<()> {
        let receiver = s.spawn(|| -> Result<()> {
            while b.stream().state() == State::Established {
                b.step()?;
            }
            assert_eq!(b.stream().state(), State::CloseWait);
            b.write(b"published\nextra")?;
            b.stream().close();
            b.step()
        });
        let e = transfer::send(&mut a, &src, 0).unwrap_err();
        receiver.join().unwrap()?;
        assert!(e.to_string().contains("trailing publication data"), "{e}");
        Ok(())
    })
}

#[test]
fn file_paths_cannot_follow_a_redirected_parent() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().canonicalize()?;
    fs::create_dir(dir.join("real"))?;
    std::os::unix::fs::symlink("real", dir.join("alias"))?;
    fs::write(dir.join("real/in"), b"")?;
    let (mut a, mut b) = pair(&["--upload", "src", "--bytes", "0"], false)?;
    assert!(transfer::send(&mut a, &dir.join("alias/in"), 0).is_err());
    assert!(transfer::publish(&mut b, &dir.join("alias/out"), 0).is_err());
    assert!(!dir.join("real/out").exists());
    Ok(())
}

#[test]
fn rekey_keeps_one_partially_written_file() -> Result<()> {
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
    )?;
    let old = a.stack.binding;
    thread::scope(|s| -> Result<()> {
        let rx = s.spawn(|| transfer::publish(&mut b, &dst, 16385));
        a.write(&[0x42; 16384])?;
        // Wait for a complete first disk write, with no public name yet.
        loop {
            a.step()?;
            assert!(!dst.exists());
            if let Some(stage) = fs::read_dir(temp.path())?.next()
                && stage?.metadata()?.len() == 16384
            {
                break;
            }
        }
        rotate(&mut a)?;
        while a.stack.binding == old {
            a.step()?;
        }
        assert!(!dst.exists());
        a.write(b"!")?;
        a.stream().close();
        while !rx.is_finished() {
            a.step()?;
        }
        rx.join().unwrap()
    })?;
    assert_eq!(a.stack.binding, b.stack.binding);
    assert_eq!(fs::read_dir(temp.path())?.count(), 1);
    let bytes = fs::read(dst)?;
    assert_eq!(bytes.len(), 16385);
    assert_eq!(&bytes[..16384], &[0x42; 16384]);
    assert_eq!(bytes[16384], b'!');
    Ok(())
}
