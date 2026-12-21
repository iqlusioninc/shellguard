//! Enforce the path budget on the outer datagrams in both directions.
//! A successful ping alone would miss regressions in application traffic.

use super::*;
use std::net::SocketAddr;

const MODE: &str = "--ml-kem-fragmented";

#[test]
fn fragmented_hybrid_over_ipv4() -> Result<()> {
    exercise(LOCAL)
}

#[test]
fn fragmented_hybrid_over_ipv6() -> Result<()> {
    exercise("[::1]:0")
}

fn exercise(local: &str) -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let relay = match UdpSocket::bind(local) {
        Ok(socket) => socket,
        Err(e)
            if local != LOCAL
                && (e.kind() == ErrorKind::AddrNotAvailable
                    || e.raw_os_error() == Some(nix::libc::EAFNOSUPPORT)) =>
        {
            eprintln!("IPv6 loopback unavailable: {e}");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    relay.set_read_timeout(Some(Duration::from_millis(20)))?;
    let addr = relay.local_addr()?.to_string();
    let pair = Pair::new()?;
    let mut daemon = Command::new(support::server());
    daemon.arg(MODE);
    let (_guard, server) = pair.start_at(daemon, local)?;
    let target = server.parse()?;

    let mut ping = Command::new(SG);
    ping.current_dir(&pair.client)
        .args(["--config-dir", ".", "ping", MODE, &addr]);
    let pong = forward(&relay, target, ping, false)?;
    assert!(String::from_utf8(pong)?.contains(&format!("pong from {addr}")));

    let mut command = pair.client(&addr);
    command.args([MODE, "--", "printf", "recovered"]);
    assert_eq!(forward(&relay, target, command, true)?, b"recovered");
    Ok(())
}

fn forward(
    relay: &UdpSocket,
    server: SocketAddr,
    mut cmd: Command,
    lose_first: bool,
) -> Result<Vec<u8>> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let mut stdout = child.stdout.take().unwrap();
    let mut client = Process(Box::new(child));
    let mut source = None;
    let mut held = None;
    let mut attempts = 0;
    let mut responses = 0;
    let deadline = Instant::now() + Duration::from_secs(20);
    let ip = if server.is_ipv4() { 20 } else { 40 };
    loop {
        if let Some(status) = client.0.try_wait()? {
            ensure!(status.success(), "client exited with {status}");
            break;
        }
        ensure!(Instant::now() < deadline, "client stalled");
        let mut buf = [0; 2048];
        let (n, from) = match relay.recv_from(&mut buf) {
            Ok(packet) => packet,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e.into()),
        };
        let packet = &buf[..n];
        ensure!(n + ip + 8 <= 1280, "oversize UDP payload of {n} bytes");
        if from == server {
            if packet.first() == Some(&2) {
                assert_eq!(n, 1196);
                responses += 1;
            }
            if let Some(dst) = source {
                relay.send_to(packet, dst)?;
            }
        } else if from.ip().is_loopback() && from == *source.get_or_insert(from) {
            if packet.starts_with(b"SGF1") {
                assert_eq!(n, 695);
                if packet[4] == 0 {
                    attempts += 1;
                    assert_eq!(
                        packet[21..25],
                        [1, 0, 0, if attempts == 1 { 0 } else { 128 }]
                    );
                    if !lose_first || attempts > 1 {
                        held = Some(packet.to_vec());
                    }
                } else {
                    // Deliver the tail twice, before the head. In the
                    // loss case the first attempt has no head at all.
                    relay.send_to(packet, server)?;
                    relay.send_to(packet, server)?;
                    if let Some(head) = held.take() {
                        relay.send_to(&head, server)?;
                    }
                }
            } else {
                assert_ne!(packet.first(), Some(&1), "unframed initiation");
                relay.send_to(packet, server)?;
            }
        }
    }
    assert_eq!(attempts, if lose_first { 2 } else { 1 });
    assert_eq!(responses, 1);
    let mut output = Vec::new();
    stdout.read_to_end(&mut output)?;
    Ok(output)
}
