use super::*;
use std::future::poll_fn;
use tokio::net::UdpSocket;

const fn location(id: u32) -> Location {
    Location {
        network: NetworkId(id),
        zone: Zone(1),
    }
}

const A: Location = location(1);
const B: Location = location(2);
const C: Location = location(3);

fn allow(from: Location, to: Location, port: u16) -> Rule {
    Rule::allow(Flow::send(from, to, port))
}

#[test]
fn no_implicit_return_path_same_zone_or_transit() -> io::Result<()> {
    let firewall = Firewall::default();
    let old = firewall.network(A, B)?;
    assert!(old.check_send(42).is_err());
    firewall.replace([allow(A, B, 42), allow(B, C, 42)])?;
    let network = firewall.network(A, B)?;
    network.check_send(42)?;
    assert!(old.check_send(42).is_err());
    assert!(network.check_send(43).is_err());
    assert!(network.check_receive(42).is_err());
    assert!(firewall.network(A, A)?.check_send(42).is_err());
    assert!(firewall.network(A, C)?.check_send(42).is_err());
    assert!(firewall.network(B, A)?.check_receive(42).is_err());

    firewall.replace([allow(A, A, 42)])?;
    let same = firewall.network(A, A)?;
    same.check_send(42)?;
    assert!(same.check_receive(42).is_err());

    // A direct grant is sufficient, subject to explicit denial.
    firewall.replace([allow(A, C, 42)])?;
    firewall.network(A, C)?.check_send(42)?;
    firewall.replace([allow(A, C, 42), Rule::deny(Flow::send(A, C, 42))])?;
    assert!(firewall.network(A, C)?.check_send(42).is_err());
    Ok(())
}

#[tokio::test]
async fn identical_addresses_in_two_domains_keep_distinct_authority() -> io::Result<()> {
    let listener = UdpSocket::bind("127.0.0.1:0").await?;
    let remote = listener.local_addr()?;
    let port = remote.port();
    let rules = [allow(A, B, port), Rule::allow(Flow::receive(A, B, port))];
    let firewall = Firewall::new(rules);
    let connect = async |peer| {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.writable().await?;
        Ok::<_, io::Error>(firewall.network(A, peer)?.bind(socket, remote))
    };

    let first = connect(B).await?;
    let second = connect(C).await?;
    assert_eq!(
        second
            .try_send_to(b"wrong network", remote)
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    let wrong = SocketAddr::from(([127, 0, 0, 2], port));
    assert_eq!(
        first.try_send_to(b"wrong peer", wrong).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(first.try_send_to(b"hello", remote)?, 5);
    let mut buf = [0; 16];
    let (n, sender) = listener.recv_from(&mut buf).await?;
    assert_eq!(&buf[..n], b"hello");

    // A different source cannot even modify the caller's scratch space.
    let other = UdpSocket::bind("127.0.0.1:0").await?;
    other.send_to(b"elsewhere", sender).await?;
    poll_fn(|cx| first.poll_recv_ready(cx)).await?;
    assert_eq!(
        first.try_recv_from(&mut buf).unwrap_err().kind(),
        ErrorKind::Interrupted
    );
    assert_eq!(&buf[..n], b"hello");

    listener.send_to(b"reply", sender).await?;
    loop {
        poll_fn(|cx| first.poll_recv_ready(cx)).await?;
        match first.try_recv_from(&mut buf) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
            result => assert_eq!(result?, (5, remote)),
        }
        break;
    }
    assert_eq!(&buf[..5], b"reply");

    // No change in labels, grants, or address can refresh the old route.
    listener.send_to(b"queued", sender).await?;
    poll_fn(|cx| first.poll_recv_ready(cx)).await?;
    firewall.replace([])?;
    firewall.replace(rules)?;
    assert_eq!(
        first.try_recv_from(&mut buf).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(&buf[..5], b"reply");
    assert_eq!(
        first.try_send_to(b"after", remote).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(connect(B).await?.try_send_to(b"fresh", remote).is_ok());
    Ok(())
}

#[test]
fn replacement_during_receive_discards_even_a_matching_source() -> io::Result<()> {
    struct Retire(Firewall, SocketAddr);
    impl Datagram for Retire {
        fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            buf[0] = 42;
            self.0.replace([])?;
            Ok((1, self.1))
        }
        fn try_send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<usize> {
            unreachable!()
        }
        fn poll_recv_ready(&self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let remote = SocketAddr::from(([127, 0, 0, 1], 42));
    let firewall = Firewall::new([Rule::allow(Flow::receive(A, B, remote.port()))]);
    let socket = firewall
        .network(A, B)?
        .bind(Retire(firewall, remote), remote);
    let mut buf = [0];
    assert_eq!(
        socket.try_recv_from(&mut buf).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(buf, [0]);
    Ok(())
}
