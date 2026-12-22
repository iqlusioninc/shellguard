use core::net::SocketAddr;

use anyhow::Result;
use sanstun::{PublicKey, StaticSecret};
use shellguard_protocol::{Delivery, HandshakeProtocol, Msg, Peer, Timestamp};
use zeroize::Zeroizing;

#[test]
fn routing_to_another_peer_preserves_the_keepalive() -> Result<()> {
    #[derive(Debug)]
    enum Action {
        Idle,
        Preflight,
        Send,
        Unknown,
    }
    for action in [
        Action::Idle,
        Action::Preflight,
        Action::Send,
        Action::Unknown,
    ] {
        let now = Timestamp::from_second(1_800_000_000)?;
        let secret = |b| Zeroizing::new([b; 32]);
        let public = |b| PublicKey::from(&StaticSecret::from(secret(b))).to_bytes();
        let dest = |n| SocketAddr::from(([192, 0, 2, n], 20000 + u16::from(n)));
        let mut server = Peer::new_server_with_peers(
            secret(1),
            &[public(2), public(3)],
            secret(9),
            now,
            HandshakeProtocol::WireGuard,
        )?;
        let mut connect = |n| -> Result<_> {
            let mut client = Peer::new(Some(dest(1)), secret(n), public(1), secret(n + 7), now)?;
            let mut init = Vec::new();
            client.connect(|bytes, _| {
                init.extend_from_slice(bytes);
                Ok(true)
            })?;
            let mut resp = Vec::new();
            server.receive(dest(n), &init, |bytes, _| {
                resp.extend_from_slice(bytes);
                Ok(true)
            })?;
            client.receive(dest(1), &resp, |_, _| Ok(true))?;
            client.tick(now, |_, _| Ok(true))?;
            let mut pkt = Vec::new();
            client.transmit(&Msg::Ping([n; 16]), None, |bytes, _| {
                pkt.extend_from_slice(bytes);
                Ok(true)
            })?;
            let (binding, _) = server
                .receive(dest(n), &pkt, |_, _| Ok(true))?
                .expect("ping");
            Ok(binding)
        };
        connect(2)?;
        let b = connect(3)?;
        match action {
            Action::Idle => (),
            Action::Preflight => assert!(server.can_reply_on(b)),
            Action::Send => assert_eq!(
                server.transmit(&Msg::Pong([3; 16]), Some(b), |_, dst| {
                    assert_eq!(dst, dest(3));
                    Ok(true)
                })?,
                Delivery::Sent(b)
            ),
            Action::Unknown => {
                assert!(!server.can_reply_on([0; 32]));
                assert_eq!(
                    server.transmit(&Msg::Pong([3; 16]), Some([0; 32]), |_, _| {
                        panic!("unknown binding emitted a packet")
                    })?,
                    Delivery::BindingChanged
                );
            }
        }
        let mut logs = Vec::new();
        for t in 1..=18 {
            server.tick(Timestamp::from_second(1_800_000_000 + t)?, |pkt, dst| {
                if dst == dest(2) {
                    logs.push((t, pkt.len(), pkt[0]));
                }
                Ok(true)
            })?;
        }
        // A must get only its 32-byte keepalive at ten seconds. Starting
        // a send batch on A during lookup would trigger a rekey instead.
        assert_eq!(logs, [(10, 32, 4)], "{action:?}");
    }
    Ok(())
}
