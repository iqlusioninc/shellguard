use super::super::Peer;
use super::*;
use zeroize::Zeroizing;

fn addr(port: u16) -> SocketAddr {
    ([192, 0, 2, 1], port).into()
}

fn now() -> Timestamp {
    Timestamp::from_second(1_800_000_000).unwrap()
}

fn fixture(retry: bool) -> [u8; INIT] {
    let mut bytes = [0; INIT];
    bytes[0] = 1;
    bytes[3] = if retry { 128 } else { 0 };
    for (i, byte) in bytes[4..].iter_mut().enumerate() {
        *byte = i as u8;
    }
    bytes
}

fn frames(bytes: &[u8]) -> [Vec<u8>; 2] {
    let mut parts = Vec::new();
    send(bytes, addr(1), |p, dest| {
        assert_eq!(dest, addr(1));
        parts.push(p.to_vec());
        Ok(true)
    })
    .unwrap();
    parts.try_into().unwrap()
}

#[test]
fn framing_vectors_and_both_arrival_orders() {
    // The identifiers were computed independently with hashlib.blake2s.
    for (retry, tag) in [
        (false, 0x336affc8a523a92965fdcb592d934f09u128),
        (true, 0x5fce621315b23366a81e18d2f82bf6cdu128),
    ] {
        let init = fixture(retry);
        let pair = frames(&init);
        for (i, part) in pair.iter().enumerate() {
            assert_eq!(part.len(), 695);
            assert_eq!(&part[..4], b"SGF1");
            assert_eq!(part[4], i as u8);
            assert_eq!(&part[5..21], &tag.to_be_bytes());
            assert_eq!(part[21..], init[674 * i..674 * (i + 1)]);
        }
        for i in 0..2 {
            let mut rx = Fragments::new();
            assert!(rx.receive(addr(1), &pair[i], now()).is_none());
            let mut conflicting = pair[i].clone();
            conflicting[100] ^= 1;
            assert!(rx.receive(addr(1), &conflicting, now()).is_none());
            assert_eq!(rx.receive(addr(1), &pair[1 - i], now()), Some(&init[..]));
            assert!(rx.pending.is_empty());
        }
    }
}

#[test]
fn invalid_frames_never_open_a_slot_or_replace_a_valid_half() {
    let init = fixture(false);
    let [first, last] = frames(&init);
    let mut rx = Fragments::new();
    for n in 4..first.len() {
        assert!(rx.receive(addr(1), &first[..n], now()).is_none());
    }
    let mut long = first.clone();
    long.push(0);
    assert!(rx.receive(addr(1), &long, now()).is_none());
    for offset in [4, HEADER, HEADER + 1, HEADER + 2, HEADER + 3] {
        let mut bad = first.clone();
        bad[offset] ^= 7;
        assert!(rx.receive(addr(1), &bad, now()).is_none());
    }
    assert!(rx.pending.is_empty());
    let mut bad = last.clone();
    bad[51] ^= 1;
    assert!(rx.receive(addr(1), &first, now()).is_none());
    assert!(rx.receive(addr(1), &bad, now()).is_none());
    assert!(rx.pending.is_empty());
    assert!(rx.receive(addr(1), &last, now()).is_none());
    assert_eq!(rx.receive(addr(1), &first, now()), Some(&init[..]));
}

#[test]
fn endpoint_id_deadline_and_global_capacity_are_independent() {
    let init = fixture(false);
    let [first, last] = frames(&init);
    let [other, _] = frames(&fixture(true));
    let mut rx = Fragments::new();
    let capacity = rx.pending.capacity();
    let t = now();
    assert!(rx.receive(addr(1), &last, t).is_none());
    assert!(rx.receive(addr(2), &first, t).is_none());
    assert!(rx.receive(addr(1), &other, t).is_none());
    assert_eq!(rx.pending.len(), 3);
    assert_eq!(rx.receive(addr(2), &last, t), Some(&init[..]));
    assert!(
        rx.receive(addr(1), &last, t + Duration::from_secs(1))
            .is_none()
    );
    assert_eq!(rx.deadline(), Some(t + LIFETIME));
    assert!(rx.receive(addr(1), &first, t + LIFETIME).is_none());
    assert_eq!(rx.pending.len(), 1);
    for port in 2..=1000 {
        assert!(rx.receive(addr(port), &first, t + LIFETIME).is_none());
        assert!(rx.pending.len() <= SLOTS);
        assert_eq!(rx.pending.capacity(), capacity);
    }
    assert_eq!(rx.pending.len(), 4);
    assert!(rx.receive(addr(1), &last, t + LIFETIME).is_none());
    assert_eq!(rx.receive(addr(1000), &last, t + LIFETIME), Some(&init[..]));
}

fn peer(client: bool) -> Peer {
    let (local, remote) = if client { (1, 2) } else { (2, 1) };
    let key = |i| Zeroizing::new([i; 32]);
    let public = sanstun::PublicKey::from(&sanstun::StaticSecret::from(key(remote)));
    Peer::new_with_protocol(
        client.then(|| addr(2)),
        key(local),
        public.to_bytes(),
        key(local + 2),
        now(),
        HandshakeProtocol::TailscaleHybrid,
    )
    .unwrap()
}

fn start(client: &mut Peer) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    client
        .connect(|p, _| {
            packets.push(p.to_vec());
            Ok(true)
        })
        .unwrap();
    packets
}

fn receive(server: &mut Peer, src: SocketAddr, bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    assert!(
        server
            .receive(src, bytes, |p, dst| {
                assert_eq!(dst, src);
                replies.push(p.to_vec());
                Ok(true)
            })
            .unwrap()
            .is_none()
    );
    replies
}

#[test]
fn framing_never_substitutes_for_handshake_authentication() {
    // Bypass only ShellGuard's framing on a second deterministic pair.
    // Compare both directions with iq-sanstun's native wire format.
    let raw = peer(true).slots[0]
        .tunnel
        .initiate_handshake(now())
        .unwrap()
        .to_vec();
    let pair = start(&mut peer(true));
    assert_eq!(raw.len(), 1348);
    assert_eq!(pair, frames(&raw));
    let mut server = peer(false);
    assert!(receive(&mut server, addr(1), &raw).is_empty());
    assert!(server.fragments.as_ref().unwrap().pending.is_empty());
    for part in &pair {
        assert!(receive(&mut server, addr(0), part).is_empty());
    }
    // Corrupt the original handshake and recompute a consistent public ID.
    let mut corrupt = raw.clone();
    corrupt[128] ^= 1;
    for part in frames(&corrupt) {
        assert!(receive(&mut server, addr(1), &part).is_empty());
    }
    assert!(server.slots[0].endpoint.is_none());
    assert!(receive(&mut server, addr(1), &pair[1]).is_empty());
    assert_eq!(server.deadline(), Some(now() + LIFETIME));
    server
        .tick(now() + LIFETIME, |_, _| {
            panic!("fragment timeout emitted a packet")
        })
        .unwrap();
    assert!(receive(&mut server, addr(1), &pair[0]).is_empty());
    assert!(receive(&mut server, addr(3), &pair[1]).is_empty());
    assert!(server.slots[0].endpoint.is_none());
    let reply = receive(&mut server, addr(1), &pair[1]);
    assert_eq!(reply.len(), 1);
    assert_eq!(reply[0].len(), 1196);
    let mut native = peer(false);
    let sanstun::Received::Message(sanstun::ReceivedMessage::HandshakeInitiation(init)) =
        native.interface.receive(addr(1), &raw, server.now).unwrap()
    else {
        panic!("expected native hybrid initiation");
    };
    let expected = native.slots[0]
        .tunnel
        .handle_handshake_initiation(init, server.now)
        .unwrap();
    assert_eq!(reply[0], &*expected);
    for part in &pair {
        assert!(receive(&mut server, addr(3), part).is_empty());
    }
    assert_eq!(server.slots[0].endpoint, Some(addr(1)));
}

#[test]
fn only_a_complete_pair_can_get_a_cookie_and_the_retry_stays_fragmented() {
    let mut client = peer(true);
    let mut server = peer(false);
    server.interface = server.interface.with_handshake_limit(0);
    let original = start(&mut client);
    assert!(receive(&mut server, addr(1), &original[0]).is_empty());
    let cookie = receive(&mut server, addr(1), &original[1]);
    assert_eq!(cookie.len(), 1);
    assert_eq!(cookie[0].len(), 64);
    assert!(server.slots[0].endpoint.is_none());
    assert!(receive(&mut client, addr(2), &cookie[0]).is_empty());
    let mut retry = Vec::new();
    for seconds in [6, 7] {
        let time = now() + Duration::from_secs(seconds);
        client
            .tick(time, |p, _| {
                retry.push(p.to_vec());
                Ok(true)
            })
            .unwrap();
        server
            .tick(time, |_, _| panic!("unexpected response"))
            .unwrap();
    }
    assert_eq!(retry.len(), 2);
    assert_eq!(retry[0][HEADER..HEADER + 4], [1, 0, 0, 128]);
    assert_ne!(retry[0][5..HEADER], original[0][5..HEADER]);
    assert!(receive(&mut server, addr(1), &retry[1]).is_empty());
    let response = receive(&mut server, addr(1), &retry[0]);
    assert_eq!(response.len(), 1);
    assert_eq!(response[0].len(), 1196);
    assert_eq!(server.slots[0].endpoint, Some(addr(1)));
}

#[test]
fn a_listener_can_initiate_a_framed_rekey_after_silence() -> Result<()> {
    let mut client = peer(true);
    let mut server = peer(false);
    let parts = start(&mut client);
    assert!(receive(&mut server, addr(1), &parts[0]).is_empty());
    let reply = receive(&mut server, addr(1), &parts[1]);
    let confirm = receive(&mut client, addr(2), &reply[0]);
    assert!(receive(&mut server, addr(1), &confirm[0]).is_empty());
    let original = client.sending_binding().unwrap();
    assert_eq!(server.sending_binding(), Some(original));

    // Lose outgoing data and advance past the missing-reply deadline
    // and handshake jitter. This time the listener is the initiator.
    server.send_for(b"lost", Some(original), |_, _| Ok(true))?;
    let mut rekey = Vec::new();
    for seconds in [16, 17] {
        let t = now() + Duration::from_secs(seconds);
        server.tick(t, |p, dst| {
            assert_eq!(dst, addr(1));
            assert_eq!(p.len(), FRAME);
            rekey.push(p.to_vec());
            Ok(true)
        })?;
        client.tick(t, |_, _| Ok(true))?;
    }
    assert_eq!(rekey.len(), 2);
    assert!(receive(&mut client, addr(2), &rekey[1]).is_empty());
    assert_eq!(client.sending_binding(), Some(original));
    let reply = receive(&mut client, addr(2), &rekey[0]);
    assert_eq!(reply[0].len(), 1196);
    let confirm = receive(&mut server, addr(1), &reply[0]);
    assert!(receive(&mut client, addr(2), &confirm[0]).is_empty());
    let next = client.sending_binding().unwrap();
    assert_ne!(next, original);
    assert_eq!(server.sending_binding(), Some(next));
    Ok(())
}
