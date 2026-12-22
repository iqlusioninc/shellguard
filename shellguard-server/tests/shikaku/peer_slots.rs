//! The two devices share a UDP address, reader identity, job and attempt ID.
//! The device keys and proof packets differ. Shikaku decides disclosure only.
//! Check routing, cache hits, silence and the original snapshot separately.

use super::*;
use anyhow::Result;
use sanstun::{PublicKey, StaticSecret};
use shellguard_protocol::{Delivery, HandshakeProtocol, Hash, Packet, Peer, Timestamp};
use std::net::SocketAddr;
use zeroize::Zeroizing;

type Path = (usize, Hash);

fn deliver(
    from: &mut Peer,
    to: &mut Peer,
    src: SocketAddr,
    msg: Msg<'_>,
    expected: Option<Hash>,
) -> Result<(Hash, Packet)> {
    let mut datagram = Vec::new();
    let sent = from.transmit(&msg, expected, |bytes, _| {
        datagram.extend_from_slice(bytes);
        Ok(true)
    })?;
    let (hash, packet) = to.receive(src, &datagram, |_, _| Ok(true))?.expect("data");
    assert_eq!(sent, Delivery::Sent(hash));
    if let Some(expected) = expected {
        assert_eq!(hash, expected);
    }
    Ok((hash, packet))
}

fn paired(host: SocketAddr, shared: SocketAddr) -> Result<(Peer, [Peer; 2])> {
    let now = Timestamp::from_second(1_800_000_000)?;
    let key = |n| Zeroizing::new([n; 32]);
    let pin = |n| PublicKey::from(&StaticSecret::from(key(n))).to_bytes();
    let mut server = Peer::new_server_with_peers(
        key(1),
        &[pin(2), pin(3)],
        key(4),
        now,
        HandshakeProtocol::WireGuard,
    )?;
    let mut connect = |n| -> Result<Peer> {
        let mut peer = Peer::new(Some(host), key(n), pin(1), key(n + 4), now)?;
        let mut init = Vec::new();
        peer.connect(|bytes, _| {
            init.extend_from_slice(bytes);
            Ok(true)
        })?;
        let mut response = Vec::new();
        server.receive(shared, &init, |bytes, _| {
            response.extend_from_slice(bytes);
            Ok(true)
        })?;
        peer.receive(host, &response, |_, _| Ok(true))?;
        peer.tick(now, |_, _| Ok(true))?;
        Ok(peer)
    };
    let peers = [connect(2)?, connect(3)?];
    Ok((server, peers))
}

#[test]
fn status_retries_stay_with_the_requesting_device() -> Result<()> {
    let host = SocketAddr::from(([192, 0, 2, 1], 51821));
    let shared = SocketAddr::from(([192, 0, 2, 2], 30000));
    let (mut server, mut peers) = paired(host, shared)?;
    let mut logins = [Login::<Path>::default(), Login::default()];
    let lifetime = 20 * SEC;
    let mut window = claimed(WINDOW, lifetime);
    let proof = [b"proof-a", b"proof-b"];
    let query = SessionRequest::Jobs(Request::Status(JOB));
    let first = clock(ADMIT, Some(FROM));

    // Interleave both challenges before completing either proof.
    let mut bindings = [[0; 32]; 2];
    for (i, peer) in peers.iter_mut().enumerate() {
        let hello = Msg::Hello(ATTEMPT, 0, 0, query);
        let (hash, packet) = deliver(peer, &mut server, shared, hello, None)?;
        let slot = packet.peer_slot();
        assert_eq!(slot, i);
        bindings[i] = hash;
        let login = &mut logins[slot];
        let Some(Action::Challenge(offer)) =
            login.receive(first, (slot, hash), (&packet, parse_jobs(&packet).unwrap()))
        else {
            panic!("missing challenge");
        };
        login.issued(offer, [i as u8 + 1; 32], first.elapsed);
    }
    assert_ne!(bindings[0], bindings[1]);

    // A's lost reply says Pending. B completes the same query after the
    // reservation expires. B's Cancelled snapshot cannot replace A's.
    let snapshots = [Summary::Pending, Summary::Cancelled];
    let admitted = [ADMIT, DEADLINE];
    for (i, elapsed) in admitted.into_iter().enumerate() {
        let t = clock(elapsed, Some(FROM));
        assert_eq!(window.expire(t.elapsed), i == 1);
        let msg = Msg::Proof(ATTEMPT, proof[i]);
        let (hash, packet) = deliver(&mut peers[i], &mut server, shared, msg, None)?;
        let slot = packet.peer_slot();
        let login = &mut logins[slot];
        let Some(Action::Verify(p)) =
            login.receive(t, (slot, hash), (&packet, parse_jobs(&packet).unwrap()))
        else {
            panic!("missing proof");
        };
        assert_eq!(p.nonce, [i as u8 + 1; 32]);
        assert_eq!(p.request, query);
        assert_eq!(p.bytes, proof[i]);
        let decision = login.finish(t.elapsed).unwrap();
        assert_eq!(decision.binding(), (i, bindings[i]));
        assert!(server.can_reply_on(hash));
        let receipt = window
            .status(&READER, JOB, t.elapsed, || unreachable!())
            .unwrap();
        let permit = allowed(OWNER, READER, JOB, lifetime, Sample { elapsed, ..FIRST });
        let cached = login.record(t, decision, Admission::Status(receipt), Some(FROM..UNTIL));
        assert_eq!(cached, Admission::Status(receipt));
        assert_eq!(
            window.resolve_status(receipt, t.elapsed),
            permit.then_some(Reply::Summary(JOB, snapshots[i]))
        );
    }

    // Cache lookup must still work when the shared verifier is occupied.
    // Construct the policy's bound flag from the schedule, never a cache hit.
    // When A's cache expires, B's still has two seconds left.
    for (elapsed, revoked) in [
        (DEADLINE, false),
        (ADMIT + CACHE, false),
        (ADMIT + CACHE, true),
    ] {
        if revoked {
            window.revoke_status();
        }
        for (sender, attempt, bytes_from) in [
            (1, ATTEMPT, 0),
            (0, [8; 16], 0),
            (0, ATTEMPT, 1),
            (0, ATTEMPT, 0),
            (1, ATTEMPT, 1),
        ] {
            let bound =
                sender == bytes_from && attempt == ATTEMPT && elapsed - admitted[sender] < CACHE;
            let sample = Sample {
                bound,
                revoked,
                elapsed,
                ..FIRST
            };
            let permit = allowed(OWNER, READER, JOB, lifetime, sample);
            let t = clock(sample.elapsed, Some(sample.unix));
            let msg = Msg::Proof(attempt, proof[bytes_from]);
            let (hash, packet) = deliver(&mut peers[sender], &mut server, shared, msg, None)?;
            let slot = packet.peer_slot();
            assert_eq!((slot, hash), (sender, bindings[sender]));
            // Negative control: even an incorrectly selected cache holding
            // this exact proof must reject a different authenticated path.
            if slot != bytes_from {
                assert!(
                    logins[bytes_from]
                        .receive(t, (slot, hash), (&packet, parse_jobs(&packet).unwrap()))
                        .is_none()
                );
            }
            let login = &mut logins[slot];
            login.expire(t, None);
            let action = login.receive_with_capacity(
                t,
                (slot, hash),
                (&packet, parse_jobs(&packet).unwrap()),
                false,
            );
            let actual = match action {
                None => None,
                Some(Action::Retry(ATTEMPT, Admission::Status(r))) => {
                    let reply = window
                        .resolve_status(r, t.elapsed)
                        .map_or(LoginReply::Denied, LoginReply::Jobs);
                    let msg = Msg::Login(ATTEMPT, reply);
                    let (_, packet) =
                        deliver(&mut server, &mut peers[sender], host, msg, Some(hash))?;
                    let Some(Msg::Login(ATTEMPT, answer)) = parse_jobs(&packet) else {
                        panic!("missing reply");
                    };
                    Some(answer)
                }
                _ => panic!("unexpected retry action"),
            };
            let expected = if permit {
                Some(LoginReply::Jobs(Reply::Summary(JOB, snapshots[sender])))
            } else {
                bound.then_some(LoginReply::Denied)
            };
            assert_eq!(
                actual, expected,
                "sender={sender}, bytes_from={bytes_from}, {sample:?}"
            );
        }
    }
    Ok(())
}
