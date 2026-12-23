//! Exercise the real transport over two bounded, in-memory packet queues.
use anyhow::Result;
use shellguard::{
    protocol::MAX_DATAGRAM,
    tokio::{Datagram, Link},
};
use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::time::timeout;

#[derive(Default)]
struct Inbox {
    packets: VecDeque<Vec<u8>>,
    reader: Option<Waker>,
    readiness_checks: usize,
}

struct Socket {
    remote: SocketAddr,
    incoming: Arc<Mutex<Inbox>>,
    outgoing: Arc<Mutex<Inbox>>,
}

impl Datagram for Socket {
    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut incoming = self.incoming.lock().unwrap();
        let packet = incoming.packets.pop_front().ok_or(ErrorKind::WouldBlock)?;
        let copied = packet.len().min(buf.len());
        buf[..copied].copy_from_slice(&packet[..copied]);
        // Report the original size to exercise truncation detection.
        Ok((packet.len(), self.remote))
    }

    fn try_send_to(&self, packet: &[u8], dst: SocketAddr) -> io::Result<usize> {
        assert_eq!(self.remote, dst);
        let wake = {
            let mut outgoing = self.outgoing.lock().unwrap();
            if outgoing.packets.len() == 16 {
                return Err(ErrorKind::WouldBlock.into());
            }
            outgoing.packets.push_back(packet.to_vec());
            outgoing.reader.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(packet.len())
    }

    fn poll_recv_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut incoming = self.incoming.lock().unwrap();
        incoming.readiness_checks += 1;
        if incoming.packets.is_empty() {
            incoming.reader = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[tokio::test]
async fn userspace_datagrams_preserve_readiness_and_binding_checks() -> Result<()> {
    let addr = "100.64.0.2:51821".parse()?;
    let (a, b) = super::peers(addr)?;
    let from_client = Arc::new(Mutex::new(Inbox::default()));
    let from_server = Arc::new(Mutex::new(Inbox::default()));
    let client = Socket {
        remote: addr,
        incoming: from_server.clone(),
        outgoing: from_client.clone(),
    };
    let listener = Socket {
        remote: "100.64.0.1:51111".parse()?,
        incoming: from_client.clone(),
        outgoing: from_server,
    };
    let mut server = Link::with_datagrams(listener, b);

    // An oversized datagram must be discarded, even when an adapter
    // reports more than the buffer capacity. A full receive turn must
    // still leave readiness for the ninth packet.
    for _ in 0..9 {
        client.try_send_to(&[0; MAX_DATAGRAM + 7], addr)?;
    }
    assert!(server.try_recv()?.is_none());
    assert_eq!(from_client.lock().unwrap().packets.len(), 1);
    timeout(
        Duration::from_secs(1),
        server.wait(Instant::now() + Duration::from_secs(5)),
    )
    .await??;
    // Budget exhaustion schedules a turn without asking the transport
    // for a second readiness notification. The wait consumes no bytes.
    assert_eq!(from_client.lock().unwrap().readiness_checks, 0);
    assert_eq!(from_client.lock().unwrap().packets.len(), 1);
    assert!(server.try_recv()?.is_none());

    super::exchange(Link::with_datagrams(client, a), server).await
}
