//! Nonblocking UDP for one ShellGuard peer on a host Tokio runtime.
//! Waiting is cancellation safe. It never reads a packet or drives a peer.

use anyhow::Result;
use shellguard_protocol::Timestamp;
use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

/// Route changes and a full send queue behave like packet loss.
pub fn transient(error: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(error.raw_os_error(), Some(libc::EMSGSIZE | libc::ENOBUFS)) {
        return true;
    }
    matches!(
        error.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::AddrNotAvailable
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::TimedOut
    )
}

/// Submit a single encrypted datagram. Never retain it across a rekey.
pub fn send(udp: &UdpSocket, packet: &[u8], dst: SocketAddr) -> Result<bool> {
    submit(udp, packet, dst, false)
}

/// Report local MTU refusal during setup. Once the link is live, a
/// route change should leave the peer free to retransmit.
pub fn initiate(udp: &UdpSocket, packet: &[u8], dst: SocketAddr) -> Result<bool> {
    submit(udp, packet, dst, true)
}

fn submit(udp: &UdpSocket, packet: &[u8], dst: SocketAddr, _initial: bool) -> Result<bool> {
    match udp.try_send_to(packet, dst) {
        #[cfg(unix)]
        Err(e) if _initial && e.raw_os_error() == Some(libc::EMSGSIZE) => {
            Err(anyhow::Error::new(e).context(format!(
                "cannot send {}-byte handshake packet, check the path MTU",
                packet.len()
            )))
        }
        Ok(n) => Ok(n == packet.len()),
        Err(e) if transient(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Wait for an input hint, the transport timer or an absolute host deadline.
/// Supply the same nondecreasing time base as [shellguard_protocol::Peer::tick]. On any wake,
/// recheck policy before acting. A spurious wake confers no authority.
pub async fn wait(
    udp: &UdpSocket,
    deadline: Option<Timestamp>,
    now: Timestamp,
    until: Instant,
) -> io::Result<()> {
    let mut timeout = until.saturating_duration_since(Instant::now());
    if let Some(at) = deadline {
        timeout = timeout.min(Duration::try_from(at.duration_since(now)).unwrap_or_default());
    }
    if timeout.is_zero() {
        tokio::task::yield_now().await;
        return Ok(());
    }
    tokio::select! {
        result = udp.readable() => result,
        () = tokio::time::sleep(timeout) => Ok(()),
    }
}
