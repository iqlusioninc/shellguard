//! Wait for readiness only. Keep all effects behind the live owner.
#[cfg_attr(unix, path = "reactor/unix.rs")]
#[cfg_attr(windows, path = "reactor/windows.rs")]
mod stop;

use super::{Clock, Peer, Timestamp, UdpSocket};
use anyhow::Result;
use std::time::Instant;
pub(super) use stop::Stop;

pub(super) async fn wait(
    clock: &Clock,
    peer: &Peer,
    udp: &UdpSocket,
    until: Option<Instant>,
) -> Result<()> {
    clock.check()?;
    let left = clock
        .lease
        .saturating_sub(clock.start.elapsed().max(clock.wall.elapsed()?));
    let expiry = Instant::now() + left;
    let until = until.map_or(expiry, |at| at.min(expiry));
    tokio::select! {
        result = crate::udp::wait(udp, peer.deadline(), Timestamp::now(), until) => result?,
        wake = clock.stop.revoked() => wake?,
    }
    clock.check()
}
