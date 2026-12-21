//! ShellGuard's optional UDP framing for a single, fixed-size hybrid
//! initiation. The pieces have no authority. Only sanstun may accept the
//! reassembled handshake, send a cookie or establish a return address.

use alloc::{boxed::Box, collections::VecDeque, vec};
use core::{net::SocketAddr, time::Duration};

use anyhow::{Result, ensure};
use blake2::{Blake2s256, Digest};

use super::{HandshakeProtocol, Timestamp};

const MAGIC: &[u8; 4] = b"SGF1";
const INIT: usize = HandshakeProtocol::TailscaleHybrid.initiation_size();
const HALF: usize = INIT / 2;
const HEADER: usize = 4 + 1 + 16;
const FRAME: usize = HEADER + HALF;
const SLOTS: usize = 4;
const LIFETIME: Duration = Duration::from_secs(2);

// A change in the underlying wire format needs explicit review.
const _: () = {
    assert!(INIT == 1348 && FRAME == 695);
    assert!(HandshakeProtocol::TailscaleHybrid.response_size() == 1196);
    assert!(super::MAX_DATA <= 1196);
};

// Public correlation only. This covers the exact retry type, both MACs
// and all the bytes in between. An attacker can choose a matching ID.
fn id(bytes: &[u8]) -> [u8; 16] {
    let digest = Blake2s256::digest(bytes);
    core::array::from_fn(|i| digest[i])
}

// WireGuard initiation, with or without the Tailscale retry bit.
fn initiation(bytes: &[u8]) -> bool {
    matches!(bytes, [1, 0, 0, 0 | 128, ..])
}

pub(super) fn send(
    init: &[u8],
    dst: SocketAddr,
    mut emit: impl FnMut(&[u8], SocketAddr) -> Result<bool>,
) -> Result<()> {
    ensure!(
        init.len() == INIT && initiation(init),
        "unexpected hybrid initiation"
    );
    let mut frame = [0; FRAME];
    frame[..4].copy_from_slice(MAGIC);
    frame[5..HEADER].copy_from_slice(&id(init));
    for (index, body) in [0u8, 1].into_iter().zip(init.as_chunks::<HALF>().0) {
        frame[4] = index;
        frame[HEADER..].copy_from_slice(body);
        if !emit(&frame, dst)? {
            // Leave loss recovery to the ordinary handshake timer.
            break;
        }
    }
    Ok(())
}

struct Pending {
    src: SocketAddr,
    id: [u8; 16],
    index: u8,
    expires: Timestamp,
    bytes: [u8; HALF],
}

/// Allocate storage only when the local application selects this mode.
/// No datagram can increase the allocation or choose a length or offset.
pub(super) struct Fragments {
    pending: VecDeque<Pending>,
    complete: Box<[u8]>,
}

impl Fragments {
    pub(super) fn new() -> Self {
        Self {
            pending: VecDeque::with_capacity(SLOTS),
            complete: vec![0; INIT].into_boxed_slice(),
        }
    }

    pub(super) fn deadline(&self) -> Option<Timestamp> {
        self.pending.front().map(|p| p.expires)
    }

    pub(super) fn expire(&mut self, now: Timestamp) {
        while self.deadline().is_some_and(|expiry| now >= expiry) {
            self.pending.pop_front();
        }
    }

    pub(super) fn clear(&mut self) {
        self.pending.clear();
    }

    pub(super) fn receive<'a>(
        &'a mut self,
        src: SocketAddr,
        packet: &'a [u8],
        now: Timestamp,
    ) -> Option<&'a [u8]> {
        // Accept ordinary responses, cookies and transport data. A raw
        // initiation is never an alternative to the selected framing.
        if !packet.starts_with(MAGIC) {
            return (packet.len() <= 1196).then_some(packet);
        }
        let (header, body) = packet.split_first_chunk::<HEADER>()?;
        let bytes: &[u8; HALF] = body.try_into().ok()?;
        let index = header[4];
        if index > 1 || (index == 0 && !initiation(bytes)) {
            return None;
        }
        let tag: [u8; 16] = header[5..].try_into().ok()?;
        self.expire(now);
        let Some(pos) = self
            .pending
            .iter()
            .position(|p| p.src == src && p.id == tag)
        else {
            let expires = now.checked_add(LIFETIME).ok()?;
            if self.pending.len() == SLOTS {
                self.pending.pop_front();
            }
            self.pending.push_back(Pending {
                src,
                id: tag,
                index,
                expires,
                bytes: *bytes,
            });
            return None;
        };
        // First copy wins. A duplicate, even with conflicting bytes,
        // cannot replace it or extend its deadline.
        if self.pending[pos].index == index {
            return None;
        }
        // Consume both pieces even on failure. One later datagram cannot
        // repeatedly trigger processing or a response using a cached half.
        let prior = self.pending.remove(pos)?;
        let (head, tail) = self.complete.split_at_mut(HALF);
        let (first, second) = if index == 0 {
            (bytes, &prior.bytes)
        } else {
            (&prior.bytes, bytes)
        };
        head.copy_from_slice(first);
        tail.copy_from_slice(second);
        (id(&self.complete) == tag).then_some(&self.complete)
    }
}

#[cfg(test)]
mod tests;
