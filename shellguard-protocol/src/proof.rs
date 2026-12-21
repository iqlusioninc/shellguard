//! Carry one certificate and SSHSIG across independent WireGuard datagrams.
//!
//! The certificate and SSHSIG carry two signatures and three public keys.
//! Keep small proofs in their original packet. For larger proofs one bit per
//! 1 KiB fragment fits in a single u32 up to the 32 KiB allocation limit.
//! Reassembly belongs to one pending challenge and dies with it.

use crate::SessionRequest;
use crate::protocol::{Id, Msg};
use alloc::vec::Vec;
use anyhow::Result;
use ssh_encoding::Encode;

/// SSHSIG namespace for a V0.1 login proof.
pub const NAMESPACE: &str = "shellguard-auth@iqlusion.io";

const SINGLE: usize = 1050;
pub(crate) const PIECE: usize = 1024;
pub const MAX_PROOF: usize = PIECE * u32::BITS as usize;

/// Construct the SSHSIG message using RFC 4251 section 5 encodings.
/// OpenSSH's PROTOCOL.sshsig section 3 omits the signer's key from the signed
/// fields. Include the entire certificate so another grant for the same key
/// cannot replace the one that the client presented.
pub fn message(
    binding: &[u8; 32],
    challenge: &[u8; 32],
    user: &str,
    certificate: &[u8],
    request: SessionRequest,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    // The signed marker must agree with the request's Hello envelope.
    let marker = match request {
        SessionRequest::Jobs(_) => crate::protocol::JOBS_MAGIC[2],
        _ => crate::protocol::MARKER,
    };
    u32::from(marker).encode(&mut bytes)?;
    binding.encode(&mut bytes)?;
    challenge.encode(&mut bytes)?;
    user.encode(&mut bytes)?;
    certificate.encode(&mut bytes)?;

    // Sign the same typed selection as Hello. The SSH string length
    // separates this field from the grant. Changing the action, name, or
    // slot changes the signed bytes, including when a selector is omitted.
    let mut buf = [0; crate::MAX_PAYLOAD];
    let selection: &[u8] = postcard::to_slice(&request, &mut buf)
        .map_err(|e| anyhow::anyhow!("encode session request: {e}"))?;
    selection.encode(&mut bytes)?;
    Ok(bytes)
}

/// The caller signs once. Repeated challenges or lost ACKs retransmit slices
/// of those same bytes, even if a new signature would be randomized.
pub fn missing(id: Id, proof: &[u8], acked: u32) -> impl Iterator<Item = Msg<'_>> {
    let small = proof.len() <= SINGLE;
    let size = if small { SINGLE } else { PIECE };
    proof
        .chunks(size)
        .enumerate()
        .filter_map(move |(index, bytes)| {
            if small {
                Some(Msg::Proof(id, bytes))
            } else if acked & (1 << index) == 0 {
                Some(Msg::ProofPart(id, proof.len() as u16, index as u8, bytes))
            } else {
                None
            }
        })
}

#[derive(Default)]
pub struct Assembly {
    bytes: Vec<u8>,
    received: u32,
}

pub enum Progress<'a> {
    Ack(u32),
    Complete(&'a [u8]),
}

impl Assembly {
    /// Ignore malformed or inconsistent fragments. The first valid fragment
    /// fixes the length, and each byte has exactly one possible destination.
    pub fn accept<'a>(&'a mut self, msg: Msg<'a>) -> Option<Progress<'a>> {
        let (len, index, data) = match msg {
            Msg::Proof(_, data) if self.bytes.is_empty() && (1..=SINGLE).contains(&data.len()) => {
                return Some(Progress::Complete(data));
            }
            Msg::ProofPart(_, len, index, bytes) => (usize::from(len), usize::from(index), bytes),
            _ => return None,
        };
        if len <= SINGLE {
            return None;
        }
        self.piece(len, index, data)
    }

    pub(crate) fn piece(&mut self, len: usize, index: usize, data: &[u8]) -> Option<Progress<'_>> {
        let start = index * PIECE;
        if !(1..=MAX_PROOF).contains(&len) || start >= len || data.len() != PIECE.min(len - start) {
            return None;
        }
        if self.bytes.is_empty() {
            self.bytes.resize(len, 0);
        } else if len != self.bytes.len() {
            return None;
        }

        // start < len <= 32 * PIECE proves index < 32. Count distinct bits
        // rather than summing lengths, so duplicates cannot finish the proof.
        let bit = 1u32 << index;
        let dest = &mut self.bytes[start..start + data.len()];
        if self.received & bit == 0 {
            dest.copy_from_slice(data);
            self.received |= bit;
        } else if dest != data {
            return None;
        }
        if self.received.count_ones() as usize == len.div_ceil(PIECE) {
            Some(Progress::Complete(&self.bytes))
        } else {
            Some(Progress::Ack(self.received))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MAX_PAYLOAD,
        protocol::{MAGIC, parse},
    };

    const ATTEMPT: Id = [7; 16];

    #[test]
    fn small_proofs_retain_the_original_encoding() {
        let data = vec![0; SINGLE];
        let mut tx = missing(ATTEMPT, &data, 0);
        assert!(matches!(tx.next(), Some(Msg::Proof(_, bytes)) if bytes == data));
        assert!(tx.next().is_none());
    }

    #[test]
    fn retry_only_the_gap_in_a_reordered_proof() {
        for len in [SINGLE + 1, PIECE * 19 - 3, MAX_PROOF] {
            let data: Vec<u8> = (0..len).map(|i| (i / PIECE) as u8).collect();
            let mut rx = Assembly::default();
            let mut acked = 0;
            let mut parts: Vec<_> = missing(ATTEMPT, &data, 0).collect();
            let gap = parts.len() / 2;
            parts.remove(gap);
            for part in parts.into_iter().rev() {
                // Include the magic bytes and variant metadata in the budget.
                let mut packet = [0; MAX_PAYLOAD];
                packet[..3].copy_from_slice(MAGIC);
                let len = 3 + postcard::to_slice(&part, &mut packet[3..]).unwrap().len();
                for _ in 0..2 {
                    let msg = parse(&packet[..len]).unwrap();
                    let Some(Progress::Ack(mask)) = rx.accept(msg) else {
                        panic!("a duplicated fragment must not fill the gap");
                    };
                    acked |= mask;
                }
            }
            let mut retry = missing(ATTEMPT, &data, acked);
            let part = retry.next().unwrap();
            assert!(matches!(part, Msg::ProofPart(_, _, n, _) if n as usize == gap));
            assert!(retry.next().is_none());
            assert!(matches!(rx.accept(part), Some(Progress::Complete(bytes)) if bytes == data));
        }
    }

    #[test]
    fn inconsistent_parts_do_not_change_the_assembly() {
        let mut rx = Assembly::default();
        let part = |len, index, bytes| Msg::ProofPart(ATTEMPT, len, index, bytes);
        assert!(rx.accept(part(32769, 0, &[1; PIECE])).is_none());
        assert!(rx.accept(part(2048, 255, &[1; PIECE])).is_none());
        assert!(rx.accept(part(2048, 1, &[1; 10])).is_none());
        assert!(rx.bytes.is_empty());
        assert!(matches!(
            rx.accept(part(2048, 0, &[1; PIECE])),
            Some(Progress::Ack(1))
        ));
        assert!(rx.accept(part(2048, 0, &[2; PIECE])).is_none());
        assert!(rx.accept(part(3072, 1, &[2; PIECE])).is_none());
        assert!(rx.accept(Msg::Proof(ATTEMPT, b"short")).is_none());
        assert!(matches!(
            rx.accept(part(2048, 1, &[1; PIECE])),
            Some(Progress::Complete(bytes)) if bytes == [1; 2048]
        ));
    }
}
