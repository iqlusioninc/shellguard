//! Construct the login transcript and deliver one proof across lossy datagrams.
//!
//! A login involves three different byte strings. Both peers construct the
//! **message** from the [challenge and request][transcript]. Only the client
//! signs it. The **proof** carries the certificate and binary SSHSIG back to
//! the server. Finally, each **packet** carries all or part of that proof.
//! A retry uses the same signed bytes inside a fresh WireGuard packet.
//!
//! The certificate carries the issuer's signature and both public keys. The
//! SSHSIG repeats the user's key and adds a second signature. With ML-DSA,
//! even one signature can exceed the [application budget](crate::MAX_PAYLOAD).
//! [`missing`] splits the proof and [`Assembly`] puts it back together. An
//! endpoint without `std` can use these functions with its own signer
//! or verifier.
//!
//! # Recover one missing packet
//!
//! Consider a 2,050-byte proof. Parts 0 and 1 carry 1,024 bytes each, and
//! part 2 carries the last two. Suppose part 2 arrives first and part 1 is
//! lost. Each set bit in the server's reply identifies a part it already has.
//!
//! ```
//! use shellguard_protocol::proof::{Assembly, Progress, missing};
//!
//! // Synthetic bytes exercise delivery alone. Both sides have already
//! // selected the same attempt and handshake for this example.
//! let attempt = [7; 16];
//! let proof = [42; 2050];
//! let mut parts = missing(attempt, &proof, 0);
//! let first = parts.next().unwrap();
//! let last = parts.nth(1).unwrap();
//!
//! let mut server = Assembly::default();
//! assert!(matches!(server.accept(last), Some(Progress::Ack(0b100))));
//! let Some(Progress::Ack(mask)) = server.accept(first) else {
//!     panic!("part 1 is still missing");
//! };
//! assert_eq!(mask, 0b101);
//!
//! // The middle packet completes the proof. The server can now verify it.
//! let mut retry = missing(attempt, &proof, mask);
//! let middle = retry.next().unwrap();
//! assert!(retry.next().is_none());
//! assert!(matches!(
//!     server.accept(middle),
//!     Some(Progress::Complete(bytes)) if bytes == proof
//! ));
//! ```
//!
//! An acknowledgement reports receipt of bytes only. When the last gap
//! closes, the server sends a login decision in place of another bitmap.
//! If that reply is lost, the [receipt] matches only the exact packet that
//! filled the gap, on the original attempt and binding. Here that was part
//! 1, even though part 2 has the highest index.
//!
//! [transcript]: https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#signed-message
//! [receipt]: https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#lost-login-replies

use crate::SessionRequest;
use crate::protocol::{Id, Msg};
use alloc::vec::Vec;
use anyhow::Result;
use ssh_encoding::Encode;

/// SSHSIG namespace for a V0.1 login proof. A verifier requires this
/// application label even when the same key also signs files or commits.
pub const NAMESPACE: &str = "shellguard-auth@iqlusion.io";

// Shared by the login verifier and the no_std permission model.
#[cfg(any(feature = "std", feature = "network"))]
pub(crate) fn permits_shell(account: bool, pty: bool) -> bool {
    account && pty
}

// V0.1 fixes the single-packet cutoff at 1,050 bytes. At the cutoff
// the marker, tag, attempt ID, and postcard byte count add 3 + 1 + 16 + 2
// bytes. The 1,072-byte result fits the 1,100-byte application budget.
const SINGLE: usize = 1050;
pub(crate) const PIECE: usize = 1024;

/// One bit per 1,024-byte piece gives a 32,768-byte proof limit. This
/// bounds the assembly allocation and keeps each ACK in a single `u32`.
pub const MAX_PROOF: usize = PIECE * u32::BITS as usize;

/// Construct the bytes both peers pass to SSHSIG for one challenge.
///
/// Use the binding of the batch carrying the challenge, its nonce, the
/// server account, the exact binary certificate, and the typed request.
/// The attempt ID and the outer `Hello` dimensions stay in challenge state.
/// The server reconstructs the message from that state and the presented
/// certificate. [OpenSSH's signed fields][sshsig] omit the signer's key, so
/// including the whole certificate here binds the proof to this particular
/// grant even if the same user key has several certificates.
///
/// [sshsig]: https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig
///
/// # Example
///
/// A request to resume `build` has nine postcard bytes. The first four
/// encode `Resume`, `Some`, `Name`, and the five-byte name length. An outer
/// SSH string prefixes those nine bytes with a four-byte big-endian count.
///
/// ```
/// use shellguard_protocol::{SessionRequest, proof::message};
///
/// let request = SessionRequest::Resume(Some("build".parse().unwrap()));
/// let bytes = message(&[4; 32], &[5; 32], "alice", b"example", request).unwrap();
/// assert!(bytes.starts_with(&[0, 0, 0, 5]));
/// assert!(bytes.ends_with(b"\x00\x00\x00\x09\x01\x01\x00\x05build"));
/// ```
pub fn message(
    binding: &[u8; 32],
    challenge: &[u8; 32],
    user: &str,
    certificate: &[u8],
    request: SessionRequest,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();

    // The signed marker follows the Hello envelope. Experimental jobs and
    // serialized send-input each have a separate domain.
    let marker = match request {
        SessionRequest::Jobs(_) => crate::protocol::JOBS_MAGIC[2],
        SessionRequest::SendInput(_) => crate::protocol::SEND_MAGIC[2],
        _ => crate::protocol::MARKER,
    };

    // RFC 4251 section 5 encodes the marker as a big-endian u32. The two
    // fixed arrays follow directly. Only variable-length fields need SSH
    // string lengths, so the first 4 + 32 + 32 = 68 bytes have fixed offsets.
    u32::from(marker).encode(&mut bytes)?;
    binding.encode(&mut bytes)?;
    challenge.encode(&mut bytes)?;

    // The account and grant can both vary in length. Give each its own
    // four-byte length prefix so their boundary is unambiguous.
    user.encode(&mut bytes)?;
    certificate.encode(&mut bytes)?;

    // Re-encode from the typed selection so both sides use the shortest
    // postcard integers, even if Hello contained a longer representation.
    // An omitted selector still contributes its option tag.
    let mut buf = [0; crate::MAX_PAYLOAD];
    let selection: &[u8] = postcard::to_slice(&request, &mut buf)
        .map_err(|e| anyhow::anyhow!("encode session request: {e}"))?;
    selection.encode(&mut bytes)?;
    Ok(bytes)
}

/// Yield the proof packets still due for this attempt.
///
/// Pass the same proof each time, with length in `1..=MAX_PROOF`. Start
/// `acked` at zero and OR in each matching [acknowledgement](Msg::ProofAck)
/// so that delayed masks cannot undo progress. Keep the proof bytes alive
/// across retries. Some signing algorithms can produce different signatures
/// for the same message.
///
/// A proof of at most 1,050 bytes travels as one [`Msg::Proof`] and has
/// no bitmap. Larger proofs use [`Msg::ProofPart`] with zero-based indices.
pub fn missing(id: Id, proof: &[u8], acked: u32) -> impl Iterator<Item = Msg<'_>> {
    let small = proof.len() <= SINGLE;
    let size = if small { SINGLE } else { PIECE };

    // Enumerate before filtering. Bit i always refers to the original
    // interval starting at i * PIECE, even when this retry has a single gap.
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

/// Reassembly buffer for one challenge on one transport binding.
///
/// The caller checks the attempt ID and binding **before** calling
/// [`Self::accept`]. Drop this buffer when replacing or expiring the challenge.
#[derive(Default)]
pub struct Assembly {
    bytes: Vec<u8>,
    received: u32,
}

/// What to do after accepting a packet for the pending login.
pub enum Progress<'a> {
    /// Send this cumulative bitmap in [`Msg::ProofAck`].
    Ack(u32),
    /// Pass these unverified bytes to the verifier. They borrow the packet
    /// for a single proof or the assembly buffer for a fragmented proof.
    Complete(&'a [u8]),
}

impl Assembly {
    /// Accept a proof or one fragment, returning `None` for an unrelated
    /// message variant, malformed length, or conflicting copy. The first
    /// valid fragment fixes the total length, even if it arrives out of order.
    pub fn accept<'a>(&'a mut self, msg: Msg<'a>) -> Option<Progress<'a>> {
        // A short proof can borrow the datagram directly until verification.
        // Once the first fragment arrives, stay in the multipart encoding.
        let (len, index, data) = match msg {
            Msg::Proof(_, data) if self.bytes.is_empty() && (1..=SINGLE).contains(&data.len()) => {
                return Some(Progress::Complete(data));
            }
            Msg::ProofPart(_, len, index, bytes) => (usize::from(len), usize::from(index), bytes),
            _ => return None,
        };

        // The cutoff selects exactly one representation for each length.
        if len <= SINGLE {
            return None;
        }
        self.piece(len, index, data)
    }

    pub(crate) fn piece(&mut self, len: usize, index: usize, data: &[u8]) -> Option<Progress<'_>> {
        // Partition [0, len) into fixed pieces, shortening only the last.
        // Check the advertised size and the exact span before allocating.
        let start = index * PIECE;
        if !(1..=MAX_PROOF).contains(&len) || start >= len || data.len() != PIECE.min(len - start) {
            return None;
        }

        // A reordered first piece can reserve the entire bounded buffer.
        // Subsequent pieces must agree with the same partition.
        if self.bytes.is_empty() {
            self.bytes.resize(len, 0);
        } else if len != self.bytes.len() {
            return None;
        }

        // start < len <= 32 * PIECE proves index < 32. Set each bit once
        // and leave the first copy intact if a later one disagrees.
        let bit = 1u32 << index;
        let dest = &mut self.bytes[start..start + data.len()];
        if self.received & bit == 0 {
            dest.copy_from_slice(data);
            self.received |= bit;
        } else if dest != data {
            return None;
        }

        // A short tail still needs a full bit, hence ceil(len / PIECE).
        // Counting distinct bits prevents duplicates from completing a gap.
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

    #[test]
    fn send_input_uses_sgi_signing_domain_and_binds_payload() {
        let target = "build".parse().unwrap();
        let spec_a = crate::send::SendSpec::new(target, b"echo a\n").unwrap();
        let spec_b = crate::send::SendSpec::new(target, b"echo b\n").unwrap();
        let a = message(
            &[4; 32],
            &[5; 32],
            "alice",
            b"example",
            SessionRequest::SendInput(spec_a),
        )
        .unwrap();
        let b = message(
            &[4; 32],
            &[5; 32],
            "alice",
            b"example",
            SessionRequest::SendInput(spec_b),
        )
        .unwrap();
        let resume = message(
            &[4; 32],
            &[5; 32],
            "alice",
            b"example",
            SessionRequest::Resume(Some(target)),
        )
        .unwrap();
        assert!(a.starts_with(&[0, 0, 0, b'I']));
        assert_ne!(a, b);
        assert_ne!(a, resume);
    }
}
