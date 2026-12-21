//! Move an authorized attachment across a WireGuard rekey.
//!
//! Imagine Alice switches from Wi-Fi to mobile data. If only the UDP
//! address changes, the same transport keys can still carry packets.
//! A new WireGuard handshake, even from the original address, gives the
//! packets a different [channel binding][noise]. Alice signed her login on
//! the old binding. How does the listener know she wants to keep typing
//! into the same shell on this one?
//!
//! When Alice attached, the listener gave her a fresh [`HandoverKey`] inside
//! the encrypted [`Msg::Welcome`]. That shared secret belongs to this one
//! attachment. Both sides keep it through moves and retire it with the
//! attachment. Resuming a detached shell requires a new login and key.
//! A handover preserves the original grant and its expiry.
//!
//! # Follow one move
//!
//! 1. Pause session traffic. Keep pending input and the last confirmed
//!    [`Point`]. Send [`Msg::MoveHello`] with a fresh attempt ID on the
//!    locally observed target binding.
//! 2. On [`Msg::MoveChallenge`], [authenticate](Claim::sign) the exact
//!    attachment, allowed predecessor, attempt, nonce, and target. Return
//!    one [`Msg::MovePart`]. Both peers obtain the target from their own
//!    transport. It never needs to be named in the proof.
//! 3. The listener [verifies](Challenge::verify) the proof, rechecks the
//!    live attachment and deadline, and commits the new binding. It advances
//!    the epoch once and records the result before replying with [`Msg::Moved`].
//! 4. Match the attempt, nonce, and [epoch](Claim::accepts). Resume only
//!    while that same target is both the receiving and sending binding.
//!    Retry outstanding input with its original sequence or stream offset.
//!
//! # What if the reply goes missing?
//!
//! On the same target, retry the exact proof. The listener can use its
//! [receipt] to repeat the answer without advancing the epoch again.
//! If **another handshake** completes first, there are two possible
//! histories. Suppose Alice last confirmed binding A at epoch 7 and sent
//! a proof to move to B. Now her transport uses C.
//!
//! | What was lost? | Listener before moving to C | Reply on C |
//! | --- | --- | --- |
//! | The proof on B | A at epoch 7 | Epoch 8 |
//! | The reply on B | B at epoch 8 | Epoch 9 |
//!
//! Alice can authorize those two starting points in one [`Claim`] because
//! she knows the exact move she prepared. She uses a fresh attempt and
//! challenge on C. The listener still moves forward exactly one step from
//! its own current point.
//!
//! ```
//! use shellguard_protocol::handover::{Claim, Point};
//!
//! // Synthetic IDs and bindings model the two possible histories.
//! let a = Point { binding: [1; 32], epoch: 7 };
//! let b = [2; 32];
//! let direct = Claim { id: [4; 16], from: a, alternate: None };
//! assert!(direct.accepts(8));
//! assert!(!direct.accepts(9));
//!
//! // Only an outstanding proof for B can justify the second possibility.
//! let uncertain = Claim { alternate: Some(b), ..direct };
//! assert!(uncertain.accepts(8));
//! assert!(uncertain.accepts(9));
//! assert!(!uncertain.accepts(10));
//! ```
//!
//! [noise]: https://noiseprotocol.org/noise.html#channel-binding
//! [receipt]: https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#handover-proof

use crate::{Hash, Id, Msg, protocol::MARKER};
use alloc::vec::Vec;
#[cfg(feature = "std")]
use anyhow::Context;
use anyhow::{Result, ensure};
use blake2::Blake2s256;
use hmac::{KeyInit, Mac, SimpleHmac};
#[cfg(feature = "std")]
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

const PURPOSE: &[u8] = b"shellguard-handover-mac@iqlusion.io\0";
const TAG_LEN: usize = 32;

/// Shared secret for one live attachment, independent of the WireGuard keys.
///
/// Both endpoints use the same key. Anyone who can verify a move with
/// this secret can also create one. Keep it out of diagnostics, receipt
/// caches, and retained job state. For an eligible `Welcome` retry, borrow
/// [the original bytes](Self::welcome_bytes) from the live attachment.
///
/// This wrapper wipes its owned storage on drop. RustCrypto's `SimpleHmac`
/// 0.13.0 does not guarantee erasure of its internal outer pad.
pub struct HandoverKey(Zeroizing<[u8; 32]>);

impl HandoverKey {
    /// Fill the listener's key storage directly, independently of the ID.
    #[cfg(feature = "std")]
    pub fn generate() -> Result<Self> {
        Self::generate_with(|bytes| SysRng.try_fill_bytes(bytes).context("OS randomness"))
    }

    /// Provision a new attachment key from the host's cryptographic RNG.
    /// The callback must fill all 32 bytes independently of the attachment ID.
    pub fn generate_with(fill: impl FnOnce(&mut [u8; 32]) -> Result<()>) -> Result<Self> {
        let mut key = Self(Zeroizing::new([0; 32]));
        fill(&mut key.0)?;
        Ok(key)
    }

    /// Copy the 32 bytes from a validated [`Msg::Welcome`] into owned storage.
    ///
    /// The caller must first match the attempt, login binding, and kind
    /// of job. This function only checks the length of the supplied slice.
    pub fn from_welcome(bytes: &[u8]) -> Result<Self> {
        let mut key = Self(Zeroizing::new([0; 32]));
        ensure!(bytes.len() == key.0.len(), "invalid handover key length");
        key.0.copy_from_slice(bytes);
        Ok(key)
    }

    /// Borrow only for encoding the listener's encrypted welcome or its retry.
    pub fn welcome_bytes(&self) -> &[u8] {
        &self.0[..]
    }

    // RFC 2104 section 2 defines HMAC using two applications of the hash.
    // Here H is unkeyed BLAKE2s-256 (RFC 7693), K is the 32-byte secret
    // padded with zeros to a 64-byte block, and || means concatenation.
    // SimpleHmac computes H((K xor opad) || H((K xor ipad) || message))
    // with opad and ipad filled with 0x5c and 0x36 respectively.
    fn authenticator(
        &self,
        attempt: Id,
        nonce: Hash,
        target: Hash,
        header: &[u8],
    ) -> Result<SimpleHmac<Blake2s256>> {
        let mut mac = SimpleHmac::<Blake2s256>::new_from_slice(&self.0[..])
            .map_err(|_| anyhow::anyhow!("invalid handover key length"))?;

        // Each update appends bytes to the same message. Start with a
        // NUL-terminated purpose and a fixed-width marker so this use of the
        // key has its own domain, including for experimental job attachments.
        mac.update(PURPOSE);
        mac.update(&u32::from(MARKER).to_be_bytes());

        // The first three fields come from the local exchange. Only the
        // header (attachment and predecessors) travels alongside the tag.
        mac.update(&attempt);
        mac.update(&nonce);
        mac.update(&target);
        mac.update(header);
        Ok(mac)
    }
}

/// One attachment's approved channel at a particular step in its lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Point {
    /// Final Noise handshake hash of the approved transport.
    pub binding: Hash,
    /// Starts at zero on attachment and increases once per committed move.
    pub epoch: u64,
}

/// The client's exact set of permitted starting points for the next move.
/// See the [lost reply example](crate::handover#what-if-the-reply-goes-missing).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claim {
    /// Attachment ID received in the original welcome.
    pub id: Id,
    /// Last binding and epoch the client confirmed.
    pub from: Point,
    /// Exact target of one locally authorized but unconfirmed move. Its only
    /// permissible epoch is `from.epoch + 1`. Never learned from a peer.
    pub alternate: Option<Hash>,
}

impl Claim {
    /// Check only the epoch of a [`Msg::Moved`] reply.
    ///
    /// After matching both bindings, the attempt, and the nonce, the client
    /// accepts `e + 1` from the confirmed state or `e + 2` if an earlier move
    /// to the alternate had already committed. Neither increment can wrap.
    pub fn accepts(self, epoch: u64) -> bool {
        self.from.epoch.checked_add(1) == Some(epoch)
            || (self.alternate.is_some() && self.from.epoch.checked_add(2) == Some(epoch))
    }

    fn permits(self, current: Point) -> bool {
        // The server compares the state *before* the move. This is one
        // epoch earlier than the result the client checks in accepts().
        self.from == current
            || (self.alternate == Some(current.binding)
                && self.from.epoch.checked_add(1) == Some(current.epoch))
    }

    fn check(self, target: Hash) -> Result<()> {
        // Each possible history needs a distinct binding. The base epoch
        // must leave room for the next step. An alternate still requires
        // the server to check its own increment before committing.
        ensure!(
            self.from.binding != target
                && self.alternate != Some(target)
                && self.alternate != Some(self.from.binding)
                && self.from.epoch != u64::MAX,
            "invalid handover endpoints"
        );
        Ok(())
    }

    // Fixed widths and network byte order. Reserve space for the ID, epoch,
    // binding, presence flag, optional second binding, and full tag.
    fn header(self) -> Vec<u8> {
        let extra = if self.alternate.is_some() { 32 } else { 0 };
        let mut data = Vec::with_capacity(16 + 8 + 32 + 1 + extra + TAG_LEN);
        data.extend(self.id);
        data.extend(self.from.epoch.to_be_bytes());
        data.extend(self.from.binding);
        data.push(u8::from(self.alternate.is_some()));
        if let Some(alternate) = self.alternate {
            data.extend(alternate);
        }
        data
    }

    /// Authenticate exactly one move with a full HMAC-BLAKE2s tag.
    ///
    /// Use the nonce from the matching challenge and the locally observed
    /// target. Keep this proof for [retransmission](fragments). Its header
    /// takes `16 + 8 + 32 + 1 = 57` bytes for the ID, epoch, binding, and
    /// presence flag. Adding the 32-byte tag gives 89 bytes, or 121 bytes
    /// when the alternate binding adds another 32.
    pub fn sign(
        self,
        key: &HandoverKey,
        attempt: Id,
        nonce: Hash,
        target: Hash,
    ) -> Result<Vec<u8>> {
        // Encode the predecessor set once. The same bytes become both the
        // final input to the MAC and the prefix of the transmitted proof.
        self.check(target)?;
        let mut body = self.header();

        // The receiver already has the attempt, nonce, and target, so
        // append only the tag. Both sides reconstruct the other inputs.
        let mac = key.authenticator(attempt, nonce, target, &body)?;
        body.extend(mac.finalize().into_bytes());
        Ok(body)
    }

    // The fixed-width tag leaves exactly two allowed header shapes. Require
    // the presence flag to agree with the entire remaining header length.
    fn parse(proof: &[u8]) -> Option<(Self, &[u8], &[u8; TAG_LEN])> {
        let (header, tag) = proof.split_last_chunk::<TAG_LEN>()?;
        let (id, bytes) = header.split_first_chunk::<16>()?;
        let (epoch, bytes) = bytes.split_first_chunk::<8>()?;
        let (binding, bytes) = bytes.split_first_chunk::<32>()?;

        // After the fixed fields, accept exactly one byte for absence
        // or a presence byte followed by one whole binding. Converting
        // the entire tail into a fixed array rejects any trailing bytes.
        let alternate = match bytes {
            [0] => None,
            [1, rest @ ..] => Some(rest.try_into().ok()?),
            _ => return None,
        };

        // Keep the original header slice for verification. No allocating
        // or re-encoding is needed on the receiving path.
        Some((
            Claim {
                id: *id,
                from: Point {
                    binding: *binding,
                    epoch: u64::from_be_bytes(*epoch),
                },
                alternate,
            },
            header,
            tag,
        ))
    }
}

/// The listener's local evidence for one requested move.
///
/// Capture the current attachment separately from the new handshake that
/// carried the request. Keep this snapshot with any deferred verification.
#[derive(Clone, Copy)]
pub struct Challenge {
    /// Live attachment to which the verification key belongs.
    pub id: Id,
    /// Last point committed by the listener.
    pub current: Point,
    /// Binding of the authenticated receiving batch on the new channel.
    pub target: Hash,
    /// Identifier of the pending move, distinct from the attachment ID.
    pub attempt: Id,
    /// Listener-generated challenge for this attempt and target.
    pub nonce: Hash,
}

impl Challenge {
    /// Verify the move against this snapshot without changing any state.
    ///
    /// Reject malformed proofs, stale predecessors, and invalid tags. Before
    /// committing, recheck the offer deadline, live grant, unchanged current
    /// point and attachment ID, and the actual sending binding.
    pub fn verify(self, key: &HandoverKey, proof: &[u8]) -> Result<()> {
        // Reject impossible claims cheaply. The decoded fields remain
        // untrusted until the full header has been authenticated.
        let (claim, header, tag) =
            Claim::parse(proof).ok_or_else(|| anyhow::anyhow!("malformed handover"))?;
        claim.check(self.target)?;
        ensure!(
            claim.id == self.id && claim.permits(self.current),
            "stale handover"
        );

        // Rebuild the prefix from local evidence and verify the tag over
        // the original header bytes, including any alternate predecessor.
        key.authenticator(self.attempt, self.nonce, self.target, header)?
            .verify_slice(tag)
            .map_err(|_| anyhow::anyhow!("invalid handover tag"))
    }
}

/// Wrap the original [`Claim::sign`] bytes in one [`Msg::MovePart`].
///
/// Both canonical proofs fit in a single datagram. The iterator is empty
/// for a malformed layout. Framing alone does not authenticate the tag.
pub fn fragments(attempt: Id, proof: &[u8]) -> impl Iterator<Item = Msg<'_>> {
    Claim::parse(proof)
        .map(|_| Msg::MovePart(attempt, proof.len() as u16, 0, proof))
        .into_iter()
}

/// Check for a complete, correctly framed proof at part zero.
///
/// A new move still needs [`Challenge::verify`] and a live grant. To recover
/// a lost receipt, require exact equality with the original proof on the
/// same attempt and still-live successor binding and epoch.
pub fn accept(total: u16, index: u8, bytes: &[u8]) -> Option<&[u8]> {
    (index == 0 && usize::from(total) == bytes.len() && Claim::parse(bytes).is_some())
        .then_some(bytes)
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_PAYLOAD, parse, protocol::MAGIC};

    const A: Hash = [1; 32];
    const B: Hash = [2; 32];
    const C: Hash = [3; 32];
    const ID: Id = [4; 16];
    const ATTEMPT: Id = [5; 16];
    const NONCE: Hash = [6; 32];
    const START: Point = Point {
        binding: A,
        epoch: 7,
    };

    #[test]
    fn a_move_is_specific_to_the_grant_channel_and_attempt() -> Result<()> {
        let key = HandoverKey::from_welcome(&[7; 32])?;
        let other = HandoverKey::from_welcome(&[8; 32])?;
        let verifier = HandoverKey::from_welcome(key.welcome_bytes())?;
        let claim = Claim {
            id: ID,
            from: START,
            alternate: Some(B),
        };
        let proof = claim.sign(&key, ATTEMPT, NONCE, C)?;
        let challenge = Challenge {
            id: ID,
            current: START,
            target: C,
            attempt: ATTEMPT,
            nonce: NONCE,
        };
        challenge.verify(&verifier, &proof)?;
        let committed = Point {
            binding: B,
            epoch: 8,
        };
        Challenge {
            current: committed,
            ..challenge
        }
        .verify(&verifier, &proof)?;
        assert!(challenge.verify(&other, &proof).is_err());
        for wrong in [
            Challenge {
                id: [42; 16],
                ..challenge
            },
            Challenge {
                attempt: ID,
                ..challenge
            },
            Challenge {
                nonce: A,
                ..challenge
            },
            Challenge {
                target: [42; 32],
                ..challenge
            },
            Challenge {
                current: Point {
                    binding: A,
                    epoch: 8,
                },
                ..challenge
            },
            Challenge {
                current: Point {
                    binding: B,
                    epoch: 7,
                },
                ..challenge
            },
        ] {
            assert!(wrong.verify(&verifier, &proof).is_err());
        }
        let mut changed = proof.clone();
        changed[57] ^= 1; // Alternate changed while the primary still matches.
        assert!(challenge.verify(&verifier, &changed).is_err());
        for n in [0, 1, 55, 56, 57, 88, 89, proof.len() - 1] {
            assert!(challenge.verify(&verifier, &proof[..n]).is_err());
        }
        let mut wrong_tag = proof.clone();
        *wrong_tag.last_mut().unwrap() ^= 1;
        assert!(challenge.verify(&verifier, &wrong_tag).is_err());
        let mut trailing = proof;
        trailing.push(0);
        assert!(challenge.verify(&verifier, &trailing).is_err());
        assert!(claim.sign(&key, ATTEMPT, NONCE, B).is_err());
        assert!(claim.sign(&key, ATTEMPT, NONCE, A).is_err());
        Ok(())
    }

    #[test]
    fn welcome_key_has_one_length() -> Result<()> {
        #[cfg(feature = "std")]
        let key = HandoverKey::generate()?;
        #[cfg(not(feature = "std"))]
        let key = HandoverKey::from_welcome(&[7; 32])?;
        assert_eq!(key.welcome_bytes().len(), 32);
        for len in [0, 16, 31, 33, 64] {
            assert!(HandoverKey::from_welcome(&vec![0; len]).is_err());
        }
        Ok(())
    }

    #[test]
    fn receipts_cover_only_the_next_possible_epochs() {
        let mut claim = Claim {
            id: ID,
            from: START,
            alternate: None,
        };
        assert!(claim.accepts(8));
        assert!(!claim.accepts(9));

        // An unconfirmed move can advance the remote epoch by one before
        // this move commits. Its confirmation can therefore advance by two.
        claim.alternate = Some(B);
        assert!(!claim.accepts(7));
        assert!(claim.accepts(8));
        assert!(claim.accepts(9));
        assert!(!claim.accepts(10));

        claim.from.epoch = u64::MAX - 1;
        assert!(claim.accepts(u64::MAX));
        assert!(!claim.accepts(0));
        claim.from.epoch = u64::MAX;
        assert!(claim.check(C).is_err());
        assert!(!claim.accepts(0));
        assert!(!claim.accepts(1));
    }

    #[test]
    fn handover_matches_openssl() -> Result<()> {
        // OpenSSL 3.5.10, openssl mac -digest BLAKE2s256 -macopt hexkey:<00..1f> HMAC.
        // Inputs assembled independently in wire order. After the NUL-terminated
        // purpose and marker 00 00 00 05 come ATTEMPT, NONCE, C, ID,
        // big-endian u64 epoch 7, A, and either 00 or 01 followed by B.
        let key = HandoverKey::from_welcome(&std::array::from_fn::<_, 32, _>(|i| i as u8))?;
        for (alternate, expected) in [
            (
                None,
                [
                    0xf6, 0x3e, 0x74, 0x3c, 0xfa, 0x17, 0x1e, 0xa3, 0x98, 0x5f, 0x10, 0x60, 0xf9,
                    0x31, 0x5e, 0x09, 0x78, 0xe3, 0x52, 0x60, 0x20, 0xfc, 0x34, 0xbe, 0x86, 0x01,
                    0xc3, 0xe0, 0xaf, 0xbb, 0xc7, 0x33,
                ],
            ),
            (
                Some(B),
                [
                    0x70, 0x15, 0x81, 0xc0, 0x6f, 0x8b, 0xd9, 0x0a, 0xed, 0x11, 0x6d, 0xcc, 0xa0,
                    0x69, 0x2d, 0xa2, 0x1f, 0xb8, 0x45, 0x1f, 0x2e, 0x29, 0x42, 0x7b, 0x4e, 0x91,
                    0x0c, 0x91, 0x62, 0x8f, 0x3f, 0x85,
                ],
            ),
        ] {
            let claim = Claim {
                id: ID,
                from: START,
                alternate,
            };
            let proof = claim.sign(&key, ATTEMPT, NONCE, C)?;
            assert_eq!(proof.last_chunk::<TAG_LEN>(), Some(&expected));
        }
        Ok(())
    }

    #[test]
    fn canonical_move_parts_are_complete_and_repeatable() -> Result<()> {
        let key = HandoverKey::from_welcome(&[7; 32])?;
        for alternate in [None, Some(B)] {
            let mut proof = Claim {
                id: ID,
                from: START,
                alternate,
            }
            .sign(&key, ATTEMPT, NONCE, C)?;
            let total = proof.len() as u16;
            for _ in 0..2 {
                let mut parts = fragments(ATTEMPT, &proof);
                let Some(Msg::MovePart(ATTEMPT, n, i, data)) = parts.next() else {
                    panic!("missing move part");
                };
                assert_eq!(accept(n, i, data), Some(proof.as_slice()));
                assert!(parts.next().is_none());
            }
            assert!(accept(total, 1, &proof).is_none());
            assert!(accept(total + 1, 0, &proof).is_none());
            assert!(accept(total, 0, &proof[1..]).is_none());
            assert!(accept(total - 1, 0, &proof[..proof.len() - 1]).is_none());

            // The presence flag must match the proof length in both directions.
            proof[56] ^= 1;
            assert!(accept(total, 0, &proof).is_none());
            assert!(fragments(ATTEMPT, &proof).next().is_none());
            proof[56] = 2;
            assert!(accept(total, 0, &proof).is_none());
        }
        Ok(())
    }

    #[test]
    fn compare_handover_sizes() -> Result<()> {
        let listener = HandoverKey::generate_with(|bytes| {
            bytes.fill(9);
            Ok(())
        })?;
        let client = HandoverKey::from_welcome(listener.welcome_bytes())?;
        let current = Point {
            binding: A,
            epoch: 0,
        };
        let challenge = Challenge {
            id: ID,
            current,
            target: C,
            attempt: ATTEMPT,
            nonce: NONCE,
        };
        println!("proof bytes / total packets / total app bytes");
        for (alternate, expected) in [(None, (89, 4, 237)), (Some(B), (121, 4, 269))] {
            let claim = Claim {
                id: ID,
                from: current,
                alternate,
            };
            let proof = claim.sign(&client, ATTEMPT, NONCE, C)?;

            // Measure encoded application bytes at epoch zero. Exclude the
            // initial login, retransmissions, WireGuard, and outer headers.
            let messages = [Msg::MoveHello(ATTEMPT), Msg::MoveChallenge(ATTEMPT, NONCE)]
                .into_iter()
                .chain(fragments(ATTEMPT, &proof))
                .chain([Msg::Moved(ATTEMPT, NONCE, 1)]);
            let mut buf = [0; MAX_PAYLOAD];
            buf[..MAGIC.len()].copy_from_slice(MAGIC);
            let mut packets = 0;
            let mut bytes = 0;
            let mut received = 0;
            for message in messages {
                let n = MAGIC.len()
                    + postcard::to_slice(&message, &mut buf[MAGIC.len()..])
                        .unwrap()
                        .len();
                packets += 1;
                bytes += n;
                if let Msg::MovePart(ATTEMPT, total, index, data) = parse(&buf[..n]).unwrap() {
                    let full = accept(total, index, data).unwrap();
                    challenge.verify(&listener, full)?;
                    received = full.len();
                }
            }
            println!("HMAC-BLAKE2s   {received} / {packets} / {bytes}");
            assert_eq!((received, packets, bytes), expected);
        }
        Ok(())
    }
}
