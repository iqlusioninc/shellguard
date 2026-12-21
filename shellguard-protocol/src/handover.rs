//! V0.1 handover. The listener provisions one independent HMAC key per
//! successful interactive login. Its grant fixes the owner, device, service,
//! and job. Each move authenticates the predecessor and target bindings.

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

/// Either holder can authorize moves for this attachment. Keep the key out
/// of general message types, diagnostics, and detached job state. This
/// wrapper wipes its owned storage on drop. RustCrypto's SimpleHmac 0.13.0
/// does not guarantee erasure of its internal outer pad.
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

    /// Import only from a welcome on the authenticated login binding.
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

    // RFC 2104 section 2 with BLAKE2s-256. The purpose and fixed-width
    // protocol marker separate this transcript from other protocol messages.
    // The challenge selects a single attempt on the target transport. The
    // header binds the grant and its permitted predecessors.
    fn authenticator(
        &self,
        attempt: Id,
        nonce: Hash,
        target: Hash,
        header: &[u8],
    ) -> Result<SimpleHmac<Blake2s256>> {
        let mut mac = SimpleHmac::<Blake2s256>::new_from_slice(&self.0[..])
            .map_err(|_| anyhow::anyhow!("invalid handover key length"))?;
        mac.update(PURPOSE);
        mac.update(&u32::from(MARKER).to_be_bytes());
        mac.update(&attempt);
        mac.update(&nonce);
        mac.update(&target);
        mac.update(header);
        Ok(mac)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Point {
    pub binding: Hash,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claim {
    pub id: Id,
    pub from: Point,
    /// Exact target of one locally authorized but unconfirmed move. Its only
    /// permissible epoch is from.epoch + 1. Never learned from a peer.
    pub alternate: Option<Hash>,
}

impl Claim {
    /// A matched receipt identifies which of the two possible moves committed.
    pub fn accepts(self, epoch: u64) -> bool {
        self.from.epoch.checked_add(1) == Some(epoch)
            || (self.alternate.is_some() && self.from.epoch.checked_add(2) == Some(epoch))
    }

    fn permits(self, current: Point) -> bool {
        self.from == current
            || (self.alternate == Some(current.binding)
                && self.from.epoch.checked_add(1) == Some(current.epoch))
    }

    fn check(self, target: Hash) -> Result<()> {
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
    pub fn sign(
        self,
        key: &HandoverKey,
        attempt: Id,
        nonce: Hash,
        target: Hash,
    ) -> Result<Vec<u8>> {
        self.check(target)?;
        let mut body = self.header();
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
        let alternate = match bytes {
            [0] => None,
            [1, rest @ ..] => Some(rest.try_into().ok()?),
            _ => return None,
        };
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

/// Captured from local state, including the authenticated receiving batch.
/// The listener must check the live grant again before committing the move.
#[derive(Clone, Copy)]
pub struct Challenge {
    pub id: Id,
    pub current: Point,
    pub target: Hash,
    pub attempt: Id,
    pub nonce: Hash,
}

impl Challenge {
    pub fn verify(self, key: &HandoverKey, proof: &[u8]) -> Result<()> {
        let (claim, header, tag) =
            Claim::parse(proof).ok_or_else(|| anyhow::anyhow!("malformed handover"))?;
        claim.check(self.target)?;
        ensure!(
            claim.id == self.id && claim.permits(self.current),
            "stale handover"
        );
        key.authenticator(self.attempt, self.nonce, self.target, header)?
            .verify_slice(tag)
            .map_err(|_| anyhow::anyhow!("invalid handover tag"))
    }
}

/// Both canonical proofs fit in one datagram. Retransmit the original bytes.
pub fn fragments(attempt: Id, proof: &[u8]) -> impl Iterator<Item = Msg<'_>> {
    Claim::parse(proof)
        .map(|_| Msg::MovePart(attempt, proof.len() as u16, 0, proof))
        .into_iter()
}

/// A V0.1 proof must be complete in one part. The caller still checks the
/// tag and grant for a fresh move or exact proof equality for a receipt.
pub fn accept(total: u16, index: u8, bytes: &[u8]) -> Option<&[u8]> {
    (index == 0 && usize::from(total) == bytes.len() && Claim::parse(bytes).is_some())
        .then_some(bytes)
}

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
