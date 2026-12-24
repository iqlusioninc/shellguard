//! Serialized single-payload PTY automation input (`SGI` envelope).
//!
//! All types are `no_std + alloc` and fit inside a single [`crate::MAX_PAYLOAD`]
//! datagram. Existing V0.1 (`SG\x05`) and `SGK` encodings are untouched.

use crate::{Hash, MAX_INPUT, Selector};
use anyhow::{Result, ensure};
use blake2::{Blake2s256, Digest as _};
use serde::{Deserialize, Serialize};

/// Reserved welcome slot for ephemeral `SendInput` attachments.
/// Disjoint from commands (`0`), primary shells (`1..=4`), shared viewers
/// (`132..=135`), control operations (`136..=139`), and observers (`255`).
pub const SEND_SLOT: u8 = 140;

/// Compute the BLAKE2s-256 digest binding a `SendInput` login to its exact bytes.
pub fn digest(bytes: &[u8]) -> Hash {
    Blake2s256::digest(bytes).into()
}

/// Signed specification for one exact PTY input payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SendSpec {
    /// Target shell selector.
    pub target: Selector,
    /// Exact payload length in bytes (`1..=MAX_INPUT`).
    pub len: u16,
    /// BLAKE2s-256 digest of the exact payload bytes.
    pub digest: Hash,
}

impl SendSpec {
    /// Structural validation independent of live session state.
    pub fn valid(self) -> bool {
        (1..=MAX_INPUT as u16).contains(&self.len)
    }

    /// Build a validated specification for `bytes`.
    pub fn new(target: Selector, bytes: &[u8]) -> Result<Self> {
        ensure!(
            (1..=MAX_INPUT).contains(&bytes.len()),
            "send payload must be 1..={MAX_INPUT} bytes"
        );
        Ok(Self {
            target,
            len: bytes.len() as u16,
            digest: digest(bytes),
        })
    }
}

/// One [`Msg::Send`](crate::Msg::Send) payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SendMsg<'a> {
    /// Deliver the complete signed input bytes.
    Bytes(&'a [u8]),
    /// Confirm the PTY accepted the exact signed bytes.
    Ack,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_PAYLOAD, Msg, Scope, SessionRequest, parse, parse_jobs, parse_send};

    #[test]
    fn spec_validates_bounds_and_digest() {
        let target: Selector = "build".parse().unwrap();
        assert!(SendSpec::new(target, b"").is_err());
        assert!(SendSpec::new(target, &[1; MAX_INPUT + 1]).is_err());
        let spec = SendSpec::new(target, b"echo ok\n").unwrap();
        assert!(spec.valid());
        assert_eq!(spec.len, 8);
        assert_eq!(spec.digest, digest(b"echo ok\n"));
        assert!(!SendSpec { len: 0, ..spec }.valid());
        assert!(
            !SendSpec {
                len: MAX_INPUT as u16 + 1,
                ..spec
            }
            .valid()
        );
    }

    #[test]
    fn sgi_messages_round_trip_and_stay_isolated() {
        let mut wire = [0; MAX_PAYLOAD];
        let mut copy = [0; MAX_PAYLOAD];
        let scope = Scope {
            id: [0xff; 16],
            epoch: u64::MAX,
        };
        let target: Selector = "build".parse().unwrap();
        let spec = SendSpec::new(target, &[0x41; MAX_INPUT]).unwrap();

        let hello = Msg::Hello([7; 16], 0, 0, SessionRequest::SendInput(spec))
            .encode(&mut wire)
            .unwrap();
        assert_eq!(&hello[..3], crate::protocol::SEND_MAGIC);
        assert!(parse(hello).is_none());
        assert!(parse_jobs(hello).is_none());
        assert!(matches!(
            parse_send(hello),
            Some(Msg::Hello(id, 0, 0, SessionRequest::SendInput(decoded)))
                if id == [7; 16] && decoded == spec
        ));

        let data = [0x41; MAX_INPUT];
        let payload = Msg::Send(scope, SendMsg::Bytes(&data))
            .encode(&mut wire)
            .unwrap();
        assert_eq!(&payload[..3], crate::protocol::SEND_MAGIC);
        assert!(parse(payload).is_none());
        assert!(parse_jobs(payload).is_none());
        assert!(matches!(
            parse_send(payload),
            Some(Msg::Send(s, SendMsg::Bytes(b))) if s == scope && b == data
        ));

        copy[..payload.len()].copy_from_slice(payload);
        for wrong in [crate::protocol::MAGIC, crate::protocol::JOBS_MAGIC] {
            copy[..3].copy_from_slice(wrong);
            assert!(parse(&copy[..payload.len()]).is_none());
            assert!(parse_jobs(&copy[..payload.len()]).is_none());
            assert!(parse_send(&copy[..payload.len()]).is_none());
        }

        let ack = Msg::Send(scope, SendMsg::Ack).encode(&mut wire).unwrap();
        assert_eq!(&ack[..3], crate::protocol::SEND_MAGIC);
        assert!(matches!(
            parse_send(ack),
            Some(Msg::Send(s, SendMsg::Ack)) if s == scope
        ));
    }
}
