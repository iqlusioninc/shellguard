//! One login attempt, from the first hello through proof delivery and admission.
//! Drop the attempt and signer on admission or error.

use crate::RETRY;
use alloc::vec::Vec;
use anyhow::{Result, ensure};
use core::time::Duration;
use shellguard_protocol::{
    Delivery, Hash, Id, LoginReply, Msg, SessionRequest, handover::HandoverKey, proof, valid_size,
};
use zeroize::Zeroizing;

pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Only an attachment receives a key for later handovers.
pub enum Admission {
    Attached {
        binding: Hash,
        session: Id,
        number: u8,
        key: HandoverKey,
    },
    Reply(LoginReply),
}

struct Proof {
    binding: Hash,
    bytes: Zeroizing<Vec<u8>>,
    acked: u32,
}

/// A single request. Never start a second attempt to recover an uncertain launch.
pub struct Login {
    attempt: Id,
    size: (u16, u16),
    request: SessionRequest,
    proof: Option<Proof>,
    start: Duration,
    next: Duration,
}

impl Login {
    /// Use fresh random bytes for each attempt. Only shells have a terminal size.
    pub fn new(
        attempt: Id,
        size: (u16, u16),
        request: SessionRequest,
        now: Duration,
    ) -> Result<Self> {
        let valid = match request {
            SessionRequest::New(_) | SessionRequest::Resume(_) => valid_size(size.0, size.1),
            _ => size == (0, 0),
        };
        ensure!(valid, "invalid login dimensions");
        Ok(Self {
            attempt,
            size,
            request,
            proof: None,
            start: now,
            next: now,
        })
    }

    fn check_time(&self, now: Duration) -> Result<()> {
        ensure!(
            now.saturating_sub(self.start) < LOGIN_TIMEOUT,
            "login timed out after 15 seconds"
        );
        Ok(())
    }

    fn command(&self) -> bool {
        matches!(
            self.request,
            SessionRequest::Exec(_) | SessionRequest::Recover(..)
        )
    }

    fn changed(&self) -> &'static str {
        if self.command() {
            "WireGuard changed during command login"
        } else {
            "WireGuard changed during login, check sg sessions before retrying"
        }
    }

    /// Process a message with its authenticated receiving binding. Query the
    /// current sending binding again before accepting a welcome. The signer
    /// returns the complete binary certificate and SSHSIG proof for this
    /// binding, nonce, and request, using the locally selected account.
    pub fn accept(
        &mut self,
        now: Duration,
        received: Hash,
        message: Msg<'_>,
        current: impl FnOnce() -> Option<Hash>,
        sign: impl FnOnce(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Option<Admission>> {
        self.check_time(now)?;
        let Some(proof) = &mut self.proof else {
            if let Msg::Challenge(id, nonce) = message
                && id == self.attempt
            {
                let bytes = Zeroizing::new(sign(&received, &nonce, self.request)?);
                ensure!(
                    (1..=proof::MAX_PROOF).contains(&bytes.len()),
                    "invalid login proof length"
                );
                self.proof = Some(Proof {
                    binding: received,
                    bytes,
                    acked: 0,
                });
                self.next = now;
            }
            return Ok(None);
        };
        if proof.binding != received {
            return Ok(None);
        }
        match message {
            Msg::ProofAck(id, mask) if id == self.attempt => {
                // ACKs may arrive in any order. Never forget a received piece.
                proof.acked |= mask;
            }
            Msg::Welcome(id, session, number, secret)
                if id == self.attempt && self.request != SessionRequest::List =>
            {
                ensure!(current() == Some(received), self.changed());
                ensure!(
                    self.command() == (number == 0),
                    "unexpected attachment type"
                );
                let key = HandoverKey::from_welcome(secret)?;
                return Ok(Some(Admission::Attached {
                    binding: received,
                    session,
                    number,
                    key,
                }));
            }
            Msg::Login(id, reply) if id == self.attempt => {
                return Ok(Some(Admission::Reply(reply)));
            }
            _ => {}
        }
        Ok(None)
    }

    /// Send any due messages. Only a hello can use an arbitrary binding.
    /// For every proof fragment, the transport must compare the supplied
    /// binding to the actual sending batch *before* encrypting.
    pub fn transmit(
        &mut self,
        now: Duration,
        mut send: impl FnMut(Option<Hash>, Msg<'_>) -> Result<Delivery>,
    ) -> Result<()> {
        self.check_time(now)?;
        if now < self.next {
            return Ok(());
        }
        if let Some(proof) = &self.proof {
            for part in proof::missing(self.attempt, &proof.bytes, proof.acked) {
                // A lost welcome may already have created a shell.
                ensure!(
                    send(Some(proof.binding), part)? != Delivery::BindingChanged,
                    self.changed()
                );
            }
        } else {
            let hello = Msg::Hello(self.attempt, self.size.0, self.size.1, self.request);
            if !matches!(send(None, hello)?, Delivery::Sent(_)) {
                return Ok(());
            }
        }
        self.next = now.saturating_add(RETRY);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const ID: Id = [1; 16];
    const A: Hash = [2; 32];
    const B: Hash = [3; 32];
    const START: Duration = Duration::from_secs(9);

    #[test]
    fn sign_once_and_retry_only_gaps_on_the_original_binding() -> Result<()> {
        let mut login = Login::new(ID, (0, 0), SessionRequest::List, START)?;
        login.transmit(START, |binding, msg| {
            assert!(binding.is_none());
            assert!(matches!(msg, Msg::Hello(ID, 0, 0, SessionRequest::List)));
            Ok(Delivery::Sent(A))
        })?;
        login.accept(
            START,
            A,
            Msg::Challenge(ID, B),
            || Some(A),
            |binding, nonce, request| {
                assert_eq!((*binding, *nonce, request), (A, B, SessionRequest::List));
                Ok(vec![42; 3072])
            },
        )?;
        let mut parts = 0;
        login.transmit(START, |binding, msg| {
            assert_eq!(binding, Some(A));
            assert!(matches!(msg, Msg::ProofPart(ID, 3072, _, _)));
            parts += 1;
            Ok(Delivery::Sent(A))
        })?;
        assert_eq!(parts, 3);
        for (binding, msg) in [
            (A, Msg::Challenge(ID, B)),
            (A, Msg::ProofAck(ID, 4)),
            (A, Msg::ProofAck(ID, 1)),
            (B, Msg::ProofAck(ID, 2)),
            (A, Msg::ProofAck([0; 16], 2)),
            (A, Msg::Welcome(ID, ID, 1, &A)),
        ] {
            assert!(
                login
                    .accept(START, binding, msg, || Some(A), |_, _, _| unreachable!())?
                    .is_none()
            );
        }
        login.transmit(START, |_, _| unreachable!())?;
        login.transmit(START + RETRY, |binding, msg| {
            assert_eq!(binding, Some(A));
            assert!(matches!(msg, Msg::ProofPart(ID, 3072, 1, bytes) if bytes == [42; 1024]));
            parts += 1;
            Ok(Delivery::Sent(A))
        })?;
        assert_eq!(parts, 4);
        assert!(
            login
                .transmit(START + RETRY * 2, |_, _| Ok(Delivery::BindingChanged))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn welcome_requires_matching_attempt_binding_job_and_deadline() -> Result<()> {
        let mut login = Login::new(ID, (80, 24), SessionRequest::New(None), START)?;
        let welcome = || Msg::Welcome(ID, ID, 1, &A);
        assert!(
            login
                .accept(START, A, welcome(), || Some(A), |_, _, _| unreachable!())?
                .is_none()
        );
        login.accept(
            START,
            A,
            Msg::Challenge(ID, B),
            || Some(A),
            |_, _, _| Ok(vec![1]),
        )?;
        let mut receive = |now, received, current, msg| {
            login.accept(
                now,
                received,
                msg,
                || Some(current),
                |_, _, _| unreachable!(),
            )
        };
        assert!(receive(START, B, B, welcome())?.is_none());
        assert!(receive(START, A, A, Msg::Welcome([0; 16], ID, 1, &A))?.is_none());
        assert!(receive(START, A, A, Msg::Welcome(ID, ID, 0, &A)).is_err());
        assert!(receive(START, A, B, welcome()).is_err());
        assert!(matches!(
            receive(START, A, A, welcome())?,
            Some(Admission::Attached {
                binding: A,
                number: 1,
                ..
            })
        ));
        assert!(receive(START + LOGIN_TIMEOUT, A, A, welcome()).is_err());
        Ok(())
    }
}
