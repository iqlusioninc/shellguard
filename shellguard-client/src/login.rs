//! Ask the server for one operation on a paired device channel.
//!
//! A WireGuard handshake identifies a peer device. The server still needs
//! to know which user is asking for which operation. Even a listing of
//! detached shells goes through this exchange.
//!
//! 1. [Send a hello](Login::transmit) with a fresh attempt ID, request,
//!    and dimensions. The transport may still be establishing a channel.
//! 2. [Accept the challenge](Login::accept). Have the user's signer bind
//!    the request and certificate to the server's nonce and the handshake
//!    that delivered it. See [the signed fields](crate::protocol::proof::message).
//! 3. Keep calling `transmit`. It reuses the signature and sends any
//!    missing pieces until `accept` returns an [admission](Admission) or
//!    the exchange fails. Drop the attempt and release the signer.
//!
//! A timeout means the client lacks a decision. A server that started a
//! shell could have lost the reply. Check with a fresh signed listing
//! before deciding whether to resume. For a command, distinguish a lost
//! reservation reply from a lost acknowledgment after sending arguments.
//! See [lost login replies](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#lost-login-replies).

use crate::RETRY;
use alloc::vec::Vec;
use anyhow::{Result, ensure};
use core::time::Duration;
use shellguard_protocol::{
    Delivery, Hash, Id, LoginReply, Msg, SessionRequest,
    control::{
        CONTROL_SLOT_BASE, ControlRequest, MAX_CONTROL_ATTACHMENTS, MAX_SHARED_VIEWERS,
        SHARED_SLOT_BASE,
    },
    handover::HandoverKey,
    jobs::{OBSERVE_SLOT, Reply, Request},
    proof,
    tunnel::{MAX_TUNNELS, TUNNEL_SLOT_BASE},
    valid_size,
};
use zeroize::Zeroizing;

/// Total time allowed for the exchange, including retries. The experimental
/// job uploader measures a separate interval of this length after staging.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(15);

/// The server's decision for this login. Inspect the variant before acting.
///
/// Only an attachment receives a key for later [handover](crate::continuity).
/// Keep it in memory for this attachment's lifetime. A subsequent resume
/// of the same shell gets its own ID and key.
pub enum Admission {
    /// A shell viewer or a command stream. For `Exec`, the server has
    /// reserved the job. Send the argument prefix with [`crate::pipe::Streams`]
    /// before expecting the program to run.
    Attached {
        /// Authorized WireGuard handshake at epoch zero.
        binding: Hash,
        /// Fresh attachment ID for [`Scope`](crate::protocol::Scope).
        session: Id,
        /// Shell slot, or zero for a command.
        number: u8,
        /// Authenticates moves of this attachment to subsequent handshakes.
        key: HandoverKey,
    },
    /// Experimental job decision. Check the reply against the requested
    /// operation before using its fields.
    Jobs {
        /// A [staging upload](crate::jobs::Upload) must stay on this binding.
        binding: Hash,
        /// Job result, including a possible refusal or uncertain outcome.
        reply: Reply,
    },
    /// A shell listing, ambiguous resume, denial, or other decision
    /// that leaves this client without an attachment.
    Reply(LoginReply),
}

struct Proof {
    binding: Hash,
    bytes: Zeroizing<Vec<u8>>,
    acked: u32,
}

// A fresh CLI can cross a handshake initiated by the idle server.
// Only side-effect-free queries get one new signed exchange.
enum QueryRetry {
    Disabled,
    FirstHello,
    Sent(Hash),
}

/// A single request. Never start a second attempt to recover an uncertain launch.
pub struct Login {
    attempt: Id,
    size: (u16, u16),
    request: SessionRequest,
    proof: Option<Proof>,
    query_retry: QueryRetry,
    start: Duration,
    next: Duration,
}

impl Login {
    /// Use a fresh random attempt ID and a monotonic clock reading.
    ///
    /// Pass `(columns, rows)` for a new shell, resume, or job attachment.
    /// All other requests require `(0, 0)`. An invalid size fails locally.
    pub fn new(
        attempt: Id,
        size: (u16, u16),
        request: SessionRequest,
        now: Duration,
    ) -> Result<Self> {
        let valid = match request {
            SessionRequest::New(_)
            | SessionRequest::Resume(_)
            | SessionRequest::Jobs(Request::Attach(_)) => valid_size(size.0, size.1),
            SessionRequest::Forward(req) => size == (0, 0) && req.valid(),
            SessionRequest::Control(req) => {
                let size_ok = match req {
                    ControlRequest::StartDetached(_) => valid_size(size.0, size.1),
                    ControlRequest::Capture { .. }
                    | ControlRequest::SendInput { .. }
                    | ControlRequest::Wait { .. }
                    | ControlRequest::AttachShared { .. } => size == (0, 0),
                };
                size_ok && req.valid()
            }
            _ => size == (0, 0),
        };
        ensure!(valid, "invalid login dimensions");
        Ok(Self {
            attempt,
            size,
            request,
            proof: None,
            query_retry: match request {
                SessionRequest::Jobs(
                    Request::Lookup(_) | Request::Inspect(_) | Request::Status(_),
                ) => QueryRetry::FirstHello,
                _ => QueryRetry::Disabled,
            },
            start: now,
            next: now,
        })
    }

    /// After polling the transport and before accepting a packet, abandon
    /// a read-only job query that crossed a rekey. Only `Lookup`, `Inspect`,
    /// and `Status` may restart once. Keep the original deadline and selector.
    /// Discard the old proof and require a fresh challenge.
    pub fn refresh_query(
        &mut self,
        current: impl FnOnce() -> Option<Hash>,
        fresh: impl FnOnce() -> Result<Id>,
    ) -> Result<()> {
        if let QueryRetry::Sent(old) = self.query_retry
            && current().is_some_and(|new| new != old)
        {
            let attempt = fresh()?;
            ensure!(attempt != self.attempt, "repeated login attempt ID");

            // The original start time is already in the past. Scheduling
            // the hello there makes it due now without resetting the budget.
            self.attempt = attempt;
            self.proof = None;
            self.next = self.start;
            self.query_retry = QueryRetry::Disabled;
        }
        Ok(())
    }

    fn check_time(&self, now: Duration) -> Result<()> {
        ensure!(
            now.saturating_sub(self.start) < LOGIN_TIMEOUT,
            "{}",
            if matches!(self.request, SessionRequest::Jobs(Request::Status(_))) {
                "status query timed out"
            } else if matches!(self.request, SessionRequest::Jobs(Request::Observe(..))) {
                "observer login timed out"
            } else if matches!(self.request, SessionRequest::Forward(_)) {
                "port forward login timed out"
            } else if matches!(self.request, SessionRequest::Control(_)) {
                "control login timed out"
            } else if matches!(self.request, SessionRequest::Jobs(_)) {
                "job login timed out, use lookup or inspect to check the outcome"
            } else {
                "login timed out after 15 seconds"
            }
        );
        Ok(())
    }

    fn command(&self) -> bool {
        matches!(
            self.request,
            SessionRequest::Exec(_)
                | SessionRequest::Recover(..)
                | SessionRequest::Jobs(Request::Recover(..))
        )
    }

    fn changed(&self) -> &'static str {
        if matches!(self.request, SessionRequest::Jobs(Request::Status(_))) {
            "WireGuard changed during status query"
        } else if matches!(self.request, SessionRequest::Jobs(Request::Observe(..))) {
            "WireGuard changed during observer login"
        } else if matches!(self.request, SessionRequest::Forward(_)) {
            "WireGuard changed during port forward login"
        } else if matches!(self.request, SessionRequest::Control(_)) {
            "WireGuard changed during control login"
        } else if matches!(self.request, SessionRequest::Jobs(_)) {
            "WireGuard changed during job login, use lookup or inspect to check the outcome"
        } else if self.command() {
            "WireGuard changed during command login"
        } else {
            "WireGuard changed during login, check sg sessions before retrying"
        }
    }

    /// Process a message with its authenticated receiving binding. Query the
    /// current sending binding again before accepting a welcome. The signer
    /// returns the complete binary certificate and SSHSIG proof for this
    /// binding, nonce, and request, using the locally selected account.
    ///
    /// `Ok(None)` means keep driving the exchange. An acknowledgment of
    /// proof fragments says only which bytes arrived. Wait for `Ok(Some(_))`
    /// and check the [decision](Admission) before starting application I/O.
    pub fn accept(
        &mut self,
        now: Duration,
        received: Hash,
        message: Msg<'_>,
        current: impl FnOnce() -> Option<Hash>,
        sign: impl FnOnce(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Option<Admission>> {
        self.check_time(now)?;

        // Freeze the first matching challenge and its exact proof. Even
        // for the same message, a randomized signer could otherwise give
        // different bytes for two fragments of the same assembly.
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

        // Replies on another handshake cannot advance this proof, even
        // when both handshakes are for the same paired device.
        if proof.binding != received {
            return Ok(None);
        }

        match message {
            Msg::ProofAck(id, mask) if id == self.attempt => {
                // Bit i acknowledges the 1 KiB piece starting at 1024*i.
                // Masks 0b100 and 0b001 combine to 0b101 in either order,
                // so only piece 1 of a three-piece proof needs another send.
                proof.acked |= mask;
            }
            Msg::Welcome(id, session, number, secret)
                if id == self.attempt
                    && matches!(
                        self.request,
                        SessionRequest::New(_)
                            | SessionRequest::Resume(_)
                            | SessionRequest::Exec(_)
                            | SessionRequest::Recover(..)
                            | SessionRequest::Forward(_)
                            | SessionRequest::Control(
                                ControlRequest::Capture { .. }
                                    | ControlRequest::SendInput { .. }
                                    | ControlRequest::Wait { .. }
                                    | ControlRequest::AttachShared { .. }
                            )
                            | SessionRequest::Jobs(
                                Request::Attach(_) | Request::Recover(..) | Request::Observe(..)
                            )
                    ) =>
            {
                // A receive can itself change the sending handshake.
                // Confirm that the new attachment can still use this
                // channel and that its slot matches the requested I/O.
                ensure!(current() == Some(received), self.changed());
                let is_observe = matches!(self.request, SessionRequest::Jobs(Request::Observe(..)));
                let is_forward = matches!(self.request, SessionRequest::Forward(_));
                let is_shared = matches!(
                    self.request,
                    SessionRequest::Control(ControlRequest::AttachShared { .. })
                );
                let is_control_op = matches!(
                    self.request,
                    SessionRequest::Control(
                        ControlRequest::Capture { .. }
                            | ControlRequest::SendInput { .. }
                            | ControlRequest::Wait { .. }
                    )
                );
                let valid_slot = if is_observe {
                    number == OBSERVE_SLOT
                } else if is_forward {
                    (TUNNEL_SLOT_BASE..TUNNEL_SLOT_BASE + MAX_TUNNELS as u8).contains(&number)
                } else if is_shared {
                    (SHARED_SLOT_BASE..SHARED_SLOT_BASE + MAX_SHARED_VIEWERS as u8)
                        .contains(&number)
                } else if is_control_op {
                    (CONTROL_SLOT_BASE..CONTROL_SLOT_BASE + MAX_CONTROL_ATTACHMENTS as u8)
                        .contains(&number)
                } else {
                    self.command() == (number == 0)
                        && number != OBSERVE_SLOT
                        && !(TUNNEL_SLOT_BASE..TUNNEL_SLOT_BASE + MAX_TUNNELS as u8)
                            .contains(&number)
                        && !(SHARED_SLOT_BASE..SHARED_SLOT_BASE + MAX_SHARED_VIEWERS as u8)
                            .contains(&number)
                        && !(CONTROL_SLOT_BASE..CONTROL_SLOT_BASE + MAX_CONTROL_ATTACHMENTS as u8)
                            .contains(&number)
                };
                ensure!(valid_slot, "unexpected attachment type");
                let key = HandoverKey::from_welcome(secret)?;
                return Ok(Some(Admission::Attached {
                    binding: received,
                    session,
                    number,
                    key,
                }));
            }
            Msg::Login(id, reply) if id == self.attempt => {
                if matches!(self.request, SessionRequest::Jobs(_)) {
                    ensure!(current() == Some(received), self.changed());

                    // A restricted reader gets just its selected job's
                    // summary or a denial. Keep that response distinct
                    // from the owner's more detailed inspection results.
                    if let SessionRequest::Jobs(Request::Status(job)) = self.request {
                        match reply {
                            LoginReply::Denied => (),
                            LoginReply::Jobs(Reply::Summary(actual, _)) if actual == job => (),
                            _ => return Ok(None),
                        }
                    } else if matches!(reply, LoginReply::Jobs(Reply::Summary(..))) {
                        return Ok(None);
                    }
                    if let SessionRequest::Jobs(Request::Observe(job, _)) = self.request {
                        match reply {
                            LoginReply::Denied | LoginReply::Unavailable | LoginReply::Busy => (),
                            LoginReply::Jobs(Reply::ObserveGap(actual, _)) if actual == job => (),
                            _ => return Ok(None),
                        }
                    } else if matches!(reply, LoginReply::Jobs(Reply::ObserveGap(..))) {
                        return Ok(None);
                    }
                    if let LoginReply::Jobs(reply) = reply {
                        return Ok(Some(Admission::Jobs {
                            binding: received,
                            reply,
                        }));
                    }
                } else if matches!(reply, LoginReply::Jobs(_))
                    || (matches!(reply, LoginReply::Control(_))
                        && !matches!(self.request, SessionRequest::Control(_)))
                {
                    return Ok(None);
                }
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

        // The server sends the decision in place of a final bitmap.
        // If that reply went missing, repeating the part that closed the
        // last gap can recover the cached decision on this handshake.
        if let Some(proof) = &self.proof {
            for part in proof::missing(self.attempt, &proof.bytes, proof.acked) {
                ensure!(
                    send(Some(proof.binding), part)? != Delivery::BindingChanged,
                    self.changed()
                );
            }
        } else {
            // No proof yet. Remember the actual first send for queries
            // eligible to restart if another handshake supersedes it.
            let hello = Msg::Hello(self.attempt, self.size.0, self.size.1, self.request);
            let Delivery::Sent(binding) = send(None, hello)? else {
                return Ok(());
            };
            if matches!(self.query_retry, QueryRetry::FirstHello) {
                self.query_retry = QueryRetry::Sent(binding);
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
    fn a_job_query_gets_no_welcome_and_must_stay_on_the_login_binding() -> Result<()> {
        use shellguard_protocol::jobs::JobRef;
        let job = JobRef(ID);
        let mut login = Login::new(
            ID,
            (0, 0),
            SessionRequest::Jobs(Request::Inspect(job)),
            START,
        )?;
        login.accept(
            START,
            A,
            Msg::Challenge(ID, B),
            || Some(A),
            |_, _, _| Ok(vec![1]),
        )?;
        let mut accept = |received, current, msg| {
            login.accept(
                START,
                received,
                msg,
                || Some(current),
                |_, _, _| unreachable!(),
            )
        };
        let reply = || Msg::Login(ID, LoginReply::Jobs(Reply::Unknown));
        for slot in [0, 1] {
            assert!(accept(A, A, Msg::Welcome(ID, ID, slot, &A))?.is_none());
        }
        assert!(accept(B, B, reply())?.is_none());
        assert!(accept(A, B, reply()).is_err());
        assert!(matches!(
            accept(A, A, reply())?,
            Some(Admission::Jobs {
                binding: A,
                reply: Reply::Unknown
            })
        ));
        Ok(())
    }

    #[test]
    fn a_status_query_only_accepts_the_selected_summary_or_denial() -> Result<()> {
        use shellguard_protocol::jobs::{JobRef, State, Summary};
        let job = JobRef(ID);
        let mut login = Login::new(
            ID,
            (0, 0),
            SessionRequest::Jobs(Request::Status(job)),
            START,
        )?;
        login.accept(
            START,
            A,
            Msg::Challenge(ID, B),
            || Some(A),
            |_, _, _| Ok(vec![1]),
        )?;
        let mut accept = |msg| login.accept(START, A, msg, || Some(A), |_, _, _| unreachable!());
        let result = |r| Msg::Login(ID, LoginReply::Jobs(r));
        assert!(accept(Msg::Welcome(ID, ID, 0, &A))?.is_none());
        assert!(accept(result(Reply::Status(job, State::Ready(ID, 10))))?.is_none());
        assert!(accept(result(Reply::Summary(JobRef([0; 16]), Summary::Pending)))?.is_none());
        assert!(matches!(
            accept(result(Reply::Summary(job, Summary::Pending)))?,
            Some(Admission::Jobs { .. })
        ));
        Ok(())
    }

    #[test]
    fn query_restarts_once_with_a_fresh_proof_and_original_deadline() -> Result<()> {
        use shellguard_protocol::jobs::JobRef;
        let job = JobRef(ID);
        let lookup = Request::Lookup(shellguard_protocol::jobs::OperationId {
            window: ID,
            nonce: ID,
        });
        let retry = [9; 16];
        for query in [lookup, Request::Inspect(job), Request::Status(job)] {
            let request = SessionRequest::Jobs(query);
            let mut login = Login::new(ID, (0, 0), request, START)?;
            login.transmit(START, |_, _| Ok(Delivery::Sent(A)))?;
            login.accept(
                START,
                A,
                Msg::Challenge(ID, A),
                || Some(A),
                |_, _, _| Ok(vec![1]),
            )?;
            login.refresh_query(|| Some(A), || unreachable!())?;
            login.refresh_query(|| Some(B), || Ok(retry))?;
            let now = START + Duration::from_secs(14);
            let stale = Msg::Login(ID, LoginReply::Jobs(Reply::Unknown));
            assert!(
                login
                    .accept(now, A, stale, || Some(B), |_, _, _| unreachable!())?
                    .is_none()
            );
            login.transmit(now, |path, msg| {
                assert!(path.is_none());
                assert!(matches!(msg, Msg::Hello(id, 0, 0, req) if id == retry && req == request));
                Ok(Delivery::Sent(B))
            })?;
            login.accept(
                now,
                B,
                Msg::Challenge(retry, B),
                || Some(B),
                |path, nonce, req| {
                    assert_eq!((*path, *nonce, req), (B, B, request));
                    Ok(vec![2])
                },
            )?;
            login.transmit(now, |path, msg| {
                assert_eq!(path, Some(B));
                assert!(matches!(msg, Msg::Proof(id, [2]) if id == retry));
                Ok(Delivery::Sent(B))
            })?;
            login.refresh_query(|| Some(A), || unreachable!())?;
            assert!(
                login
                    .transmit(START + LOGIN_TIMEOUT, |_, _| unreachable!())
                    .is_err()
            );
        }
        for action in [
            Request::Window,
            Request::Start(job, ID),
            Request::Stop(job),
            Request::Discard(job),
            Request::Recover(job, [None; 2]),
        ] {
            let mut login = Login::new(ID, (0, 0), SessionRequest::Jobs(action), START)?;
            login.transmit(START, |_, _| Ok(Delivery::Sent(A)))?;
            login.refresh_query(|| Some(B), || unreachable!())?;
            assert_eq!(login.attempt, ID);
        }
        Ok(())
    }

    #[test]
    fn jobs_can_only_attach_to_the_requested_kind_of_job() -> Result<()> {
        use shellguard_protocol::jobs::JobRef;
        let job = JobRef(ID);
        for (request, size, expected) in [
            (Request::Attach(job), (80, 24), 1),
            (Request::Recover(job, [None; 2]), (0, 0), 0),
        ] {
            let mut login = Login::new(ID, size, SessionRequest::Jobs(request), START)?;
            login.accept(
                START,
                A,
                Msg::Challenge(ID, B),
                || Some(A),
                |_, _, _| Ok(vec![1]),
            )?;
            let mut welcome = |n| {
                login.accept(
                    START,
                    A,
                    Msg::Welcome(ID, ID, n, &A),
                    || Some(A),
                    |_, _, _| unreachable!(),
                )
            };
            assert!(welcome(1 - expected).is_err());
            assert!(matches!(
                welcome(expected)?,
                Some(Admission::Attached { binding: A, .. })
            ));
        }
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

    #[test]
    fn control_and_shared_welcomes_enforce_disjoint_slots() -> Result<()> {
        let target: shellguard_protocol::Selector = "work".parse().unwrap();
        let cases = [
            (
                SessionRequest::Control(ControlRequest::AttachShared {
                    target: Some(target),
                    read_only: true,
                }),
                SHARED_SLOT_BASE,
                CONTROL_SLOT_BASE,
            ),
            (
                SessionRequest::Control(ControlRequest::Capture {
                    target,
                    plain: true,
                    scrollback: 0,
                }),
                CONTROL_SLOT_BASE,
                SHARED_SLOT_BASE,
            ),
        ];
        for (req, good_slot, bad_slot) in cases {
            let mut login = Login::new(ID, (0, 0), req, START)?;
            login.accept(
                START,
                A,
                Msg::Challenge(ID, B),
                || Some(A),
                |_, _, _| Ok(vec![1]),
            )?;
            for wrong in [0, 1, TUNNEL_SLOT_BASE, OBSERVE_SLOT, bad_slot] {
                assert!(
                    login
                        .accept(
                            START,
                            A,
                            Msg::Welcome(ID, ID, wrong, &A),
                            || Some(A),
                            |_, _, _| unreachable!(),
                        )
                        .is_err(),
                    "slot {wrong} must be rejected"
                );
            }
            assert!(matches!(
                login.accept(
                    START,
                    A,
                    Msg::Welcome(ID, ID, good_slot, &A),
                    || Some(A),
                    |_, _, _| unreachable!(),
                )?,
                Some(Admission::Attached { number, .. }) if number == good_slot
            ));
        }
        Ok(())
    }
}
