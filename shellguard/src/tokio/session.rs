//! Login, interruption and handover for a single attachment.
use super::{Link, random};
use crate::{
    client::{
        RETRY,
        continuity::Handover,
        jobs::Upload,
        login::{Admission, LOGIN_TIMEOUT, Login},
    },
    protocol::{
        Delivery, Hash, Id, LoginReply, Scope, SessionRequest,
        handover::{HandoverKey, Point},
        jobs::Request,
        parse, parse_control, parse_jobs,
    },
};
use anyhow::{Context, Result, ensure};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;

#[derive(Default)]
struct Stop {
    flag: AtomicBool,
    changed: Notify,
}

/// Irreversible local cancellation. Use a fresh handle for each operation.
/// Interrupting a login or dropping a future can leave its outcome unknown.
/// Neither constitutes a confirmed detach, cancellation or process exit.
#[derive(Clone, Default)]
pub struct Cancellation(Arc<Stop>);

impl Cancellation {
    /// Stop the owner and wake any current readiness wait.
    pub fn cancel(&self) {
        self.0.flag.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }

    /// A signer can check this again immediately before authorizing a proof.
    pub fn is_cancelled(&self) -> bool {
        self.0.flag.load(Ordering::Acquire)
    }

    pub(super) fn check(&self) -> Result<()> {
        ensure!(!self.is_cancelled(), "session interrupted");
        Ok(())
    }

    async fn cancelled(&self) {
        let wake = self.0.changed.notified();
        if !self.is_cancelled() {
            wake.await;
        }
    }
}

/// A successful login grants exactly one kind of attachment. An explicit
/// refusal or inventory carries no authority to run a driver.
pub enum Decision<T> {
    /// The attachment owns its link, scope, key and pending records.
    Attached(T),
    /// Interpret this in the context of the exact request.
    Reply(LoginReply),
}

pub(super) struct Attachment {
    pub link: Link,
    pub stop: Cancellation,
    pub id: Id,
    pub number: u8,
    pub point: Point,
    key: HandoverKey,
}

impl Link {
    // Every wake returns to the owner's checks before another effect.
    pub(super) async fn wait_until(&mut self, until: Instant, stop: &Cancellation) -> Result<()> {
        tokio::select! {
            biased;
            () = stop.cancelled() => (),
            ready = self.wait(until) => ready?,
        }
        stop.check()
    }

    /// List sessions or authorize one non-attaching job operation. The
    /// caller checks the exact reply against its permit before disclosure.
    /// The signer may be called again for a read-only query crossing a rekey.
    pub async fn control(
        &mut self,
        request: SessionRequest,
        stop: &Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Admission> {
        ensure!(
            matches!(
                request,
                SessionRequest::List
                    | SessionRequest::Jobs(
                        Request::Window
                            | Request::Shell(..)
                            | Request::Reserve(..)
                            | Request::Lookup(_)
                            | Request::Inspect(_)
                            | Request::Stage(..)
                            | Request::Start(..)
                            | Request::Stop(_)
                            | Request::Discard(_)
                            | Request::Status(_)
                    )
            ),
            "expected a non-attaching control request"
        );
        self.authenticate(request, (0, 0), stop, sign).await
    }

    pub(super) async fn authenticate_control(
        &mut self,
        request: SessionRequest,
        size: (u16, u16),
        stop: &Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Admission> {
        self.authenticate(request, size, stop, sign).await
    }

    async fn authenticate(
        &mut self,
        request: SessionRequest,
        size: (u16, u16),
        stop: &Cancellation,
        mut sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Admission> {
        let decode = if matches!(request, SessionRequest::Jobs(_)) {
            parse_jobs
        } else if matches!(request, SessionRequest::Control(_)) {
            parse_control
        } else {
            parse
        };
        let mut login = Login::new(random()?, size, request, Duration::ZERO)?;
        let start = Instant::now();
        let mut proof_sent = false;
        let outcome = async {
            loop {
                stop.check()?;
                self.tick()?;
                let packet = self.try_recv()?;
                login.refresh_query(|| self.sending_binding(), random)?;
                if let Some((received, bytes)) = packet
                    && let Some(message) = decode(&bytes)
                    && let Some(answer) = login.accept(
                        start.elapsed(),
                        received,
                        message,
                        || self.sending_binding(),
                        |binding, nonce, operation| {
                            stop.check()?;
                            sign(binding, nonce, operation)
                        },
                    )?
                {
                    stop.check()?;
                    return Ok(answer);
                }
                // A user may have cancelled while the signer was busy. Check
                // again before each fragment, including retransmissions.
                let mut deferred = false;
                login.transmit(start.elapsed(), |binding, message| {
                    stop.check()?;
                    match binding {
                        Some(binding) => {
                            let delivery = self.send_on(binding, &message)?;
                            proof_sent |= matches!(delivery, Delivery::Sent(_));
                            Ok(delivery)
                        }
                        None => {
                            let delivery = self.begin(&message)?;
                            deferred = delivery == Delivery::Retry;
                            Ok(delivery)
                        }
                    }
                })?;
                let when = retry_at(start, login.deadline(), deferred);
                self.wait_until(when, stop).await?;
            }
        }
        .await;
        if proof_sent && matches!(request, SessionRequest::New(_) | SessionRequest::Resume(_)) {
            outcome.context("login unconfirmed, check sg sessions before retrying")
        } else {
            outcome
        }
    }

    pub(super) async fn attach<T>(
        mut self,
        request: SessionRequest,
        size: (u16, u16),
        stop: Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
        build: impl FnOnce(Attachment) -> T,
    ) -> Result<Decision<T>> {
        Ok(match self.authenticate(request, size, &stop, sign).await? {
            Admission::Attached {
                binding,
                session,
                number,
                key,
            } => Decision::Attached(build(Attachment {
                link: self,
                stop,
                id: session,
                number,
                key,
                point: Point { binding, epoch: 0 },
            })),
            Admission::Reply(reply) => Decision::Reply(reply),
            Admission::Jobs { reply, .. } => Decision::Reply(LoginReply::Jobs(reply)),
        })
    }

    /// Drive an admitted staged upload on the original binding. A rekey
    /// requires fresh inspection. There is no handover key for staging.
    pub async fn upload(&mut self, mut upload: Upload, stop: &Cancellation) -> Result<()> {
        let start = Instant::now();
        loop {
            stop.check()?;
            self.tick()?;
            let mut deferred = false;
            upload.transmit(start.elapsed(), |binding, message| {
                let delivery = self.send_on(binding, &message)?;
                deferred = delivery == Delivery::Retry;
                Ok(delivery)
            })?;
            if let Some((received, packet)) = self.try_recv()?
                && let Some(msg) = parse_jobs(&packet)
                && upload.accept(start.elapsed(), received, self.sending_binding(), msg)?
            {
                return Ok(());
            }
            self.wait_until(retry_at(start, upload.deadline(), deferred), stop)
                .await?;
        }
    }
}

// A deferred send has no send timestamp and remains due. Avoid a hot
// loop while waiting for a handshake or space in the local UDP queue.
fn retry_at(start: Instant, next: Duration, deferred: bool) -> Instant {
    if deferred {
        (Instant::now() + RETRY).min(start + LOGIN_TIMEOUT)
    } else {
        start + next
    }
}

impl Attachment {
    pub fn scope(&self) -> Scope {
        Scope {
            id: self.id,
            epoch: self.point.epoch,
        }
    }

    // Drive a move to confirmation or fail the entire attachment. A
    // caller must never race this future against a local readiness wake.
    pub async fn handover(&mut self, target: Hash) -> Result<()> {
        let mut transfer = Handover::new(
            self.id,
            self.point,
            target,
            random()?,
            &self.key,
            Duration::ZERO,
        )?;
        let start = Instant::now();
        let link = &mut self.link;
        loop {
            self.stop.check()?;
            link.tick()?;
            let packet = link.try_recv()?;
            let incoming = packet
                .as_ref()
                .and_then(|(binding, bytes)| parse(bytes).map(|msg| (*binding, msg)));
            if let Some(confirmed) = transfer.step(
                start.elapsed(),
                link.sending_binding(),
                incoming,
                random,
                |binding, msg| {
                    self.stop.check()?;
                    link.send_on(binding, &msg)
                },
            )? {
                self.point = confirmed;
                return Ok(());
            }
            link.wait_until(start + transfer.deadline(), &self.stop)
                .await?;
        }
    }
}
