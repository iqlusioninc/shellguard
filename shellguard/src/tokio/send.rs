//! Tokio driver for delivering one exact signed `SendInput` payload.

use super::{Cancellation, Decision, Link, random, session::Attachment};
use crate::{
    client::send::{Action, SendInput},
    protocol::{Hash, Msg, Selector, SessionRequest, parse_send, send::SendSpec},
};
use anyhow::Result;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Single-use permit owning the exact payload signed at login.
/// Callers cannot replace the bytes before dispatch.
pub struct SendPermit {
    attachment: Attachment,
    payload: Zeroizing<Vec<u8>>,
}

impl Link {
    /// Authorize delivering one exact payload (`1..=MAX_INPUT` bytes) to
    /// the shell identified by `target` under the `SGI` envelope.
    pub async fn send_input(
        self,
        target: Selector,
        payload: &[u8],
        stop: Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Decision<SendPermit>> {
        let spec = SendSpec::new(target, payload)?;
        let owned = Zeroizing::new(payload.to_vec());
        self.attach(
            SessionRequest::SendInput(spec),
            (0, 0),
            stop,
            sign,
            |attachment| SendPermit {
                attachment,
                payload: owned,
            },
        )
        .await
    }
}

impl SendPermit {
    /// Deliver the exact payload and wait for server acknowledgement.
    pub async fn run(self) -> Result<()> {
        let Self {
            mut attachment,
            payload,
        } = self;
        let start = Instant::now();
        let mut sender = SendInput::new(
            attachment.id,
            attachment.point.binding,
            payload,
            Duration::ZERO,
        )?;
        loop {
            attachment.stop.check()?;
            attachment.link.tick()?;
            for _ in 0..16 {
                let Some((received, packet)) = attachment.link.try_recv()? else {
                    break;
                };
                let Some(msg) = parse_send(&packet) else {
                    continue;
                };
                if sender.accept(start.elapsed(), received, msg)? {
                    return Ok(());
                }
            }
            attachment.stop.check()?;
            let action = sender.poll(start.elapsed(), attachment.link.sending_binding())?;
            let ready = matches!(action, Action::Ready);
            match action {
                Action::Wait => {}
                Action::Probe(binding) => {
                    attachment.link.send_on(binding, &Msg::Ping(random()?))?;
                }
                Action::Handover { from, target } => {
                    debug_assert!(from == attachment.point);
                    attachment.handover(target).await?;
                    sender.moved(attachment.point, start.elapsed());
                    continue;
                }
                Action::Ready => {
                    sender.transmit(start.elapsed(), |binding, msg| {
                        attachment.stop.check()?;
                        attachment.link.send_on(binding, &msg)
                    })?;
                }
            }
            attachment
                .link
                .wait_until(start + sender.deadline(ready), &attachment.stop)
                .await?;
        }
    }
}
