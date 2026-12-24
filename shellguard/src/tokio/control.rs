//! Bounded read-only PTY automation (`sg -d`, `sg capture`, `sg wait`).

use super::{Cancellation, Decision, Link, session::Attachment};
use crate::{
    client::RETRY,
    protocol::{
        Hash, LoginReply, Msg, Selector, SessionInfo, SessionName, SessionRequest,
        control::{
            ControlMsg, ControlReply, ControlRequest, MAX_CAPTURE_BYTES, WaitKind, WaitOutcome,
        },
        parse_control,
    },
    render,
};
use anyhow::{Result, bail, ensure};
use std::time::{Duration, Instant};

impl Link {
    /// Start a new shell detached without taking an interactive attachment.
    pub async fn start_detached(
        mut self,
        name: Option<SessionName>,
        size: (u16, u16),
        stop: Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Decision<SessionInfo>> {
        let req = SessionRequest::Control(ControlRequest::StartDetached(name));
        match self.authenticate_control(req, size, &stop, sign).await? {
            crate::client::login::Admission::Reply(LoginReply::Control(ControlReply::Started(
                info,
            ))) => Ok(Decision::Attached(info)),
            crate::client::login::Admission::Reply(other) => Ok(Decision::Reply(other)),
            _ => bail!("unexpected attachment during detached start"),
        }
    }

    /// Capture a bounded immutable snapshot of the selected shell.
    /// When `plain` is `false`, returns validated VT repaint bytes.
    pub async fn capture(
        self,
        target: Selector,
        plain: bool,
        scrollback: u16,
        stop: Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Decision<Vec<u8>>> {
        let req = SessionRequest::Control(ControlRequest::Capture {
            target,
            plain,
            scrollback,
        });
        let mut a = match self.attach(req, (0, 0), stop, sign, |att| att).await? {
            Decision::Attached(a) => a,
            Decision::Reply(reply) => return Ok(Decision::Reply(reply)),
        };

        let mut data = Vec::new();
        let mut next_pull = Instant::now();
        loop {
            a.stop.check()?;
            a.link.tick()?;
            if let Some(cur) = a.link.sending_binding()
                && cur != a.point.binding
            {
                a.handover(cur).await?;
                next_pull = Instant::now();
                continue;
            }
            let scope = a.scope();
            if Instant::now() >= next_pull {
                let offset = data.len() as u32;
                let _ = a.link.send_on(
                    a.point.binding,
                    &Msg::Control(scope, ControlMsg::CapturePull { offset }),
                );
                next_pull = Instant::now() + RETRY;
            }
            if let Some((received, packet)) = a.link.try_recv()?
                && received == a.point.binding
                && let Some(msg) = parse_control(&packet)
            {
                match msg {
                    Msg::Control(
                        s,
                        ControlMsg::CaptureData {
                            total,
                            offset,
                            bytes,
                        },
                    ) if s == scope => {
                        let total = total as usize;
                        ensure!(
                            total <= MAX_CAPTURE_BYTES,
                            "capture exceeds {MAX_CAPTURE_BYTES} bytes"
                        );
                        if offset as usize == data.len() {
                            data.extend_from_slice(bytes);
                            next_pull = Instant::now();
                        }
                        if data.len() >= total {
                            let _ = a
                                .link
                                .send_on(a.point.binding, &Msg::Control(scope, ControlMsg::Close));
                            break;
                        }
                    }
                    Msg::Unavailable(s) | Msg::Closed(s, _) if s == scope => {
                        bail!("capture closed by server before completion");
                    }
                    _ => {}
                }
            } else {
                a.link.wait_until(next_pull, &a.stop).await?;
            }
        }
        let out = if plain {
            data
        } else {
            render::screen(&data)?.into_bytes()
        };
        Ok(Decision::Attached(out))
    }

    /// Wait for one condition (`exit`, `prompt`, or `attention`) on the
    /// selected shell up to `timeout_secs`.
    pub async fn wait_session(
        self,
        target: Selector,
        kind: WaitKind,
        timeout_secs: u32,
        stop: Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Decision<WaitOutcome>> {
        let req = SessionRequest::Control(ControlRequest::Wait {
            target,
            kind,
            timeout_secs,
        });
        let a = match self.attach(req, (0, 0), stop, sign, |att| att).await? {
            Decision::Attached(a) => a,
            Decision::Reply(reply) => return Ok(Decision::Reply(reply)),
        };
        drive_wait(a).await
    }
}

async fn drive_wait(mut a: Attachment) -> Result<Decision<WaitOutcome>> {
    let mut next_poll = Instant::now();
    loop {
        a.stop.check()?;
        a.link.tick()?;
        if let Some(cur) = a.link.sending_binding()
            && cur != a.point.binding
        {
            a.handover(cur).await?;
            next_poll = Instant::now();
            continue;
        }
        let scope = a.scope();
        if Instant::now() >= next_poll {
            let _ = a
                .link
                .send_on(a.point.binding, &Msg::Control(scope, ControlMsg::WaitPoll));
            next_poll = Instant::now() + Duration::from_millis(250);
        }
        if let Some((received, packet)) = a.link.try_recv()?
            && received == a.point.binding
            && let Some(msg) = parse_control(&packet)
        {
            match msg {
                Msg::Control(s, ControlMsg::WaitStatus(outcome)) if s == scope => {
                    if outcome != WaitOutcome::Pending {
                        let _ = a
                            .link
                            .send_on(a.point.binding, &Msg::Control(scope, ControlMsg::Close));
                        return Ok(Decision::Attached(outcome));
                    }
                }
                Msg::Closed(s, _) | Msg::Unavailable(s) if s == scope => {
                    return Ok(Decision::Attached(WaitOutcome::Exited));
                }
                _ => {}
            }
        } else {
            a.link.wait_until(next_poll, &a.stop).await?;
        }
    }
}
