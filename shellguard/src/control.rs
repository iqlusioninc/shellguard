//! Client-side handlers for `SGC` PTY automation (`sg -d`, `sg capture`,
//! `sg send`, `sg wait`), `sg open-url`, and opt-in clipboard/URL execution.

use crate::{
    client::{self, Admission, RETRY, Shutdown, TURN, continuity},
    transport::ClientLink,
};
use anyhow::{Context, Result, bail, ensure};
use shellguard_protocol::{
    LoginReply, Msg, Scope, Selector, SessionName, SessionRequest,
    auth::Identity,
    control::{
        ControlMsg, ControlReply, ControlRequest, MAX_CAPTURE_BYTES, MAX_CLIPBOARD_BYTES, WaitKind,
        WaitOutcome, digest, valid_clipboard_text, valid_open_url,
    },
    handover::Point,
    parse_control,
};
use std::{
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Start a new PTY shell without attaching a viewer (`sg -d`).
pub(crate) fn start_detached(
    mut link: ClientLink,
    user: &str,
    identity: Identity,
    name: Option<SessionName>,
    size: (u16, u16),
) -> Result<()> {
    let shutdown = Shutdown::listen()?;
    let req = SessionRequest::Control(ControlRequest::StartDetached(name));
    match client::authenticate(&mut link, user, &identity, size, req, Some(&shutdown))? {
        Admission::Reply(LoginReply::Control(ControlReply::Started(info))) => {
            if let Some(n) = info.name {
                println!("{} {}", info.number, n);
            } else {
                println!("{}", info.number);
            }
            Ok(())
        }
        Admission::Reply(LoginReply::Exists) => bail!("session name already exists"),
        Admission::Reply(LoginReply::Full) => bail!("maximum shells already running"),
        Admission::Reply(LoginReply::Unavailable) => bail!("server could not start shell"),
        _ => bail!("detached start refused by server"),
    }
}

/// Capture a PTY's rendered screen (and optional scrollback when `plain`).
pub(crate) fn capture(
    mut link: ClientLink,
    user: &str,
    identity: Identity,
    target: Selector,
    plain: bool,
    scrollback: u16,
) -> Result<()> {
    let shutdown = Shutdown::listen()?;
    let req = SessionRequest::Control(ControlRequest::Capture {
        target,
        plain,
        scrollback,
    });
    let (binding, session, key) =
        match client::authenticate(&mut link, user, &identity, (0, 0), req, Some(&shutdown))? {
            Admission::Attached {
                binding,
                session,
                key,
                ..
            } => (binding, session, key),
            Admission::Reply(LoginReply::Unavailable) => bail!("matching session not found"),
            Admission::Reply(LoginReply::Full) => bail!("server control limit reached"),
            _ => bail!("capture refused by server"),
        };
    drop(identity);

    let mut approved = Point { binding, epoch: 0 };
    let mut data: Vec<u8> = Vec::new();
    let mut next_pull = Instant::now();

    loop {
        shutdown.check()?;
        link.tick()?;
        if let Some(cur) = link.sending_binding()
            && cur != approved.binding
        {
            approved = continuity::handover(&mut link, session, approved, cur, &key, &shutdown)?;
            next_pull = Instant::now();
            continue;
        }
        let scope = Scope {
            id: session,
            epoch: approved.epoch,
        };
        if Instant::now() >= next_pull {
            let offset = data.len() as u32;
            let _ = link.send_on(
                &Msg::Control(scope, ControlMsg::CapturePull { offset }),
                approved.binding,
            );
            next_pull = Instant::now() + RETRY;
        }
        if let Some((src, pkt)) = link.recv()?
            && src == approved.binding
            && let Some(msg) = parse_control(&pkt)
        {
            match msg {
                Msg::Control(
                    s,
                    ControlMsg::CaptureData {
                        total: t,
                        offset,
                        bytes,
                    },
                ) if s == scope => {
                    ensure!(
                        t as usize <= MAX_CAPTURE_BYTES,
                        "capture exceeds {MAX_CAPTURE_BYTES} bytes"
                    );
                    if offset as usize == data.len() {
                        data.extend_from_slice(bytes);
                        next_pull = Instant::now();
                    }
                    if data.len() >= t as usize {
                        let _ = link.send_on(
                            &Msg::Control(scope, ControlMsg::CaptureClose),
                            approved.binding,
                        );
                        break;
                    }
                }
                Msg::Unavailable(s) | Msg::Closed(s, _) if s == scope => {
                    bail!("capture closed by server before completion");
                }
                _ => {}
            }
        } else {
            link.wait(TURN)?;
        }
    }

    let out = if plain {
        data
    } else {
        crate::render::screen(&data)?.into_bytes()
    };
    let mut stdout = io::stdout().lock();
    stdout.write_all(&out)?;
    stdout.flush()?;
    Ok(())
}

/// Inject exact input bytes into a PTY without attaching (`sg send`).
pub(crate) fn send_input(
    mut link: ClientLink,
    user: &str,
    identity: Identity,
    target: Selector,
    bytes: &[u8],
) -> Result<()> {
    ensure!(!bytes.is_empty(), "refusing to send empty input");
    ensure!(
        bytes.len() <= shellguard_protocol::MAX_INPUT,
        "input exceeds {} bytes",
        shellguard_protocol::MAX_INPUT
    );
    let shutdown = Shutdown::listen()?;
    let req = SessionRequest::Control(ControlRequest::SendInput {
        target,
        len: bytes.len() as u16,
        digest: digest(bytes),
    });
    let (binding, session, key) =
        match client::authenticate(&mut link, user, &identity, (0, 0), req, Some(&shutdown))? {
            Admission::Attached {
                binding,
                session,
                key,
                ..
            } => (binding, session, key),
            Admission::Reply(LoginReply::Unavailable) => bail!("matching session not found"),
            Admission::Reply(LoginReply::Busy) => bail!("session has pending input"),
            Admission::Reply(LoginReply::Full) => bail!("server control limit reached"),
            _ => bail!("send refused by server"),
        };
    drop(identity);

    let mut approved = Point { binding, epoch: 0 };
    let mut next_send = Instant::now();
    loop {
        shutdown.check()?;
        link.tick()?;
        if let Some(cur) = link.sending_binding()
            && cur != approved.binding
        {
            approved = continuity::handover(&mut link, session, approved, cur, &key, &shutdown)?;
            next_send = Instant::now();
            continue;
        }
        let scope = Scope {
            id: session,
            epoch: approved.epoch,
        };
        if Instant::now() >= next_send {
            let _ = link.send_on(
                &Msg::Control(scope, ControlMsg::SendBytes { bytes }),
                approved.binding,
            );
            next_send = Instant::now() + RETRY;
        }
        if let Some((src, pkt)) = link.recv()?
            && src == approved.binding
            && let Some(msg) = parse_control(&pkt)
        {
            match msg {
                Msg::Control(s, ControlMsg::SendAck) if s == scope => {
                    let _ = link.send_on(
                        &Msg::Control(scope, ControlMsg::CaptureClose),
                        approved.binding,
                    );
                    return Ok(());
                }
                Msg::Unavailable(s) | Msg::Closed(s, _) if s == scope => {
                    bail!("send rejected by server");
                }
                _ => {}
            }
        } else {
            link.wait(TURN)?;
        }
    }
}

/// Wait for a session condition (`exit`, `prompt`, or `attention`).
/// Returns `Ok(WaitOutcome)` so the CLI can exit `0` or `124` on timeout.
pub(crate) fn wait_session(
    mut link: ClientLink,
    user: &str,
    identity: Identity,
    target: Selector,
    kind: WaitKind,
    timeout_secs: u32,
) -> Result<WaitOutcome> {
    let shutdown = Shutdown::listen()?;
    let req = SessionRequest::Control(ControlRequest::Wait {
        target,
        kind,
        timeout_secs,
    });
    let (binding, session, key) =
        match client::authenticate(&mut link, user, &identity, (0, 0), req, Some(&shutdown))? {
            Admission::Attached {
                binding,
                session,
                key,
                ..
            } => (binding, session, key),
            Admission::Reply(LoginReply::Unavailable) => bail!("matching session not found"),
            Admission::Reply(LoginReply::Full) => bail!("server control limit reached"),
            _ => bail!("wait refused by server"),
        };
    drop(identity);

    let mut approved = Point { binding, epoch: 0 };
    let mut next_poll = Instant::now();
    loop {
        shutdown.check()?;
        link.tick()?;
        if let Some(cur) = link.sending_binding()
            && cur != approved.binding
        {
            approved = continuity::handover(&mut link, session, approved, cur, &key, &shutdown)?;
            next_poll = Instant::now();
            continue;
        }
        let scope = Scope {
            id: session,
            epoch: approved.epoch,
        };
        if Instant::now() >= next_poll {
            let _ = link.send_on(&Msg::Control(scope, ControlMsg::WaitPoll), approved.binding);
            next_poll = Instant::now() + Duration::from_millis(250);
        }
        if let Some((src, pkt)) = link.recv()?
            && src == approved.binding
            && let Some(msg) = parse_control(&pkt)
        {
            match msg {
                Msg::Control(s, ControlMsg::WaitStatus(outcome)) if s == scope => {
                    if outcome != WaitOutcome::Pending {
                        let _ = link.send_on(
                            &Msg::Control(scope, ControlMsg::CaptureClose),
                            approved.binding,
                        );
                        return Ok(outcome);
                    }
                }
                Msg::Closed(s, _) if s == scope => return Ok(WaitOutcome::Exited),
                Msg::Unavailable(s) if s == scope => return Ok(WaitOutcome::Exited),
                _ => {}
            }
        } else {
            link.wait(TURN)?;
        }
    }
}

/// Emit a validated `OSC 7578;open;<url>` sequence for use as `$BROWSER`.
pub(crate) fn open_url_emit(url: &str) -> Result<()> {
    ensure!(
        valid_open_url(url),
        "refusing URL (only safe http:// and https:// URLs are allowed)"
    );
    let mut out = io::stdout().lock();
    write!(out, "\x1b]7578;open;{url}\x07")?;
    out.flush()?;
    Ok(())
}

/// Re-validate and write a canonical write-only `OSC 52;c;<base64>` sequence.
pub(crate) fn apply_clipboard(text: &str) -> Result<()> {
    ensure!(valid_clipboard_text(text), "invalid clipboard payload");
    let encoded = encode_base64_std(text.as_bytes());
    let mut out = io::stdout().lock();
    write!(out, "\x1b]52;c;{encoded}\x07")?;
    out.flush()?;
    Ok(())
}

fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Re-validate and invoke the local URL opener directly (no shell).
pub(crate) fn apply_open_url(url: &str, custom_opener: Option<&Path>) -> Result<()> {
    ensure!(valid_open_url(url), "refusing invalid URL");
    let mut cmd = if let Some(bin) = custom_opener {
        Command::new(bin)
    } else if cfg!(target_os = "macos") {
        Command::new("open")
    } else {
        Command::new("xdg-open")
    };
    cmd.arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = cmd.spawn().context("launch URL opener")?;
    Ok(())
}

/// Reassemble chunked write-only clipboard updates inside an interactive client.
#[derive(Default)]
pub(crate) struct ClipboardAssembler {
    seq: u64,
    total: usize,
    buf: Vec<u8>,
}

impl ClipboardAssembler {
    pub(crate) fn push(
        &mut self,
        seq: u64,
        offset: u16,
        total: u16,
        bytes: &[u8],
    ) -> Option<String> {
        let total_usize = usize::from(total);
        if total_usize == 0 || total_usize > MAX_CLIPBOARD_BYTES {
            return None;
        }
        if seq != self.seq || total_usize != self.total {
            self.seq = seq;
            self.total = total_usize;
            self.buf.clear();
        }
        if usize::from(offset) != self.buf.len() {
            return None;
        }
        if self.buf.len() + bytes.len() > total_usize {
            return None;
        }
        self.buf.extend_from_slice(bytes);
        if self.buf.len() == total_usize {
            let text = String::from_utf8(std::mem::take(&mut self.buf)).ok()?;
            if valid_clipboard_text(&text) {
                return Some(text);
            }
        }
        None
    }
}
