//! A pipe client keeps the two local writers independent. A slow consumer
//! can fill its own window without stopping stdin, heartbeats, or rekey.

use crate::client::{self, Admission, RETRY, Shutdown, TURN, continuity};
use anyhow::{Context, Result, bail, ensure};
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, poll},
    unistd::read,
};
use shellguard_client::pipe::Streams;
use shellguard_protocol::{
    Delivery, Hash, Link, LoginReply, MAX_INPUT, Msg, Scope, SessionRequest,
    auth::Identity,
    handover::Point,
    keys::random,
    parse,
    pipe::{Exit, Message, OUTPUTS, Output, WINDOW},
};
use std::{
    fs::File,
    io::{self, IsTerminal, Write},
    os::fd::{AsFd, AsRawFd},
    sync::mpsc::{self, SyncSender, TrySendError},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Bytes = Zeroizing<Vec<u8>>;

struct Sink {
    queue: Option<SyncSender<Bytes>>,
    release_stdio: bool,
    writes: mpsc::Receiver<io::Result<usize>>,
}

impl Sink {
    fn new(fd: impl AsFd, stdio: bool) -> Result<Self> {
        let mut file = File::from(fd.as_fd().try_clone_to_owned()?);
        let terminal = file.is_terminal();
        let (queue, data) = mpsc::sync_channel::<Bytes>(WINDOW);
        let (done, writes) = mpsc::channel();
        thread::Builder::new().spawn(move || {
            for bytes in data {
                let result = if terminal {
                    // No arbitrary terminal control sequences, even from
                    // an authenticated program. Pipes always get raw bytes.
                    file.write_all(&terminal_text(&bytes))
                } else {
                    file.write_all(&bytes)
                };
                let failed = result.is_err();
                if done.send(result.map(|_| bytes.len())).is_err() || failed {
                    break;
                }
            }
        })?;
        Ok(Self {
            queue: Some(queue),
            release_stdio: stdio && !terminal,
            writes,
        })
    }

    fn pump(&mut self, streams: &mut Streams, stream: Output) -> Result<()> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        for result in self.writes.try_iter() {
            streams.written(stream, result?)?;
        }
        if streams.output_closed(stream) {
            // The writer has its own duplicate. Release both descriptors
            // promptly so a downstream reader can observe EOF while the
            // remote process still waits on stdin or writes the other pipe.
            self.queue = None;
            if self.release_stdio {
                let null = File::create("/dev/null")?;
                match stream {
                    Output::Stdout => rustix::stdio::dup2_stdout(null)?,
                    Output::Stderr => rustix::stdio::dup2_stderr(null)?,
                }
            }
            return Ok(());
        }
        streams.queue_output(stream, |bytes| {
            match queue.try_send(Zeroizing::new(bytes.to_vec())) {
                Ok(()) => Ok(true),
                Err(TrySendError::Full(_)) => Ok(false),
                Err(TrySendError::Disconnected(_)) => bail!("output pipe closed"),
            }
        })
    }
}

fn terminal_text(bytes: &[u8]) -> Vec<u8> {
    let mut safe = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\n' | b'\t' | b' '..=b'~' => safe.push(b),
            _ => safe.extend(b.escape_ascii()),
        }
    }
    safe
}

struct Pipes {
    streams: Streams,
    sinks: Option<[Sink; 2]>,
    remote_stderr: Option<File>,
}

impl Pipes {
    fn receive(&mut self, message: Message<'_>) -> Result<()> {
        let closed = self.streams.input_closed();
        self.streams.receive(message)?;
        if self.sinks.is_none() && self.streams.outputs_ready() {
            self.sinks = Some([
                Sink::new(io::stdout(), true)?,
                match self.remote_stderr.take() {
                    Some(pipe) => Sink::new(pipe, false)?,
                    None => Sink::new(io::stderr(), true)?,
                },
            ]);
        }
        if !closed && self.streams.input_closed() && !io::stdin().is_terminal() {
            rustix::stdio::dup2_stdin(File::open("/dev/null")?)?;
        }
        Ok(())
    }

    fn progress(&mut self) -> Result<()> {
        if self.streams.can_read() {
            self.fill()?;
        }
        if let Some(sinks) = &mut self.sinks {
            for (sink, stream) in sinks.iter_mut().zip(OUTPUTS) {
                sink.pump(&mut self.streams, stream)?;
            }
        }
        Ok(())
    }

    fn fill(&mut self) -> Result<()> {
        let stdin = io::stdin();
        let mut buf = Zeroizing::new([0; MAX_INPUT]);
        while self.streams.can_read() {
            let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
            match poll(&mut fds, 0u16) {
                Ok(0) | Err(Errno::EINTR) => break,
                Err(e) => return Err(e.into()),
                _ => {}
            }
            match read(stdin.as_raw_fd(), &mut buf[..]) {
                Ok(n) => self.streams.input(&buf[..n])?,
                Err(Errno::EINTR | Errno::EAGAIN) => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

pub fn run(
    mut link: Link,
    user: &str,
    identity: Identity,
    request: SessionRequest,
    header: Vec<u8>,
    remote_stderr: Option<File>,
) -> Result<i32> {
    let shutdown = Shutdown::listen()?;
    let stdin = io::stdin();
    // Recovery displays remote text even though it never sends stdin.
    // Both modes must discard queued typeahead before returning the TTY.
    // A background recovery never reads stdin and must not take the
    // foreground job's terminal or stop on SIGTTOU during tcsetattr.
    let background_recovery = matches!(
        request,
        SessionRequest::Recover(..)
            | SessionRequest::Jobs(shellguard_protocol::jobs::Request::Recover(..))
    ) && nix::unistd::tcgetpgrp(&stdin)
        .is_ok_and(|pg| pg != nix::unistd::getpgrp());
    let _tty = (stdin.is_terminal() && !background_recovery)
        .then(|| client::Tty::enter(stdin.as_fd()))
        .transpose()?;
    let mut pipes = Pipes {
        streams: Streams::new(request, header)?,
        sinks: None,
        remote_stderr,
    };
    let (binding, session, key) = match client::authenticate(
        &mut link,
        user,
        &identity,
        (0, 0),
        request,
        Some(&shutdown),
    )? {
        Admission::Attached {
            binding,
            session,
            key,
            number: 0,
        } => (binding, session, key),
        Admission::Reply(LoginReply::Busy) => bail!("listener busy with a shell or command"),
        Admission::Reply(LoginReply::Unavailable) => {
            if let SessionRequest::Exec(spec) = request {
                bail!(
                    "command reservation unavailable. Check certificate validity or try a shorter --timeout (requested {}s)",
                    spec.seconds
                );
            }
            bail!("command or requested offsets unavailable")
        }
        _ => bail!("command login refused"),
    };
    drop(identity);
    let jobs = matches!(request, SessionRequest::Jobs(_));
    let mut approved = Point { binding, epoch: 0 };
    let start = Instant::now();
    let mut last_reply = start;
    loop {
        let scope = Scope {
            id: session,
            epoch: approved.epoch,
        };
        link.tick()?;
        let now = Instant::now();
        for _ in 0..64 {
            let Some((received, packet)) = link.recv()? else {
                break;
            };
            if received != approved.binding || link.sending_binding() != Some(approved.binding) {
                continue;
            }
            match parse(&packet) {
                Some(Msg::Pipe(s, message)) if s == scope => {
                    if let Err(error) = pipes.receive(message) {
                        close(&mut link, approved.binding, scope, Message::Cancel);
                        return Err(error);
                    }
                    last_reply = now;
                }
                Some(Msg::Unavailable(s)) if s == scope => {
                    bail!("attachment expired or unavailable")
                }
                _ => {}
            }
        }

        // Only a local interruption or pipe error requests cancellation.
        // A connection error leaves the result available to a fresh login.
        if let Err(error) = shutdown.check().and_then(|_| pipes.progress()) {
            close(&mut link, approved.binding, scope, Message::Cancel);
            return Err(error).context(if jobs {
                "collection interrupted, inspect the job before recovering"
            } else {
                "command interrupted, requested cancellation"
            });
        }
        if let Some((acks, exit)) = pipes.streams.finished() {
            close(&mut link, approved.binding, scope, Message::Finish(acks));
            return Ok(match exit {
                Exit::Code(code) => code.into(),
                Exit::Signal(sig) => 128 + i32::from(sig),
                Exit::TimedOut => 124,
                Exit::LaunchFailed => 127,
                Exit::IoError if jobs => {
                    bail!("output may be incomplete (stopped or remote pipe I/O failed)")
                }
                Exit::IoError => bail!("remote pipe I/O failed"),
            });
        }

        ensure!(
            last_reply.elapsed() < Duration::from_secs(60),
            "no reply for 60 seconds"
        );
        let elapsed = now.duration_since(start);
        let Some(local) = link.sending_binding() else {
            if pipes.streams.ping_due(elapsed) {
                Msg::Ping(random()?).send_on(&mut link, approved.binding)?;
            }
            thread::sleep(TURN);
            continue;
        };
        if local != approved.binding {
            approved = continuity::handover(&mut link, session, approved, local, &key, &shutdown)?;
            pipes.streams.resend();
            continue;
        }
        pipes.streams.pump(elapsed, |message| {
            let msg = Msg::Pipe(scope, message);
            Ok(matches!(msg.send_on(&mut link, local)?, Delivery::Sent(_)))
        })?;
        thread::sleep(TURN);
    }
}

/// Retry the final receipt briefly. Losing it cannot invalidate a result
/// for which we already have both complete streams and the exit reason.
fn close(link: &mut Link, binding: Hash, scope: Scope, message: Message<'_>) {
    let start = Instant::now();
    let mut next = start;
    let msg = Msg::Pipe(scope, message);
    while start.elapsed() < Duration::from_millis(750) {
        if link.tick().is_err() {
            break;
        }
        if Instant::now() >= next {
            if !matches!(
                msg.send_on(link, binding),
                Ok(Delivery::Sent(_) | Delivery::Retry)
            ) {
                break;
            }
            next = Instant::now() + RETRY;
        }
        match link.recv() {
            Ok(Some((source, data)))
                if source == binding
                    && link.sending_binding() == Some(binding)
                    && matches!(parse(&data), Some(Msg::Closed(s, _)) if s == scope) =>
            {
                break;
            }
            Err(_) => break,
            _ => thread::sleep(TURN),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn escape_controls_only_on_terminal_destinations() {
        assert_eq!(
            super::terminal_text(b"text\t\x1b]52;c;payload\x07\n\x9b"),
            b"text\t\\x1b]52;c;payload\\x07\n\\x9b"
        );
    }
}
