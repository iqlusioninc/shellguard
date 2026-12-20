//! A pipe client keeps the two local writers independent. A slow consumer
//! can fill its own window without stopping stdin, heartbeats, or rekey.

use crate::client::{self, Admission, RETRY, Shutdown, TURN, continuity};
use anyhow::{Context, Result, bail, ensure};
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, poll},
    unistd::read,
};
use shellguard_protocol::{
    Delivery, Hash, Link, LoginReply, MAX_INPUT, Msg, Scope, SessionRequest,
    auth::Identity,
    handover::Point,
    keys::random,
    parse,
    pipe::{Exit, Message, OUTPUTS, Output, Receiver, Sender, Status, WINDOW},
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
    pending: Receiver,
    queue: Option<SyncSender<Bytes>>,
    release_stdio: bool,
    eof: Option<u64>,
    writes: mpsc::Receiver<io::Result<usize>>,
    committed: u64,
}

impl Sink {
    fn new(fd: impl AsFd, base: u64, stdio: bool) -> Result<Self> {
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
            pending: Receiver::starting_at(base),
            queue: Some(queue),
            release_stdio: stdio && !terminal,
            eof: None,
            writes,
            committed: base,
        })
    }

    fn pump(&mut self, stream: Output) -> Result<()> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        for result in self.writes.try_iter() {
            self.committed += result? as u64;
        }
        if self.eof == Some(self.committed) {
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
        while let Some(bytes) = self.pending.front() {
            match queue.try_send(Zeroizing::new(bytes.to_vec())) {
                Ok(()) => self.pending.advance(),
                Err(TrySendError::Full(_)) => break,
                Err(TrySendError::Disconnected(_)) => bail!("output pipe closed"),
            }
        }
        Ok(())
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

struct Streams {
    header: Bytes,
    input: Sender,
    fin: Option<u64>,
    closed: bool,
    sinks: Option<[Sink; 2]>,
    remote_stderr: Option<File>,
    requested: [Option<u64>; 2],
    result: Option<([u64; 2], Exit)>,
}

impl Streams {
    fn receive(&mut self, msg: Message<'_>) -> Result<()> {
        match msg {
            Message::Status(Status {
                input,
                input_closed,
                base,
                eof,
                exit,
            }) => {
                // A recover request may start after a prefix written by the
                // previous client. Learn the exact starting positions once.
                let sinks = match &mut self.sinks {
                    Some(sinks) => sinks,
                    None => {
                        ensure!(
                            self.requested
                                .iter()
                                .zip(base)
                                .all(|(n, start)| n.is_none_or(|n| n == start)),
                            "server changed requested output position"
                        );
                        self.sinks.insert([
                            Sink::new(io::stdout(), base[0], true)?,
                            match self.remote_stderr.take() {
                                Some(pipe) => Sink::new(pipe, base[1], false)?,
                                None => Sink::new(io::stderr(), base[1], true)?,
                            },
                        ])
                    }
                };
                for (sink, end) in sinks.iter_mut().zip(eof) {
                    sink.eof = sink.eof.or(end);
                }
                self.input.acknowledge(input);
                if input_closed && !self.closed {
                    self.closed = true;
                    self.input = Sender::default();
                    if !io::stdin().is_terminal() {
                        rustix::stdio::dup2_stdin(File::open("/dev/null")?)?;
                    }
                }
                if let ([Some(out), Some(err)], Some(exit)) = (eof, exit) {
                    self.result = Some(([out, err], exit));
                }
            }
            Message::Output(stream, offset, bytes) => {
                if let Some(sinks) = &mut self.sinks {
                    let i = match stream {
                        Output::Stdout => 0,
                        Output::Stderr => 1,
                    };
                    sinks[i].pending.insert(offset, bytes);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn progress(&mut self) -> Result<[u64; 2]> {
        if !self.closed && self.fin.is_none() {
            self.fill()?;
        }
        let Some(sinks) = &mut self.sinks else {
            return Ok([0, 0]);
        };
        for (sink, stream) in sinks.iter_mut().zip(OUTPUTS) {
            sink.pump(stream)?;
        }
        Ok(sinks.each_ref().map(|s| s.committed))
    }

    fn fill(&mut self) -> Result<()> {
        // Never read from a local pipeline until the server has accepted
        // the complete signed argv. Keep the header on frame boundaries.
        while !self.input.full() && self.input.end() < self.header.len() as u64 {
            let rest = &self.header[self.input.end() as usize..];
            self.input.push(&rest[..rest.len().min(MAX_INPUT)]);
        }
        if self.input.base() < self.header.len() as u64 {
            return Ok(());
        }
        self.header = Zeroizing::default();
        let stdin = io::stdin();
        let mut buf = Zeroizing::new([0; MAX_INPUT]);
        while !self.input.full() {
            let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
            match poll(&mut fds, 0u16) {
                Ok(0) | Err(Errno::EINTR) => break,
                Err(e) => return Err(e.into()),
                _ => {}
            }
            match read(stdin.as_raw_fd(), &mut buf[..]) {
                Ok(0) => {
                    self.fin = Some(self.input.end());
                    break;
                }
                Ok(n) => self.input.push(&buf[..n]),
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
    let background_recovery = matches!(request, SessionRequest::Recover(..))
        && nix::unistd::tcgetpgrp(&stdin).is_ok_and(|pg| pg != nix::unistd::getpgrp());
    let _tty = (stdin.is_terminal() && !background_recovery)
        .then(|| client::Tty::enter(stdin.as_fd()))
        .transpose()?;
    let mut streams = Streams {
        header: Zeroizing::new(header),
        input: Sender::default(),
        closed: matches!(request, SessionRequest::Recover(..)),
        fin: None,
        sinks: None,
        remote_stderr,
        requested: match request {
            SessionRequest::Exec(_) => [Some(0); 2],
            SessionRequest::Recover(_, offsets) => offsets,
            _ => bail!("expected a command operation"),
        },
        result: None,
    };
    let (binding, session, key) = match client::authenticate(
        &mut link,
        user,
        identity,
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
    let mut approved = Point { binding, epoch: 0 };
    let mut last_reply = Instant::now();
    let mut next = last_reply;
    let mut sent = None;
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
                    if let Err(error) = streams.receive(message) {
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
        let acks = match shutdown.check().and_then(|_| streams.progress()) {
            Ok(acks) => acks,
            Err(error) => {
                close(&mut link, approved.binding, scope, Message::Cancel);
                return Err(error).context("command interrupted, requested cancellation");
            }
        };
        if let Some((ends, exit)) = streams.result
            && ends == acks
        {
            close(&mut link, approved.binding, scope, Message::Finish(acks));
            return Ok(match exit {
                Exit::Code(code) => code.into(),
                Exit::Signal(sig) => 128 + i32::from(sig),
                Exit::TimedOut => 124,
                Exit::LaunchFailed => 127,
                Exit::IoError => bail!("remote pipe I/O failed"),
            });
        }

        ensure!(
            last_reply.elapsed() < Duration::from_secs(60),
            "no reply for 60 seconds"
        );
        let Some(local) = link.sending_binding() else {
            if now >= next {
                Msg::Ping(random()?).send_on(&mut link, approved.binding)?;
                next = now + RETRY;
            }
            thread::sleep(TURN);
            continue;
        };
        if local != approved.binding {
            approved = continuity::handover(&mut link, session, approved, local, &key, &shutdown)?;
            streams.input.resend();
            next = Instant::now();
            continue;
        }
        let poll = (acks, streams.fin);
        if now >= next || sent != Some(poll) {
            Msg::Pipe(scope, Message::Poll(acks, streams.fin)).send_on(&mut link, local)?;
            sent = Some(poll);
            next = now + RETRY;
        }
        if !streams.closed {
            streams.input.pump(now, |offset, bytes| {
                let msg = Msg::Pipe(scope, Message::Input(offset, bytes));
                Ok(matches!(msg.send_on(&mut link, local)?, Delivery::Sent(_)))
            })?;
        }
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
