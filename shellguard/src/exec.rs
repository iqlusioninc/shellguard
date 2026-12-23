//! Run one program with three independent byte streams.
//!
//! Consider `printf abc | sg host -- wc -c`. The local shell creates
//! the pipe into `sg`. The remote account gets the program `wc` and one
//! argument `-c`, without an intervening shell or pseudo-terminal.
//!
//! 1. The login signs the digest and length of `wc\0-c\0`. A welcome
//!    reserves the command. [`Streams`] sends those six bytes first.
//! 2. Once the server acknowledges that prefix, [`Pipes::fill`] can read
//!    `abc`. Stdin occupies offsets `[6, 9)`. EOF fixes the final offset
//!    at 9. The child sees only the three payload bytes before EOF.
//! 3. The answer starts at stdout offset 0. Each [`Sink`] reports its
//!    own completed writes. A blocked stderr writer need not keep this
//!    answer from reaching the local pipeline.
//! 4. [`run`] returns the result after both writers reach the lengths
//!    reported by the server. The terminal client can skip intermediate
//!    repaints. Here even a single missing byte would change the result.
//!
//! After a disconnect, [recover a named command][recover] with a fresh
//! login. Recovery has no argument prefix, closes stdin, and can resume
//! the two output streams at different positions.
//!
//! [recover]: https://github.com/iqlusioninc/shellguard#collect-a-command-after-a-disconnect

use crate::{
    client::{self, Admission, RETRY, Shutdown, TURN, continuity},
    transport::ClientLink,
};
use anyhow::{Context, Result, bail, ensure};
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, poll},
    unistd::read,
};
use shellguard_client::{jobs::Observer, pipe::Streams};
use shellguard_protocol::{
    Delivery, Hash, LoginReply, MAX_INPUT, Msg, Scope, SessionRequest,
    auth::Identity,
    handover::Point,
    jobs::{JobRef, OBSERVE_SLOT, ObserveMessage, Reply, Request},
    keys::random,
    parse, parse_jobs,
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

/// One bounded queue and one blocking writer per output descriptor.
/// The network thread can keep the link alive while the OS blocks a write.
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

                // Count original bytes. Escaping a single control byte
                // can write several characters but advances the wire
                // offset by exactly one.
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

        // Suppose bytes [20, 40) are queued but the writer has completed
        // only through byte 19. Keep the ACK at 20. Advancing to 40 would
        // let the server discard data still waiting in a local queue.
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

        // A full queue leaves the frame at the head of this stream.
        // The next poll can still drain the other stream and service stdin.
        streams.queue_output(stream, |bytes| {
            match queue.try_send(Zeroizing::new(bytes.to_vec())) {
                Ok(()) => Ok(true),
                Err(TrySendError::Full(_)) => Ok(false),
                Err(TrySendError::Disconnected(_)) => bail!("output pipe closed"),
            }
        })
    }

    fn for_observer(stderr: impl AsFd) -> Result<[Self; 2]> {
        // Diagnostics can follow remote stderr EOF, including a retention
        // gap on stdout. Only stdout may release its standard descriptor.
        Ok([Self::new(io::stdout(), true)?, Self::new(stderr, false)?])
    }

    fn pump_observer(&mut self, observer: &mut Observer, stream: Output) -> Result<()> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        for result in self.writes.try_iter() {
            observer.written(stream, result?)?;
        }
        if observer.output_closed(stream) {
            self.queue = None;
            if self.release_stdio {
                rustix::stdio::dup2_stdout(File::create("/dev/null")?)?;
            }
            return Ok(());
        }
        observer.queue_output(stream, |bytes| {
            match queue.try_send(Zeroizing::new(bytes.to_vec())) {
                Ok(()) => Ok(true),
                Err(TrySendError::Full(_)) => Ok(false),
                Err(TrySendError::Disconnected(_)) => bail!("output pipe closed"),
            }
        })
    }
}

/// A program can emit arbitrary binary data. Keep terminal destinations
/// readable with ASCII escapes. A redirected file receives the original bytes.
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

/// Connect the protocol's byte offsets to the local descriptors. Under
/// `--log-file`, `remote_stderr` holds the original descriptor so remote
/// output and local diagnostics continue to go to separate destinations.
struct Pipes {
    streams: Streams,
    sinks: Option<[Sink; 2]>,
    remote_stderr: Option<File>,
}

impl Pipes {
    fn receive(&mut self, message: Message<'_>) -> Result<()> {
        let closed = self.streams.input_closed();
        self.streams.receive(message)?;

        // Only the first Status establishes both starting positions.
        // In recovery either position may default to the remote base.
        // A later status must never recreate or rewind a local writer.
        if self.sinks.is_none() && self.streams.outputs_ready() {
            self.sinks = Some([
                Sink::new(io::stdout(), true)?,
                match self.remote_stderr.take() {
                    Some(pipe) => Sink::new(pipe, false)?,
                    None => Sink::new(io::stderr(), true)?,
                },
            ]);
        }

        // The remote reader can finish early. Release the local pipe's
        // read end so an upstream producer can observe that closure.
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

        // Read only while there is window space. A zero-timeout poll with
        // no event means "try later". An actual zero-byte read means EOF
        // and fixes the length advertised in future polls.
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

/// Authenticate once and drive a command through its final local writes.
/// A [handover](continuity) preserves the streams. A fresh recovery builds
/// new ones at the negotiated absolute offsets.
pub fn run(
    link: impl Into<ClientLink>,
    user: &str,
    identity: Identity,
    request: SessionRequest,
    header: Vec<u8>,
    remote_stderr: Option<File>,
) -> Result<i32> {
    let mut link = link.into();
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

    // Validate the exact prefix before asking the server to reserve a
    // command. Both execution and recovery use attachment number zero.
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

        // A delayed packet might belong to an earlier handshake, or to
        // an earlier epoch of this attachment. Check both before changing
        // offsets. Limit the burst so local I/O still gets a turn.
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

        // Request cancellation on a local interruption or pipe error.
        // A lost connection alone leaves the job eligible for recovery.
        // In jobs mode Cancel releases the reader and preserves the result.
        if let Err(error) = shutdown.check().and_then(|_| pipes.progress()) {
            close(&mut link, approved.binding, scope, Message::Cancel);
            return Err(error).context(if jobs {
                "collection interrupted, inspect the job before recovering"
            } else {
                "command interrupted, requested cancellation"
            });
        }

        // Exit status may arrive ahead of output. Finish only when both
        // completed write positions equal the reported final lengths.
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

        // A probe can restart transport progress without sending any
        // job data. A new handshake needs a confirmed handover before
        // outstanding frames can travel at their original byte offsets.
        let Some(local) = link.sending_binding() else {
            if pipes.streams.ping_due(elapsed) {
                link.send_on(&Msg::Ping(random()?), approved.binding)?;
            }
            link.wait(TURN)?;
            continue;
        };
        if local != approved.binding {
            approved = continuity::handover(&mut link, session, approved, local, &key, &shutdown)?;
            pipes.streams.resend();
            continue;
        }

        // Hand the sender a positive result only for a real send on the
        // approved channel. Deferred frames stay eligible for retry.
        pipes.streams.pump(elapsed, |message| {
            let msg = Msg::Pipe(scope, message);
            Ok(matches!(link.send_on(&msg, local)?, Delivery::Sent(_)))
        })?;
        link.wait(TURN)?;
    }
}

/// Run a remote command wired to caller-provided pipe descriptors without
/// modifying process stdio or entering terminal raw mode. Used by `sg cp`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_pipes(
    link: impl Into<ClientLink>,
    user: &str,
    identity: Identity,
    request: SessionRequest,
    header: Vec<u8>,
    mut stdin_fd: Option<File>,
    stdout_fd: File,
    stderr_fd: File,
) -> Result<i32> {
    let mut link = link.into();
    let shutdown = Shutdown::listen()?;
    let mut streams = Streams::new(request, header)?;
    let (binding, session, key) =
        match client::authenticate(&mut link, user, &identity, (0, 0), request, Some(&shutdown))? {
            Admission::Attached {
                binding,
                session,
                key,
                number: 0,
            } => (binding, session, key),
            Admission::Reply(LoginReply::Busy) => bail!("listener busy with a shell or command"),
            Admission::Reply(LoginReply::Unavailable) => bail!("command reservation unavailable"),
            _ => bail!("command login refused"),
        };
    drop(identity);

    let mut sinks: Option<[Sink; 2]> = None;
    let mut out_files = Some((stdout_fd, stderr_fd));
    let mut approved = Point { binding, epoch: 0 };
    let start = Instant::now();
    let mut last_reply = start;
    let mut buf = Zeroizing::new([0; MAX_INPUT]);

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
                    streams.receive(message)?;
                    if sinks.is_none()
                        && streams.outputs_ready()
                        && let Some((out, err)) = out_files.take()
                    {
                        sinks = Some([Sink::new(out, false)?, Sink::new(err, false)?]);
                    }
                    if streams.input_closed() {
                        stdin_fd.take();
                    }
                    last_reply = now;
                }
                Some(Msg::Unavailable(s)) if s == scope => {
                    bail!("attachment expired or unavailable")
                }
                _ => {}
            }
        }
        if let Err(error) = shutdown.check() {
            close(&mut link, approved.binding, scope, Message::Cancel);
            return Err(error);
        }
        if streams.can_read() {
            if let Some(ref input) = stdin_fd {
                while streams.can_read() {
                    let mut fds = [PollFd::new(input.as_fd(), PollFlags::POLLIN)];
                    match poll(&mut fds, 0u16) {
                        Ok(0) | Err(Errno::EINTR) => break,
                        Err(e) => return Err(e.into()),
                        _ => {}
                    }
                    match read(input.as_raw_fd(), &mut buf[..]) {
                        Ok(0) => {
                            streams.input(&[])?;
                            stdin_fd.take();
                            break;
                        }
                        Ok(n) => streams.input(&buf[..n])?,
                        Err(Errno::EINTR | Errno::EAGAIN) => break,
                        Err(e) => return Err(e.into()),
                    }
                }
            } else {
                streams.input(&[])?;
            }
        }
        if let Some(ref mut pair) = sinks {
            for (sink, stream) in pair.iter_mut().zip(OUTPUTS) {
                sink.pump(&mut streams, stream)?;
            }
        }
        if let Some((acks, exit)) = streams.finished() {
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
        let elapsed = now.duration_since(start);
        let Some(local) = link.sending_binding() else {
            if streams.ping_due(elapsed) {
                link.send_on(&Msg::Ping(random()?), approved.binding)?;
            }
            link.wait(TURN)?;
            continue;
        };
        if local != approved.binding {
            approved = continuity::handover(&mut link, session, approved, local, &key, &shutdown)?;
            streams.resend();
            continue;
        }
        streams.pump(elapsed, |message| {
            let msg = Msg::Pipe(scope, message);
            Ok(matches!(link.send_on(&msg, local)?, Delivery::Sent(_)))
        })?;
        link.wait(TURN)?;
    }
}

/// Stream command output read-only with a dedicated observer certificate.
/// Interrupts or local sink failures send `Leave` without affecting the job.
pub fn observe(
    link: impl Into<ClientLink>,
    user: &str,
    identity: Identity,
    job: JobRef,
    offsets: [Option<u64>; 2],
    mut remote_stderr: Option<File>,
) -> Result<i32> {
    let mut link = link.into();
    let shutdown = Shutdown::listen()?;
    let stdin = io::stdin();
    let background = nix::unistd::tcgetpgrp(&stdin).is_ok_and(|pg| pg != nix::unistd::getpgrp());
    let _tty = (stdin.is_terminal() && !background)
        .then(|| client::Tty::enter(stdin.as_fd()))
        .transpose()?;
    let request = SessionRequest::Jobs(Request::Observe(job, offsets));
    let mut observer = Observer::new(offsets);
    let mut sinks: Option<[Sink; 2]> = None;
    let (binding, session, key) =
        match client::authenticate(&mut link, user, &identity, (0, 0), request, Some(&shutdown))? {
            Admission::Attached {
                binding,
                session,
                key,
                number: OBSERVE_SLOT,
            } => (binding, session, key),
            Admission::Jobs {
                reply: Reply::ObserveGap(_, [stdout, stderr]),
                ..
            } => {
                bail!("requested offset evicted (first available: stdout={stdout} stderr={stderr})")
            }
            Admission::Reply(LoginReply::Busy) => bail!("another observer is already attached"),
            Admission::Reply(LoginReply::Unavailable) => {
                bail!("job or requested observer offsets unavailable")
            }
            _ => bail!("observer login refused"),
        };
    drop(identity);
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
            match parse_jobs(&packet) {
                Some(Msg::Observe(s, message)) if s == scope => {
                    if let Err(error) = observer.receive(message) {
                        leave_observer(&mut link, approved.binding, scope);
                        return Err(error);
                    }
                    if sinks.is_none() && observer.outputs_ready() {
                        sinks = Some(match remote_stderr.take() {
                            Some(pipe) => Sink::for_observer(pipe)?,
                            None => Sink::for_observer(io::stderr())?,
                        });
                    }
                    last_reply = now;
                }
                Some(Msg::Unavailable(s)) if s == scope => {
                    bail!("observer attachment expired or revoked")
                }
                _ => {}
            }
        }
        let progress = shutdown.check().and_then(|_| {
            if let Some(sinks) = &mut sinks {
                for (sink, stream) in sinks.iter_mut().zip(OUTPUTS) {
                    sink.pump_observer(&mut observer, stream)?;
                }
            }
            Ok(())
        });
        if let Err(error) = progress {
            leave_observer(&mut link, approved.binding, scope);
            return Err(error).context("observer interrupted");
        }
        if let Some(gap) = observer.gap() {
            leave_observer(&mut link, approved.binding, scope);
            let out = gap[0].map_or_else(|| "none".into(), |n| n.to_string());
            let err = gap[1].map_or_else(|| "none".into(), |n| n.to_string());
            bail!("observer fell behind retention (first available: stdout={out} stderr={err})");
        }
        if let Some(truncated) = observer.finished() {
            leave_observer(&mut link, approved.binding, scope);
            if truncated {
                bail!("observed output may be incomplete (job stopped or failed)");
            }
            return Ok(0);
        }
        ensure!(
            last_reply.elapsed() < Duration::from_secs(60),
            "no reply for 60 seconds"
        );
        let elapsed = now.duration_since(start);
        let Some(local) = link.sending_binding() else {
            if observer.ping_due(elapsed) {
                link.send_on(&Msg::Ping(random()?), approved.binding)?;
            }
            link.wait(TURN)?;
            continue;
        };
        if local != approved.binding {
            approved = continuity::handover(&mut link, session, approved, local, &key, &shutdown)?;
            observer.resend();
            continue;
        }
        observer.pump(elapsed, |message| {
            let msg = Msg::Observe(scope, message);
            Ok(matches!(link.send_on(&msg, local)?, Delivery::Sent(_)))
        })?;
        link.wait(TURN)?;
    }
}

fn leave_observer(link: &mut ClientLink, binding: Hash, scope: Scope) {
    let start = Instant::now();
    let mut next = start;
    let msg = Msg::Observe(scope, ObserveMessage::Leave);
    while start.elapsed() < Duration::from_millis(750) {
        if link.tick().is_err() {
            break;
        }
        if Instant::now() >= next {
            if !matches!(
                link.send_on(&msg, binding),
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
                    && matches!(parse_jobs(&data), Some(Msg::Closed(s, _)) if s == scope) =>
            {
                break;
            }
            Err(_) => break,
            _ => {
                let _ = link.wait(TURN);
            }
        }
    }
}

/// Retry the final receipt briefly. Losing it cannot invalidate a result
/// for which we already have both complete streams and the exit reason.
fn close(link: &mut ClientLink, binding: Hash, scope: Scope, message: Message<'_>) {
    let start = Instant::now();
    let mut next = start;
    let msg = Msg::Pipe(scope, message);
    while start.elapsed() < Duration::from_millis(750) {
        if link.tick().is_err() {
            break;
        }
        if Instant::now() >= next {
            if !matches!(
                link.send_on(&msg, binding),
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
            _ => {
                let _ = link.wait(TURN);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn observer_keeps_redirected_stderr_for_diagnostics() -> anyhow::Result<()> {
        let (_, writer) = nix::unistd::pipe()?;
        let [_, stderr] = super::Sink::for_observer(writer)?;
        assert!(!stderr.release_stdio);
        Ok(())
    }

    #[test]
    fn escape_controls_only_on_terminal_destinations() {
        assert_eq!(
            super::terminal_text(b"text\t\x1b]52;c;payload\x07\n\x9b"),
            b"text\t\\x1b]52;c;payload\\x07\n\\x9b"
        );
    }
}
