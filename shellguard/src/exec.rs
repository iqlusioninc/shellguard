//! Run one program with three independent byte streams.
//!
//! Consider `printf abc | sg host -- wc -c`. The local shell creates
//! the pipe into `sg`. The remote account gets the program `wc` and one
//! argument `-c`, without an intervening shell or pseudo-terminal.
//!
//! 1. The login signs the digest and length of `wc\0-c\0`. A welcome
//!    reserves the command. The shared driver sends those six bytes first.
//! 2. Once the server acknowledges that prefix, the local adapter can read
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

use crate::client::{self, Shutdown, input::Input};
use anyhow::{Context, Result, bail};
use shellguard::tokio::{
    Decision, Link,
    pipe::{End, Host, OutputHost},
};
use shellguard_protocol::{
    LoginReply, SessionRequest,
    auth::Identity,
    jobs::{JobRef, Reply},
    pipe::{Exit, Output, WINDOW},
};
use std::{
    fs::File,
    io::{self, IsTerminal, Write},
    os::fd::AsFd,
    sync::{
        Arc,
        mpsc::{self, SyncSender, TrySendError},
    },
    thread,
};
use tokio::sync::Notify;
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
    fn new(fd: impl AsFd, stdio: bool, wake: Arc<Notify>) -> Result<Self> {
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
                let closed = done.send(result.map(|_| bytes.len())).is_err();
                wake.notify_one();
                if closed || failed {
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

    fn for_observer(stderr: impl AsFd, wake: &Arc<Notify>) -> Result<[Self; 2]> {
        // Local diagnostics must still work after observed stderr EOF.
        Ok([
            Self::new(io::stdout(), true, wake.clone())?,
            Self::new(stderr, false, wake.clone())?,
        ])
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
    input: Input,
    sinks: Option<[Sink; 2]>,
    remote_stderr: Option<File>,
    observer: bool,
    wake: Arc<Notify>,
}

impl Pipes {
    fn new(remote_stderr: Option<File>, observer: bool) -> Self {
        Self {
            input: Input::default(),
            sinks: None,
            remote_stderr,
            observer,
            wake: Arc::default(),
        }
    }

    fn sink(&mut self, stream: Output) -> Result<&mut Sink> {
        let sinks = self.sinks.as_mut().context("missing writer")?;
        Ok(match stream {
            Output::Stdout => &mut sinks[0],
            Output::Stderr => &mut sinks[1],
        })
    }
}

impl OutputHost for Pipes {
    fn start(&mut self, _: [u64; 2]) -> Result<()> {
        self.sinks = Some(if self.observer {
            match self.remote_stderr.take() {
                Some(pipe) => Sink::for_observer(pipe, &self.wake)?,
                None => Sink::for_observer(io::stderr(), &self.wake)?,
            }
        } else {
            [
                Sink::new(io::stdout(), true, self.wake.clone())?,
                match self.remote_stderr.take() {
                    Some(pipe) => Sink::new(pipe, false, self.wake.clone())?,
                    None => Sink::new(io::stderr(), true, self.wake.clone())?,
                },
            ]
        });
        Ok(())
    }

    fn enqueue(&mut self, stream: Output, bytes: &[u8]) -> Result<bool> {
        let queue = self.sink(stream)?.queue.as_ref().context("output closed")?;
        match queue.try_send(Zeroizing::new(bytes.to_vec())) {
            Ok(()) => Ok(true),
            Err(TrySendError::Full(_)) => Ok(false),
            Err(TrySendError::Disconnected(_)) => bail!("output pipe closed"),
        }
    }

    fn completed(&mut self, stream: Output) -> Result<usize> {
        // Only writer completions authorize the remote to release bytes.
        let mut count = 0;
        for result in self.sink(stream)?.writes.try_iter() {
            count += result?;
        }
        Ok(count)
    }

    fn close(&mut self, stream: Output) -> Result<()> {
        let sink = self.sink(stream)?;
        sink.queue = None;
        if sink.release_stdio {
            // Release each descriptor independently so a downstream reader
            // can observe EOF while the command still waits for stdin.
            let null = File::create("/dev/null")?;
            match stream {
                Output::Stdout => rustix::stdio::dup2_stdout(null)?,
                Output::Stderr => rustix::stdio::dup2_stderr(null)?,
            }
        }
        Ok(())
    }

    async fn ready(&mut self, stdin: bool) -> Result<()> {
        tokio::select! {
            result = self.input.ready(), if stdin => result,
            () = self.wake.notified() => Ok(()),
        }
    }
}

impl Host for Pipes {
    fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        self.input.read(buf)
    }

    fn input_closed(&mut self) -> Result<()> {
        self.input = Input::default();
        if !io::stdin().is_terminal() {
            rustix::stdio::dup2_stdin(File::open("/dev/null")?)?;
        }
        Ok(())
    }
}

/// Authenticate once and drive a command through its final local writes.
/// A handover preserves the streams. A fresh recovery builds
/// new ones at the negotiated absolute offsets.
pub async fn run(
    open: impl Future<Output = Result<Link>>,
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

    let link = shutdown.opening(open).await?;
    let command = match link
        .command(
            request,
            header,
            shutdown.stop.clone(),
            move |binding, nonce, op| identity.sign(binding, nonce, user, op),
        )
        .await?
    {
        Decision::Attached(command) => command,
        Decision::Reply(LoginReply::Busy) => bail!("listener busy with a shell or command"),
        Decision::Reply(LoginReply::Unavailable) => {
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
    let jobs = matches!(request, SessionRequest::Jobs(_));
    let result = command.run(&mut Pipes::new(remote_stderr, false)).await;
    let exit = if shutdown.stop.is_cancelled() {
        result.context(if jobs {
            "collection interrupted, inspect the job before recovering"
        } else {
            "command interrupted, check job state before retrying"
        })?
    } else {
        result?
    };
    Ok(match exit {
        Exit::Code(code) => code.into(),
        Exit::Signal(sig) => 128 + i32::from(sig),
        Exit::TimedOut => 124,
        Exit::LaunchFailed => 127,
        Exit::IoError if jobs => {
            bail!("output may be incomplete (stopped or remote pipe I/O failed)")
        }
        Exit::IoError => bail!("remote pipe I/O failed"),
    })
}

/// Stream command output read-only with a dedicated observer certificate.
/// Interrupts or local sink failures send `Leave` without affecting the job.
pub async fn observe(
    open: impl Future<Output = Result<Link>>,
    user: &str,
    identity: Identity,
    job: JobRef,
    offsets: [Option<u64>; 2],
    remote_stderr: Option<File>,
) -> Result<i32> {
    let shutdown = Shutdown::listen()?;
    let stdin = io::stdin();
    let background = nix::unistd::tcgetpgrp(&stdin).is_ok_and(|pg| pg != nix::unistd::getpgrp());
    let _tty = (stdin.is_terminal() && !background)
        .then(|| client::Tty::enter(stdin.as_fd()))
        .transpose()?;
    let link = shutdown.opening(open).await?;
    let observer = match link
        .observe(
            job,
            offsets,
            shutdown.stop.clone(),
            move |binding, nonce, op| identity.sign(binding, nonce, user, op),
        )
        .await?
    {
        Decision::Attached(observer) => observer,
        Decision::Reply(LoginReply::Jobs(Reply::ObserveGap(actual, [stdout, stderr])))
            if job == actual =>
        {
            bail!("requested offset evicted (first available: stdout={stdout} stderr={stderr})")
        }
        Decision::Reply(LoginReply::Busy) => bail!("another observer is already attached"),
        Decision::Reply(LoginReply::Unavailable) => {
            bail!("job or requested observer offsets unavailable")
        }
        _ => bail!("observer login refused"),
    };
    let (end, [stdout, stderr]) = observer
        .run_with_offsets(&mut Pipes::new(remote_stderr, true))
        .await?;
    match end {
        End::Complete => Ok(0),
        End::Incomplete => bail!("observed output may be incomplete (job stopped or failed)"),
        End::Gap(gap) => {
            let out = gap[0].map_or_else(|| "none".into(), |n| n.to_string());
            let err = gap[1].map_or_else(|| "none".into(), |n| n.to_string());
            bail!(
                "observer fell behind retention (first available stdout={out} stderr={err}, committed stdout={stdout} stderr={stderr})"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn observer_keeps_redirected_stderr_for_diagnostics() -> anyhow::Result<()> {
        let (_, writer) = nix::unistd::pipe()?;
        let [_, stderr] = super::Sink::for_observer(writer, &Default::default())?;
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
