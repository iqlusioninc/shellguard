//! Attach a signed command to its Unix worker and the listener's grant.
//! The reusable server tracks the three streams across handovers.
//!
//! A terminal can replace an obsolete frame. A client writing an archive
//! to a file needs a different contract. Missing even one byte matters.
//! [`CommandJob`] supplies offsets, bounded windows, retries, and separate
//! end positions for stdout and stderr. This module implements its
//! [`Process`] interface using nonblocking [`Pipes`].
//!
//! # What starts a process?
//!
//! * In ordinary mode [`Job::new`] reserves time and space. The initial
//!   bytes of the input stream encode the argument vector. [`Job::poll`]
//!   can launch once that prefix matches the signed length and digest.
//!   The following bytes feed the child's stdin.
//! * In jobs mode [`Job::staged_with_observer_log`] reserves the same budget. A separate
//!   upload supplies argv. Only [`Job::start_staged`] can consume it,
//!   and the new process sees stdin close.
//!
//! Both routes eventually call [`Pipes::start`]. Command execution, the
//! two output EOFs, and the reader's acknowledgments can happen at
//! different times. Track each independently.

use crate::{
    handshake::Validity,
    pipe_worker::{self, Pipes, Startup},
    reactor::Interests,
    worker::Reaper,
};
use anyhow::{Context, Result};
use shellguard_protocol::{
    SessionName,
    auth::Owner,
    jobs::{ObserveMessage, State},
    pipe::{self, Exit, Message, Output},
};
use shellguard_server::pipe::{
    Job as CommandJob, ObserveOpen, ObserveReceipt, Observer, Process, Receipt, Transfer,
};
use std::{
    io::{self, ErrorKind, Read, Write},
    time::{Duration, Instant},
};

/// One command's portable state and the listener's view of its lifetime.
/// `origin` times retransmissions. `contact` records reader activity.
/// The [absolute worker deadline](Self::deadline) runs on [`pipe_worker::now`].
pub(crate) struct Job {
    pub owner: Owner,
    pub contact: Instant,
    state: CommandJob<Pipes>,
    reaper: Reaper,
    origin: Instant,
    retention: Retention,
}

// A disconnected staged command may run longer than the entire output
// retention interval. Keep its deadline independent of viewer activity.
enum Retention {
    Contact,
    AwaitCompletion,
    Completed(Instant),
}

impl Job {
    pub fn new(owner: Owner, spec: pipe::Command, reaper: Reaper) -> Result<Self> {
        // Keep the worker's suspend-aware clock distinct from the listener's
        // contact, heartbeat, and retransmission timers.
        Ok(Self::reserved(
            owner,
            CommandJob::new(spec, pipe_worker::now()?)?,
            reaper,
        ))
    }

    pub fn staged_with_observer_log(
        owner: Owner,
        spec: pipe::Command,
        reaper: Reaper,
        observe_bytes: usize,
    ) -> Result<Self> {
        let state = CommandJob::staged_with_observer_log(spec, pipe_worker::now()?, observe_bytes)?;
        let mut job = Self::reserved(owner, state, reaper);
        job.retention = Retention::AwaitCompletion;
        Ok(job)
    }

    fn reserved(owner: Owner, state: CommandJob<Pipes>, reaper: Reaper) -> Self {
        let origin = Instant::now();
        Self {
            owner,
            contact: origin,
            state,
            reaper,
            origin,
            retention: Retention::Contact,
        }
    }

    pub fn deadline(&self) -> Duration {
        self.state.deadline()
    }

    /// Keep the worker clock domain all the way to the wake source.
    pub fn running_deadline(&self) -> Option<Duration> {
        (!self.complete()).then(|| self.deadline())
    }

    pub fn send_deadline(&self) -> Instant {
        self.origin + self.state.send_deadline()
    }

    pub fn observer_deadline(&self, observer: &Observer) -> Instant {
        self.origin + self.state.observer_deadline(observer)
    }

    /// A hint only. The next poll checks the grant before accepting input.
    /// Never watch a full output window or an idle stdin. Either could
    /// remain ready indefinitely while the peer stops acknowledging data.
    pub fn interests(&mut self, wait: &mut Interests, allow_input: bool) -> io::Result<()> {
        let input = allow_input && self.state.pending_input();
        let outputs = pipe::OUTPUTS.map(|stream| self.state.can_read(stream));
        let Some(pipes) = self.state.process_mut() else {
            return Ok(());
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        pipes.watch_slot(wait)?;
        #[cfg(windows)]
        pipes.watch_exit(wait)?;
        if input && let Some(stdin) = &pipes.stdin {
            wait.writable(stdin)?;
        }
        for (watch, pipe) in outputs.into_iter().zip([&pipes.stdout, &pipes.stderr]) {
            if watch && let Some(pipe) = pipe {
                wait.readable(pipe)?;
            }
        }
        Ok(())
    }

    pub fn inspection(&self) -> State {
        let (status, sent, end, termination) = self.state.inspection();
        State::Command(status, sent, end, termination)
    }

    pub fn request_stop(&mut self) {
        self.state.request_stop();
        self.note_completion();
    }

    /// A terminal result with two final lengths is ready. On a local
    /// abort, each length covers only the prefix we managed to retain.
    /// The client may still need to recover and write those bytes.
    pub fn complete(&self) -> bool {
        self.state.status().exit.is_some()
    }

    pub fn start_staged(&mut self, argv: &[u8], grant: &Validity) {
        if self.state.start_staged(
            argv,
            pipe_worker::now,
            || grant.live(),
            |spec, argv, deadline| Self::launch(&self.reaper, spec, argv, grant, deadline),
        ) {
            self.contact = Instant::now();
        }
    }

    // Use the same absolute deadline for admission and dispatch. Arming
    // still requires a live grant, the complete argv and a fresh monitor ACK.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub fn fits_slot(&self) -> bool {
        self.reaper.allows_deadline(self.state.deadline())
    }

    pub fn abandoned(&self) -> bool {
        self.abandoned_at(Instant::now())
    }

    fn abandoned_at(&self, now: Instant) -> bool {
        self.abandonment_deadline().is_some_and(|at| now >= at)
    }

    /// A staged command may finish without a reader. Give the owner
    /// the full collection interval from completion or the last
    /// contact, whichever was later. Inspection leaves both unchanged.
    pub fn abandonment_deadline(&self) -> Option<Instant> {
        let last = match self.retention {
            Retention::Contact => self.contact,
            Retention::AwaitCompletion => return None,
            Retention::Completed(at) => self.contact.max(at),
        };
        last.checked_add(self.state.quiet_limit()?)
    }

    pub fn close_input(&mut self) {
        self.state.close_input();
    }

    /// Recover stdout and stderr together. The portable state checks
    /// both positions before freeing either prefix. A fresh login cannot
    /// safely resume stdin in the middle of a write.
    pub fn recover(&mut self, id: SessionName, offsets: [Option<u64>; 2]) -> bool {
        if !self.state.recover(id, offsets) {
            return false;
        }
        self.contact = Instant::now();
        true
    }

    /// Return true only for explicit cancellation or a complete receipt.
    pub fn receive(&mut self, msg: Message<'_>) -> bool {
        match self.state.receive(msg) {
            Receipt::Contact => self.contact = Instant::now(),
            Receipt::Ignored => (),
            Receipt::Close => return true,
        }
        false
    }

    fn launch(
        reaper: &Reaper,
        spec: pipe::Command,
        argv: &[u8],
        grant: &Validity,
        deadline: Duration,
    ) -> Result<Option<Pipes>> {
        // The worker repeats the grant, deadline, and argv checks.
        // Only a positive refusal rules out execution after dispatch.
        match Pipes::start(reaper, spec, argv, grant, deadline)? {
            Startup::Started(pipes) => Ok(Some(pipes)),
            Startup::Failed => Ok(None),
        }
    }

    /// Supply live time and permission checks as callbacks. Repeated
    /// writes or process setup may cross the boundary observed on entry.
    pub fn poll(&mut self, grant: Option<&Validity>) {
        self.state.poll(
            pipe_worker::now,
            || grant.is_some_and(Validity::live),
            |spec, argv, deadline| {
                let grant = grant.context("missing command grant")?;
                Self::launch(&self.reaper, spec, argv, grant, deadline)
            },
        );
        self.note_completion();
    }

    fn note_completion(&mut self) {
        // Both final lengths must be known. If a full output window
        // stalls collection, poll still enforces the original deadline.
        if matches!(self.retention, Retention::AwaitCompletion) && self.complete() {
            self.retention = Retention::Completed(Instant::now());
        }
    }

    pub fn send(&mut self, send: impl FnMut(Message<'_>) -> Result<bool>) -> Result<()> {
        self.state.send(self.origin.elapsed(), send)
    }

    pub fn observe_ends(&self) -> [u64; 2] {
        self.state.observe_ends()
    }

    pub fn observe_open(&self, floor: [u64; 2], offsets: [Option<u64>; 2]) -> ObserveOpen {
        self.state.observe_open(floor, offsets)
    }

    pub fn observe_receive(
        &self,
        observer: &mut Observer,
        msg: ObserveMessage<'_>,
    ) -> ObserveReceipt {
        self.state.observe_receive(observer, msg)
    }

    pub fn observe_send(
        &self,
        observer: &mut Observer,
        send: impl FnMut(ObserveMessage<'_>) -> Result<bool>,
    ) -> Result<()> {
        self.state
            .observe_send(observer, self.origin.elapsed(), send)
    }
}

/// Translate kernel progress into the portable stream model. A short
/// transfer advances exactly one cursor. A busy pipe leaves it unchanged.
/// Closing the control socket on drop asks the worker to clean up. Only
/// the worker owns the child wait and knows when the leader was reaped.
impl Process for Pipes {
    fn write(&mut self, bytes: &[u8]) -> Result<Transfer> {
        let Some(stdin) = &mut self.stdin else {
            return Ok(Transfer::Closed);
        };
        match stdin.write(bytes) {
            Ok(0) => anyhow::bail!("short pipe write"),
            Ok(n) => Ok(Transfer::Progress(n)),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(Transfer::Pending)
            }
            Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(Transfer::Closed),
            Err(e) => Err(e.into()),
        }
    }

    fn close_input(&mut self) {
        self.stdin.take();
    }

    fn read(&mut self, stream: Output, buf: &mut [u8]) -> Result<Transfer> {
        let pipe = match stream {
            Output::Stdout => &mut self.stdout,
            Output::Stderr => &mut self.stderr,
        };
        let Some(reader) = pipe else {
            return Ok(Transfer::Closed);
        };

        // EOF on stderr says nothing about stdout. Drop only this
        // descriptor and let the other stream and exit check continue.
        match reader.read(buf) {
            Ok(0) => {
                pipe.take();
                Ok(Transfer::Closed)
            }
            Ok(n) => Ok(Transfer::Progress(n)),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(Transfer::Pending)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn try_wait(&mut self) -> Result<Option<Exit>> {
        Pipes::try_wait(self)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs::File, os::fd::AsFd};

    #[test]
    fn inspecting_staged_output_neither_starts_nor_extends_retention() -> Result<()> {
        let (spec, argv) = pipe::Command::encode("result".parse().unwrap(), &["cat".into()], 600)?;
        let mut job =
            Job::staged_with_observer_log(Owner::Sha256([1; 32]), spec, Reaper::default(), 0)?;
        let deadline = job.deadline();
        assert!(job.running_deadline().is_some());
        let quiet = Duration::from_secs(300);
        assert_eq!(job.abandonment_deadline(), None);
        assert!(!job.abandoned_at(job.contact + quiet));
        job.start_staged(&argv, &Validity(0..1));
        job.poll(None);
        assert!(job.running_deadline().is_none());
        let Retention::Completed(completed) = job.retention else {
            panic!("launch refusal must finish both output streams");
        };
        let contact = job.contact;
        let before = job.inspection();
        assert!(
            matches!(before, State::Command(s, _, _, None) if s.exit == Some(Exit::LaunchFailed))
        );
        job.request_stop();
        assert_eq!(job.inspection(), before);
        job.start_staged(&argv, &Validity(0..u64::MAX));
        job.poll(None);
        assert_eq!(job.contact, contact);
        assert_eq!(job.deadline(), deadline);
        assert_eq!(job.abandonment_deadline(), Some(completed + quiet));
        assert!(!job.abandoned_at(completed + quiet - Duration::from_secs(1)));
        assert!(job.abandoned_at(completed + quiet));
        job.contact = completed + Duration::from_secs(1);
        assert!(!job.abandoned_at(completed + quiet));
        assert!(job.abandoned_at(job.contact + quiet));
        Ok(())
    }

    #[tokio::test]
    async fn writable_stdin_still_requires_authority_and_detached_output_wakes() -> Result<()> {
        use std::future::pending;
        use tokio::time::timeout;

        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        crate::worker::executable()?;
        let (spec, argv) = pipe::Command::encode("echo".parse().unwrap(), &["cat".into()], 20)?;
        let mut job = Job::new(Owner::Sha256([1; 32]), spec, Reaper::default())?;
        let grant = Validity(0..u64::MAX);
        job.receive(Message::Input(0, &argv));
        job.poll(Some(&grant));
        let offset = u64::from(spec.length);
        assert!(job.state.process_mut().is_some());
        job.receive(Message::Input(offset, b"x"));
        let limit = Duration::from_secs(5);
        let mut wait = Interests::default();
        job.interests(&mut wait, true)?;
        timeout(limit, wait.wait(pending())).await??;
        // A wake conveys no permission to keep writing on a stale grant.
        job.poll(None);
        assert_eq!(job.state.status().input, offset);
        job.poll(Some(&grant));
        assert_eq!(job.state.status().input, offset + 1);
        // cat may already have replied during the write turn. Otherwise
        // wait on the pipe, with no UDP traffic or periodic poll.
        timeout(limit, async {
            while job.observe_ends()[0] == 0 {
                let mut wait = Interests::default();
                job.interests(&mut wait, false)?;
                wait.wait(pending()).await?;
                job.poll(None);
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        assert_eq!(job.observe_ends(), [1, 0]);
        Ok(())
    }

    #[test]
    fn deadline_wakes_a_stopped_command_worker() -> Result<()> {
        use crate::pipe_worker::tests::{expect_eof, stop_worker};

        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }
        crate::worker::executable()?;
        let (spec, argv) =
            pipe::Command::encode("clock".parse().unwrap(), &["sleep".into(), "10".into()], 20)?;
        let mut job = Job::new(Owner::Sha256([1; 32]), spec, Reaper::default())?;
        let grant = Validity(0..u64::MAX);
        job.receive(Message::Input(0, &argv));
        job.poll(Some(&grant));
        let pipes = job.state.process_mut().expect("command started");
        let mut stdout = File::from(
            pipes
                .stdout
                .as_ref()
                .unwrap()
                .as_fd()
                .try_clone_to_owned()?,
        );
        stop_worker(pipes)?;

        // A silent, running command still holds the write end open.
        assert_eq!(
            stdout.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );

        // Expire only the listener's deadline. The stopped worker still has
        // its original budget, so it must wake up and act on control EOF.
        let deadline = job.state.deadline();
        job.state.poll(
            || Ok(deadline),
            || grant.live(),
            |_, _, _| unreachable!("command already launched"),
        );
        assert_eq!(job.state.status().exit, Some(Exit::TimedOut));

        // Check for EOF before the reaper can escalate a stalled shutdown.
        expect_eof(stdout)
    }

    #[test]
    fn a_command_deadline_survives_a_stalled_pty_and_an_idle_listener() -> Result<()> {
        use crate::worker::Worker;
        use std::{process::Command, thread, time::Duration};

        if nix::unistd::Uid::effective().is_root() {
            return Ok(());
        }

        // The first lookup can build sgd. Finish that before starting
        // either the stalled worker's sleep or the command deadline.
        crate::worker::executable()?;

        let reaper = Reaper::default();
        // This worker acknowledges startup but ignores control EOF. Bound
        // the delay even if teardown regresses to waiting synchronously.
        let mut slow = Command::new("/bin/sh");
        slow.args(["-c", r"printf '\000\000\000\001' >&0; exec sleep 4"]);
        let tty = nix::pty::openpty(None, None)?;
        let worker = Worker::start(slow, tty.slave, &reaper)?;

        let (spec, argv) = pipe::Command::encode(
            "clock".parse().unwrap(),
            &[
                "/bin/sh".into(),
                "-c".into(),
                "printf before; sleep 2; printf after".into(),
            ],
            1,
        )?;
        let mut job = Job::new(Owner::Sha256([1; 32]), spec, reaper.clone())?;
        job.receive(Message::Input(0, &argv));
        // The first poll can move the first write into the retransmission
        // window. Count those bytes as well as the ones still in the pipe.
        job.poll(Some(&Validity(0..u64::MAX)));
        let mut bytes = Vec::new();
        job.send(|msg| {
            if let Message::Output(Output::Stdout, _, data) = msg {
                bytes.extend_from_slice(data);
            }
            Ok(true)
        })?;
        let pipes = job.state.process_mut().expect("command started");
        let start = Instant::now();
        drop(worker);
        assert!(start.elapsed() < Duration::from_secs(1));

        // Do not poll the job or reaper. Inspect the worker's own result
        // and the actual pipe after both writes would have run. A late
        // timeout synthesized by the listener cannot satisfy either check.
        thread::sleep(Duration::from_millis(2200));
        assert_eq!(pipes.try_wait()?, Some(Exit::TimedOut));
        let mut stdout = pipes.stdout.take().unwrap();
        stdout.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"before");
        reaper.poll();
        Ok(())
    }

    #[test]
    fn launch_requires_a_live_grant_and_the_original_vector() -> Result<()> {
        let name = "task".parse().unwrap();
        let (spec, mut args) = pipe::Command::encode(name, &["true".into()], 10)?;
        let mut job = Job::new(Owner::Sha256([0; 32]), spec, Reaper::default())?;
        args[0] ^= 1;
        job.receive(Message::Input(0, &args));
        job.poll(Some(&Validity(0..1)));
        assert_eq!(job.state.status().input, 0);
        assert!(job.state.process_mut().is_none());
        job.poll(Some(&Validity(0..u64::MAX)));
        assert_eq!(job.state.status().exit, Some(Exit::LaunchFailed));
        assert!(job.state.process_mut().is_none());
        Ok(())
    }
}
