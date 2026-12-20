//! One authenticated, non-PTY command. Keep the pipes and the unacknowledged
//! suffix of each stream across handovers. Never spool an unbounded result.

use crate::{
    handshake::Validity,
    pipe_worker::{self, Pipes, Startup},
    worker::Reaper,
};
use anyhow::{Context, Result, ensure};
use shellguard_protocol::{
    MAX_INPUT, SessionName,
    auth::Owner,
    pipe::{self, Exit, Message, OUTPUTS, Receiver, Sender, Status},
};
use std::{
    io::{ErrorKind, Read, Write},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const RETENTION: Duration = Duration::from_secs(300);
const HEARTBEAT: Duration = Duration::from_millis(180);

pub(crate) struct Job {
    pub owner: Owner,
    pub contact: Instant,
    spec: pipe::Command,
    header: Zeroizing<Vec<u8>>,
    input: Receiver,
    written: usize,
    fin: Option<u64>,
    child: Option<Pipes>,
    reaper: Reaper,
    deadline: Duration,
    output: [Sender; 2],
    eof: [Option<u64>; 2],
    exit: Option<Exit>,
    last: Option<(Status, Instant)>,
}

impl Job {
    pub fn new(owner: Owner, spec: pipe::Command, reaper: Reaper) -> Result<Self> {
        // Charge argument transfer to the same absolute deadline as execution.
        let deadline = pipe_worker::now()?
            .checked_add(Duration::from_secs(spec.seconds.into()))
            .context("command deadline overflow")?;
        Ok(Self {
            owner,
            contact: Instant::now(),
            spec,
            header: Zeroizing::default(),
            input: Receiver::default(),
            written: 0,
            fin: None,
            child: None,
            reaper,
            deadline,
            output: Default::default(),
            eof: [None; 2],
            exit: None,
            last: None,
        })
    }

    // Use the same absolute deadline for admission and dispatch. Arming
    // still requires a live grant, the complete argv and a fresh monitor ACK.
    #[cfg(target_os = "linux")]
    pub fn fits_slot(&self) -> bool {
        self.reaper.allows_deadline(self.deadline)
    }

    pub fn abandoned(&self) -> bool {
        // A short deadline can produce TimedOut even when the Welcome
        // was lost. Only a complete argv can have reached launch. The input
        // cursor survives close_input, a timeout, and child reaping.
        let limit = if self.input.offset() < u64::from(self.spec.length) {
            Duration::from_secs(15)
        } else {
            RETENTION
        };
        self.contact.elapsed() >= limit
    }

    pub fn close_input(&mut self) {
        if let Some(child) = &mut self.child {
            child.stdin.take();
        }
        self.input = Receiver::starting_at(self.input.offset());
    }

    /// A new client can resume only bytes still held for this job. Validate
    /// both cursors before discarding anything. A new local stdin cannot
    /// safely replay an uncertain partial write from the previous client.
    pub fn recover(&mut self, id: SessionName, offsets: [Option<u64>; 2]) -> bool {
        if self.spec.id != id
            || self.input.offset() < u64::from(self.spec.length)
            || self.child.is_none() && self.exit.is_none()
            || self
                .output
                .iter()
                .zip(offsets)
                .any(|(s, n)| n.is_some_and(|n| !s.can_resume(n)))
        {
            return false;
        }
        for (stream, offset) in self.output.iter_mut().zip(offsets) {
            if let Some(n) = offset {
                stream.acknowledge(n);
            }
            stream.resend();
        }
        self.close_input();
        self.last = None;
        self.contact = Instant::now();
        true
    }

    fn status(&self) -> Status {
        Status {
            input: self.input.offset(),
            input_closed: self.exit.is_some()
                || self.child.as_ref().is_some_and(|c| c.stdin.is_none()),
            base: self.output.each_ref().map(Sender::base),
            eof: self.eof,
            exit: self.exit.filter(|_| self.eof.iter().all(Option::is_some)),
        }
    }

    /// Return true only for explicit cancellation or a complete receipt.
    pub fn receive(&mut self, msg: Message<'_>) -> bool {
        match msg {
            Message::Input(offset, bytes) => {
                if !self.status().input_closed {
                    self.input.insert(offset, bytes);
                }
            }
            Message::Poll(acks, fin) => {
                for (stream, ack) in self.output.iter_mut().zip(acks) {
                    stream.acknowledge(ack);
                }
                if let Some(end) = fin
                    && end >= self.input.offset().max(self.spec.length.into())
                {
                    self.fin.get_or_insert(end);
                }
            }
            Message::Finish(acks) => {
                return self.exit.is_some()
                    && self.eof == acks.map(Some)
                    && self.output.iter().zip(acks).all(|(s, n)| s.can_resume(n));
            }
            Message::Cancel => return true,
            Message::Status(_) | Message::Output(..) => return false,
        }
        self.contact = Instant::now();
        false
    }

    fn launch(&mut self, grant: &Validity) -> Result<(), Exit> {
        // Reject an invalid vector before allocating a worker. The worker
        // checks the same signed bytes and certificate bounds at exec.
        let _ = self
            .spec
            .decode(&self.header)
            .map_err(|_| Exit::LaunchFailed)?;
        // Once dispatched, a lost reply cannot rule out execution, even
        // for a local worker. Only an explicit refusal means launch failed.
        let pipes = match Pipes::start(&self.reaper, self.spec, &self.header, grant, self.deadline)
        {
            Ok(Startup::Started(pipes)) => pipes,
            Ok(Startup::Failed) => return Err(Exit::LaunchFailed),
            Err(_) => return Err(Exit::IoError),
        };
        self.child = Some(pipes);
        self.header = Zeroizing::default();
        Ok(())
    }

    fn write(&mut self, grant: &Validity) -> Result<()> {
        while let Some(bytes) = self.input.front() {
            ensure!(pipe_worker::now()? < self.deadline, "expired command");
            if !grant.live() {
                return Ok(());
            }
            let end = self.input.offset() + bytes.len() as u64;
            ensure!(self.fin.is_none_or(|n| end <= n), "input beyond EOF");
            if self.child.is_none() {
                ensure!(end <= self.spec.length.into(), "invalid argv boundary");
                self.header.extend_from_slice(bytes);
                self.input.advance();
                if end == self.spec.length.into()
                    && let Err(exit) = self.launch(grant)
                {
                    self.stop(self.deadline_failure().unwrap_or(exit));
                    return Ok(());
                }
                continue;
            }
            let Some(stdin) = self.child.as_mut().and_then(|c| c.stdin.as_mut()) else {
                break;
            };
            match stdin.write(&bytes[self.written..]) {
                Ok(0) => anyhow::bail!("short pipe write"),
                Ok(n) => self.written += n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    break;
                }
                Err(e) if e.kind() == ErrorKind::BrokenPipe => {
                    self.close_input();
                    break;
                }
                Err(e) => return Err(e.into()),
            }
            if self.written < bytes.len() {
                break;
            }
            self.input.advance();
            self.written = 0;
        }
        if self.fin == Some(self.input.offset()) {
            self.close_input();
        }
        Ok(())
    }

    fn deadline_failure(&self) -> Option<Exit> {
        match pipe_worker::now() {
            Ok(now) if now < self.deadline => None,
            Ok(_) => Some(Exit::TimedOut),
            Err(_) => Some(Exit::IoError),
        }
    }

    pub fn poll(&mut self, grant: Option<&Validity>) {
        if self.exit.is_some() && self.eof.iter().all(Option::is_some) {
            return;
        }
        if let Some(exit) = self.deadline_failure() {
            self.stop(exit);
            return;
        }
        if let Some(grant) = grant
            && !self.status().input_closed
            && self.write(grant).is_err()
        {
            let failure = if self.child.is_some() {
                Exit::IoError
            } else {
                Exit::LaunchFailed
            };
            self.stop(self.deadline_failure().unwrap_or(failure));
            return;
        }
        if self.drain().is_err() {
            self.stop(Exit::IoError);
        }
    }

    fn drain(&mut self) -> Result<()> {
        let Some(child) = &mut self.child else {
            return Ok(());
        };
        // The process and its two writers have independent lifetimes. Even
        // after wait reports exit there may be data in either kernel pipe.
        drain(&mut child.stdout, &mut self.output[0], &mut self.eof[0])?;
        drain(&mut child.stderr, &mut self.output[1], &mut self.eof[1])?;
        if self.exit.is_none()
            && let Some(status) = child.try_wait()?
        {
            child.stdin.take();
            self.exit = Some(status);
        }
        Ok(())
    }

    pub fn send(&mut self, mut send: impl FnMut(Message<'_>) -> Result<bool>) -> Result<()> {
        let now = Instant::now();
        let status = self.status();
        if self
            .last
            .is_none_or(|(prev, at)| status != prev || now.duration_since(at) >= HEARTBEAT)
            && send(Message::Status(status))?
        {
            self.last = Some((status, now));
        }
        for (stream, name) in self.output.iter_mut().zip(OUTPUTS) {
            stream.pump(now, |offset, bytes| {
                send(Message::Output(name, offset, bytes))
            })?;
        }
        Ok(())
    }

    fn stop(&mut self, reason: Exit) {
        // Closing the private control socket cancels the worker. Only it
        // owns the process group and can tell whether its leader was reaped.
        self.child.take();
        self.header = Zeroizing::default();
        self.exit = Some(reason);
        self.eof = self.output.each_ref().map(|s| Some(s.end()));
    }
}

fn drain<R: Read>(pipe: &mut Option<R>, queue: &mut Sender, eof: &mut Option<u64>) -> Result<()> {
    let Some(reader) = pipe else { return Ok(()) };
    let mut buf = Zeroizing::new([0; MAX_INPUT]);
    while !queue.full() {
        match reader.read(&mut buf[..]) {
            Ok(0) => {
                *eof = Some(queue.end());
                pipe.take();
                break;
            }
            Ok(n) => queue.push(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_timeout_does_not_extend_an_incomplete_launch() -> Result<()> {
        let name = "missing".parse().unwrap();
        let (spec, _) = pipe::Command::encode(name, &["true".into()], 1)?;
        let mut job = Job::new(Owner::Sha256([1; 32]), spec, Reaper::default())?;
        // No confirmation or input arrived. Tick just after the 1-second timeout,
        // and then age the clock past the 15-second lost-Welcome limit.
        job.deadline = pipe_worker::now()?;
        job.poll(None);
        assert_eq!(job.exit, Some(Exit::TimedOut));
        assert!(!job.recover(name, [None; 2]));
        job.contact -= Duration::from_secs(16);
        assert!(
            job.abandoned(),
            "never launched, retained with {:?}",
            job.exit
        );
        Ok(())
    }

    #[test]
    fn argument_transfer_does_not_restart_the_runtime_budget() -> Result<()> {
        let name = "slow".parse().unwrap();
        let (spec, argv) = pipe::Command::encode(name, &["true".into()], 60)?;
        let mut job = Job::new(Owner::Sha256([1; 32]), spec, Reaper::default())?;
        let grant = Validity(0..u64::MAX);
        job.receive(Message::Input(0, &argv[..1]));
        job.poll(Some(&grant));
        assert_eq!(job.input.offset(), 1);

        // The suspended interval consumes the remaining budget before the
        // last fragment arrives. A fresh duration at dispatch would run it.
        job.deadline = pipe_worker::now()?;
        job.receive(Message::Input(1, &argv[1..]));
        job.poll(Some(&grant));
        assert_eq!(job.exit, Some(Exit::TimedOut));
        assert!(job.child.is_none());
        assert_eq!(job.input.offset(), 1);
        assert!(!job.recover(name, [None; 2]));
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
        job.write(&grant)?;
        let pipes = job.child.as_ref().expect("command started");
        let mut stdout = pipes.stdout.as_ref().unwrap().try_clone()?;
        stop_worker(pipes)?;

        // A silent, running command still holds the write end open.
        assert_eq!(
            stdout.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );

        // Expire only the listener's deadline. The stopped worker still has
        // its original budget, so it must wake up and act on control EOF.
        job.deadline = pipe_worker::now()?;
        job.poll(Some(&grant));
        assert_eq!(job.status().exit, Some(Exit::TimedOut));

        // Check for EOF before the reaper can escalate a stalled shutdown.
        expect_eof(stdout)
    }

    #[test]
    fn a_command_deadline_survives_a_stalled_pty_and_an_idle_listener() -> Result<()> {
        use crate::worker::Worker;
        use std::{process::Command, thread};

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
        // Launch without draining. A full poll can already have moved
        // the first write into the retransmission window.
        job.write(&Validity(0..u64::MAX))?;
        let mut pipes = job.child.take().expect("command started");
        let start = Instant::now();
        drop(worker);
        assert!(start.elapsed() < Duration::from_secs(1));

        // Do not poll the job or reaper. Inspect the worker's own result
        // and the actual pipe after both writes would have run. A late
        // timeout synthesized by the listener cannot satisfy either check.
        thread::sleep(Duration::from_millis(2200));
        assert_eq!(pipes.try_wait()?, Some(Exit::TimedOut));
        let mut stdout = pipes.stdout.take().unwrap();
        let mut bytes = Vec::new();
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
        assert_eq!(job.input.offset(), 0);
        assert!(job.child.is_none());
        job.poll(Some(&Validity(0..u64::MAX)));
        assert_eq!(job.exit, Some(Exit::LaunchFailed));
        assert!(job.child.is_none());
        Ok(())
    }

    #[test]
    fn both_output_cursors_must_be_recoverable_before_either_moves() -> Result<()> {
        let name = "task".parse().unwrap();
        let (spec, _) = pipe::Command::encode(name, &["true".into()], 10)?;
        let mut job = Job::new(Owner::Sha256([0; 32]), spec, Reaper::default())?;
        for output in &mut job.output {
            output.push(b"data");
        }
        job.input = Receiver::starting_at(spec.length.into());
        job.exit = Some(Exit::Code(7));
        job.eof = [Some(4); 2];
        assert!(!job.receive(Message::Finish([4, 4])));
        job.send(|_| Ok(true))?;
        assert!(!job.recover(name, [Some(2), Some(5)]));
        assert_eq!(job.status().base, [0, 0]);
        let original_end = job.deadline;
        assert!(job.recover(name, [Some(2), Some(1)]));
        assert_eq!(job.deadline, original_end);
        assert_eq!(job.status().base, [2, 1]);
        assert!(!job.receive(Message::Finish([4, 3])));
        assert!(job.receive(Message::Finish([4, 4])));
        job.contact -= RETENTION;
        assert!(job.abandoned());
        Ok(())
    }
}
