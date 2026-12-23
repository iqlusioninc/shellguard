//! Commands, recovery and read-only observation share reliable delivery.
//! Only the owner path can ever ask the host for stdin or send Cancel.
//! Bytes are untrusted. Escape them before displaying them on a terminal.

use super::{Cancellation, Decision, Link, random, session::Attachment};
use crate::{
    client::{RETRY, jobs::Observer, pipe::Streams},
    protocol::{
        Delivery, Hash, MAX_INPUT, Msg, Scope, SessionRequest,
        jobs::{JobRef, ObserveMessage, Request},
        parse, parse_jobs,
        pipe::{Exit, Message, OUTPUTS, Output},
    },
};
use anyhow::{Context, Result, bail, ensure};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const SILENCE: Duration = Duration::from_secs(60);

/// A bounded destination for two independent streams. One host per
/// attachment. Keep all callbacks short and preserve unconsumed bytes
/// if a readiness wait loses a race. Never enqueue a partial frame.
pub trait OutputHost {
    /// First validated stdout and stderr positions, before any bytes.
    fn start(&mut self, base: [u64; 2]) -> Result<()>;
    /// Accept a whole frame, or return false to apply backpressure.
    fn enqueue(&mut self, stream: Output, bytes: &[u8]) -> Result<bool>;
    /// Newly completed original bytes in order, excluding queued writes
    /// and any extra bytes produced by local escaping.
    fn completed(&mut self, stream: Output) -> Result<usize>;
    /// All bytes up to EOF or a retention gap reached this destination.
    fn close(&mut self, stream: Output) -> Result<()>;
    /// Wake for write completions or capacity, and only watch stdin if
    /// requested. This hint can be cancelled on any packet or deadline.
    fn ready(&mut self, stdin: bool) -> impl Future<Output = Result<()>> + Send {
        let _ = stdin;
        std::future::pending()
    }
}

/// A command host also supplies stdin, after argv has been acknowledged.
/// Recovery never requests any bytes.
pub trait Host: OutputHost {
    /// None if blocked, Some(0) at EOF. Do not retain the offered buffer.
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>>;
    /// The remote reader stopped accepting input.
    fn input_closed(&mut self) -> Result<()>;
}

/// A command reservation or a result collection, fixed at login.
pub struct Command(Attachment, Streams);

/// A read-only subscription. It has no command input or owner operation.
pub struct Observation(Attachment, Observer);

/// Observation cannot report a process exit code.
#[derive(Debug, Eq, PartialEq)]
pub enum End {
    /// Both streams reached EOF.
    Complete,
    /// The server reported incomplete output.
    Incomplete,
    /// A retention gap. Obtain explicit consent before resubscribing.
    Gap([Option<u64>; 2]),
}

impl Link {
    /// Validate the exact argv prefix before any reservation. Supply an
    /// empty vector for recovery, including a jobs recovery.
    pub async fn command(
        self,
        request: SessionRequest,
        argv: Vec<u8>,
        stop: Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Decision<Command>> {
        let streams = Streams::new(request, argv)?;
        self.attach(request, (0, 0), stop, sign, |a| Command(a, streams))
            .await
    }

    /// Observe one exact job from two independent cursors. An immediate
    /// gap arrives as a jobs reply without an attachment.
    pub async fn observe(
        self,
        job: JobRef,
        offsets: [Option<u64>; 2],
        stop: Cancellation,
        sign: impl FnMut(&Hash, &Hash, SessionRequest) -> Result<Vec<u8>>,
    ) -> Result<Decision<Observation>> {
        self.attach(
            SessionRequest::Jobs(Request::Observe(job, offsets)),
            (0, 0),
            stop,
            sign,
            |a| Observation(a, Observer::new(offsets)),
        )
        .await
    }
}

impl Command {
    /// Drive this attachment through completed writes. Local interruption
    /// requests cancellation. Losing the link alone leaves recovery open.
    pub async fn run(self, host: &mut impl Host) -> Result<Exit> {
        let Command(a, streams) = self;
        let mut reading = !streams.input_closed();
        let mut buf = Zeroizing::new([0; MAX_INPUT]);
        let result = drive(a, Flow::Owner(streams), host, |host, streams, stop| {
            if reading && streams.input_closed() {
                reading = false;
                host.input_closed()?;
            }
            // can_read bounds this loop by the input window. A pending
            // move, closed input, or incomplete argv permits no new read.
            while streams.can_read() {
                stop.check()?;
                let Some(n) = host.read(&mut buf[..])? else {
                    break;
                };
                let bytes = buf.get(..n).context("host reported an oversized read")?;
                streams.input(bytes)?;
            }
            Ok(())
        })
        .await?;
        let ResultKind::Exit(exit) = result else {
            bail!("unexpected observer result for command");
        };
        Ok(exit)
    }
}

impl Observation {
    /// On local interruption send only Leave. A gap never automatically
    /// advances either cursor or initiates a new login.
    pub async fn run(self, host: &mut impl OutputHost) -> Result<End> {
        Ok(self.run_with_offsets(host).await?.0)
    }

    /// Return the next committed stdout and stderr offsets separately.
    /// On a gap, wait for both contiguous prefixes to reach their local
    /// sinks. The floors in [End::Gap] describe what the server retains.
    /// Only the caller can decide whether to skip missing data in a new
    /// subscription. On an error or cancellation, account for outstanding
    /// writes in the host before reusing the destinations.
    pub async fn run_with_offsets(self, host: &mut impl OutputHost) -> Result<(End, [u64; 2])> {
        let Observation(a, observer) = self;
        let result = drive(a, Flow::Reader(observer), host, |_, _, _| {
            bail!("observer has no input")
        })
        .await?;
        let ResultKind::Observed(end, offsets) = result else {
            bail!("unexpected command result for observer");
        };
        Ok((end, offsets))
    }
}

enum Flow {
    Owner(Streams),
    Reader(Observer),
}

enum ResultKind {
    Exit(Exit),
    Observed(End, [u64; 2]),
}

impl Flow {
    // Only server messages for this attachment count as contact. Delay
    // opening a sink until both initial positions pass validation.
    fn receive(&mut self, packet: &[u8], scope: Scope, host: &mut impl OutputHost) -> Result<bool> {
        let message = match self {
            Self::Owner(_) => parse(packet),
            Self::Reader(_) => parse_jobs(packet),
        };
        match (self, message) {
            (
                Self::Owner(s),
                Some(Msg::Pipe(id, msg @ (Message::Status(_) | Message::Output(..)))),
            ) if id == scope => {
                let first = match &msg {
                    Message::Status(status) if !s.outputs_ready() => Some(status.base),
                    _ => None,
                };
                s.receive(msg)?;
                if let Some(base) = first {
                    host.start(base)?;
                }
            }
            (
                Self::Reader(s),
                Some(Msg::Observe(
                    id,
                    msg @ (ObserveMessage::Status(_) | ObserveMessage::Output(..)),
                )),
            ) if id == scope => {
                let first = !s.outputs_ready();
                s.receive(msg)?;
                if first && let Some(base) = s.committed() {
                    host.start(base)?;
                }
            }
            (_, Some(Msg::Unavailable(id))) if id == scope => {
                bail!("attachment expired or unavailable")
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn outputs(
        &mut self,
        host: &mut impl OutputHost,
        closed: &mut [bool; 2],
        stop: &Cancellation,
    ) -> Result<()> {
        let ready = match self {
            Self::Owner(s) => s.outputs_ready(),
            Self::Reader(s) => s.outputs_ready(),
        };
        if !ready {
            return Ok(());
        }
        for (done, stream) in closed.iter_mut().zip(OUTPUTS) {
            if *done {
                continue;
            }
            stop.check()?;
            let enqueue = |bytes: &[u8]| {
                stop.check()?;
                host.enqueue(stream, bytes)
            };
            match self {
                Self::Owner(s) => s.queue_output(stream, enqueue)?,
                Self::Reader(s) => s.queue_output(stream, enqueue)?,
            }
            // Even a synchronous destination must report its completed
            // prefix separately, after queue_output has advanced.
            let n = host.completed(stream)?;
            *done = match self {
                Self::Owner(s) => {
                    s.written(stream, n)?;
                    s.output_closed(stream)
                }
                Self::Reader(s) => {
                    s.written(stream, n)?;
                    s.output_closed(stream)
                }
            };
            if *done {
                host.close(stream)?;
            }
        }
        Ok(())
    }

    fn interrupt(&self, scope: Scope) -> Msg<'static> {
        match self {
            Self::Owner(_) => Msg::Pipe(scope, Message::Cancel),
            Self::Reader(_) => Msg::Observe(scope, ObserveMessage::Leave),
        }
    }

    fn finished(&self, scope: Scope) -> Option<(ResultKind, Msg<'static>)> {
        Some(match self {
            Self::Owner(s) => {
                let (acks, exit) = s.finished()?;
                (
                    ResultKind::Exit(exit),
                    Msg::Pipe(scope, Message::Finish(acks)),
                )
            }
            Self::Reader(s) => {
                let end = if let Some(gap) = s.gap() {
                    End::Gap(gap)
                } else if s.finished()? {
                    End::Incomplete
                } else {
                    End::Complete
                };
                (
                    ResultKind::Observed(end, s.committed()?),
                    Msg::Observe(scope, ObserveMessage::Leave),
                )
            }
        })
    }

    fn deadline(&self, ready: bool) -> Duration {
        match self {
            Self::Owner(s) => s.deadline(ready),
            Self::Reader(s) => s.deadline(),
        }
    }
}

async fn drive<H: OutputHost>(
    mut a: Attachment,
    mut flow: Flow,
    host: &mut H,
    mut input: impl FnMut(&mut H, &mut Streams, &Cancellation) -> Result<()>,
) -> Result<ResultKind> {
    let start = Instant::now();
    let mut last = start;
    let mut closed = [false; 2];
    loop {
        let scope = a.scope();
        if let Err(e) = a.stop.check() {
            close(&mut a, flow.interrupt(scope)).await;
            return Err(e);
        }
        a.link.tick()?;
        let binding = a.point.binding;
        for _ in 0..64 {
            let Some((source, data)) = a.link.try_recv()? else {
                break;
            };
            if source != binding || a.link.sending_binding() != Some(binding) {
                continue;
            }
            if a.stop.is_cancelled() {
                break;
            }
            match flow.receive(&data, scope, host) {
                Ok(true) => last = Instant::now(),
                Ok(false) => {}
                Err(e) => {
                    close(&mut a, flow.interrupt(scope)).await;
                    return Err(e);
                }
            }
        }

        if a.stop.is_cancelled() {
            continue;
        }
        ensure!(last.elapsed() < SILENCE, "no reply for 60 seconds");
        let local = a.link.sending_binding();
        if let Some(target) = local
            && target != binding
        {
            a.handover(target).await?;
            match &mut flow {
                Flow::Owner(s) => s.resend(),
                Flow::Reader(s) => s.resend(),
            }
            continue;
        }
        if local.is_none() {
            let now = start.elapsed();
            if match &mut flow {
                Flow::Owner(s) => s.ping_due(now),
                Flow::Reader(s) => s.ping_due(now),
            } {
                a.link.send_on(binding, &Msg::Ping(random()?))?;
            }
            let until = (start + flow.deadline(false)).min(last + SILENCE);
            if let Err(e) = a.link.wait_until(until, &a.stop).await
                && !a.stop.is_cancelled()
            {
                return Err(e);
            }
            continue;
        }

        let progress = (|| {
            flow.outputs(host, &mut closed, &a.stop)?;
            if let Flow::Owner(streams) = &mut flow {
                input(host, streams, &a.stop)?;
            }
            a.stop.check()
        })();
        if let Err(e) = progress {
            close(&mut a, flow.interrupt(scope)).await;
            return Err(e);
        }
        if let Some((outcome, message)) = flow.finished(scope) {
            close(&mut a, message).await;
            return Ok(outcome);
        }

        let now = start.elapsed();
        let mut retry = false;
        let mut send = |msg: Msg<'_>| {
            if a.stop.is_cancelled() {
                return Ok(false);
            }
            let result = a.link.send_on(binding, &msg)?;
            retry |= result == Delivery::Retry;
            Ok(matches!(result, Delivery::Sent(_)))
        };
        let stdin = match &mut flow {
            Flow::Owner(s) => {
                s.pump(now, |msg| send(Msg::Pipe(scope, msg)))?;
                s.can_read()
            }
            Flow::Reader(s) => {
                s.pump(now, |msg| send(Msg::Observe(scope, msg)))?;
                false
            }
        };
        let mut next = start + flow.deadline(true);
        if retry && next <= Instant::now() {
            next = Instant::now() + RETRY;
        }
        tokio::select! {
            result = a.link.wait_until(next.min(last + SILENCE), &a.stop) => {
                if !a.stop.is_cancelled() { result?; }
            }
            result = host.ready(stdin) => if let Err(e) = result {
                close(&mut a, flow.interrupt(scope)).await;
                return Err(e);
            }
        }
    }
}

// One bounded final exchange on the original binding. Loss of this
// receipt cannot erase a locally complete result or trigger a relaunch.
async fn close(a: &mut Attachment, message: Msg<'_>) {
    let scope = a.scope();
    let binding = a.point.binding;
    let end = Instant::now() + Duration::from_millis(750);
    let mut next = Instant::now();
    while Instant::now() < end {
        if a.link.tick().is_err() {
            break;
        }
        if Instant::now() >= next {
            if !matches!(
                a.link.send_on(binding, &message),
                Ok(Delivery::Sent(_) | Delivery::Retry)
            ) {
                break;
            }
            next = Instant::now() + RETRY;
        }
        match a.link.try_recv() {
            Ok(Some((source, data)))
                if source == binding
                    && a.link.sending_binding() == Some(binding)
                    && matches!(parse(&data), Some(Msg::Closed(id, _)) if id == scope) =>
            {
                break;
            }
            Err(_) => break,
            _ => {}
        }
        if a.link.wait(end.min(next)).await.is_err() {
            break;
        }
    }
}
