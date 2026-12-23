//! Script the peer at the boundary between queued and committed output.
use super::session::{LIMIT, receive, reply};
use anyhow::{Result, bail, ensure};
use shellguard::{
    protocol::{
        Hash, Msg, Scope, SessionRequest,
        jobs::{JobRef, OBSERVE_SLOT, ObserveMessage, ObserveStatus, Request},
        parse_jobs,
        pipe::{Exit, Message, Output, Status},
    },
    tokio::{
        Cancellation, Decision, Link,
        pipe::{Host, OutputHost},
    },
};
use tokio::{sync::Notify, time::timeout};

const SCOPE: Scope = Scope {
    id: [1; 16],
    epoch: 0,
};
const JOB: JobRef = JobRef([2; 16]);

async fn admit(peer: &mut Link, expected: Request, slot: u8) -> Result<Hash> {
    let (binding, packet) = receive(peer).await?;
    let Some(Msg::Hello(id, 0, 0, SessionRequest::Jobs(request))) = parse_jobs(&packet) else {
        bail!("expected a job request");
    };
    ensure!(request == expected);
    reply(peer, binding, Msg::Challenge(id, [3; 32]))?;
    let (source, proof) = receive(peer).await?;
    ensure!(source == binding && matches!(parse_jobs(&proof), Some(Msg::Proof(i, [1])) if i == id));
    reply(peer, binding, Msg::Welcome(id, SCOPE.id, slot, &[4; 32]))?;
    Ok(binding)
}

struct Writer<'a> {
    release: &'a Notify,
    queued: bool,
    completed: usize,
    closed: [bool; 2],
}

impl OutputHost for Writer<'_> {
    fn start(&mut self, base: [u64; 2]) -> Result<()> {
        ensure!(base == [7, 11]);
        Ok(())
    }

    fn enqueue(&mut self, stream: Output, bytes: &[u8]) -> Result<bool> {
        ensure!(!self.queued && stream == Output::Stdout && bytes == b"abc");
        self.queued = true;
        self.completed = 1;
        Ok(true)
    }

    fn completed(&mut self, stream: Output) -> Result<usize> {
        Ok(match stream {
            Output::Stdout => std::mem::take(&mut self.completed),
            Output::Stderr => 0,
        })
    }

    fn close(&mut self, stream: Output) -> Result<()> {
        let i = usize::from(stream == Output::Stderr);
        ensure!(!self.closed[i]);
        self.closed[i] = true;
        Ok(())
    }

    async fn ready(&mut self, stdin: bool) -> Result<()> {
        ensure!(!stdin);
        self.release.notified().await;
        ensure!(self.queued && self.completed == 0 && self.closed == [false, true]);
        self.completed = 2;
        Ok(())
    }
}

impl Host for Writer<'_> {
    fn read(&mut self, _: &mut [u8]) -> Result<Option<usize>> {
        bail!("recovery attempted to read stdin")
    }

    fn input_closed(&mut self) -> Result<()> {
        bail!("recovery touched stdin")
    }
}

#[tokio::test]
async fn recovery_acknowledges_only_completed_bytes_before_finish() -> Result<()> {
    let (mut link, mut peer) = super::pair().await?;
    link.connect()?;
    let request = Request::Recover(JOB, [Some(7), None]);
    // Hold back the last two bytes until the server sees the first
    // completed byte. Queue admission alone must not send Finish.
    let release = Notify::new();
    let client = async {
        let Decision::Attached(command) = link
            .command(
                SessionRequest::Jobs(request),
                vec![],
                Cancellation::default(),
                |_, _, _| Ok(vec![1]),
            )
            .await?
        else {
            bail!("recovery refused");
        };
        let mut writer = Writer {
            release: &release,
            queued: false,
            completed: 0,
            closed: [false; 2],
        };
        ensure!(command.run(&mut writer).await? == Exit::Code(23));
        ensure!(writer.closed == [true; 2]);
        Ok(())
    };
    let server = async {
        let binding = admit(&mut peer, request, 0).await?;
        let mut partial = false;
        loop {
            let (source, packet) = receive(&mut peer).await?;
            ensure!(source == binding);
            match parse_jobs(&packet) {
                Some(Msg::Pipe(SCOPE, Message::Poll([0, 0], None))) => {
                    let status = Status {
                        input_closed: true,
                        base: [7, 11],
                        eof: [Some(10), Some(11)],
                        exit: Some(Exit::Code(23)),
                        ..Status::default()
                    };
                    for msg in [
                        Message::Status(status),
                        Message::Output(Output::Stdout, 7, b"abc"),
                    ] {
                        reply(&mut peer, binding, Msg::Pipe(SCOPE, msg))?;
                    }
                }
                Some(Msg::Pipe(SCOPE, Message::Poll([7, 11], None))) => {}
                Some(Msg::Pipe(SCOPE, Message::Poll([8, 11], None))) => {
                    partial = true;
                    release.notify_one();
                }
                Some(Msg::Pipe(SCOPE, Message::Finish([10, 11]))) if partial => {
                    return reply(&mut peer, binding, Msg::Closed(SCOPE, 0));
                }
                _ => bail!("unexpected owner operation or premature ACK"),
            }
        }
    };
    timeout(LIMIT, async { tokio::try_join!(client, server) }).await??;
    Ok(())
}

// This host has no input interface. Cancel as soon as its own status arrives.
struct Reader(Cancellation);

impl OutputHost for Reader {
    fn start(&mut self, base: [u64; 2]) -> Result<()> {
        ensure!(base == [100, 200], "observer accepted owner status");
        self.0.cancel();
        Ok(())
    }

    fn enqueue(&mut self, _: Output, _: &[u8]) -> Result<bool> {
        unreachable!()
    }
    fn completed(&mut self, _: Output) -> Result<usize> {
        unreachable!()
    }
    fn close(&mut self, _: Output) -> Result<()> {
        unreachable!()
    }
}

#[tokio::test]
async fn interrupted_observer_can_only_leave() -> Result<()> {
    let (mut link, mut peer) = super::pair().await?;
    link.connect()?;
    let client = async {
        let stop = Cancellation::default();
        let Decision::Attached(reader) = link
            .observe(JOB, [None; 2], stop.clone(), |_, _, _| Ok(vec![1]))
            .await?
        else {
            bail!("observer refused");
        };
        ensure!(reader.run(&mut Reader(stop.clone())).await.is_err() && stop.is_cancelled());
        Ok(())
    };
    let server = async {
        let binding = admit(&mut peer, Request::Observe(JOB, [None; 2]), OBSERVE_SLOT).await?;
        loop {
            let (source, packet) = receive(&mut peer).await?;
            ensure!(source == binding);
            match parse_jobs(&packet) {
                Some(Msg::Observe(SCOPE, ObserveMessage::Poll([0, 0]))) => {
                    let owner = Message::Status(Status::default());
                    reply(&mut peer, binding, Msg::Pipe(SCOPE, owner))?;
                    let status = ObserveStatus {
                        base: [100, 200],
                        ..ObserveStatus::default()
                    };
                    let observer = ObserveMessage::Status(status);
                    reply(&mut peer, binding, Msg::Observe(SCOPE, observer))?;
                }
                Some(Msg::Observe(SCOPE, ObserveMessage::Leave)) => {
                    return reply(&mut peer, binding, Msg::Closed(SCOPE, 0));
                }
                _ => bail!("observer attempted an owner operation"),
            }
        }
    };
    timeout(LIMIT, async { tokio::try_join!(client, server) }).await??;
    Ok(())
}
