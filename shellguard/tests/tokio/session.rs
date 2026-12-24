//! A headless host on real UDP links. Script the server so a stale ACK,
//! a malformed repaint or a cancellation can land at a precise transition.
use anyhow::{Result, bail, ensure};
use shellguard::{
    client::terminal::Record,
    protocol::{Chunk, Delivery, Hash, Msg, Packet, Scope, SessionRequest, parse},
    tokio::{
        Cancellation, Decision, Link,
        terminal::{End, Event, Host, Input},
    },
};
use std::time::{Duration, Instant};
use tokio::time::timeout;

pub(super) const LIMIT: Duration = Duration::from_secs(5);
const SHELL: SessionRequest = SessionRequest::New(None);
const SCOPE: Scope = Scope {
    id: [3; 16],
    epoch: 0,
};
const STALE: Scope = Scope {
    id: [2; 16],
    epoch: 0,
};
const NONCE: Hash = [4; 32];
const SCREEN: &str = "\x1b[?25h\x1b[m\x1b[H\x1b[Jready\x1b>\x1b[?1l\x1b[?2004l";

pub(super) async fn receive(peer: &mut Link) -> Result<(Hash, Packet)> {
    let deadline = Instant::now() + LIMIT;
    loop {
        peer.tick()?;
        if let Some(packet) = peer.try_recv()? {
            return Ok(packet);
        }
        peer.wait(deadline).await?;
    }
}

pub(super) fn reply(peer: &mut Link, binding: Hash, msg: Msg<'_>) -> Result<()> {
    ensure!(peer.send_on(binding, &msg)? == Delivery::Sent(binding));
    Ok(())
}

async fn challenge(peer: &mut Link) -> Result<Hash> {
    let (binding, packet) = receive(peer).await?;
    let Some(Msg::Hello(id, 80, 24, SHELL)) = parse(&packet) else {
        bail!("expected a new terminal");
    };
    reply(peer, binding, Msg::Challenge(id, NONCE))?;
    Ok(binding)
}

#[derive(Default)]
struct Pane {
    screen: Option<String>,
    requested: bool,
    resized: bool,
}

impl Host for Pane {
    fn input(&mut self) -> Result<Option<Input>> {
        if self.screen.is_none() {
            return Ok(None);
        }
        if !self.requested {
            self.requested = true;
            return Ok(Some(Input::Record(Record::Resize(100, 30))));
        }
        ensure!(self.resized, "read past an unacknowledged resize");
        Ok(Some(Input::Detach))
    }

    fn event(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Screen(text) => self.screen = Some(text),
            Event::Resized(size) => {
                ensure!(self.requested && !self.resized && size == (100, 30));
                self.resized = true;
            }
            Event::Activity(_) => {}
        }
        Ok(())
    }
}

async fn session(pane: &mut Pane, frame: &[u8]) -> Result<End> {
    let (mut a, mut peer) = super::pair().await?;
    a.connect()?;
    let client = async {
        let sign = |_: &Hash, nonce: &Hash, request: SessionRequest| {
            ensure!(*nonce == NONCE && request == SHELL);
            Ok(vec![1])
        };
        let Decision::Attached(terminal) = a
            .terminal(SHELL, (80, 24), Cancellation::default(), sign)
            .await?
        else {
            bail!("terminal refused");
        };
        ensure!(terminal.number() == 2);
        terminal.run(pane).await
    };
    let server = async {
        let binding = challenge(&mut peer).await?;
        let mut resizes = 0;
        let mut detach = false;
        loop {
            let (source, packet) = receive(&mut peer).await?;
            ensure!(source == binding);
            let msg = match parse(&packet) {
                Some(Msg::Proof(id, [1])) => Msg::Welcome(id, SCOPE.id, 2, &[5; 32]),
                Some(Msg::Pull(SCOPE, pull)) if pull.seen == 0 => Msg::Frame(
                    SCOPE,
                    Chunk {
                        id: 1,
                        base: 0,
                        prefix: 0,
                        suffix: 0,
                        length: frame.len() as u32,
                        offset: 0,
                        bytes: frame,
                    },
                ),
                Some(Msg::Pull(SCOPE, _)) => Msg::Current(SCOPE),
                // Only the retry of each request gets the matching receipt.
                Some(Msg::Resize(SCOPE, 1, 100, 30)) => {
                    resizes += 1;
                    Msg::Ack(if resizes == 1 { STALE } else { SCOPE }, 1)
                }
                Some(Msg::Detach(SCOPE)) if !detach => {
                    ensure!(resizes >= 2, "stale resize ACK released input");
                    detach = true;
                    Msg::Detached(STALE)
                }
                Some(Msg::Detach(SCOPE)) => return reply(&mut peer, binding, Msg::Detached(SCOPE)),
                _ => bail!("unexpected request"),
            };
            reply(&mut peer, binding, msg)?;
        }
    };
    let (end, ()) = timeout(LIMIT, async { tokio::try_join!(client, server) }).await??;
    Ok(end)
}

#[tokio::test]
async fn resize_and_detach_each_wait_for_their_own_receipt() -> Result<()> {
    let mut pane = Pane::default();
    let end = session(&mut pane, SCREEN.as_bytes()).await?;
    ensure!(matches!(end, End::Detached));
    ensure!(pane.screen.as_deref() == Some(SCREEN) && pane.resized);
    Ok(())
}

#[tokio::test]
async fn invalid_repaint_never_reaches_the_host() {
    let mut pane = Pane::default();
    let invalid = SCREEN.replace("ready", "ready\x1b[6n");
    let Err(error) = session(&mut pane, invalid.as_bytes()).await else {
        panic!("accepted invalid repaint");
    };
    assert!(format!("{error:#}").contains("unsupported terminal command"));
    assert!(pane.screen.is_none() && !pane.requested);
}

#[tokio::test]
async fn cancellation_during_signing_withholds_every_proof_fragment() -> Result<()> {
    let (mut a, mut peer) = super::pair().await?;
    a.connect()?;
    let stop = Cancellation::default();
    let mut signed = None;
    let sign = |binding: &Hash, _: &Hash, _: SessionRequest| {
        signed = Some(*binding);
        stop.cancel();
        Ok(vec![7; 2048])
    };
    let (decision, binding) = timeout(LIMIT, async {
        tokio::join!(
            a.terminal(SHELL, (80, 24), stop.clone(), sign),
            challenge(&mut peer)
        )
    })
    .await?;
    ensure!(decision.is_err());
    ensure!(signed == Some(binding?));
    // The client has stopped. Allow the reactor to report any queued proof.
    let until = tokio::time::Instant::now() + Duration::from_millis(100);
    while let Ok(packet) = tokio::time::timeout_at(until, receive(&mut peer)).await {
        let (_, packet) = packet?;
        ensure!(!matches!(
            parse(&packet),
            Some(Msg::Proof(..) | Msg::ProofPart(..))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn control_rejects_every_attachment_before_login() -> Result<()> {
    use shellguard::protocol::{
        jobs::{JobRef, Request},
        pipe::Command,
    };
    let job = JobRef([7; 16]);
    let (spec, _) = Command::encode_bytes("probe".parse().unwrap(), &[b"true"], 60)?;
    let (mut link, _peer) = super::pair().await?;
    for operation in [
        SHELL,
        SessionRequest::Resume(None),
        SessionRequest::Exec(spec),
        SessionRequest::Recover(spec.id, [None; 2]),
        SessionRequest::Jobs(Request::Attach(job)),
        SessionRequest::Jobs(Request::Recover(job, [None; 2])),
        SessionRequest::Jobs(Request::Observe(job, [None; 2])),
        SessionRequest::SendInput(shellguard::protocol::send::SendSpec::new(
            "build".parse().unwrap(),
            b"x",
        )?),
    ] {
        let stop = Cancellation::default();
        let outcome = timeout(
            LIMIT,
            link.control(operation, &stop, |_, _, _| {
                panic!("signed an attachment via control");
            }),
        )
        .await?;
        let Err(error) = outcome else {
            bail!("control accepted an attachment")
        };
        ensure!(error.to_string() == "expected a non-attaching control request");
    }
    Ok(())
}

#[tokio::test]
async fn send_input_retries_until_ack_and_fails_on_close() -> Result<()> {
    use shellguard::protocol::{
        parse_send,
        send::{SEND_SLOT, SendMsg, SendSpec},
    };

    let target = "build".parse().unwrap();
    let payload = b"echo hi\n";
    let spec = SendSpec::new(target, payload)?;

    // Case 1: drop first Bytes packet, ACK second attempt.
    let (mut a, mut peer) = super::pair().await?;
    a.connect()?;
    let client = async {
        let sign = |_: &Hash, nonce: &Hash, request: SessionRequest| {
            ensure!(*nonce == NONCE && request == SessionRequest::SendInput(spec));
            Ok(vec![1])
        };
        let Decision::Attached(permit) = a
            .send_input(target, payload, Cancellation::default(), sign)
            .await?
        else {
            bail!("send refused");
        };
        permit.run().await
    };
    let server = async {
        let (binding, packet) = receive(&mut peer).await?;
        let Some(Msg::Hello(id, 0, 0, SessionRequest::SendInput(got))) = parse_send(&packet) else {
            bail!("expected SGI Hello");
        };
        ensure!(got == spec);
        reply(&mut peer, binding, Msg::Challenge(id, NONCE))?;
        let mut seen = 0;
        loop {
            let (source, packet) = receive(&mut peer).await?;
            ensure!(source == binding);
            match parse_send(&packet) {
                Some(Msg::Proof(id, [1])) => {
                    reply(
                        &mut peer,
                        binding,
                        Msg::Welcome(id, SCOPE.id, SEND_SLOT, &[5; 32]),
                    )?;
                }
                Some(Msg::Send(SCOPE, SendMsg::Bytes(b))) => {
                    ensure!(b == payload);
                    seen += 1;
                    if seen == 2 {
                        reply(&mut peer, binding, Msg::Send(SCOPE, SendMsg::Ack))?;
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
    };
    timeout(LIMIT, async { tokio::try_join!(client, server) }).await??;

    // Case 2: server closes shell before accepting input.
    let (mut a, mut peer) = super::pair().await?;
    a.connect()?;
    let client = async {
        let sign = |_: &Hash, nonce: &Hash, request: SessionRequest| {
            ensure!(*nonce == NONCE && request == SessionRequest::SendInput(spec));
            Ok(vec![1])
        };
        let Decision::Attached(permit) = a
            .send_input(target, payload, Cancellation::default(), sign)
            .await?
        else {
            bail!("send refused");
        };
        permit.run().await
    };
    let server = async {
        let (binding, packet) = receive(&mut peer).await?;
        let Some(Msg::Hello(id, 0, 0, SessionRequest::SendInput(_))) = parse_send(&packet) else {
            bail!("expected SGI Hello");
        };
        reply(&mut peer, binding, Msg::Challenge(id, NONCE))?;
        loop {
            let (source, packet) = receive(&mut peer).await?;
            ensure!(source == binding);
            match parse_send(&packet) {
                Some(Msg::Proof(id, [1])) => {
                    reply(
                        &mut peer,
                        binding,
                        Msg::Welcome(id, SCOPE.id, SEND_SLOT, &[5; 32]),
                    )?;
                }
                Some(Msg::Send(SCOPE, SendMsg::Bytes(_))) => {
                    reply(&mut peer, binding, Msg::Closed(SCOPE, 0))?;
                    return Ok(());
                }
                _ => {}
            }
        }
    };
    let (res, _) = timeout(LIMIT, async { tokio::join!(client, server) }).await?;
    ensure!(res.is_err());
    Ok(())
}
