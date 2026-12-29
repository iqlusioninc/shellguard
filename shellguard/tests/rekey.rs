//! Exercise the production interactive loop on a real PTY against an sgd process.
//! The test transport can discard selected records and request a real WireGuard
//! handshake. It cannot manufacture a successful handover or a PTY input ACK.

#![cfg(unix)]

// With harness = false, cfg(test) includes unit test imports but omits #[test]
// bodies. The ordinary sg binary suite checks these modules without allowances.
#[allow(dead_code, unused_imports)]
#[path = "../src/client.rs"]
mod client;
#[allow(dead_code)]
#[path = "../src/exec.rs"]
mod exec;
mod support;

use anyhow::{Context, Result, ensure};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    unistd::Uid,
};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use shellguard::tokio::Link;
use shellguard_protocol::{
    HandshakeProtocol, Hash, Id, Link as SyncLink, LoginReply, MAX_DATAGRAM, Msg, Packet, Peer,
    Scope, SessionRequest, TestAction, Timestamp, account,
    auth::Identity,
    handover::{Claim, HandoverKey, Point, fragments},
    keys, parse,
};
use ssh_key::{Algorithm, LineEnding, PrivateKey, certificate::Builder};
use std::{
    env, fs,
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, UdpSocket},
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use support::{Process, run};
use tokio::net::UdpSocket as Socket;

const LOCAL: &str = "127.0.0.1:0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    RetryOnB,
    LostProofBeforeC,
    LostAckBeforeC,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Run {
    Recovery(Case),
    PairedPeer,
    WelcomeBoundary,
    Pipes,
}

#[derive(Default)]
struct Trace {
    login: Option<(Id, Hash)>,
    roam: bool,
    reply_on_new_port: bool,
    input: Option<(u64, Vec<u8>)>,
    lost_input_ack: bool,
    b: Option<Hash>,
    first_part: Option<Vec<u8>>,
    welcomes: usize,
    proof_after_lost_ack: bool,
    lost_move_ack: Option<(Id, Hash)>,
    confirmed: Option<(Hash, u64)>,
    retried_input: bool,
    recovered_ack: bool,
    new_screen: bool,
}

impl Trace {
    fn observe(&mut self, case: Case, outbound: bool, path: Hash, msg: &Msg<'_>) -> TestAction {
        use TestAction::*;
        if let Msg::Welcome(_, id, number, secret) = msg {
            // Test hooks can drop a Welcome without seeing its key. The
            // live handover below checks that the retry provisioned it.
            assert!(secret.is_empty());
            assert_eq!(*number, 1);
            assert_eq!(*self.login.get_or_insert((*id, path)), (*id, path));
            self.welcomes += 1;
            if self.welcomes == 1 && case == Case::RetryOnB {
                return Drop;
            }
        }
        let Some((id, a)) = self.login else {
            return Pass;
        };
        // Check every application send, even if the server would drop it.
        if outbound
            && let Msg::Input(scope, ..)
            | Msg::Resize(scope, ..)
            | Msg::Pull(scope, _)
            | Msg::HistoryPull(scope, _)
            | Msg::Detach(scope)
            | Msg::Close(scope) = msg
        {
            let (approved, epoch) = self.confirmed.unwrap_or((a, 0));
            assert!(path == approved && scope.id == id && scope.epoch == epoch);
        }

        match msg {
            Msg::Frame(..) if !self.roam => {
                self.roam = true;
                return Roam;
            }
            Msg::Frame(..) if self.confirmed.is_some_and(|(b, _)| path == b) => {
                self.new_screen = true;
            }
            Msg::Current(..) if self.reply_on_new_port && self.input.is_none() => {
                assert!(path == a && self.b.is_none());
                eprintln!("same-channel-roam");
            }
            Msg::Input(_, seq, bytes) => {
                let (first, original) = self.input.get_or_insert_with(|| (*seq, bytes.to_vec()));
                if seq == first {
                    assert!(*bytes == original);
                    self.retried_input |= self.confirmed.is_some();
                } else {
                    assert!(self.recovered_ack);
                }
            }
            Msg::Ack(_, seq) if self.input.as_ref().is_some_and(|(n, _)| n == seq) => {
                if path == a {
                    if !self.lost_input_ack {
                        self.lost_input_ack = true;
                        return DropAndRekey;
                    }
                    return Drop;
                }
                assert!(self.retried_input && self.confirmed.is_some_and(|(b, _)| path == b));
                self.recovered_ack = true;
                eprintln!("input-recovered");
            }
            Msg::MoveHello(_) => {
                assert!(self.lost_input_ack && path != a);
                self.b.get_or_insert(path);
            }
            Msg::MovePart(_, total, index, bytes) if Some(path) == self.b => {
                assert_eq!((*total, *index, bytes.len()), (89, 0, 89));
                if let Some(original) = &self.first_part {
                    assert!(*bytes == original);
                    self.proof_after_lost_ack |= self.lost_move_ack.is_some();
                } else {
                    self.first_part = Some(bytes.to_vec());
                    match case {
                        Case::RetryOnB => return Drop,
                        Case::LostProofBeforeC => return DropAndRekey,
                        Case::LostAckBeforeC => {}
                    }
                }
                if case == Case::LostProofBeforeC {
                    return Drop;
                }
            }
            Msg::MovePart(_, total, index, bytes) => {
                assert_ne!(case, Case::RetryOnB);
                assert_eq!((*total, *index, bytes.len()), (121, 0, 121));
            }
            Msg::Moved(attempt, nonce, epoch) if Some(path) == self.b => {
                assert_eq!(*epoch, 1);
                assert_ne!(case, Case::LostProofBeforeC);
                if let Some(receipt) = self.lost_move_ack {
                    assert!(receipt == (*attempt, *nonce));
                    // Discard any other confirmations already in flight. Require
                    // a fresh retransmission after losing the first confirmation.
                    if case == Case::LostAckBeforeC || !self.proof_after_lost_ack {
                        return Drop;
                    }
                } else {
                    self.lost_move_ack = Some((*attempt, *nonce));
                    return if case == Case::RetryOnB {
                        Drop
                    } else {
                        DropAndRekey
                    };
                }
                self.confirmed = Some((path, *epoch));
            }
            Msg::Moved(_, _, epoch) => {
                assert!(path != a && self.b.is_some());
                assert_ne!(case, Case::RetryOnB);
                assert_eq!(*epoch, if case == Case::LostAckBeforeC { 2 } else { 1 });
                self.confirmed = Some((path, *epoch));
            }
            _ => {}
        }
        Pass
    }
}

#[derive(Clone, Copy)]
struct Target {
    addr: SocketAddr,
    protocol: HandshakeProtocol,
}

async fn connect(
    socket: Socket,
    target: Target,
    filter: impl FnMut(bool, Hash, &Msg<'_>) -> TestAction + Send + 'static,
) -> Result<Link> {
    let dir = Path::new(".");
    let mut peer = Peer::new_with_protocol(
        Some(target.addr),
        keys::secret(dir)?,
        keys::peer(dir)?,
        keys::random::<32>()?.into(),
        Timestamp::now(),
        target.protocol,
    )?;
    peer.test_filter(filter);
    let mut link = Link::new(socket, peer).await?;
    link.connect()?;
    Ok(link)
}

// Simulate a NAT rebinding outside the client. Forward opaque datagrams
// between two connected sockets and change the port seen by sgd after
// the first frame. Keep the original socket open until the new one is
// bound so the kernel cannot hand us the same port again.
async fn relay(front: Socket, server: SocketAddr, trace: &Mutex<Trace>) -> Result<()> {
    let mut back = Socket::bind(LOCAL).await?;
    back.connect(server).await?;
    let original = back.local_addr()?;
    let mut outbound = [0; MAX_DATAGRAM + 1];
    let mut inbound = [0; MAX_DATAGRAM + 1];
    loop {
        tokio::select! {
            n = front.recv(&mut outbound) => {
                let n = n?;
                if back.local_addr()? == original && trace.lock().unwrap().roam {
                    let next = Socket::bind(LOCAL).await?;
                    next.connect(server).await?;
                    assert_ne!(next.local_addr()?.port(), original.port());
                    back = next;
                }
                assert_eq!(back.send(&outbound[..n]).await?, n);
            }
            n = back.recv(&mut inbound) => {
                let n = n?;
                if back.local_addr()? != original {
                    trace.lock().unwrap().reply_on_new_port = true;
                }
                assert_eq!(front.send(&inbound[..n]).await?, n);
            }
        }
    }
}

fn exchange(link: &mut SyncLink, msg: Msg<'_>) -> Result<(Hash, Packet)> {
    let start = Instant::now();
    let mut sent = None;
    while start.elapsed() < Duration::from_secs(4) {
        link.tick()?;
        if let Some((binding, bytes)) = link.recv()? {
            ensure!(sent == Some(binding), "unexpected reply binding");
            return Ok((binding, bytes));
        }
        if sent.is_none() {
            sent = msg.send(link)?;
        }
        thread::sleep(Duration::from_millis(3));
    }
    anyhow::bail!("missing response to paired device")
}

// X has the paired device credential, no SSH identity and no attachment key.
// First use invented public fields. A rejected proof must leave the challenge
// unchanged whether or not another viewer is attached.
fn outsider(target: Target, known: Option<(Hash, Scope, u64)>) -> Result<()> {
    let dir = Path::new(".");
    let mut x = SyncLink::new_with_protocol(
        UdpSocket::bind(LOCAL)?,
        Some(target.addr),
        keys::secret(dir)?,
        keys::peer(dir)?,
        target.protocol,
    )?;
    let (a, scope, seq) = known.unwrap_or((
        [0; 32],
        Scope {
            id: [0; 16],
            epoch: 0,
        },
        1,
    ));
    let (binding, reply) = exchange(&mut x, Msg::Resize(scope, seq, 79, 23))?;
    ensure!(binding != a, "expected an independent handshake");
    assert!(matches!(parse(&reply), Some(Msg::Unavailable(s)) if s == scope));

    let attempt = keys::random()?;
    let (_, reply) = exchange(&mut x, Msg::MoveHello(attempt))?;
    let Some(Msg::MoveChallenge(echo, nonce)) = parse(&reply) else {
        anyhow::bail!("missing handover challenge")
    };
    assert_eq!(echo, attempt);
    let claim = Claim {
        id: scope.id,
        from: Point {
            binding: a,
            epoch: scope.epoch,
        },
        alternate: None,
    };
    let proof = claim.sign(&HandoverKey::generate()?, attempt, nonce, binding)?;
    let mut parts = fragments(attempt, &proof);
    let part = parts.next().context("expected one proof")?;
    assert!(parts.next().is_none());
    assert!(part.send(&mut x)? == Some(binding));

    // Check the proposed successor as well. The legitimate client's later
    // recovery from A checks that an asynchronous decision never granted X.
    let next = Scope {
        epoch: scope.epoch + 1,
        ..scope
    };
    let (_, reply) = exchange(&mut x, Msg::Resize(next, seq, 79, 23))?;
    assert!(matches!(parse(&reply), Some(Msg::Unavailable(s)) if s == next));
    let (path, reply) = exchange(&mut x, Msg::MoveHello(attempt))?;
    ensure!(path == binding, "unexpected challenge binding");
    ensure!(
        matches!(parse(&reply), Some(Msg::MoveChallenge(id, n)) if id == attempt && n == nonce),
        "rejected proof changed the pending challenge"
    );
    Ok(())
}

/// Exercise the point where a client first has the key. Lose the first
/// Welcome across a rekey, discover the job with a fresh signed List, and
/// resume it. Rekey again before *any* ordinary record reaches the server.
async fn welcome_boundary(target: Target) -> Result<()> {
    use TestAction::*;
    let identity = || Identity::load(Path::new("subject"), Path::new("subject-cert.pub"));
    let user = account()?;
    let lost = Arc::new(Mutex::new(None));
    let observed = Arc::clone(&lost);
    let first = connect(
        Socket::bind(LOCAL).await?,
        target,
        move |_, path, msg| match msg {
            Msg::Welcome(_, id, 1, secret) => {
                assert!(secret.is_empty());
                let mut seen = observed.lock().unwrap();
                assert!(*seen.get_or_insert((*id, path)) == (*id, path));
                DropAndRekey
            }
            Msg::MoveHello(_) | Msg::MovePart(..) => panic!("move without a welcome"),
            _ => Pass,
        },
    )
    .await?;
    let error = client::login(
        std::future::ready(Ok(first)),
        &user,
        identity()?,
        SessionRequest::New(None),
    )
    .await
    .unwrap_err();
    ensure!(
        format!("{error:#}").contains("WireGuard changed during login"),
        "{error}"
    );
    let (old, _) = lost.lock().unwrap().context("did not drop a welcome")?;

    // This test intentionally crosses the real 15-second quiet interval.
    tokio::time::sleep(Duration::from_secs(15)).await;
    let list = connect(Socket::bind(LOCAL).await?, target, |_, _, msg| {
        if let Msg::Login(_, LoginReply::Sessions(entries)) = msg {
            assert_eq!(entries.iter().flatten().count(), 1);
            assert!(entries[0].is_some_and(|s| s.number == 1 && !s.attached));
        }
        Pass
    })
    .await?;
    client::login(
        std::future::ready(Ok(list)),
        &user,
        identity()?,
        SessionRequest::List,
    )
    .await?;

    let mut grant = None;
    let mut approved = None;
    let resumed = connect(
        Socket::bind(LOCAL).await?,
        target,
        move |outbound, path, msg| {
            match msg {
                Msg::Welcome(_, id, 1, secret) if grant.is_none() => {
                    assert!(secret.is_empty() && *id != old);
                    grant = Some((*id, path));
                    return Rekey;
                }
                Msg::Moved(_, _, epoch) => {
                    assert!(grant.is_some_and(|(_, a)| a != path) && *epoch == 1);
                    approved = Some(path);
                    eprintln!("moved-before-first-record");
                }
                Msg::Input(s, ..)
                | Msg::Resize(s, ..)
                | Msg::Pull(s, _)
                | Msg::HistoryPull(s, _)
                | Msg::Detach(s)
                | Msg::Close(s)
                    if outbound =>
                {
                    let (id, a) = grant.expect("missing resume grant");
                    assert!(s.id == id);
                    if approved.is_none() {
                        assert!(path == a && s.epoch == 0);
                        return Drop;
                    }
                    assert!(approved == Some(path) && s.epoch == 1);
                }
                _ => {}
            }
            Pass
        },
    )
    .await?;
    client::login(
        std::future::ready(Ok(resumed)),
        &user,
        identity()?,
        SessionRequest::Resume(Some("1".parse().expect("valid slot"))),
    )
    .await
}

// Exercise the normal pipe loop, including retransmission of a dropped
// input frame, an output gap spanning a real rekey, and a lost final ACK.
async fn pipes(target: Target) -> Result<()> {
    use shellguard_protocol::pipe::{Command, Message, Output};
    let (spec, header) = Command::encode(
        "stream".parse().unwrap(),
        &[
            "sh".into(),
            "-c".into(),
            "printf x >> witness; cat; cat data >&2".into(),
        ],
        15,
    )?;
    let observed = Arc::new(Mutex::new([false; 5]));
    let events = Arc::clone(&observed);
    let link = connect(Socket::bind(LOCAL).await?, target, move |_, _, msg| {
        let mut seen = events.lock().unwrap();
        let step = match msg {
            Msg::Pipe(_, Message::Input(n, _)) if *n == u64::from(spec.length) => 0,
            Msg::Pipe(_, Message::Output(Output::Stdout, 0, _)) => 1,
            Msg::Pipe(scope, Message::Output(Output::Stderr, 0, _)) if scope.epoch > 0 => 2,
            Msg::Pipe(_, Message::Finish(_)) => 3,
            Msg::Closed(..) => 4,
            _ => return TestAction::Pass,
        };
        if std::mem::replace(&mut seen[step], true) {
            TestAction::Pass
        } else if step == 1 {
            TestAction::DropAndRekey
        } else {
            TestAction::Drop
        }
    })
    .await?;
    let identity = Identity::load(Path::new("subject"), Path::new("subject-cert.pub"))?;
    let status = exec::run(
        std::future::ready(Ok(link)),
        &account()?,
        identity,
        SessionRequest::Exec(spec),
        header,
        None,
    )
    .await?;
    assert_eq!(status, 0);
    assert_eq!(*observed.lock().unwrap(), [true; 5]);
    Ok(())
}

async fn interactive(target: Target, run: Run) -> Result<()> {
    let case = match run {
        Run::Recovery(case) => case,
        Run::PairedPeer => Case::LostProofBeforeC,
        Run::WelcomeBoundary => return welcome_boundary(target).await,
        Run::Pipes => return pipes(target).await,
    };
    let probe = run == Run::PairedPeer;
    if probe {
        outsider(target, None).context("before login")?;
    }
    let socket = Socket::bind(LOCAL).await?;
    let front = Socket::bind(LOCAL).await?;
    front.connect(socket.local_addr()?).await?;
    let proxy = Target {
        addr: front.local_addr()?,
        ..target
    };
    let trace = Arc::new(Mutex::new(Trace::default()));
    let events = Arc::clone(&trace);
    let link = connect(socket, proxy, move |outbound, path, msg| {
        let action = events.lock().unwrap().observe(case, outbound, path, msg);
        if probe
            && matches!(action, TestAction::DropAndRekey)
            && let Msg::Ack(scope, seq) = msg
        {
            outsider(target, None).expect("during a live attachment with invented ID");
            // Let the listener's 100 ms verification interval elapse before
            // exercising the actual predecessor, ID, epoch and next sequence.
            thread::sleep(Duration::from_millis(180));
            outsider(target, Some((path, *scope, seq + 1))).expect("paired device rejection");
        }
        action
    })
    .await?;
    let identity = Identity::load(Path::new("subject"), Path::new("subject-cert.pub"))?;
    let user = account()?;
    tokio::select! {
        result = client::login(std::future::ready(Ok(link)), &user, identity, SessionRequest::New(None)) => result?,
        result = relay(front, target.addr, &trace) => return result,
    }
    let t = trace.lock().unwrap();
    assert!(t.roam && t.reply_on_new_port && t.lost_input_ack && t.first_part.is_some());
    assert_eq!(t.lost_move_ack.is_some(), case != Case::LostProofBeforeC);
    assert!(case != Case::RetryOnB || (t.welcomes >= 2 && t.proof_after_lost_ack));
    assert!(t.retried_input && t.recovered_ack && t.new_screen);
    Ok(())
}

fn exercise(case: Run, flags: &[&str]) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let client = temp.path().join("client");
    let server = temp.path().join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(
            dir,
            env!("CARGO_BIN_EXE_sg"),
            &["--config-dir", ".", "init"],
        )?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let mut rng = rand::rng();
    let ca = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
    ca.public_key()
        .write_openssh_file(server.join("user_ca.pub"))?;
    let algorithm = if case == Run::Recovery(Case::RetryOnB) {
        Algorithm::MlDsa44
    } else {
        Algorithm::Ed25519
    };
    let subject = PrivateKey::random(&mut rng, algorithm)?;
    subject.write_openssh_file(client.join("subject"), LineEnding::LF)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut cert =
        Builder::new_with_random_nonce(&mut rng, subject.public_key(), now - 60, now + 300)?;
    cert.valid_principal(account()?)?
        .extension("permit-pty", "")?;
    cert.sign(&ca)?
        .write_file(&client.join("subject-cert.pub"))?;

    let log = server.join("listener.log");
    let mut daemon = Process(Box::new(
        Command::new(support::server())
            .args(flags)
            .args(["--config-dir", ".", "--listen", LOCAL])
            .env_clear()
            .env("SHELL", "/bin/sh")
            .env("HOME", &server)
            .current_dir(&server)
            .stderr(fs::File::create(&log)?)
            .spawn()?,
    ));
    let timeout = if case == Run::WelcomeBoundary { 40 } else { 25 };
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let addr = loop {
        let log = fs::read_to_string(&log)?;
        if let Some(address) = log
            .lines()
            .find_map(|l| l.strip_prefix("Listening on "))
            .and_then(|s| s.split_once(" for "))
        {
            break address.0.to_owned();
        }
        ensure!(
            daemon.0.try_wait()?.is_none() && Instant::now() < deadline,
            "{log}"
        );
        thread::sleep(Duration::from_millis(5));
    };

    if case == Run::Pipes {
        let bytes: Vec<u8> = (0..=255).cycle().take(256 * 1024 + 1).collect();
        let data = server.join("data");
        fs::write(&data, &bytes)?;
        let output = Command::new(env::current_exe()?)
            .args(["--client", &addr, "Pipes"])
            .args(flags)
            .env_clear()
            .env("HOME", &client)
            .current_dir(&client)
            .stdin(fs::File::open(&data)?)
            .output()?;
        // This fixture uses a classical issuer and subject. The local
        // warnings precede the remote program's stderr.
        let errors = output
            .stderr
            .splitn(3, |b| *b == b'\n')
            .nth(2)
            .context("missing stderr")?;
        ensure!(
            output.status.success(),
            "pipe client failed: {}",
            String::from_utf8_lossy(&errors[errors.len().saturating_sub(500)..])
        );
        ensure!(
            output.stdout == bytes && errors == bytes,
            "pipe contents changed"
        );
        assert_eq!(fs::read(server.join("witness"))?, b"x");
        return Ok(());
    }

    let pair = native_pty_system().openpty(PtySize::default())?;
    let mut cmd = CommandBuilder::new(env::current_exe()?);
    cmd.env_clear();
    cmd.env("HOME", &client);
    cmd.env("TERM", "xterm-256color");
    cmd.cwd(&client);
    cmd.args(["--client", &addr, &format!("{case:?}")]);
    cmd.args(flags);
    let mut viewer = Process(pair.slave.spawn_command(cmd)?);
    drop(pair.slave);
    let fd = pair.master.as_raw_fd().context("missing PTY descriptor")?;
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut output = pair.master.try_clone_reader()?;
    let mut input = pair.master.take_writer()?;
    let mut display = Vec::new();
    let (ready, first) = if case == Run::WelcomeBoundary {
        ("moved-before-first-record", &["first-ok"][..])
    } else {
        ("same-channel-roam", &["input-recovered", "first-ok"][..])
    };
    // An echoed command contains neither expanded marker. A duplicate
    // write would leave xxy. The input-loss cases also carry tag through a move.
    for (markers, line) in [
        (
            &[ready, "$"][..],
            "tag=ok; printf x >> witness; echo first-$tag\r",
        ),
        (first, "printf y >> witness; echo second-$tag\r"),
        (&["second-ok"][..], "exit\r"),
        (&[][..], ""),
    ] {
        loop {
            let mut buf = [0u8; 4096];
            let ended = match output.read(&mut buf) {
                Ok(n) => {
                    display.extend_from_slice(&buf[..n]);
                    n == 0
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => false,
                Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => true,
                Err(e) => return Err(e.into()),
            };
            let seen = String::from_utf8_lossy(&display);
            if markers.is_empty() {
                if let Some(exit) = viewer.0.try_wait()? {
                    ensure!(exit.success(), "{case:?}: {seen}");
                    break;
                }
            } else if markers.iter().all(|m| seen.contains(m)) {
                input.write_all(line.as_bytes())?;
                break;
            } else {
                ensure!(!ended, "{case:?}: {seen}");
            }
            ensure!(
                Instant::now() < deadline && display.len() < 128 * 1024,
                "{case:?} expected {markers:?} in {seen}, daemon {}",
                fs::read_to_string(&log)?
            );
            thread::sleep(Duration::from_millis(3));
        }
    }
    assert_eq!(fs::read(server.join("witness"))?, b"xy");
    while Instant::now() < deadline {
        if let Some(status) = daemon.0.try_wait()? {
            ensure!(status.success(), "daemon exited with {status}");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(5));
    }
    anyhow::bail!("daemon did not exit after {case:?}")
}

fn main() -> Result<()> {
    let cases = [
        Run::Pipes,
        Run::Recovery(Case::RetryOnB),
        Run::Recovery(Case::LostProofBeforeC),
        Run::Recovery(Case::LostAckBeforeC),
        Run::PairedPeer,
        Run::WelcomeBoundary,
    ];
    let mut args = env::args().skip(1);
    if args.next().as_deref() == Some("--client") {
        let addr = args.next().context("missing endpoint")?.parse()?;
        let name = args.next().context("missing case")?;
        let case = cases
            .into_iter()
            .find(|c| format!("{c:?}") == name)
            .context("unknown case")?;
        let protocol = match args.next().as_deref() {
            None => HandshakeProtocol::WireGuard,
            #[cfg(feature = "ml-kem")]
            Some("--ml-kem") => HandshakeProtocol::TailscaleHybrid,
            _ => anyhow::bail!("unknown client handshake"),
        };
        return tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?
            .block_on(interactive(Target { addr, protocol }, case));
    }
    if Uid::effective().is_root() {
        eprintln!("interactive rekey tests require a non-root user");
        return Ok(());
    }
    for (mode, flags) in [
        ("WireGuard", &[][..]),
        #[cfg(feature = "ml-kem")]
        ("hybrid", &["--ml-kem"][..]),
    ] {
        for case in cases {
            exercise(case, flags).with_context(|| format!("{mode} {case:?}"))?;
            println!("live rekey {mode} {case:?} ... ok");
        }
    }
    Ok(())
}
