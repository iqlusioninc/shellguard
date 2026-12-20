//! Exercise the production interactive loop on a real PTY against an sgd process.
//! The test transport can discard selected records and request a real WireGuard
//! handshake. It cannot manufacture a successful handover or a PTY input ACK.

#![cfg(unix)]

// With harness = false, cfg(test) includes unit test imports but omits #[test]
// bodies. The ordinary sg binary suite checks these modules without allowances.
#[allow(dead_code, unused_imports)]
#[path = "../src/client.rs"]
mod client;
#[allow(dead_code, unused_imports)]
#[path = "../src/render.rs"]
mod render;
mod support;

use anyhow::{Context, Result, ensure};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    unistd::Uid,
};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use shellguard_protocol::{
    Hash, Id, Link, Msg, SessionRequest, TestAction, account, auth::Identity, keys,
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

const LOCAL: &str = "127.0.0.1:0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    RetryOnB,
    LostProofBeforeC,
    LostAckBeforeC,
}

#[derive(Default)]
struct Trace {
    login: Option<(Id, Hash)>,
    roam: bool,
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
            Msg::Current(..) if self.roam && self.input.is_none() => {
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

fn connect(target: SocketAddr) -> Result<Link> {
    let dir = Path::new(".");
    Link::new(
        UdpSocket::bind(LOCAL)?,
        Some(target),
        keys::secret(dir)?,
        keys::peer(dir)?,
    )
}

fn interactive(target: SocketAddr, case: Case) -> Result<()> {
    let mut link = connect(target)?;
    let trace = Arc::new(Mutex::new(Trace::default()));
    let events = Arc::clone(&trace);
    link.test_filter(move |outbound, path, msg| {
        events.lock().unwrap().observe(case, outbound, path, msg)
    });
    let identity = Identity::load(Path::new("subject"), Path::new("subject-cert.pub"))?;
    client::login(link, &account()?, identity, SessionRequest::New(None))?;
    let t = trace.lock().unwrap();
    assert!(t.roam && t.lost_input_ack && t.first_part.is_some());
    assert_eq!(t.lost_move_ack.is_some(), case != Case::LostProofBeforeC);
    assert!(case != Case::RetryOnB || (t.welcomes >= 2 && t.proof_after_lost_ack));
    assert!(t.retried_input && t.recovered_ack && t.new_screen);
    Ok(())
}

fn exercise(case: Case) -> Result<()> {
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
    let algorithm = if case == Case::RetryOnB {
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
            .args(["--config-dir", ".", "--listen", LOCAL])
            .env_clear()
            .env("SHELL", "/bin/sh")
            .env("HOME", &server)
            .current_dir(&server)
            .stderr(fs::File::create(&log)?)
            .spawn()?,
    ));
    let deadline = Instant::now() + Duration::from_secs(25);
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

    let pair = native_pty_system().openpty(PtySize::default())?;
    let mut cmd = CommandBuilder::new(env::current_exe()?);
    cmd.env_clear();
    cmd.env("HOME", &client);
    cmd.env("TERM", "xterm-256color");
    cmd.cwd(&client);
    cmd.args(["--client", &addr, &format!("{case:?}")]);
    let mut viewer = Process(pair.slave.spawn_command(cmd)?);
    drop(pair.slave);
    let fd = pair.master.as_raw_fd().context("missing PTY descriptor")?;
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut output = pair.master.try_clone_reader()?;
    let mut input = pair.master.take_writer()?;
    let mut display = Vec::new();
    // The shell must preserve the variable through the move. An echoed command
    // does not contain either expanded marker. A second write would leave xxy.
    for (markers, line) in [
        (
            &["same-channel-roam", "$"][..],
            "tag=ok; printf x >> witness; echo first-$tag\r",
        ),
        (
            &["input-recovered", "first-ok"][..],
            "printf y >> witness; echo second-$tag\r",
        ),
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
    let cases = [Case::RetryOnB, Case::LostProofBeforeC, Case::LostAckBeforeC];
    let mut args = env::args().skip(1);
    if args.next().as_deref() == Some("--client") {
        let target = args.next().context("missing endpoint")?.parse()?;
        let name = args.next().context("missing case")?;
        let case = cases
            .into_iter()
            .find(|c| format!("{c:?}") == name)
            .context("unknown case")?;
        return interactive(target, case);
    }
    if Uid::effective().is_root() {
        eprintln!("interactive rekey tests require a non-root user");
        return Ok(());
    }
    for case in cases {
        exercise(case)?;
        println!("live rekey {case:?} ... ok");
    }
    Ok(())
}
