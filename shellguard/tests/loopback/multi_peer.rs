//! Verify that a second paired peer on the same `sgd` listener can ping
//! and run discovery without displacing Peer A's live session or accepting
//! an untrusted certificate.

use super::*;

use std::path::PathBuf;

struct Fixture {
    client_a: PathBuf,
    client_b: PathBuf,
    user: String,
    addr: String,
    _daemon: Process,
}

// Only A starts with user credentials. Both devices have their own pin.
fn setup(root: &Path) -> Result<Fixture> {
    let client_a = root.join("client_a");
    let client_b = root.join("client_b");
    let server = root.join("server");
    for dir in [&client_a, &client_b, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }

    run(&client_a, SG, &["--config-dir", ".", "init"])?;
    run(&client_b, SG, &["--config-dir", ".", "init"])?;
    run(
        &server,
        support::server().to_str().context("sgd path")?,
        &["--config-dir", ".", "init"],
    )?;

    fs::copy(server.join("public.key"), client_a.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client_b.join("peer.pub"))?;
    fs::copy(client_a.join("public.key"), server.join("peer.pub"))?;
    let peer_b_pin = server.join("peer_b.pub");
    fs::copy(client_b.join("public.key"), &peer_b_pin)?;
    fs::set_permissions(&peer_b_pin, fs::Permissions::from_mode(0o600))?;

    let user = User::from_uid(Uid::effective())?
        .context("local user")?
        .name;
    run(
        &server,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "user_ca"],
    )?;
    run(
        &client_a,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "id"],
    )?;
    run(
        &client_a,
        "ssh-keygen",
        &[
            "-q",
            "-s",
            "../server/user_ca",
            "-I",
            "peer-a",
            "-n",
            &user,
            "-O",
            "clear",
            "-O",
            "permit-pty",
            "-V",
            "-1m:+5m",
            "id.pub",
        ],
    )?;
    let mut daemon = listener_command(true);
    daemon
        .env_clear()
        .env("HOME", &server)
        .env("SHELL", "/bin/sh")
        .current_dir(&server)
        .args(["--config-dir", ".", "--listen", LOCAL, "--extra-peer"])
        .arg(&peer_b_pin)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = daemon.spawn()?;
    let mut stderr = std::io::BufReader::new(child.stderr.take().context("sgd stderr")?);
    let guard = Process(Box::new(child));
    use std::io::BufRead;
    let addr = loop {
        let mut line = String::new();
        ensure!(
            stderr.read_line(&mut line)? > 0,
            "sgd exited before printing Listening banner"
        );
        if let Some(rest) = line.strip_prefix("Listening on ") {
            thread::spawn(move || {
                let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            });
            break rest
                .split_whitespace()
                .next()
                .with_context(|| format!("unexpected sgd banner: {line:?}"))?
                .to_owned();
        }
    };

    Ok(Fixture {
        client_a,
        client_b,
        user,
        addr,
        _daemon: guard,
    })
}

#[test]
fn multi_peer_discovery_does_not_displace_live_shell() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let Fixture {
        client_a,
        client_b,
        user,
        addr,
        _daemon,
    } = setup(root.path())?;
    fs::copy(client_a.join("id"), client_b.join("id"))?;
    fs::copy(client_a.join("id.pub"), client_b.join("id.pub"))?;
    fs::copy(client_a.join("id-cert.pub"), client_b.join("id-cert.pub"))?;
    fs::set_permissions(client_b.join("id"), fs::Permissions::from_mode(0o600))?;
    run(
        &client_b,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "untrusted"],
    )?;

    // Open a live interactive shell from Peer A on a private PTY.
    let pty = native_pty_system().openpty(PtySize::default())?;
    let mut cmd = CommandBuilder::new(SG);
    cmd.env_clear();
    cmd.env("HOME", &client_a);
    cmd.env("SHELL", "/bin/sh");
    cmd.env("TERM", "xterm-256color");
    cmd.cwd(&client_a);
    cmd.args(["--config-dir", ".", "-i", "id", &addr]);
    let shell = Process(pty.slave.spawn_command(cmd)?);
    drop(pty.slave);

    let fd = pty.master.as_raw_fd().context("PTY descriptor")?;
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut output = pty.master.try_clone_reader()?;
    let mut input = pty.master.take_writer()?;

    let wait_for = |output: &mut Box<dyn Read + Send>, marker: &str| -> Result<()> {
        let mut seen = Vec::new();
        let mut buf = [0; 4096];
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match output.read(&mut buf) {
                Ok(0) => anyhow::bail!(
                    "PTY EOF waiting for {marker:?}, got {:?}",
                    String::from_utf8_lossy(&seen)
                ),
                Ok(n) => seen.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            if String::from_utf8_lossy(&seen).contains(marker) {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for {marker:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    };

    // Wait for the remote shell prompt before sending commands.
    wait_for(&mut output, "$ ")?;
    input.write_all(b"printf 'peer-a-%s\\n' before\r")?;
    wait_for(&mut output, "peer-a-before")?;

    // Peer B pings on the same listener socket.
    let pong = run(&client_b, SG, &["--config-dir", ".", "ping", &addr])?;
    assert!(pong.contains(&format!("pong from {addr}")), "{pong}");

    // A well-formed certificate under the wrong CA gets as far as sgd.
    run(
        &client_b,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "other_ca"],
    )?;
    run(
        &client_b,
        "ssh-keygen",
        &[
            "-q",
            "-s",
            "other_ca",
            "-I",
            "untrusted",
            "-n",
            &user,
            "-O",
            "clear",
            "-O",
            "permit-pty",
            "-V",
            "-1m:+5m",
            "untrusted.pub",
        ],
    )?;
    let denied = Command::new(SG)
        .current_dir(&client_b)
        .args(["--config-dir", ".", "sessions", "-i", "untrusted", &addr])
        .output()?;
    assert!(
        denied.stdout.is_empty()
            && String::from_utf8_lossy(&denied.stderr).contains("login refused"),
        "{denied:?}"
    );
    assert!(!denied.status.success(), "{denied:?}");

    // Authorized Peer B sees Peer A's live session without displacing it.
    let list = run(
        &client_b,
        SG,
        &["--config-dir", ".", "sessions", "-i", "id", &addr],
    )?;
    assert!(list.contains("attached"), "expected attached shell: {list}");

    // Peer A's live shell remains intact and responsive.
    input.write_all(b"printf 'peer-a-%s\\n' after\r")?;
    wait_for(&mut output, "peer-a-after")?;
    input.write_all(b"exit\r")?;
    assert!(interactive::wait(shell)?.success());
    Ok(())
}

#[test]
fn second_device_cannot_replace_login_or_move_challenge() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let Fixture {
        client_a,
        client_b,
        user,
        addr,
        _daemon,
    } = setup(root.path())?;
    use shellguard_protocol::{
        Link, LoginReply, Msg, SessionRequest, auth::Identity as Signer, keys, parse,
    };
    let connect = |path: &Path| -> Result<Link> {
        Link::new(
            UdpSocket::bind(LOCAL)?,
            Some(addr.parse()?),
            keys::secret(path)?,
            keys::peer(path)?,
        )
    };
    let mut a = connect(&client_a)?;
    let mut b = connect(&client_b)?;
    // B never uses a certificate, a login proof, or A's attempt.
    let challenge = |l: &mut Link, id, move_hello: bool| -> Result<([u8; 32], [u8; 32])> {
        let now = Instant::now();
        let mut next = Duration::ZERO;
        loop {
            l.tick()?;
            ensure!(now.elapsed() < Duration::from_secs(2), "missing challenge");
            if now.elapsed() >= next {
                if move_hello {
                    Msg::MoveHello(id)
                } else {
                    Msg::Hello(id, 0, 0, SessionRequest::List)
                }
                .send(l)?;
                next = now.elapsed() + Duration::from_millis(100);
            }
            if let Some((binding, pkt)) = l.recv()? {
                match parse(&pkt) {
                    Some(Msg::Challenge(i, n)) if i == id && !move_hello => {
                        return Ok((binding, n));
                    }
                    Some(Msg::MoveChallenge(i, n)) if i == id && move_hello => {
                        return Ok((binding, n));
                    }
                    _ => (),
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
    };
    let identity = Signer::load(&client_a.join("id"), &client_a.join("id-cert.pub"))?;
    for (id, interleave) in [(5, false), (6, true)] {
        let (binding, nonce) = challenge(&mut a, [id; 16], false)?;
        let proof = identity.sign(&binding, &nonce, &user, SessionRequest::List)?;
        if interleave {
            challenge(&mut b, [7; 16], false)?;
        }
        let now = Instant::now();
        let mut next = Duration::ZERO;
        loop {
            ensure!(
                now.elapsed() < Duration::from_secs(2),
                "missing inventory, interleaved={interleave}"
            );
            a.tick()?;
            if now.elapsed() >= next {
                Msg::Proof([id; 16], &proof).send_on(&mut a, binding)?;
                next = now.elapsed() + Duration::from_millis(150);
            }
            if let Some((channel, pkt)) = a.recv()? {
                ensure!(channel == binding);
                if matches!(parse(&pkt), Some(Msg::Login(i, LoginReply::Sessions(_))) if i == [id; 16])
                {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
    let original = challenge(&mut a, [8; 16], true)?;
    assert_eq!(challenge(&mut a, [8; 16], true)?, original);
    challenge(&mut b, [9; 16], true)?;
    assert_eq!(challenge(&mut a, [8; 16], true)?, original);
    Ok(())
}
