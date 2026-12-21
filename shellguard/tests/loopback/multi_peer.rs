//! Verify that a second paired peer on the same `sgd` listener can ping
//! and run discovery without displacing Peer A's live session or accepting
//! an untrusted certificate.

use super::*;

#[test]
fn multi_peer_discovery_does_not_displace_live_shell() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let client_a = root.path().join("client_a");
    let client_b = root.path().join("client_b");
    let server = root.path().join("server");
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
    fs::copy(client_a.join("id"), client_b.join("id"))?;
    fs::copy(client_a.join("id.pub"), client_b.join("id.pub"))?;
    fs::copy(client_a.join("id-cert.pub"), client_b.join("id-cert.pub"))?;
    fs::set_permissions(client_b.join("id"), fs::Permissions::from_mode(0o600))?;
    run(
        &client_b,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "untrusted"],
    )?;

    let mut daemon = listener_command(true);
    daemon
        .current_dir(&server)
        .args(["--config-dir", ".", "--listen", LOCAL, "--extra-peer"])
        .arg(&peer_b_pin)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = daemon.spawn()?;
    let mut stderr = std::io::BufReader::new(child.stderr.take().context("sgd stderr")?);
    let _guard = Process(Box::new(child));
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

    // Negative control: Peer B with an untrusted key cannot access sessions.
    let denied = Command::new(SG)
        .current_dir(&client_b)
        .args(["--config-dir", ".", "sessions", "-i", "untrusted", &addr])
        .output()?;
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
