//! End-to-end loopback tests for bounded read-only PTY automation
//! (`sg -d`, `sg capture`, `sg wait` under the `SGC` envelope).

use super::*;
use std::io::{BufRead, BufReader};

fn start_daemon(server: &Path) -> Result<(Process, String)> {
    let mut daemon = listener_command(true)
        .args(["--config-dir", ".", "--listen", LOCAL])
        .env_clear()
        .env("HOME", server)
        .env("SHELL", "/bin/sh")
        .current_dir(server)
        .stderr(Stdio::piped())
        .spawn()?;
    let mut log = BufReader::new(daemon.stderr.take().unwrap());
    let guard = Process(Box::new(daemon));
    let mut errs = String::new();
    for line in log.by_ref().lines() {
        let line = line?;
        if let Some((addr, _)) = line
            .strip_prefix("Listening on ")
            .and_then(|s| s.split_once(" for "))
        {
            thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
            return Ok((guard, addr.to_owned()));
        }
        errs.push_str(&line);
        errs.push('\n');
    }
    anyhow::bail!("listener exited: {errs}")
}

fn setup_pair(root: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let client = root.join("client");
    let server = root.join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(dir, SG, &["--config-dir", ".", "init"])?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let user = shellguard_protocol::account()?;
    let mut rng = rand::rng();
    let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let ca_pub = server.join("user_ca.pub");
    ca.public_key().write_openssh_file(&ca_pub)?;
    fs::set_permissions(&ca_pub, fs::Permissions::from_mode(0o644))?;

    let key = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut cert = Builder::new_with_random_nonce(&mut rng, key.public_key(), now - 60, now + 600)?;
    cert.valid_principal(&user)?;
    cert.extension("permit-pty", "")?;
    key.write_openssh_file(client.join("id_pty"), LineEnding::LF)?;
    cert.sign(&ca)?
        .write_file(&client.join("id_pty-cert.pub"))?;
    Ok((client, server))
}

fn attach_and_run(client: &Path, udp_port: &str, script: &str) -> Result<()> {
    let pty = native_pty_system().openpty(PtySize::default())?;
    let mut cmd = CommandBuilder::new(SG);
    cmd.env_clear();
    cmd.env("HOME", client);
    cmd.env("TERM", "xterm-256color");
    cmd.cwd(client);
    cmd.args([
        "--config-dir",
        ".",
        "-i",
        "id_pty",
        "-p",
        udp_port,
        "-r",
        "-S",
        "work",
        "127.0.0.1",
    ]);
    let mut proc = Process(pty.slave.spawn_command(cmd)?);
    drop(pty.slave);
    let fd = pty.master.as_raw_fd().context("missing PTY fd")?;
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut out = pty.master.try_clone_reader()?;
    let mut inp = pty.master.take_writer()?;

    let mut display = Vec::new();
    let ready = Instant::now() + Duration::from_secs(5);
    while display.is_empty() && Instant::now() < ready {
        let mut buf = [0u8; 4096];
        match out.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => display.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => break,
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(!display.is_empty(), "attach never rendered initial screen");
    inp.write_all(script.as_bytes())?;
    thread::sleep(Duration::from_millis(300));
    let _ = inp.write_all(b"\x1d");
    let _ = proc.0.wait();
    Ok(())
}

#[test]
fn detached_start_capture_and_wait_lifecycle() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let (client, server) = setup_pair(root.path())?;
    let (_daemon, addr) = start_daemon(&server)?;
    let udp_port = addr.rsplit_once(':').unwrap().1;

    // 1. Start a detached named shell without a local TTY.
    let started = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "-d",
            "-S",
            "work",
            "127.0.0.1",
        ])
        .output()?;
    ensure!(
        started.status.success(),
        "detach start failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    assert!(String::from_utf8_lossy(&started.stdout).contains("work"));

    // 2. sg sessions lists it detached.
    let sessions = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "sessions",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "127.0.0.1",
        ])
        .output()?;
    ensure!(sessions.status.success());
    let listing = String::from_utf8_lossy(&sessions.stdout);
    ensure!(listing.contains("work") && listing.contains("detached"));

    // 3. Wait --until exit with 1s timeout returns exit code 124.
    let timeout_wait = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "wait",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "-S",
            "work",
            "--until",
            "exit",
            "--timeout",
            "1",
            "127.0.0.1",
        ])
        .output()?;
    assert_eq!(timeout_wait.status.code(), Some(124));

    // 4. Attach, print a marker + delayed OSC 133;A, and detach.
    attach_and_run(
        &client,
        udp_port,
        "echo CAPTURE-42; (sleep 1; printf '\\033]133;A\\007') &\r",
    )?;

    // 5. Both plain and --vt capture include CAPTURE-42.
    let cap_plain = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "capture",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "-S",
            "work",
            "127.0.0.1",
        ])
        .output()?;
    ensure!(cap_plain.status.success());
    ensure!(String::from_utf8_lossy(&cap_plain.stdout).contains("CAPTURE-42"));

    let cap_vt = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "capture",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "-S",
            "work",
            "--vt",
            "127.0.0.1",
        ])
        .output()?;
    ensure!(cap_vt.status.success());
    ensure!(String::from_utf8_lossy(&cap_vt.stdout).contains("CAPTURE-42"));

    // 6. Schedule a delayed shell exit and wait --until exit -> exits 0.
    attach_and_run(&client, udp_port, "sleep 2; exit\r")?;
    let wait_exit = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "wait",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "-S",
            "work",
            "--until",
            "exit",
            "--timeout",
            "8",
            "127.0.0.1",
        ])
        .output()?;
    ensure!(
        wait_exit.status.success(),
        "wait failed (status={:?}): {}",
        wait_exit.status.code(),
        String::from_utf8_lossy(&wait_exit.stderr)
    );
    Ok(())
}
