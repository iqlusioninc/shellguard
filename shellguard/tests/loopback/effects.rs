//! End-to-end loopback tests for opt-in write-only `OSC 52` clipboard and
//! validated `http(s)://` `OSC 7578` URL open (`SGE` envelope).

use super::*;
use std::io::{BufRead, BufReader};

fn start_daemon(server: &Path, extra_args: &[&str]) -> Result<(Process, String)> {
    let mut daemon = listener_command(true)
        .args(["--config-dir", ".", "--listen", LOCAL])
        .args(extra_args)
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

fn setup_pair(root: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf, String)> {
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
    Ok((client, server, user))
}

fn run_effects_case(server_opt_in: bool, client_opt_in: bool) -> Result<(Vec<u8>, Option<String>)> {
    let root = tempfile::tempdir()?;
    let (client, server, _user) = setup_pair(root.path())?;
    let opener_log = client.join("opened.urls");
    let opener = client.join("mock-open.sh");
    fs::write(
        &opener,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$1\" >> '{}'\n",
            opener_log.display()
        ),
    )?;
    fs::set_permissions(&opener, fs::Permissions::from_mode(0o755))?;

    let server_args: &[&str] = if server_opt_in {
        &["--allow-clipboard", "--allow-open-url"]
    } else {
        &[]
    };
    let (_daemon, addr) = start_daemon(&server, server_args)?;
    let udp_port = addr.rsplit_once(':').unwrap().1;

    let pty = native_pty_system().openpty(PtySize::default())?;
    let mut cmd = CommandBuilder::new(SG);
    cmd.env_clear();
    cmd.env("HOME", &client);
    cmd.env("TERM", "xterm-256color");
    cmd.cwd(&client);
    cmd.args(["--config-dir", ".", "-i", "id_pty", "-p", udp_port]);
    if client_opt_in {
        cmd.args([
            "--allow-clipboard",
            "--allow-open-url",
            "--url-opener",
            opener.to_str().unwrap(),
        ]);
    }
    cmd.arg("127.0.0.1");

    let mut proc = Process(pty.slave.spawn_command(cmd)?);
    drop(pty.slave);
    let fd = pty.master.as_raw_fd().context("missing PTY fd")?;
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut out = pty.master.try_clone_reader()?;
    let mut inp = pty.master.take_writer()?;

    // Wait for initial screen output before injecting commands.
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
    ensure!(!display.is_empty(), "client never rendered initial screen");

    let script = format!(
        "printf '\\033]7578;open;https:/é\\007\\033]52;c;?\\007\\033]52;c;aGVsbG8=\\007\\033]7578;open;file:///etc/passwd\\007'; '{}' open-url https://example.com/ok; echo EFFECTS-DONE\r",
        SG
    );
    inp.write_all(script.as_bytes())?;

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let mut buf = [0u8; 4096];
        match out.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => display.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => break,
            Err(e) => return Err(e.into()),
        }
        let text = String::from_utf8_lossy(&display);
        if server_opt_in && client_opt_in {
            if text.contains("EFFECTS-DONE")
                && text.contains("\x1b]52;c;aGVsbG8=\x07")
                && opener_log.exists()
            {
                break;
            }
        } else if text.contains("EFFECTS-DONE") {
            // Give a brief window to confirm no unexpected effect arrives.
            thread::sleep(Duration::from_millis(400));
            while let Ok(n) = out.read(&mut buf) {
                if n == 0 {
                    break;
                }
                display.extend_from_slice(&buf[..n]);
            }
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let _ = inp.write_all(b"\x1d");
    let _ = proc.0.wait();
    let opened = fs::read_to_string(&opener_log).ok();
    Ok((display, opened))
}

#[test]
fn local_effects_require_dual_opt_in_and_sanitize_untrusted_output() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }

    // 1. Both server and client opt in.
    let (display, opened) = run_effects_case(true, true)?;
    let text = String::from_utf8_lossy(&display);
    ensure!(text.contains("EFFECTS-DONE"), "session did not stay alive");
    ensure!(
        text.contains("\x1b]52;c;aGVsbG8=\x07"),
        "missing write-only OSC 52"
    );
    ensure!(!text.contains("\x1b]52;c;?"), "OSC 52 read query leaked");
    assert_eq!(opened.as_deref(), Some("https://example.com/ok\n"));

    // 2. Server only -> client must neither emit OSC 52 nor open URL.
    let (display, opened) = run_effects_case(true, false)?;
    let text = String::from_utf8_lossy(&display);
    ensure!(text.contains("EFFECTS-DONE"));
    ensure!(!text.contains("\x1b]52;c;aGVsbG8=\x07"));
    assert!(opened.is_none());

    // 3. Client only -> server must not forward OSC 52 or URL open.
    let (display, opened) = run_effects_case(false, true)?;
    let text = String::from_utf8_lossy(&display);
    ensure!(text.contains("EFFECTS-DONE"));
    ensure!(!text.contains("\x1b]52;c;aGVsbG8=\x07"));
    assert!(opened.is_none());
    Ok(())
}
