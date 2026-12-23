//! End-to-end loopback tests for `-L`/`-R` port forwarding, authorization
//! negative controls, and concurrent `sg mux` usage.

use super::*;
use std::{
    io::{BufRead, BufReader},
    net::{TcpListener, TcpStream},
};

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn spawn_echo_server() -> Result<(u16, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok((port, handle))
}

fn issue_forward_cert(client: &Path, server: &Path, user: &str, dedicated: bool) -> Result<String> {
    let mut rng = rand::rng();
    let ca_pub = server.join("user_ca.pub");
    let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    ca.public_key().write_openssh_file(&ca_pub)?;
    fs::set_permissions(&ca_pub, fs::Permissions::from_mode(0o644))?;
    let key_name = if dedicated { "id_fwd" } else { "id_user_fwd" };
    let key = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut cert = Builder::new_with_random_nonce(&mut rng, key.public_key(), now - 60, now + 600)?;
    if dedicated {
        cert.valid_principal(format!("shellguard-forward:{user}"))?;
    } else {
        cert.valid_principal(user)?
            .extension("permit-pty", "")?
            .extension("permit-port-forwarding", "")?;
    }
    key.write_openssh_file(client.join(key_name), LineEnding::LF)?;
    cert.sign(&ca)?
        .write_file(&client.join(format!("{key_name}-cert.pub")))?;
    Ok(key_name.to_owned())
}

fn start_daemon(server: &Path, extra_args: &[&str]) -> Result<(Process, String)> {
    let mut daemon = Command::new(support::server())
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

fn wait_for_tcp(port: u16) -> Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => return Ok(s),
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e.into()),
        }
    }
}

#[test]
fn local_forward_handles_concurrent_streams_without_hol_blocking() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let client = root.path().join("client");
    let server = root.path().join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(dir, SG, &["--config-dir", ".", "init"])?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let user = shellguard_protocol::account()?;
    let key = issue_forward_cert(&client, &server, &user, true)?;

    let (echo_port, _echo) = spawn_echo_server()?;
    let local_port = free_port()?;
    let (_daemon, addr) = start_daemon(&server, &["--allow-loopback-forward"])?;
    let udp_port = addr.rsplit_once(':').unwrap().1;

    let fwd = Process(Box::new(
        Command::new(SG)
            .env_clear()
            .env("HOME", &client)
            .current_dir(&client)
            .args([
                "--config-dir",
                ".",
                "-i",
                &key,
                "-p",
                udp_port,
                "-N",
                "-L",
                &format!("{local_port}:127.0.0.1:{echo_port}"),
                "127.0.0.1",
            ])
            .stderr(Stdio::piped())
            .spawn()?,
    ));

    // Stream 1 opens and sends data without reading back.
    let mut s1 = wait_for_tcp(local_port)?;
    s1.write_all(&vec![b'X'; 32 * 1024])?;

    // Streams 2..=4 must complete echoes cleanly while s1 is stalled.
    let mut handles = Vec::new();
    for i in 0..3u8 {
        handles.push(thread::spawn(move || -> Result<()> {
            let mut s = wait_for_tcp(local_port)?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            let msg = format!("stream-{i}-ok");
            s.write_all(msg.as_bytes())?;
            s.shutdown(std::net::Shutdown::Write)?;
            let mut reply = Vec::new();
            s.read_to_end(&mut reply)?;
            ensure!(reply == msg.as_bytes(), "echo mismatch on stream {i}");
            Ok(())
        }));
    }
    for h in handles {
        h.join()
            .map_err(|_| anyhow::anyhow!("client thread panicked"))??;
    }

    // Verify dedicated forward cert cannot list shells.
    let denied = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "sessions",
            "-i",
            &key,
            "-p",
            udp_port,
            "127.0.0.1",
        ])
        .output()?;
    assert!(!denied.status.success());

    drop(fwd);
    Ok(())
}

#[test]
fn reverse_forward_and_default_deny_policy() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let client = root.path().join("client");
    let server = root.path().join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(dir, SG, &["--config-dir", ".", "init"])?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let user = shellguard_protocol::account()?;
    let key = issue_forward_cert(&client, &server, &user, true)?;

    // Default-deny: daemon without --allow-* rejects forwarding.
    let (_denied_daemon, denied_addr) = start_daemon(&server, &[])?;
    let denied_port = denied_addr.rsplit_once(':').unwrap().1;
    let out = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "-i",
            &key,
            "-p",
            denied_port,
            "-N",
            "-L",
            &format!("{}:127.0.0.1:9999", free_port()?),
            "127.0.0.1",
        ])
        .output()?;
    assert!(!out.status.success());

    // Reverse forward (-R).
    let (local_echo_port, _echo) = spawn_echo_server()?;
    let remote_port = free_port()?;
    let (_rev_daemon, rev_addr) = start_daemon(&server, &["--allow-loopback-reverse-forward"])?;
    let udp_port = rev_addr.rsplit_once(':').unwrap().1;

    let fwd = Process(Box::new(
        Command::new(SG)
            .env_clear()
            .env("HOME", &client)
            .current_dir(&client)
            .args([
                "--config-dir",
                ".",
                "-i",
                &key,
                "-p",
                udp_port,
                "-N",
                "-R",
                &format!("{remote_port}:127.0.0.1:{local_echo_port}"),
                "127.0.0.1",
            ])
            .stderr(Stdio::piped())
            .spawn()?,
    ));

    let mut s = wait_for_tcp(remote_port)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(b"reverse-hello")?;
    s.shutdown(std::net::Shutdown::Write)?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)?;
    assert_eq!(reply, b"reverse-hello");

    drop(fwd);
    Ok(())
}

#[test]
fn mux_shares_one_peer_for_forward_and_cp() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let client = root.path().join("client");
    let server = root.path().join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(dir, SG, &["--config-dir", ".", "init"])?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let user = shellguard_protocol::account()?;
    let key = issue_forward_cert(&client, &server, &user, false)?;

    let (echo_port, _echo) = spawn_echo_server()?;
    let local_port = free_port()?;
    let (_daemon, addr) = start_daemon(&server, &["--allow-loopback-forward"])?;
    let udp_port = addr.rsplit_once(':').unwrap().1;

    let sock = client.join("mux.sock");
    let mut mux_child = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "mux",
            "--socket",
            "./mux.sock",
            "start",
            "-p",
            udp_port,
            "127.0.0.1",
        ])
        .stderr(Stdio::piped())
        .spawn()?;
    let mut mux_stderr = mux_child.stderr.take();
    let mut mux_proc = Process(Box::new(mux_child));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock.exists() {
        if let Some(status) = mux_proc.0.try_wait()? {
            let mut err = String::new();
            if let Some(mut s) = mux_stderr.take() {
                let _ = s.read_to_string(&mut err);
            }
            anyhow::bail!("mux exited early ({status}): {err}");
        }
        ensure!(Instant::now() < deadline, "mux socket never appeared");
        thread::sleep(Duration::from_millis(20));
    }
    if let Some(mut s) = mux_stderr.take() {
        thread::spawn(move || std::io::copy(&mut s, &mut std::io::sink()));
    }
    let _mux = mux_proc;

    let _fwd = Process(Box::new(
        Command::new(SG)
            .env_clear()
            .env("HOME", &client)
            .current_dir(&client)
            .args([
                "--config-dir",
                ".",
                "-i",
                &key,
                "-p",
                udp_port,
                "--mux",
                "./mux.sock",
                "-N",
                "-L",
                &format!("{local_port}:127.0.0.1:{echo_port}"),
                "127.0.0.1",
            ])
            .stderr(Stdio::piped())
            .spawn()?,
    ));
    let mut s = wait_for_tcp(local_port)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;

    // Run `sg cp` concurrently over the SAME mux socket while the forward is active.
    let src = client.join("mux.bin");
    let dst = server.join("mux.bin");
    fs::write(&src, b"over-mux")?;
    let cp_out = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "cp",
            "-p",
            udp_port,
            "-i",
            &key,
            "--mux",
            "./mux.sock",
            "--remote-sgd",
        ])
        .arg(support::server())
        .args([
            src.to_str().unwrap(),
            &format!("127.0.0.1:{}", dst.display()),
        ])
        .output()?;
    ensure!(
        cp_out.status.success(),
        "mux cp failed: {}",
        String::from_utf8_lossy(&cp_out.stderr)
    );
    assert_eq!(fs::read(&dst)?, b"over-mux");

    // Forward stream still works cleanly after cp completed.
    s.write_all(b"still-alive")?;
    s.shutdown(std::net::Shutdown::Write)?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)?;
    assert_eq!(reply, b"still-alive");

    let stop = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args(["--config-dir", ".", "mux", "--socket", "./mux.sock", "stop"])
        .output()?;
    assert!(stop.status.success());
    Ok(())
}

#[test]
fn forward_subcommands_and_authorization_denials() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let client = root.path().join("client");
    let server = root.path().join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(dir, SG, &["--config-dir", ".", "init"])?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let user = shellguard_protocol::account()?;

    // Issue a permit-pty-only cert (no permit-port-forwarding) and a dedicated forward cert.
    // Sign both with the same user CA so the pty-only denial tests certificate authorization,
    // not CA mismatch.
    let mut rng = rand::rng();
    let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let ca_pub = server.join("user_ca.pub");
    ca.public_key().write_openssh_file(&ca_pub)?;
    fs::set_permissions(&ca_pub, fs::Permissions::from_mode(0o644))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    let pty_only_key = "id_pty_only";
    let pty_priv = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let mut pty_cert =
        Builder::new_with_random_nonce(&mut rng, pty_priv.public_key(), now - 60, now + 600)?;
    pty_cert
        .valid_principal(&user)?
        .extension("permit-pty", "")?;
    pty_priv.write_openssh_file(client.join(pty_only_key), LineEnding::LF)?;
    pty_cert
        .sign(&ca)?
        .write_file(&client.join(format!("{pty_only_key}-cert.pub")))?;

    let fwd_key = "id_fwd";
    let fwd_priv = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let mut fwd_cert =
        Builder::new_with_random_nonce(&mut rng, fwd_priv.public_key(), now - 60, now + 600)?;
    fwd_cert.valid_principal(format!("shellguard-forward:{user}"))?;
    fwd_priv.write_openssh_file(client.join(fwd_key), LineEnding::LF)?;
    fwd_cert
        .sign(&ca)?
        .write_file(&client.join(format!("{fwd_key}-cert.pub")))?;

    let (allowed_port, _echo1) = spawn_echo_server()?;
    let (blocked_port, _echo2) = spawn_echo_server()?;
    let local_port = free_port()?;
    let allow_arg = format!("127.0.0.1:{allowed_port}");
    let (_daemon, addr) = start_daemon(&server, &["--allow-forward", &allow_arg])?;
    let udp_port = addr.rsplit_once(':').unwrap().1;

    // 1. permit-pty-only cert must be rejected for forwarding even on an allowed target.
    let denied_pty = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "-i",
            pty_only_key,
            "-p",
            udp_port,
            "-N",
            "-L",
            &format!("{local_port}:127.0.0.1:{allowed_port}"),
            "127.0.0.1",
        ])
        .output()?;
    assert!(!denied_pty.status.success());

    // 2. Disallowed target port must be rejected even with a valid forward cert.
    let denied_port = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "forward",
            "open",
            "-p",
            udp_port,
            "-i",
            fwd_key,
            "127.0.0.1",
            &blocked_port.to_string(),
            "--local-port",
            &local_port.to_string(),
        ])
        .output()?;
    assert!(!denied_port.status.success());

    // 3. Allowed target via `sg forward open` succeeds.
    let fwd = Process(Box::new(
        Command::new(SG)
            .env_clear()
            .env("HOME", &client)
            .current_dir(&client)
            .args([
                "--config-dir",
                ".",
                "forward",
                "open",
                "-p",
                udp_port,
                "-i",
                fwd_key,
                "127.0.0.1",
                &allowed_port.to_string(),
                "--local-port",
                &local_port.to_string(),
            ])
            .stderr(Stdio::piped())
            .spawn()?,
    ));
    let mut s = wait_for_tcp(local_port)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(b"forward-open-ok")?;
    s.shutdown(std::net::Shutdown::Write)?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)?;
    assert_eq!(reply, b"forward-open-ok");
    drop(fwd);

    // 4. Reverse forward via `sg forward share` succeeds.
    let remote_port = free_port()?;
    let (_rev_daemon, rev_addr) = start_daemon(&server, &["--allow-loopback-reverse-forward"])?;
    let rev_udp = rev_addr.rsplit_once(':').unwrap().1;
    let rev = Process(Box::new(
        Command::new(SG)
            .env_clear()
            .env("HOME", &client)
            .current_dir(&client)
            .args([
                "--config-dir",
                ".",
                "forward",
                "share",
                "-p",
                rev_udp,
                "-i",
                fwd_key,
                "127.0.0.1",
                &format!("127.0.0.1:{allowed_port}"),
                "--remote-port",
                &remote_port.to_string(),
            ])
            .stderr(Stdio::piped())
            .spawn()?,
    ));
    let mut rs = wait_for_tcp(remote_port)?;
    rs.set_read_timeout(Some(Duration::from_secs(5)))?;
    rs.write_all(b"forward-share-ok")?;
    rs.shutdown(std::net::Shutdown::Write)?;
    let mut rreply = Vec::new();
    rs.read_to_end(&mut rreply)?;
    assert_eq!(rreply, b"forward-share-ok");
    drop(rev);
    Ok(())
}
