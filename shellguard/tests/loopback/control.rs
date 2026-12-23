//! End-to-end loopback tests for Unix socket forwarding, gated `ssh-agent`
//! forwarding, dynamic `sg mux` forward management, `SGC` PTY automation
//! (`-d`, `capture`, `send`, `wait`), shared read-only viewers (`-x`), and
//! opt-in write-only `OSC 52` / `OSC 7578` URL open.

use super::*;
use std::{
    io::{BufRead, BufReader},
    net::{TcpListener, TcpStream},
    os::unix::net::{UnixListener, UnixStream},
};

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn spawn_unix_echo_server(path: &Path) -> Result<thread::JoinHandle<()>> {
    let listener = UnixListener::bind(path)?;
    Ok(thread::spawn(move || {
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
    }))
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

fn wait_for_unix(path: &Path) -> Result<UnixStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e.into()),
        }
    }
}

fn setup_pair(root: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf, String)> {
    let client = root.join("client");
    let server = root.path_buf().join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(dir, SG, &["--config-dir", ".", "init"])?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let user = shellguard_protocol::account()?;
    Ok((client, server, user))
}

trait PathBufExt {
    fn path_buf(&self) -> &Path;
}
impl PathBufExt for Path {
    fn path_buf(&self) -> &Path {
        self
    }
}

fn issue_cert_for_key(
    client: &Path,
    ca: &PrivateKey,
    key: &PrivateKey,
    name: &str,
    principal: &str,
    exts: &[&str],
) -> Result<()> {
    let mut rng = rand::rng();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut cert = Builder::new_with_random_nonce(&mut rng, key.public_key(), now - 60, now + 600)?;
    cert.valid_principal(principal)?;
    for ext in exts {
        cert.extension(*ext, "")?;
    }
    key.write_openssh_file(client.join(name), LineEnding::LF)?;
    cert.sign(ca)?
        .write_file(&client.join(format!("{name}-cert.pub")))?;
    Ok(())
}

fn issue_cert_with(
    client: &Path,
    ca: &PrivateKey,
    name: &str,
    principal: &str,
    exts: &[&str],
) -> Result<()> {
    let mut rng = rand::rng();
    let key = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    issue_cert_for_key(client, ca, &key, name, principal, exts)
}

fn start_mux(client: &Path, udp_port: &str) -> Result<Process> {
    let sock = client.join("mux.sock");
    let mut mux_child = Command::new(SG)
        .env_clear()
        .env("HOME", client)
        .current_dir(client)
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
        if let Some(st) = mux_proc.0.try_wait()? {
            let mut err = String::new();
            if let Some(mut s) = mux_stderr.take() {
                let _ = s.read_to_string(&mut err);
            }
            anyhow::bail!("mux exited early ({st}): {err}");
        }
        ensure!(Instant::now() < deadline, "mux socket missing");
        thread::sleep(Duration::from_millis(20));
    }
    if let Some(mut s) = mux_stderr.take() {
        thread::spawn(move || std::io::copy(&mut s, &mut std::io::sink()));
    }
    Ok(mux_proc)
}

#[test]
fn unix_socket_and_agent_forwarding_with_policy_and_cert_denials() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let (client, server, user) = setup_pair(root.path())?;
    let mut rng = rand::rng();
    let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let ca_pub = server.join("user_ca.pub");
    ca.public_key().write_openssh_file(&ca_pub)?;
    fs::set_permissions(&ca_pub, fs::Permissions::from_mode(0o644))?;

    let owner = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    issue_cert_for_key(&client, &ca, &owner, "id_pty", &user, &["permit-pty"])?;
    issue_cert_for_key(
        &client,
        &ca,
        &owner,
        "id_fwd",
        &format!("shellguard-forward:{user}"),
        &[],
    )?;
    issue_cert_for_key(
        &client,
        &ca,
        &owner,
        "id_agent",
        &format!("shellguard-agent:{user}"),
        &[],
    )?;

    // Keep Unix socket paths short (< MAX_UNIX_PATH = 96 and Linux SUN_LEN = 108)
    // regardless of how long TMPDIR is.
    let sock_root = tempfile::Builder::new().prefix("sg").tempdir_in("/tmp")?;
    fs::set_permissions(sock_root.path(), fs::Permissions::from_mode(0o700))?;
    let target_sock = sock_root.path().join("u.sock");
    let denied_sock = sock_root.path().join("no.sock");
    let _unix_echo = spawn_unix_echo_server(&target_sock)?;
    let _denied_echo = spawn_unix_echo_server(&denied_sock)?;
    let agent_bind = sock_root.path().join("a.sock");
    let local_agent = sock_root.path().join("la.sock");
    let _local_agent_echo = spawn_unix_echo_server(&local_agent)?;

    let (_daemon, addr) = start_daemon(
        &server,
        &[
            "--allow-unix-forward",
            target_sock.to_str().unwrap(),
            "--allow-agent-forward",
            agent_bind.to_str().unwrap(),
        ],
    )?;
    let udp_port = addr.rsplit_once(':').unwrap().1;

    // 1. Default-deny: non-allowlisted Unix socket path is rejected while started == false.
    let denied_port = free_port()?;
    let denied_fwd = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "-i",
            "id_fwd",
            "-p",
            udp_port,
            "-N",
            "-L",
            &format!("{denied_port}:{}", denied_sock.display()),
            "127.0.0.1",
        ])
        .output()?;
    assert!(
        !denied_fwd.status.success(),
        "non-allowlisted Unix socket path must be rejected"
    );

    // 2. permit-pty-only and permit-forward-only certs are rejected for agent forwarding.
    for bad_key in ["id_pty", "id_fwd"] {
        let denied = Command::new(SG)
            .env_clear()
            .env("HOME", &client)
            .current_dir(&client)
            .args([
                "--config-dir",
                ".",
                "forward",
                "ssh-agent",
                "-i",
                bad_key,
                "-p",
                udp_port,
                "--agent-socket",
                local_agent.to_str().unwrap(),
                "127.0.0.1",
            ])
            .output()?;
        assert!(!denied.status.success(), "{bad_key} must be rejected");
    }

    // 3. Local Unix socket forward works for allowlisted path.
    let local_port = free_port()?;
    let fwd = Process(Box::new(
        Command::new(SG)
            .env_clear()
            .env("HOME", &client)
            .current_dir(&client)
            .args([
                "--config-dir",
                ".",
                "-i",
                "id_fwd",
                "-p",
                udp_port,
                "-N",
                "-L",
                &format!("{local_port}:{}", target_sock.display()),
                "127.0.0.1",
            ])
            .stderr(Stdio::piped())
            .spawn()?,
    ));
    let mut s = wait_for_tcp(local_port)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(b"unix-fwd-ok")?;
    s.shutdown(std::net::Shutdown::Write)?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)?;
    assert_eq!(reply, b"unix-fwd-ok");
    drop(fwd);
    drop(_daemon);

    // 4. Dedicated shellguard-agent:<user> cert forwards successfully on a fresh daemon
    //    (so draining after step 3 cannot exit before step 4 starts).
    let (_daemon, addr) = start_daemon(
        &server,
        &["--allow-agent-forward", agent_bind.to_str().unwrap()],
    )?;
    let udp_port = addr.rsplit_once(':').unwrap().1;
    let mut agent_child = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "forward",
            "ssh-agent",
            "-i",
            "id_agent",
            "-p",
            udp_port,
            "--agent-socket",
            local_agent.to_str().unwrap(),
            "127.0.0.1",
        ])
        .stderr(Stdio::piped())
        .spawn()?;
    let mut agent_stderr = agent_child.stderr.take();
    let agent = Process(Box::new(agent_child));
    let mut asock = match wait_for_unix(&agent_bind) {
        Ok(s) => s,
        Err(e) => {
            let mut err = String::new();
            if let Some(ref mut s) = agent_stderr {
                let _ = s.read_to_string(&mut err);
            }
            anyhow::bail!(
                "wait_for_unix({}) failed: {e}\nagent stderr:\n{err}",
                agent_bind.display()
            );
        }
    };
    asock.set_read_timeout(Some(Duration::from_secs(5)))?;
    asock.write_all(b"agent-echo-ok")?;
    asock.shutdown(std::net::Shutdown::Write)?;
    let mut areply = Vec::new();
    asock.read_to_end(&mut areply)?;
    assert_eq!(areply, b"agent-echo-ok");
    drop(agent);
    Ok(())
}

#[test]
fn mux_status_and_dynamic_forward_ls_close() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let (client, server, user) = setup_pair(root.path())?;
    let mut rng = rand::rng();
    let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let ca_pub = server.join("user_ca.pub");
    ca.public_key().write_openssh_file(&ca_pub)?;
    fs::set_permissions(&ca_pub, fs::Permissions::from_mode(0o644))?;
    issue_cert_with(
        &client,
        &ca,
        "id_fwd",
        &format!("shellguard-forward:{user}"),
        &[],
    )?;

    let (_daemon, addr) = start_daemon(&server, &["--allow-loopback-forward"])?;
    let udp_port = addr.rsplit_once(':').unwrap().1;
    let local_port = free_port()?;

    let _mux_proc = start_mux(&client, udp_port)?;

    let mut fwd = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "-i",
            "id_fwd",
            "-p",
            udp_port,
            "--mux",
            "./mux.sock",
            "-N",
            "-L",
            &format!("{local_port}:127.0.0.1:9999"),
            "127.0.0.1",
        ])
        .stderr(Stdio::piped())
        .spawn()?;
    let _ = wait_for_tcp(local_port)?;

    // Check mux status --json and forward ls --json.
    let status = Command::new(SG)
        .env_clear()
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "mux",
            "--socket",
            "./mux.sock",
            "status",
            "--json",
        ])
        .output()?;
    ensure!(
        status.status.success(),
        "mux status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout)?;
    assert_eq!(status_json["forwards"], 1);

    let ls = Command::new(SG)
        .env_clear()
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "forward",
            "ls",
            "--mux",
            "./mux.sock",
            "--json",
        ])
        .output()?;
    ensure!(
        ls.status.success(),
        "forward ls failed: {}",
        String::from_utf8_lossy(&ls.stderr)
    );
    let list: Vec<serde_json::Value> = serde_json::from_slice(&ls.stdout)?;
    assert_eq!(list.len(), 1);
    let fid = list[0]["id"].as_u64().unwrap();

    // Close the forward dynamically and confirm it exits.
    let close = Command::new(SG)
        .env_clear()
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "forward",
            "close",
            "--mux",
            "./mux.sock",
            &fid.to_string(),
        ])
        .output()?;
    ensure!(
        close.status.success(),
        "forward close failed: {}",
        String::from_utf8_lossy(&close.stderr)
    );
    let exit_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if fwd.try_wait()?.is_some() {
            break;
        }
        ensure!(
            Instant::now() < exit_deadline,
            "forward did not exit after close"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let stop = Command::new(SG)
        .env_clear()
        .current_dir(&client)
        .args(["--config-dir", ".", "mux", "--socket", "./mux.sock", "stop"])
        .output()?;
    assert!(
        stop.status.success(),
        "mux stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    Ok(())
}

#[test]
fn detached_start_send_capture_and_wait_lifecycle() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let (client, server, user) = setup_pair(root.path())?;
    let mut rng = rand::rng();
    let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let ca_pub = server.join("user_ca.pub");
    ca.public_key().write_openssh_file(&ca_pub)?;
    fs::set_permissions(&ca_pub, fs::Permissions::from_mode(0o644))?;
    issue_cert_with(&client, &ca, "id_pty", &user, &["permit-pty"])?;

    let (_daemon, addr) = start_daemon(&server, &[])?;
    let udp_port = addr.rsplit_once(':').unwrap().1;
    let _mux = start_mux(&client, udp_port)?;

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
            "--mux",
            "./mux.sock",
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

    // 2. Send a marker command.
    let send = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "send",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "--mux",
            "./mux.sock",
            "-S",
            "work",
            "127.0.0.1",
            "echo MARKER-42\n",
        ])
        .output()?;
    ensure!(
        send.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send.stderr)
    );

    // 3. Poll capture until MARKER-42 appears in plain text, then check --vt.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let cap = Command::new(SG)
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
                "--mux",
                "./mux.sock",
                "-S",
                "work",
                "127.0.0.1",
            ])
            .output()?;
        ensure!(cap.status.success());
        if String::from_utf8_lossy(&cap.stdout).contains("MARKER-42") {
            break;
        }
        ensure!(Instant::now() < deadline, "capture never saw MARKER-42");
        thread::sleep(Duration::from_millis(50));
    }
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
            "--mux",
            "./mux.sock",
            "-S",
            "work",
            "--vt",
            "127.0.0.1",
        ])
        .output()?;
    ensure!(
        cap_vt.status.success() && String::from_utf8_lossy(&cap_vt.stdout).contains("MARKER-42")
    );

    // 4. Start `sg wait --until exit` while the shell is still alive, then send exit.
    let wait_client = client.clone();
    let wait_port = udp_port.to_owned();
    let wait_thread = thread::spawn(move || {
        Command::new(SG)
            .env_clear()
            .env("HOME", &wait_client)
            .current_dir(&wait_client)
            .args([
                "--config-dir",
                ".",
                "wait",
                "-i",
                "id_pty",
                "-p",
                &wait_port,
                "--mux",
                "./mux.sock",
                "-S",
                "work",
                "--until",
                "exit",
                "--timeout",
                "10",
                "127.0.0.1",
            ])
            .output()
    });
    thread::sleep(Duration::from_millis(300));

    let send_exit = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "send",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "--mux",
            "./mux.sock",
            "-S",
            "work",
            "127.0.0.1",
            "exit\n",
        ])
        .output()?;
    ensure!(send_exit.status.success());

    let wait = wait_thread.join().expect("wait thread panicked")?;
    ensure!(
        wait.status.success(),
        "wait failed: {}",
        String::from_utf8_lossy(&wait.stderr)
    );
    let _ = Command::new(SG)
        .env_clear()
        .current_dir(&client)
        .args(["--config-dir", ".", "mux", "--socket", "./mux.sock", "stop"])
        .output();
    Ok(())
}

#[test]
fn shared_read_only_viewer_and_opt_in_clipboard_open_url() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let (client, server, user) = setup_pair(root.path())?;
    let mut rng = rand::rng();
    let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
    let ca_pub = server.join("user_ca.pub");
    ca.public_key().write_openssh_file(&ca_pub)?;
    fs::set_permissions(&ca_pub, fs::Permissions::from_mode(0o644))?;
    issue_cert_with(&client, &ca, "id_pty", &user, &["permit-pty"])?;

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

    let (_daemon, addr) = start_daemon(&server, &["--allow-clipboard", "--allow-open-url"])?;
    let udp_port = addr.rsplit_once(':').unwrap().1;
    let _mux = start_mux(&client, udp_port)?;

    // Start detached shell so we can attach a shared read-only viewer directly.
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
            "--mux",
            "./mux.sock",
            "-d",
            "-S",
            "shared",
            "127.0.0.1",
        ])
        .output()?;
    ensure!(started.status.success());

    // Attach shared read-only viewer on a private PTY.
    let pty = native_pty_system().openpty(PtySize::default())?;
    let mut cmd = CommandBuilder::new(SG);
    cmd.env_clear();
    cmd.env("HOME", &client);
    cmd.env("TERM", "xterm-256color");
    cmd.cwd(&client);
    cmd.args([
        "--config-dir",
        ".",
        "-i",
        "id_pty",
        "-p",
        udp_port,
        "--mux",
        "./mux.sock",
        "-x",
        "--read-only",
        "-S",
        "shared",
        "--allow-clipboard",
        "--allow-open-url",
        "--url-opener",
        opener.to_str().unwrap(),
        "127.0.0.1",
    ]);
    let mut viewer = Process(pty.slave.spawn_command(cmd)?);
    drop(pty.slave);
    let fd = pty.master.as_raw_fd().context("missing PTY fd")?;
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut out = pty.master.try_clone_reader()?;
    let mut inp = pty.master.take_writer()?;

    // Wait until the shared viewer finishes AttachShared login and receives its
    // initial screen frame before injecting keystrokes or auxiliary OSC events.
    let mut display = Vec::new();
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while display.is_empty() && Instant::now() < ready_deadline {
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
    ensure!(
        !display.is_empty(),
        "shared viewer never produced initial screen output"
    );

    // Typing into read-only viewer must NOT reach the shell.
    inp.write_all(b"echo SHOULD_NOT_RUN\r")?;

    // Trigger valid write-only OSC 52, invalid OSC 52 read query, valid OSC 7578,
    // and invalid file:// URL via `sg send`.
    let send_out = Command::new(SG)
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .args([
            "--config-dir",
            ".",
            "send",
            "-i",
            "id_pty",
            "-p",
            udp_port,
            "--mux",
            "./mux.sock",
            "-S",
            "shared",
            "127.0.0.1",
            "echo SHARED-OK; printf '\\033]52;c;?\\007\\033]52;c;aGVsbG8=\\007\\033]7578;open;file:///etc/passwd\\007\\033]7578;open;https://example.com/ok\\007'\n",
        ])
        .output()?;
    ensure!(send_out.status.success());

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
        if text.contains("SHARED-OK")
            && text.contains("\x1b]52;c;aGVsbG8=\x07")
            && opener_log.exists()
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let text = String::from_utf8_lossy(&display);
    ensure!(
        text.contains("SHARED-OK"),
        "shared viewer missed screen output; got: {text:?}"
    );
    ensure!(
        !text.contains("SHOULD_NOT_RUN"),
        "read-only viewer leaked keystrokes"
    );
    ensure!(
        text.contains("\x1b]52;c;aGVsbG8=\x07"),
        "missing write-only OSC 52"
    );
    ensure!(!text.contains("\x1b]52;c;?"), "OSC 52 read query leaked");
    assert_eq!(fs::read_to_string(&opener_log)?, "https://example.com/ok\n");

    let _ = inp.write_all(b"\x1d");
    let _ = viewer.0.wait();
    let _ = Command::new(SG)
        .env_clear()
        .current_dir(&client)
        .args(["--config-dir", ".", "mux", "--socket", "./mux.sock", "stop"])
        .output();
    Ok(())
}
