//! Drive both network commands with a user CA and operation-scoped certificates.
#[path = "network/workspaces.rs"]
mod workspaces;

use super::*;
use std::{
    io,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
};

fn pair(dir: &Path, hybrid: bool, permission: &str) -> Result<(Command, Command)> {
    pair_with_permissions(dir, hybrid, &[permission])
}

fn pair_with_permissions(
    dir: &Path,
    hybrid: bool,
    permissions: &[&str],
) -> Result<(Command, Command)> {
    pair_as("shellguard-network:alice", dir, hybrid, permissions)
}

fn pair_as(
    principal: &str,
    dir: &Path,
    hybrid: bool,
    permissions: &[&str],
) -> Result<(Command, Command)> {
    for side in ["a", "b"] {
        run(dir, SG, &["--config-dir", side, "init"])?;
    }
    for path in ["a/sign", "ca"] {
        run(
            dir,
            "ssh-keygen",
            &["-q", "-t", "ed25519", "-N", "", "-f", path],
        )?;
    }
    // Leave only the CA public key on the responder. Neither peer
    // needs a second signing identity or a service-specific public pin.
    fs::copy(dir.join("ca.pub"), dir.join("b/ca.pub"))?;
    let mut sign = vec![
        "-q",
        "-s",
        "ca",
        "-I",
        "network-test",
        "-n",
        principal,
        "-V",
        "-1m:+10m",
        "-O",
        "clear",
    ];
    for &permission in permissions {
        sign.extend(["-O", permission]);
    }
    sign.push("a/sign.pub");
    run(dir, "ssh-keygen", &sign)?;
    for (a, b) in [("a", "b"), ("b", "a")] {
        fs::copy(dir.join(a).join("public.key"), dir.join(b).join("peer.pub"))?;
    }
    let mut server = Command::new(support::server());
    let mut client = Command::new(SG);
    server.current_dir(dir).env_clear().args([
        "--config-dir",
        "b",
        "--listen",
        LOCAL,
        "--user-ca",
        "b/ca.pub",
    ]);
    client.current_dir(dir).env_clear().args([
        "--config-dir",
        "a",
        "network",
        "--user",
        "alice",
        "-i",
        "a/sign",
    ]);
    if hybrid {
        server.arg("--ml-kem");
        client.arg("--ml-kem");
    }
    server.args(["network", "--user", "alice"]);
    Ok((server, client))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Upload {
    Allowed,
    WrongLength,
    DownloadOnly,
}

fn copy(hybrid: bool, case: Upload) -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let permission = match case {
        Upload::DownloadOnly => "extension:permit-download@shellguard.sh",
        _ => "extension:permit-upload@shellguard.sh",
    };
    let (mut server, mut client) = pair(dir, hybrid, permission)?;
    if case != Upload::Allowed {
        for cmd in [&mut server, &mut client] {
            cmd.args(["--lease-seconds", "5"]);
        }
    }
    fs::write(dir.join("in"), b"hello")?;
    let server_log = dir.join("sgd.log");
    let mut guard = Process(Box::new(
        server
            .args(["--name", "test", "--upload", "out", "--bytes", "5"])
            .stderr(fs::File::create(&server_log)?)
            .spawn()?,
    ));
    // The CA warning may precede the UDP address in the log.
    let addr = wait(|| reported(&server_log, "UDP bound ")).context("daemon startup")?;
    let result = client
        .args([
            "--connect",
            &addr.to_string(),
            "--name",
            "test",
            "--upload",
            "in",
            "--bytes",
            if case == Upload::WrongLength {
                "4"
            } else {
                "5"
            },
        ])
        .output()?;
    let err = String::from_utf8(result.stderr)?;
    ensure!(err.contains("UDP bound "), "client startup failed {err}");
    let start = Instant::now();
    let remote = loop {
        if let Some(status) = guard.0.try_wait()? {
            break status;
        }
        ensure!(
            start.elapsed() < Duration::from_secs(7),
            "daemon did not exit after client {err}"
        );
        thread::sleep(Duration::from_millis(10));
    };
    let trace = fs::read_to_string(&server_log)?;
    if case != Upload::Allowed {
        ensure!(
            !result.status.success() && !remote.success(),
            "accepted an unauthorized copy"
        );
        ensure!(!dir.join("out").exists() && !trace.contains("Published locally"));
    } else {
        ensure!(result.status.success() && remote.success(), "{err} {trace}");
        ensure!(err.contains("Publication confirmed") && trace.contains("Published locally"));
        assert_eq!(fs::read(dir.join("out"))?, b"hello");
    }
    Ok(())
}

fn available<T>(result: io::Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn wait<T>(mut poll: impl FnMut() -> Result<Option<T>>) -> Result<T> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(value) = poll()? {
            return Ok(value);
        }
        thread::sleep(Duration::from_millis(1));
    }
    anyhow::bail!("forward made no progress")
}

fn reported(path: &Path, prefix: &str) -> Result<Option<SocketAddr>> {
    let log = fs::read_to_string(path)?;
    // The writer may still be formatting the port.
    let complete = log.rsplit_once('\n').map_or("", |(text, _)| text);
    Ok(complete
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(str::parse)
        .transpose()?)
}

#[test]
fn terminate_wakes_a_quiet_handshake() -> Result<()> {
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };

    let root = tempfile::tempdir()?;
    let log = root.path().join("sgd.log");
    let (mut server, _) = pair(root.path(), false, "permit-port-forwarding")?;
    let child = server
        .args([
            "--name",
            "idle",
            "--lease-seconds",
            "3600",
            "-L",
            "127.0.0.1:0:127.0.0.1:1234",
        ])
        .stderr(fs::File::create(&log)?)
        .spawn()?;
    let pid = Pid::from_raw(child.id() as i32);
    let mut daemon = Process(Box::new(child));
    // The responder has installed its signal handlers. No client will
    // connect, so the signal must wake it well before the lease expires.
    wait(|| reported(&log, "UDP bound ")).context("daemon startup")?;
    kill(pid, Signal::SIGTERM)?;
    let status = wait(|| Ok(daemon.0.try_wait()?)).context("idle daemon ignored SIGTERM")?;
    let trace = fs::read_to_string(log)?;
    ensure!(
        !status.success() && trace.contains("service revoked"),
        "{trace}"
    );
    Ok(())
}

#[test]
fn reverse_forward_drains_host_input_across_private_windows() -> Result<()> {
    let root = tempfile::tempdir()?;
    let log = root.path().join("sgd.log");
    let (mut server, mut client) = pair(root.path(), false, "permit-port-forwarding")?;
    let service = TcpListener::bind(LOCAL)?;
    service.set_nonblocking(true)?;
    let spec = format!("{LOCAL}:{}", service.local_addr()?);
    for command in [&mut server, &mut client] {
        command.args(["--name", "reverse", "-R", &spec, "--lease-seconds", "30"]);
    }
    let _daemon = Process(Box::new(server.stderr(fs::File::create(&log)?).spawn()?));
    let target = wait(|| reported(&log, "UDP bound ")).context("daemon startup")?;
    let _client = Process(Box::new(
        client.args(["--connect", &target.to_string()]).spawn()?,
    ));
    let addr = wait(|| reported(&log, "Listening on ")).context("reverse listener")?;
    let timeout = Duration::from_secs(10);
    let mut source = TcpStream::connect_timeout(&addr, timeout)?;
    let (mut backend, _) = wait(|| available(service.accept())).context("backend dial")?;
    for socket in [&source, &backend] {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
    }

    // A single burst spans several private TCP windows. When a window
    // reopens, unread host data may have no new readiness edge. Withhold
    // the response until every byte and the half-close have arrived.
    let request: Vec<u8> = (0..251).cycle().take(128 * 1024 + 7).collect();
    thread::scope(|scope| -> Result<()> {
        let sender = scope.spawn(|| -> io::Result<()> {
            source.write_all(&request)?;
            source.shutdown(Shutdown::Write)?;
            let mut reply = [0; 2];
            source.read_exact(&mut reply)?;
            assert_eq!(&reply, b"ok");
            Ok(())
        });
        let mut received = vec![0; request.len()];
        backend.read_exact(&mut received)?;
        ensure!(received == request, "corrupted forwarded data");
        ensure!(backend.read(&mut [0])? == 0, "missing EOF");
        backend.write_all(b"ok")?;
        sender.join().unwrap()?;
        Ok(())
    })
}

fn forward(periodic: bool, hybrid: bool) -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let (mut server, mut client) = pair(dir, hybrid, "permit-port-forwarding")?;
    fs::rename(dir.join("a/sign-cert.pub"), dir.join("a/forward.pub"))?;
    client.args(["--certificate", "a/forward.pub"]);
    let service = TcpListener::bind(LOCAL)?;
    service.set_nonblocking(true)?;
    let spec = format!("{LOCAL}:{}", service.local_addr()?);
    let server_log = dir.join("sgd.log");
    let client_log = dir.join("sg.log");
    for (command, log) in [(&mut server, &server_log), (&mut client, &client_log)] {
        command.args(["--name", "test", "-L", &spec]);
        if periodic {
            command.args(["--lease-seconds", "180"]);
        }
        command.stderr(fs::File::create(log)?);
    }
    let _daemon = Process(Box::new(server.spawn()?));
    let target = wait(|| reported(&server_log, "UDP bound ")).context("daemon startup")?;
    let bind = || -> Result<UdpSocket> {
        let socket = UdpSocket::bind(LOCAL)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    };
    // The client always sees the same destination. Only the UDP source port
    // observed by the server changes. Replies to the old mapping are lost.
    let front = bind()?;
    let mut mapping = bind()?;
    let mut source = None;
    let mut relay = |exit: &UdpSocket| -> Result<()> {
        let mut buf = [0; 4096];
        if let Some((n, from)) = available(front.recv_from(&mut buf))?
            && from.ip().is_loopback()
            && from == *source.get_or_insert(from)
        {
            exit.send_to(&buf[..n], target)?;
        }
        if let Some((n, from)) = available(exit.recv_from(&mut buf))?
            && from == target
            && let Some(addr) = source
        {
            front.send_to(&buf[..n], addr)?;
        }
        Ok(())
    };
    let _client = Process(Box::new(
        client
            .args(["--connect", &front.local_addr()?.to_string()])
            .spawn()?,
    ));
    let listen = wait(|| {
        relay(&mapping)?;
        reported(&client_log, "Listening on ")
    })
    .context("service setup")?;
    let local = TcpStream::connect_timeout(&listen, Duration::from_secs(3))?;
    let (remote, _) = wait(|| {
        relay(&mapping)?;
        available(service.accept())
    })
    .context("backend dial")?;
    local.set_nonblocking(true)?;
    remote.set_nonblocking(true)?;

    // Keep *both* host TCP sockets and send fresh bytes in both directions
    // before rebinding, after rebinding and after both handover confirmations.
    let deadline = Instant::now() + Duration::from_secs(155);
    let confirmed = |path: &Path| -> Result<bool> {
        Ok(fs::read_to_string(path)?.contains("Network handover confirmed"))
    };
    for seq in 0u8.. {
        let done = seq > 0 && (!periodic || (confirmed(&server_log)? && confirmed(&client_log)?));
        for (mut send, mut recv, value) in [(&local, &remote, seq), (&remote, &local, !seq)] {
            send.write_all(&[value])?;
            let mut got = [0];
            wait(|| {
                relay(&mapping)?;
                available(recv.read_exact(&mut got))
            })
            .with_context(|| format!("missing byte {value} in round {seq}"))?;
            assert_eq!(got, [value]);
        }
        if done {
            ensure!(available(service.accept())?.is_none(), "backend redialed");
            return Ok(());
        }
        if seq == 0 {
            // Bind the replacement while the old port is still occupied.
            mapping = bind()?;
        } else {
            ensure!(Instant::now() < deadline, "missing handover confirmation");
            thread::sleep(Duration::from_secs(1));
        }
    }
    anyhow::bail!("missing handover confirmation")
}

#[test]
fn forward_survives_udp_rebinding() -> Result<()> {
    forward(false, false)?;
    #[cfg(feature = "ml-kem")]
    forward(false, true)?;
    Ok(())
}

#[test]
#[ignore = "waits for the periodic WireGuard rekey"]
fn forward_survives_roaming_and_periodic_rekey() -> Result<()> {
    forward(true, false)
}

#[cfg(feature = "ml-kem")]
#[test]
#[ignore = "waits for the periodic hybrid rekey"]
fn hybrid_forward_survives_roaming_and_periodic_rekey() -> Result<()> {
    forward(true, true)
}

#[test]
fn private_copy_requires_identical_authorization() -> Result<()> {
    copy(false, Upload::WrongLength)?;
    copy(false, Upload::Allowed)?;
    #[cfg(feature = "ml-kem")]
    copy(true, Upload::Allowed)?;
    Ok(())
}

#[test]
fn download_permission_cannot_publish_an_upload() -> Result<()> {
    copy(false, Upload::DownloadOnly)
}

#[test]
fn service_mode_requires_explicit_user_ca() -> Result<()> {
    let result = Command::new(support::server())
        .env_clear()
        .args([
            "--config-dir",
            ".",
            "network",
            "--user",
            "alice",
            "--name",
            "test",
            "-L",
            "127.0.0.1:0:127.0.0.1:1234",
        ])
        .output()?;
    let err = String::from_utf8(result.stderr)?;
    ensure!(
        !result.status.success() && err.contains("--user-ca") && !err.contains("UDP bound "),
        "{err}"
    );
    Ok(())
}

#[test]
fn service_mode_rejects_login_policy() -> Result<()> {
    for (flag, expected) in [
        ("--jobs", "jobs"),
        ("--resume-allow=test", "ordinary listener"),
        ("--shell-agent-socket=/private/agent", "ordinary listener"),
        (
            "--shell-agent-workspace=blue=/private/agent",
            "ordinary listener",
        ),
    ] {
        let result = Command::new(support::server())
            .env_clear()
            .args([
                "--config-dir",
                ".",
                "--user-ca",
                "absent",
                flag,
                "network",
                "--user",
                "alice",
                "--name",
                "test",
                "-R",
                "127.0.0.1:0:127.0.0.1:1234",
            ])
            .output()?;
        let err = String::from_utf8(result.stderr)?;
        ensure!(
            !result.status.success() && err.contains(expected) && !err.contains("UDP bound "),
            "{err}"
        );
    }
    Ok(())
}

#[test]
fn unix_forward_requires_unix_extension_and_relays_streams() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    // Denied when certificate only grants TCP forwarding.
    let denied_root = tempfile::tempdir()?;
    let denied_dir = denied_root.path();
    let denied_socks = denied_dir.join("socks");
    fs::DirBuilder::new().mode(0o700).create(&denied_socks)?;
    let (mut server, mut client) = pair(denied_dir, false, "permit-port-forwarding")?;
    let log = denied_dir.join("sgd.log");
    let _daemon = Process(Box::new(
        server
            .args([
                "--name",
                "unix",
                "--lease-seconds",
                "5",
                "--unix-local",
                denied_socks.join("back.sock").to_str().unwrap(),
            ])
            .stderr(fs::File::create(&log)?)
            .spawn()?,
    ));
    let target = wait(|| reported(&log, "UDP bound ")).context("daemon startup")?;
    let out = client
        .args([
            "--connect",
            &target.to_string(),
            "--name",
            "unix",
            "--lease-seconds",
            "5",
            "--unix-local",
            denied_socks.join("front.sock").to_str().unwrap(),
        ])
        .output()?;
    ensure!(
        !out.status.success(),
        "unix forward succeeded without unix extension"
    );

    // Allowed with permit-unix-forwarding@shellguard.sh.
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let socks = dir.join("socks");
    fs::DirBuilder::new().mode(0o700).create(&socks)?;
    let back_path = socks.join("back.sock");
    let front_path = socks.join("front.sock");
    let backend = UnixListener::bind(&back_path)?;
    backend.set_nonblocking(true)?;
    let (mut server, mut client) =
        pair(dir, false, "extension:permit-unix-forwarding@shellguard.sh")?;
    let s_log = dir.join("sgd.log");
    let c_log = dir.join("sg.log");
    let _daemon = Process(Box::new(
        server
            .args([
                "--name",
                "unix",
                "--lease-seconds",
                "30",
                "--unix-local",
                "socks/back.sock",
            ])
            .stderr(fs::File::create(&s_log)?)
            .spawn()?,
    ));
    let target = wait(|| reported(&s_log, "UDP bound ")).context("daemon startup")?;
    let _client = Process(Box::new(
        client
            .args([
                "--connect",
                &target.to_string(),
                "--name",
                "unix",
                "--lease-seconds",
                "30",
                "--unix-local",
                "socks/front.sock",
            ])
            .stderr(fs::File::create(&c_log)?)
            .spawn()?,
    ));
    wait(|| {
        let log = fs::read_to_string(&c_log)?;
        Ok(log.contains("Listening on unix:").then_some(()))
    })
    .with_context(|| {
        format!(
            "unix listener startup: sgd={}, sg={}",
            fs::read_to_string(&s_log).unwrap_or_default(),
            fs::read_to_string(&c_log).unwrap_or_default()
        )
    })?;

    let mut front = UnixStream::connect(&front_path)?;
    let (mut back, _) = wait(|| available(backend.accept())).context("unix backend accept")?;
    front.write_all(b"hello-unix")?;
    front.shutdown(Shutdown::Write)?;
    let mut got = Vec::new();
    back.read_to_end(&mut got)?;
    ensure!(got == b"hello-unix", "unexpected unix payload {got:?}");
    back.write_all(b"reply-unix")?;
    back.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    front.read_to_end(&mut reply)?;
    ensure!(reply == b"reply-unix", "unexpected unix reply {reply:?}");
    Ok(())
}

#[test]
fn agent_forward_requires_agent_extension_and_serves_owner_only_socket() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    // Denied when certificate only grants Unix forwarding.
    let denied_root = tempfile::tempdir()?;
    let denied_dir = denied_root.path();
    let denied_socks = denied_dir.join("socks");
    fs::DirBuilder::new().mode(0o700).create(&denied_socks)?;
    let (mut server, mut client) = pair(
        denied_dir,
        false,
        "extension:permit-unix-forwarding@shellguard.sh",
    )?;
    let log = denied_dir.join("sgd.log");
    let _daemon = Process(Box::new(
        server
            .args([
                "--name",
                "agent",
                "--lease-seconds",
                "5",
                "--agent",
                denied_socks.join("fwd.sock").to_str().unwrap(),
            ])
            .stderr(fs::File::create(&log)?)
            .spawn()?,
    ));
    let target = wait(|| reported(&log, "UDP bound ")).context("daemon startup")?;
    let out = client
        .args([
            "--connect",
            &target.to_string(),
            "--name",
            "agent",
            "--lease-seconds",
            "5",
            "--agent",
            denied_socks.join("real.sock").to_str().unwrap(),
        ])
        .output()?;
    ensure!(
        !out.status.success(),
        "agent forward succeeded without agent extension"
    );

    agent_round_trips(None, 8)?;
    agent_round_trips(Some(16), 16)?;
    agent_round_trips(Some(16), 15)
}

fn agent_round_trips(server_count: Option<u16>, client_count: u16) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    let root = tempfile::tempdir()?;
    let dir = root.path();
    let socks = dir.join("socks");
    fs::DirBuilder::new().mode(0o700).create(&socks)?;
    let real_agent_path = socks.join("real.sock");
    let fwd_agent_path = socks.join("fwd.sock");
    let real_agent = UnixListener::bind(&real_agent_path)?;
    real_agent.set_nonblocking(true)?;
    let (mut server, mut client) = pair(dir, false, "permit-agent-forwarding")?;
    let s_log = dir.join("sgd.log");
    if let Some(count) = server_count {
        server.arg("--agent-connections").arg(count.to_string());
    }
    client
        .arg("--agent-connections")
        .arg(client_count.to_string());
    let mut daemon = Process(Box::new(
        server
            .args([
                "--name",
                "agent",
                "--lease-seconds",
                "30",
                "--agent",
                "socks/fwd.sock",
            ])
            .stderr(fs::File::create(&s_log)?)
            .spawn()?,
    ));
    let target = wait(|| reported(&s_log, "UDP bound ")).context("daemon startup")?;
    let mut caller_process = Process(Box::new(
        client
            .args([
                "--connect",
                &target.to_string(),
                "--name",
                "agent",
                "--lease-seconds",
                "30",
                "--agent",
                "socks/real.sock",
            ])
            .spawn()?,
    ));
    let limit = server_count.unwrap_or(8);
    if client_count != limit {
        ensure!(!wait(|| Ok(daemon.0.try_wait()?))?.success());
        ensure!(!wait(|| Ok(caller_process.0.try_wait()?))?.success());
        ensure!(!fwd_agent_path.exists());
        ensure!(!fs::read_to_string(&s_log)?.contains("Listening on unix:"));
        return Ok(());
    }
    wait(|| {
        let log = fs::read_to_string(&s_log)?;
        Ok(log.contains("Listening on unix:").then_some(()))
    })
    .with_context(|| {
        format!(
            "agent listener startup: sgd={}",
            fs::read_to_string(&s_log).unwrap_or_default()
        )
    })?;

    ensure!(
        fs::symlink_metadata(&fwd_agent_path)?.permissions().mode() & 0o777 == 0o600,
        "agent socket must be 0600"
    );
    let connect = || -> Result<_> {
        let stream = UnixStream::connect(&fwd_agent_path)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        Ok(stream)
    };
    let accept = || -> Result<_> {
        let (stream, _) = wait(|| available(real_agent.accept())).context("real agent accept")?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        Ok(stream)
    };
    // Hold eight streams open. The ninth can queue locally. Even after
    // a caller FIN, its slot still belongs to the pending reply.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push((connect()?, accept()?));
    }
    let mut queued = if limit > 8 { Some(connect()?) } else { None };
    let (mut caller, mut agent) = held.pop().unwrap();
    caller.shutdown(Shutdown::Write)?;
    ensure!(agent.read(&mut [0; 1])? == 0);
    ensure!(available(real_agent.accept())?.is_none());
    let reply = vec![42; 64 * 1024 + 1];
    agent.write_all(&reply)?;
    agent.shutdown(Shutdown::Write)?;
    let mut all = Vec::new();
    caller.read_to_end(&mut all)?;
    ensure!(all == reply);
    // Keep the oldest streams alive as the newest slot turns over.
    for i in 8..limit {
        let mut next = match queued.take() {
            Some(stream) => stream,
            None => connect()?,
        };
        let mut backend = accept()?;
        backend.write_all(&[i as u8])?;
        let mut buf = [0; 1];
        next.read_exact(&mut buf)?;
        ensure!(buf == [i as u8]);
    }
    ensure!(UnixStream::connect(&fwd_agent_path).is_err());
    ensure!(available(real_agent.accept())?.is_none());
    ensure!(daemon.0.try_wait()?.is_none() && caller_process.0.try_wait()?.is_none());
    for (mut caller, mut agent) in held {
        // SSH_AGENTC_REQUEST_IDENTITIES
        let req = [0u8, 0, 0, 1, 11];
        caller.write_all(&req)?;
        let mut got_req = [0u8; 5];
        agent.read_exact(&mut got_req)?;
        ensure!(got_req == req);
        // SSH_AGENT_IDENTITIES_ANSWER (0 keys)
        let resp = [0u8, 0, 0, 5, 12, 0, 0, 0, 0];
        agent.write_all(&resp)?;
        let mut got_resp = [0u8; 9];
        caller.read_exact(&mut got_resp)?;
        ensure!(got_resp == resp);
    }
    Ok(())
}

/// Start both ends of a Rex forward. The client listens at `fwd.sock` and
/// the server dials `real.sock`. Return once the client listens or fails.
fn rex(
    dir: &Path,
    principal: &str,
    permissions: &[&str],
    server_args: &[&str],
    client_args: &[&str],
) -> Result<(Process, Process, bool)> {
    let (mut server, mut client) = pair_as(principal, dir, false, permissions)?;
    let logs = [dir.join("sgd.log"), dir.join("sg.log")];
    let daemon = Process(Box::new(
        server
            .args(["--name", "rex", "--rex", "socks/real.sock"])
            .args(server_args)
            .stderr(fs::File::create(&logs[0])?)
            .spawn()?,
    ));
    let target = wait(|| reported(&logs[0], "UDP bound ")).context("daemon startup")?;
    let mut caller = Process(Box::new(
        client
            .args(["--connect", &target.to_string()])
            .args(["--name", "rex", "--rex", "socks/fwd.sock"])
            .args(client_args)
            .stderr(fs::File::create(&logs[1])?)
            .spawn()?,
    ));
    let up = wait(|| {
        if caller.0.try_wait()?.is_some() {
            return Ok(Some(false));
        }
        let log = fs::read_to_string(&logs[1])?;
        Ok(log.contains("Listening on unix:").then_some(true))
    })?;
    Ok((daemon, caller, up))
}

fn rex_root() -> Result<(tempfile::TempDir, std::os::unix::net::UnixListener)> {
    use std::os::unix::fs::DirBuilderExt;
    let root = tempfile::tempdir()?;
    let socks = root.path().join("socks");
    fs::DirBuilder::new().mode(0o700).create(&socks)?;
    let backend = std::os::unix::net::UnixListener::bind(socks.join("real.sock"))?;
    backend.set_nonblocking(true)?;
    Ok((root, backend))
}

const REX: [&str; 2] = ["permit-pty", "extension:permit-rex@shellguard.sh"];

#[test]
fn rex_requires_a_login_certificate_and_matching_limits() -> Result<()> {
    let lease = ["--lease-seconds", "20"];
    let fewer = [&lease[..], &["--rex-connections", "9"]].concat();
    let narrower = [&lease[..], &["--rex-active", "8"]].concat();
    let unix = [
        "permit-pty",
        "extension:permit-unix-forwarding@shellguard.sh",
    ];
    for (principal, permissions, client) in [
        ("shellguard-network:alice", &REX[..], &lease[..]),
        ("alice", &REX[1..], &lease),
        ("alice", &unix, &lease),
        ("alice", &REX, &fewer),
        ("alice", &REX, &narrower),
    ] {
        let (root, backend) = rex_root()?;
        let (mut daemon, _caller, up) = rex(root.path(), principal, permissions, &lease, client)?;
        ensure!(
            !up,
            "Rex opened with {principal} {permissions:?} {client:?}"
        );
        ensure!(!wait(|| Ok(daemon.0.try_wait()?))?.success());
        ensure!(!root.path().join("socks/fwd.sock").exists());
        ensure!(available(backend.accept())?.is_none());
    }
    Ok(())
}

#[test]
fn rex_carries_many_live_streams_and_reconnects_then_ends_with_the_lease() -> Result<()> {
    use std::os::unix::net::UnixStream;

    let (root, backend) = rex_root()?;
    let options = [
        "--lease-seconds",
        "12",
        "--rex-connections",
        "40",
        "--rex-active",
        "20",
    ];
    let (mut daemon, mut caller, up) = rex(root.path(), "alice", &REX, &options, &options)?;
    ensure!(up, "{}", fs::read_to_string(root.path().join("sg.log"))?);
    let path = root.path().join("socks/fwd.sock");
    ensure!(fs::symlink_metadata(&path)?.permissions().mode() & 0o777 == 0o600);
    let connect = || -> Result<_> {
        let stream = UnixStream::connect(&path)?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        Ok(stream)
    };
    let accept = || -> Result<_> {
        let (stream, _) = wait(|| available(backend.accept())).context("Rex accept")?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        Ok(stream)
    };
    // More than the ordinary limit of eight, all live together.
    let mut held = Vec::new();
    for _ in 0..20 {
        held.push((connect()?, accept()?));
    }
    // The next caller queues until a stream closes. Reconnect repeatedly
    // to spend the rest of the lifetime allowance.
    let mut waiting = connect()?;
    ensure!(available(backend.accept())?.is_none());
    for i in 20..40u8 {
        drop(held.pop());
        let mut server = accept()?;
        server.write_all(&[i])?;
        let mut byte = [0];
        waiting.read_exact(&mut byte)?;
        ensure!(byte == [i]);
        held.push((waiting, server));
        if i == 39 {
            break;
        }
        waiting = connect()?;
    }
    ensure!(
        UnixStream::connect(&path).is_err(),
        "allowance was exceeded"
    );
    for (i, (client, server)) in held.iter_mut().enumerate() {
        client.write_all(&[i as u8])?;
        let mut byte = [0];
        server.read_exact(&mut byte)?;
        ensure!(byte == [i as u8]);
    }
    // Expiry closes every stream on both hosts and leaves the backend alone.
    for (client, server) in &mut held {
        ensure!(matches!(client.read(&mut [0]), Ok(0) | Err(_)));
        ensure!(matches!(server.read(&mut [0]), Ok(0) | Err(_)));
    }
    ensure!(!wait(|| Ok(daemon.0.try_wait()?))?.success());
    ensure!(!wait(|| Ok(caller.0.try_wait()?))?.success());
    ensure!(!path.exists() && root.path().join("socks/real.sock").exists());
    ensure!(fs::read_to_string(root.path().join("sg.log"))?.contains("keep running"));
    Ok(())
}

mod mixed {
    use super::*;
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use std::os::unix::net::{UnixListener, UnixStream};

    const TCP: &str = "permit-port-forwarding";
    const UNIX: &str = "extension:permit-unix-forwarding@shellguard.sh";
    const BOTH: &[&str] = &[TCP, UNIX];

    fn start(
        dir: &Path,
        permissions: &[&str],
        hybrid: bool,
        server_args: &[&str],
        client_args: &[&str],
    ) -> Result<(Process, Process)> {
        let (mut server, mut client) = pair_with_permissions(dir, hybrid, permissions)?;
        for cmd in [&mut server, &mut client] {
            cmd.args(["--name", "mixed", "--lease-seconds", "30"]);
        }
        let log = dir.join("sgd.log");
        let daemon = Process(Box::new(
            server
                .args(server_args)
                .stderr(fs::File::create(&log)?)
                .spawn()?,
        ));
        let target = wait(|| reported(&log, "UDP bound ")).context("daemon startup")?;
        let caller = Process(Box::new(
            client
                .args(client_args)
                .args(["--connect", &target.to_string()])
                .stderr(fs::File::create(dir.join("sg.log"))?)
                .spawn()?,
        ));
        Ok((daemon, caller))
    }

    // Start from the TCP side even when that side is the backend. Both
    // payloads span a private TCP window. Reply only after receiving EOF.
    fn exchange(mut tcp: TcpStream, mut unix: UnixStream) -> Result<()> {
        let timeout = Some(Duration::from_secs(5));
        tcp.set_nonblocking(false)?;
        tcp.set_read_timeout(timeout)?;
        tcp.set_write_timeout(timeout)?;
        unix.set_nonblocking(false)?;
        unix.set_read_timeout(timeout)?;
        unix.set_write_timeout(timeout)?;
        let data: Vec<u8> = (0..=255).cycle().take(32 * 1024 + 1).collect();
        tcp.write_all(&data)?;
        tcp.shutdown(Shutdown::Write)?;
        let mut buf = Vec::new();
        unix.read_to_end(&mut buf)?;
        ensure!(buf == data);
        buf.reverse();
        unix.write_all(&buf)?;
        unix.shutdown(Shutdown::Write)?;
        let mut reply = Vec::new();
        tcp.read_to_end(&mut reply)?;
        ensure!(reply == buf);
        Ok(())
    }

    #[test]
    fn tcp_listener_reaches_unix_backend_on_either_host() -> Result<()> {
        for (selector, remote) in [
            ("--local-tcp-to-unix", false),
            ("--remote-tcp-to-unix", true),
        ] {
            let root = tempfile::tempdir()?;
            let dir = root.path();
            let backend = UnixListener::bind(dir.join("back.sock"))?;
            backend.set_nonblocking(true)?;
            let tcp = &[selector, LOCAL][..];
            let unix = &[selector, LOCAL, "--unix-path", "back.sock"][..];
            let (server, client, log) = if remote {
                (tcp, unix, "sgd.log")
            } else {
                (unix, tcp, "sg.log")
            };
            let (_daemon, _caller) = start(
                dir,
                BOTH,
                remote && cfg!(feature = "ml-kem"),
                server,
                client,
            )?;
            let addr = wait(|| reported(&dir.join(log), "Listening on ")).context(selector)?;
            ensure!(addr.ip().is_loopback() && addr.port() != 0);
            ensure!(available(backend.accept())?.is_none());
            for _ in 0..8 {
                let front = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
                let (back, _) = wait(|| available(backend.accept()))?;
                exchange(front, back)?;
            }
            ensure!(TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err());
            ensure!(available(backend.accept())?.is_none());
        }
        Ok(())
    }

    #[test]
    fn unix_listener_reaches_tcp_backend_and_unlinks_on_revocation() -> Result<()> {
        for (selector, remote) in [
            ("--local-unix-to-tcp", false),
            ("--remote-unix-to-tcp", true),
        ] {
            let root = tempfile::tempdir()?;
            let dir = root.path();
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir.join("socks"))?;
            let path = dir.join("socks/front.sock");
            let backend = TcpListener::bind(LOCAL)?;
            backend.set_nonblocking(true)?;
            let addr = backend.local_addr()?.to_string();
            let tcp = &[selector, addr.as_str()][..];
            let unix = &[selector, addr.as_str(), "--unix-path", "socks/front.sock"][..];
            let (server, client, log) = if remote {
                (unix, tcp, "sgd.log")
            } else {
                (tcp, unix, "sg.log")
            };
            let (mut daemon, mut caller) = start(
                dir,
                BOTH,
                remote && cfg!(feature = "ml-kem"),
                server,
                client,
            )?;
            wait(|| {
                Ok(fs::read_to_string(dir.join(log))?
                    .contains("Listening on unix:")
                    .then_some(()))
            })
            .context(selector)?;
            ensure!(fs::symlink_metadata(&path)?.permissions().mode() & 0o777 == 0o600);
            ensure!(available(backend.accept())?.is_none());
            let front = UnixStream::connect(&path)?;
            let (back, _) = wait(|| available(backend.accept()))?;
            exchange(back, front)?;
            let listener = if remote { &mut daemon } else { &mut caller };
            let pid = Pid::from_raw(
                listener
                    .0
                    .process_id()
                    .context("listener PID")?
                    .try_into()?,
            );
            kill(pid, Signal::SIGTERM)?;
            ensure!(!wait(|| Ok(listener.0.try_wait()?))?.success());
            ensure!(!path.try_exists()?);
        }
        Ok(())
    }

    #[test]
    fn both_extensions_and_an_exact_tcp_port_are_required_before_listening() -> Result<()> {
        let backend = TcpListener::bind(LOCAL)?;
        backend.set_nonblocking(true)?;
        let addr = backend.local_addr()?.to_string();
        let other = TcpListener::bind(LOCAL)?;
        other.set_nonblocking(true)?;
        let different = other.local_addr()?.to_string();
        for (permissions, requested) in [
            (&[TCP][..], &addr),
            (&[UNIX], &addr),
            (&["permit-agent-forwarding"], &addr),
            (BOTH, &different),
        ] {
            let root = tempfile::tempdir()?;
            let dir = root.path();
            let selector = "--local-unix-to-tcp";
            let (mut daemon, mut caller) = start(
                dir,
                permissions,
                false,
                &[selector, &addr],
                &[selector, requested, "--unix-path", "front.sock"],
            )?;
            ensure!(!wait(|| Ok(caller.0.try_wait()?))?.success());
            ensure!(!wait(|| Ok(daemon.0.try_wait()?))?.success());
            for log in ["sg.log", "sgd.log"] {
                let trace = fs::read_to_string(dir.join(log))?;
                ensure!(
                    trace.contains("UDP bound ") && !trace.contains("Listening on "),
                    "{trace}"
                );
            }
            ensure!(!dir.join("front.sock").try_exists()?);
            ensure!(available(backend.accept())?.is_none());
            ensure!(available(other.accept())?.is_none());
        }
        Ok(())
    }
}
