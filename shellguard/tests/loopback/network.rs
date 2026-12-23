//! Drive both network commands with a user CA and operation-scoped certificates.
use super::*;
use std::{
    io,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
};

fn pair(dir: &Path, hybrid: bool, permission: &str) -> Result<(Command, Command)> {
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
    run(
        dir,
        "ssh-keygen",
        &[
            "-q",
            "-s",
            "ca",
            "-I",
            "network-test",
            "-n",
            "shellguard-network:alice",
            "-V",
            "-1m:+10m",
            "-O",
            "clear",
            "-O",
            permission,
            "a/sign.pub",
        ],
    )?;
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
