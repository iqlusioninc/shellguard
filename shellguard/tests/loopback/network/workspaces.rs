//! A new certificate can change an existing shell's agent on resume.
//! Observe real bytes on both ends and keep the old endpoints through detach.

use super::*;
use nix::{sys::stat::Mode, unistd::mkfifo};
use std::os::unix::net::{UnixListener, UnixStream};

fn agent(path: &Path) -> Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn exchange(path: &Path, expected: &UnixListener) -> Result<[UnixStream; 2]> {
    ensure!(fs::symlink_metadata(path)?.permissions().mode() & 0o777 == 0o600);
    let mut local = UnixStream::connect(path)?;
    let (mut backend, _) = wait(|| available(expected.accept())).context("agent connection")?;
    for socket in [&local, &backend] {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    }
    let mut buf = [0; 5];
    local.write_all(b"probe")?;
    backend.read_exact(&mut buf)?;
    ensure!(&buf == b"probe");
    backend.write_all(b"reply")?;
    local.read_exact(&mut buf)?;
    ensure!(&buf == b"reply");
    Ok([local, backend])
}

#[test]
fn resume_moves_the_same_shell_socket_only_to_an_approved_workspace() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let client = root.path().join("client");
    let server = root.path().canonicalize()?.join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(dir, SG, &["--config-dir", ".", "init"])?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let account = shellguard_protocol::account()?;
    issue_certificate(&client, &server, &account, &Identity::Ed25519)?;
    // Sign one subject key four ways. The listener approves only two labels.
    for label in ["blue", "green", "unknown", "plain"] {
        let mut args = vec![
            "-q",
            "-s",
            "../server/user_ca",
            "-I",
            label,
            "-n",
            &account,
            "-V",
            "-1m:+5m",
            "-O",
            "clear",
            "-O",
            "permit-pty",
        ];
        let ext = format!("extension:agent-workspace-{label}@shellguard.sh");
        if label != "plain" {
            args.extend(["-O", &ext]);
        }
        args.push("id_ed25519.pub");
        run(&client, "ssh-keygen", &args)?;
        fs::rename(
            client.join("id_ed25519-cert.pub"),
            client.join(format!("{label}.pub")),
        )?;
    }

    let blue = agent(&server.join("blue.sock"))?;
    let green = agent(&server.join("green.sock"))?;
    let log = root.path().join("sgd.log");
    let mut daemon = Command::new(support::server());
    for label in ["blue", "green"] {
        let socket = server.join(format!("{label}.sock"));
        daemon
            .arg("--shell-agent-workspace")
            .arg(format!("{label}={}", socket.display()));
    }
    let _daemon = Process(Box::new(
        daemon
            .args(["--config-dir", ".", "--listen", LOCAL])
            .env_clear()
            .env("HOME", &server)
            .env("SHELL", "/bin/sh")
            .current_dir(&server)
            .stderr(fs::File::create(&log)?)
            .spawn()?,
    ));
    let addr = wait(|| {
        let trace = fs::read_to_string(&log)?;
        Ok(trace.lines().find_map(|line| {
            let (addr, _) = line.strip_prefix("Listening on ")?.split_once(" for ")?;
            Some(addr.to_owned())
        }))
    })
    .context("workspace listener")?;

    // The shell reports its PID and actual environment before waiting on
    // the FIFO. Release it only after probing the relay under that grant.
    let gate = server.join("gate");
    mkfifo(&gate, Mode::S_IRUSR | Mode::S_IWUSR)?;
    let mut release = fs::OpenOptions::new().read(true).write(true).open(&gate)?;
    let mut original = None;
    for (label, expected) in [
        ("blue", Some(&blue)),
        ("plain", None),
        ("green", Some(&green)),
    ] {
        let cert = format!("{label}.pub");
        let mut options = vec!["--certificate", &cert, "-S", "project"];
        if original.is_some() {
            options.push("-r");
        }
        let report = server.join(format!("{label}.path"));
        let line = format!(
            "echo \"$$ $SSH_AUTH_SOCK\" >{label}.path; read answer < gate && echo done-$answer\r"
        );
        let marker = format!("done-{label}");
        let finish = if label == "green" { "exit\r" } else { "\x1d" };
        thread::scope(|scope| -> Result<()> {
            let shell = scope.spawn(|| {
                interactive::connect(&client, &addr, &options, &[("$", &line), (&marker, finish)])
            });
            let actual = wait(|| match fs::read_to_string(&report) {
                Ok(text) => Ok(text.ends_with('\n').then_some(text)),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            })
            .context("shell did not report its agent socket")?;
            ensure!(original.get_or_insert_with(|| actual.clone()) == &actual);
            let (_, path) = actual
                .trim_end()
                .split_once(' ')
                .context("missing socket")?;
            let path = Path::new(path);
            ensure!(
                path.is_absolute()
                    && path != server.join("blue.sock")
                    && path != server.join("green.sock")
            );
            let streams = if let Some(agent) = expected {
                Some(exchange(path, agent)?)
            } else {
                ensure!(!path.try_exists()?);
                None
            };
            ensure!(available(blue.accept())?.is_none() && available(green.accept())?.is_none());
            writeln!(release, "{label}")?;
            ensure!(shell.join().unwrap()?.success(), "shell failed");
            ensure!(!path.try_exists()?, "listener survived detach or exit");
            for mut stream in streams.into_iter().flatten() {
                match stream.read(&mut [0]) {
                    Ok(0) => {}
                    Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
                    result => anyhow::bail!("stream survived detach or exit: {result:?}"),
                }
            }
            if label == "blue" {
                let denied = interactive::connect(
                    &client,
                    &addr,
                    &["--certificate", "unknown.pub", "-r", "-S", "project"],
                    &[("login refused", "")],
                )?;
                ensure!(!denied.success() && !path.try_exists()?);
            }
            Ok(())
        })?;
    }
    Ok(())
}
