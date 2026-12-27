//! Exercise sg and sgd over loopback on Windows, with disposable keys, native
//! pipes and a private pseudoconsole.
#![cfg(windows)]

mod support;

use anyhow::{Context, Result, ensure};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use ssh_key::{Algorithm, LineEnding, PrivateKey, certificate::Builder};
use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use support::{Process, sg};

const LIMIT: Duration = Duration::from_secs(20);

struct Pair {
    _root: tempfile::TempDir,
    client: PathBuf,
    server: PathBuf,
}

impl Pair {
    /// Return `None` under an elevated token, which sgd refuses.
    fn new() -> Result<Option<Self>> {
        if shellguard_winpal::identity::elevated()? {
            eprintln!("SKIPPED: run this test without administrator rights");
            return Ok(None);
        }
        let root = support::tempdir()?;
        let client = root.path().join("client");
        let server = root.path().join("server");
        for dir in [&client, &server] {
            // This also makes the directory private. Later files inherit that.
            let result = Command::new(sg())
                .arg("--config-dir")
                .arg(dir)
                .arg("init")
                .output()?;
            ensure!(result.status.success(), "{result:?}");
        }
        fs::copy(client.join("public.key"), server.join("peer.pub"))?;
        fs::copy(server.join("public.key"), client.join("peer.pub"))?;

        let mut rng = rand::rng();
        let ca = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
        let key = PrivateKey::random(&mut rng, Algorithm::MlDsa44)?;
        ca.public_key()
            .write_openssh_file(server.join("user_ca.pub"))?;
        shellguard_winpal::fs::create_private(&client.join("id"))?
            .write_all(key.to_openssh(LineEnding::LF)?.as_bytes())?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut cert =
            Builder::new_with_random_nonce(&mut rng, key.public_key(), now - 60, now + 300)?;
        cert.valid_principal(shellguard_protocol::account()?)?
            .extension("permit-pty", "")?;
        cert.sign(&ca)?.write_file(&client.join("id-cert.pub"))?;
        Ok(Some(Self {
            _root: root,
            client,
            server,
        }))
    }

    fn listen(&self, options: &[&str]) -> Result<(Process, String, u32)> {
        let mut daemon = Command::new(support::server())
            .arg("--config-dir")
            .arg(&self.server)
            .args(["--listen", "127.0.0.1:0"])
            .args(options)
            .env("PRIVATE", "hidden")
            .env_remove("SHELL")
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = daemon.id();
        let mut log = BufReader::new(daemon.stderr.take().unwrap());
        let guard = Process(Box::new(daemon));
        for line in log.by_ref().lines() {
            let line = line?;
            eprintln!("{line}");
            if let Some((addr, _)) = line
                .strip_prefix("Listening on ")
                .and_then(|s| s.split_once(" for "))
            {
                thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
                return Ok((guard, addr.to_owned(), pid));
            }
        }
        anyhow::bail!("listener exited")
    }

    fn options(&self) -> [&OsStr; 4] {
        // The certificate defaults to the identity with -cert.pub.
        [
            "--config-dir".as_ref(),
            self.client.as_os_str(),
            "-i".as_ref(),
            "id".as_ref(),
        ]
    }

    fn client(&self, addr: &str) -> Command {
        let mut cmd = Command::new(sg());
        cmd.args(self.options()).arg(addr).current_dir(&self.client);
        cmd
    }

    /// An ordinary listener exits after its last job. Start one per command.
    fn run(&self, args: &[&str]) -> Result<Output> {
        let (_listener, addr, _) = self.listen(&[])?;
        let child = self
            .client(&addr)
            .arg("--")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        finish(child)
    }
}

/// Bound a client run. A hang must fail the test and not the whole job.
fn finish(mut child: Child) -> Result<Output> {
    let read = |pipe: Option<Box<dyn Read + Send>>| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = read(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = read(child.stderr.take().map(|p| Box::new(p) as _));
    let end = Instant::now() + LIMIT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= end {
            let _ = child.kill();
            break None;
        }
        thread::sleep(Duration::from_millis(5));
    };
    let (stdout, stderr) = (stdout.join().unwrap(), stderr.join().unwrap());
    let status = status.with_context(|| {
        format!(
            "sg timed out: {:?} {:?}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        )
    })?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[test]
fn commands_keep_streams_arguments_and_exit_codes() -> Result<()> {
    let Some(pair) = Pair::new()? else {
        return Ok(());
    };
    let (listener, addr, _) = pair.listen(&[])?;
    let pong = Command::new(sg())
        .args(pair.options().into_iter().take(2))
        .args(["ping", &addr])
        .output()?;
    ensure!(pong.status.success(), "{pong:?}");
    drop(listener);

    let result = pair.run(&["cmd", "/d", "/c", "echo out& echo err>&2& exit 7"])?;
    assert_eq!(result.status.code(), Some(7), "{result:?}");
    assert_eq!(result.stdout.trim_ascii(), b"out");
    assert!(String::from_utf8_lossy(&result.stderr).contains("err"));

    // A low byte of zero is still a failure.
    let result = pair.run(&["cmd", "/d", "/c", "exit 256"])?;
    assert_eq!(result.status.code(), Some(1), "{result:?}");

    // The listener's own environment stays out of the command.
    let result = pair.run(&["cmd", "/d", "/c", "set"])?;
    let text = String::from_utf8_lossy(&result.stdout).to_uppercase();
    ensure!(result.status.success(), "{result:?}");
    assert!(text.contains("USERPROFILE=") && !text.contains("PRIVATE="));
    Ok(())
}

#[test]
fn a_large_binary_stream_survives_both_directions() -> Result<()> {
    let Some(pair) = Pair::new()? else {
        return Ok(());
    };
    let (_listener, addr, _) = pair.listen(&[])?;
    // Longer than every buffer on the way, so both ends must block at times.
    let line: String = ('!'..='~').filter(|c| *c != '"').collect();
    let input = format!("{line}\r\n").repeat(6000);
    let mut child = pair
        .client(&addr)
        .args(["--", "findstr", "/r", "."])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    let bytes = input.clone();
    let writer = thread::spawn(move || stdin.write_all(bytes.as_bytes()));
    let result = finish(child)?;
    writer.join().unwrap()?;
    ensure!(
        result.status.success(),
        "{:?} {}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        result.stdout == input.as_bytes(),
        "{} of {} bytes",
        result.stdout.len(),
        input.len()
    );
    Ok(())
}

#[test]
fn scripts_never_reach_an_implicit_shell() -> Result<()> {
    let Some(pair) = Pair::new()? else {
        return Ok(());
    };
    let marker = pair.server.join("ran");
    for name in ["plain.bat", "plain.cmd", "plain.exe", "plain"] {
        let path = pair.server.join(name);
        fs::write(&path, format!("echo x > \"{}\"\r\n", marker.display()))?;
        let result = pair.run(&[path.to_str().context("path")?])?;
        assert_eq!(result.status.code(), Some(127), "{name}: {result:?}");
        assert!(!marker.exists(), "{name}");
    }
    Ok(())
}

/// An interactive client on its own pseudoconsole.
struct Screen {
    process: Process,
    output: mpsc::Receiver<Vec<u8>>,
    input: Box<dyn Write + Send>,
    // Closing the pseudoconsole would end the client.
    _master: Box<dyn portable_pty::MasterPty + Send>,
}

impl Screen {
    fn open(pair: &Pair, options: &[&str], addr: &str) -> Result<Self> {
        let pty = native_pty_system().openpty(PtySize::default())?;
        let mut cmd = CommandBuilder::new(sg());
        cmd.args(pair.options());
        cmd.args(options);
        cmd.arg(addr);
        cmd.cwd(&pair.client);
        let process = Process(pty.slave.spawn_command(cmd)?);
        drop(pty.slave);
        let mut reader = pty.master.try_clone_reader()?;
        let (tx, output) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            process,
            output,
            input: pty.master.take_writer()?,
            _master: pty.master,
        })
    }

    fn expect(&mut self, marker: &str) -> Result<()> {
        // Compare rendered text. A console may move the cursor mid-word.
        let mut screen = vt100_text::Screen::default();
        let end = Instant::now() + LIMIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let bytes = self
                .output
                .recv_timeout(left)
                .with_context(|| format!("expected {marker:?}, got {:?}", screen.text))?;
            // portable-pty's console asks where the cursor is and waits.
            if bytes.windows(4).any(|w| w == b"\x1b[6n") {
                self.input.write_all(b"\x1b[1;1R")?;
            }
            screen.feed(&bytes);
            if screen.text.contains(marker) {
                return Ok(());
            }
        }
    }

    fn send(&mut self, text: &str) -> Result<()> {
        Ok(self.input.write_all(text.as_bytes())?)
    }

    fn finish(mut self) -> Result<u32> {
        let end = Instant::now() + LIMIT;
        loop {
            // Keep draining so the console never blocks the client's exit.
            while self.output.try_recv().is_ok() {}
            if let Some(status) = self.process.0.try_wait()? {
                return Ok(status.exit_code());
            }
            ensure!(Instant::now() < end, "client did not exit");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Drop escape sequences and keep the printed text.
mod vt100_text {
    #[derive(Default)]
    pub struct Screen {
        pub text: String,
        state: State,
    }

    #[derive(Default)]
    enum State {
        #[default]
        Text,
        Escape,
        Csi,
        Osc,
    }

    impl Screen {
        pub fn feed(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.state = match (&self.state, b) {
                    (State::Osc, 7) => State::Text,
                    (_, 0x1b) => State::Escape,
                    (State::Escape, b'[') => State::Csi,
                    (State::Escape, b']') => State::Osc,
                    (State::Osc, _) => State::Osc,
                    (State::Csi, 0x20..=0x3f) => State::Csi,
                    (State::Csi | State::Escape, _) => State::Text,
                    (State::Text, _) => {
                        self.text.push(char::from(b));
                        State::Text
                    }
                };
            }
        }
    }
}

#[test]
fn a_shell_survives_detach_and_resume() -> Result<()> {
    let Some(pair) = Pair::new()? else {
        return Ok(());
    };
    let (_listener, addr, _) = pair.listen(&[])?;
    let mut first = Screen::open(&pair, &["-S", "build"], &addr)?;
    first.expect(">")?;
    // The results differ from the typed text, so an echo cannot match.
    first.send("set /a 1200+34\r")?;
    first.expect("1234")?;
    first.send("\x1d")?;
    first.finish()?;

    let list = Command::new(sg())
        .args(pair.options())
        .args(["sessions", &addr])
        .current_dir(&pair.client)
        .output()?;
    eprintln!("sessions: {list:?}");

    // The repaint proves that this is the same shell and not a new one.
    let mut second = Screen::open(&pair, &["-r", "-S", "build"], &addr)?;
    second.expect("1234")?;
    second.send("set /a 4000+321\r")?;
    second.expect("4321")?;
    second.send("exit\r")?;
    assert_eq!(second.finish()?, 0);
    Ok(())
}

#[test]
fn killing_the_listener_kills_its_commands() -> Result<()> {
    let Some(pair) = Pair::new()? else {
        return Ok(());
    };
    let (listener, addr, _) = pair.listen(&[])?;
    // The command appends to a file for as long as it runs. It starts in the
    // home directory, and cmd.exe does not understand quoted arguments.
    let name = format!("shellguard-test-{}.tmp", std::process::id());
    let home = std::env::var_os("USERPROFILE").context("home")?;
    let alive = Path::new(&home).join(&name);
    let script = format!("for /l %i in (1,1,300) do (echo x>>{name}& ping -n 2 127.0.0.1 >nul)");
    let child = pair
        .client(&addr)
        .args(["--", "cmd", "/d", "/c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _client = Process(Box::new(child));
    let size = || alive.metadata().map_or(0, |m| m.len());
    wait_until("the command never wrote", || size() > 0)?;
    let before = size();
    wait_until("the command stopped early", || size() > before)?;
    // This is TerminateProcess, so the listener runs no cleanup code.
    drop(listener);
    thread::sleep(Duration::from_millis(500));
    let stopped = size();
    thread::sleep(Duration::from_secs(3));
    let last = size();
    fs::remove_file(&alive)?;
    assert_eq!(last, stopped, "the command survived its listener");
    Ok(())
}

#[test]
fn killing_serve_kills_the_listener() -> Result<()> {
    let Some(pair) = Pair::new()? else {
        return Ok(());
    };
    // `sg serve` looks for sgd next to itself.
    let dir = support::tempdir()?;
    let program = dir.path().join("sg.exe");
    fs::copy(sg(), &program)?;
    fs::copy(support::server(), dir.path().join("sgd.exe"))?;
    let mut serve = Command::new(program)
        .arg("--config-dir")
        .arg(&pair.server)
        .args(["serve", "--listen", "127.0.0.1:0"])
        .stderr(Stdio::piped())
        .spawn()?;
    let mut log = BufReader::new(serve.stderr.take().unwrap());
    let guard = Process(Box::new(serve));
    let mut line = String::new();
    while !line.starts_with("Listening on ") {
        line.clear();
        ensure!(log.read_line(&mut line)? > 0, "listener exited");
    }
    let addr = line["Listening on ".len()..]
        .split_once(" for ")
        .context("address")?
        .0
        .to_owned();
    // The listener holds its address exclusively for as long as it lives.
    assert!(std::net::UdpSocket::bind(&addr).is_err());
    drop(guard);
    wait_until("the listener outlived sg serve", || {
        std::net::UdpSocket::bind(&addr).is_ok()
    })?;
    // Windows may keep a program file open for a moment after its process.
    wait_until("the programs stayed in use", || {
        fs::remove_file(dir.path().join("sgd.exe")).is_ok()
    })
}

fn wait_until(message: &str, mut done: impl FnMut() -> bool) -> Result<()> {
    let end = Instant::now() + LIMIT;
    while !done() {
        ensure!(Instant::now() < end, "{message}");
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[test]
fn only_a_revocable_listener_accepts_revoke() -> Result<()> {
    let Some(pair) = Pair::new()? else {
        return Ok(());
    };
    let revoke = |pid: u32| {
        Command::new(support::server())
            .args(["revoke", "--pid", &pid.to_string()])
            .output()
    };
    let (_plain, _, pid) = pair.listen(&[])?;
    assert!(!revoke(pid)?.status.success());

    let print = |byte: u8| {
        let key = [byte; 32];
        let hash = <base64ct::Base64Unpadded as base64ct::Encoding>::encode_string(&key);
        format!("SHA256:{hash}")
    };
    let (_jobs, _, pid) = pair.listen(&[
        "--jobs",
        "--job-owner",
        &print(1),
        "--status-reader",
        &print(2),
        "--status-seconds",
        "60",
    ])?;
    let result = revoke(pid)?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[cfg(feature = "network")]
mod network {
    use super::*;
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};

    /// Add a certificate that only permits one kind of network service.
    fn certify(pair: &Pair, permission: &str) -> Result<()> {
        let mut rng = rand::rng();
        let ca = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
        ca.public_key()
            .write_openssh_file(pair.server.join("network_ca.pub"))?;
        shellguard_winpal::fs::create_private(&pair.client.join("sign"))?
            .write_all(key.to_openssh(LineEnding::LF)?.as_bytes())?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut cert =
            Builder::new_with_random_nonce(&mut rng, key.public_key(), now - 60, now + 300)?;
        cert.valid_principal("shellguard-network:alice")?
            .extension(permission, "")?;
        cert.sign(&ca)?
            .write_file(&pair.client.join("sign-cert.pub"))?;
        Ok(())
    }

    /// Start one command and return the address that follows `prefix`.
    fn start(cmd: &mut Command, prefix: &str) -> Result<(Child, SocketAddr)> {
        let mut child = cmd.stderr(Stdio::piped()).spawn()?;
        let mut log = BufReader::new(child.stderr.take().unwrap());
        let mut trace = String::new();
        loop {
            let mut line = String::new();
            if log.read_line(&mut line)? == 0 {
                let _ = child.kill();
                child.wait()?;
                anyhow::bail!("expected {prefix:?}: {trace}");
            }
            eprint!("{line}");
            trace.push_str(&line);
            if let Some(addr) = line.trim_end().strip_prefix(prefix) {
                let addr = addr.parse()?;
                thread::spawn(move || std::io::copy(&mut log, &mut std::io::stderr()));
                return Ok((child, addr));
            }
        }
    }

    fn server(pair: &Pair, args: &[&OsStr]) -> Result<(Child, SocketAddr)> {
        let mut cmd = Command::new(support::server());
        cmd.arg("--config-dir")
            .arg(&pair.server)
            .args(["--listen", "127.0.0.1:0", "--user-ca"])
            .arg(pair.server.join("network_ca.pub"))
            .args(["network", "--user", "alice", "--name", "test"])
            .args(args);
        start(&mut cmd, "UDP bound ")
    }

    fn client(pair: &Pair, addr: SocketAddr, args: &[&OsStr]) -> Command {
        let mut cmd = Command::new(sg());
        cmd.arg("--config-dir")
            .arg(&pair.client)
            .args(["network", "--user", "alice", "--name", "test", "-i"])
            .arg(pair.client.join("sign"))
            .args(["--connect", &addr.to_string()])
            .args(args);
        cmd
    }

    fn copy(option: &str, permission: &str, allowed: bool) -> Result<()> {
        let Some(pair) = Pair::new()? else {
            return Ok(());
        };
        certify(&pair, permission)?;
        let data: Vec<u8> = (0..=250).cycle().take(100_001).collect();
        let size = data.len().to_string();
        let (from, to) = (pair.client.join("from"), pair.server.join("to"));
        let (from, to) = if option == "--upload" {
            (from, to)
        } else {
            (pair.server.join("from"), pair.client.join("to"))
        };
        fs::write(&from, &data)?;
        let (near, far) = if option == "--upload" {
            (&from, &to)
        } else {
            (&to, &from)
        };
        let end = |path: &Path| {
            [
                option.into(),
                path.as_os_str().to_owned(),
                "--bytes".into(),
                size.clone().into(),
                "--lease-seconds".into(),
                if allowed { "30" } else { "5" }.into(),
            ]
        };
        let (near, far) = (end(near), end(far));
        let (daemon, addr) = server(&pair, &far.each_ref().map(|s| s.as_os_str()))?;
        let result = client(&pair, addr, &near.each_ref().map(|s| s.as_os_str()))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let result = finish(result)?;
        let remote = finish(daemon)?;
        assert_eq!(result.status.success(), allowed, "{result:?}");
        assert_eq!(remote.status.success(), allowed);
        if allowed {
            assert!(fs::read(&to)? == data);
            shellguard_winpal::fs::open_trusted(&to, shellguard_winpal::security::Rule::Private)?;
        } else {
            assert!(!to.exists());
        }
        // Success or not, no staging file remains.
        for entry in fs::read_dir(to.parent().unwrap())? {
            let name = entry?.file_name();
            assert!(!name.to_string_lossy().starts_with(".sg-"), "{name:?}");
        }
        Ok(())
    }

    #[test]
    fn an_upload_is_published_whole_and_private() -> Result<()> {
        copy("--upload", "permit-upload@shellguard.sh", true)
    }

    #[test]
    fn a_download_is_published_whole_and_private() -> Result<()> {
        copy("--download", "permit-download@shellguard.sh", true)
    }

    #[test]
    fn a_download_certificate_cannot_upload() -> Result<()> {
        copy("--upload", "permit-download@shellguard.sh", false)
    }

    #[test]
    fn a_forward_carries_both_directions_and_half_close() -> Result<()> {
        let Some(pair) = Pair::new()? else {
            return Ok(());
        };
        certify(&pair, "permit-port-forwarding")?;
        let backend = TcpListener::bind("127.0.0.1:0")?;
        let spec = format!("127.0.0.1:0:{}", backend.local_addr()?);
        let args = ["-L".as_ref(), spec.as_ref()];
        let (daemon, addr) = server(&pair, &args)?;
        let _daemon = Process(Box::new(daemon));
        let (forward, addr) = start(&mut client(&pair, addr, &args), "Listening on ")?;
        let _forward = Process(Box::new(forward));

        let request: Vec<u8> = (0..251).cycle().take(128 * 1024 + 7).collect();
        let expected = request.clone();
        let service = thread::spawn(move || -> Result<()> {
            let (mut socket, _) = backend.accept()?;
            socket.set_read_timeout(Some(LIMIT))?;
            let mut received = Vec::new();
            socket.read_to_end(&mut received)?;
            ensure!(received == expected, "corrupted request");
            Ok(socket.write_all(b"ok")?)
        });
        let mut socket = TcpStream::connect(addr)?;
        socket.set_read_timeout(Some(LIMIT))?;
        socket.write_all(&request)?;
        socket.shutdown(Shutdown::Write)?;
        let mut reply = String::new();
        socket.read_to_string(&mut reply)?;
        assert_eq!(reply, "ok");
        service.join().unwrap()
    }
}

/// Keep the shared helper's Unix-style entry point in use here too.
#[test]
fn genkey_refuses_a_shared_file() -> Result<()> {
    let root = support::tempdir()?;
    let dir = root.path().join("keys");
    support::run(
        root.path(),
        sg(),
        &["--config-dir", dir.to_str().context("path")?, "init"],
    )?;
    let path: &Path = &dir.join("shared");
    let result = Command::new("icacls")
        .arg(fs::File::create(path).map(|_| path)?)
        .args(["/grant", "*S-1-1-0:R"])
        .output()?;
    ensure!(result.status.success(), "{result:?}");
    let result = Command::new(sg())
        .arg("genkey")
        .stdout(fs::File::create(path)?)
        .output()?;
    assert!(!result.status.success());
    assert_eq!(path.metadata()?.len(), 0);
    Ok(())
}
