//! Exercise both ends over loopback with a real terminal and disposable keys.

#![cfg(unix)]

#[path = "loopback/commands.rs"]
mod commands;
#[path = "support/interactive.rs"]
mod interactive;
#[cfg(feature = "network")]
#[path = "loopback/network.rs"]
mod network;
mod support;

use anyhow::{Context, Result, ensure};
use base64ct::{Base64, Encoding};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    unistd::{Uid, User},
};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use ssh_key::{Algorithm, LineEnding, PrivateKey, certificate::Builder};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::UdpSocket,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use support::{Process, run};

const SG: &str = env!("CARGO_BIN_EXE_sg");
const LOCAL: &str = "127.0.0.1:0";

fn listener_command(no_new_privs: bool) -> Command {
    let mut cmd = Command::new(support::server());
    if !no_new_privs {
        cmd.arg("--no-new-privs=false");
    }
    cmd
}

#[cfg(target_os = "linux")]
fn check_no_new_privs(role: &str, status: &str, enabled: bool) -> Result<()> {
    let flag = status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"));
    ensure!(
        flag.map(str::trim) == Some(if enabled { "1" } else { "0" }),
        "{role}: NoNewPrivs={flag:?}"
    );
    Ok(())
}

#[test]
fn help_and_wireguard_key_pipeline() -> Result<()> {
    let help = Command::new(SG).env_clear().arg("--help").output()?;
    let usage = String::from_utf8(help.stdout)?;
    assert!(help.status.success());
    for command in [
        "init", "genkey", "pubkey", "status", "ping", "sessions", "-S", "-r",
    ] {
        assert!(usage.contains(command), "missing {command} in --help");
    }
    assert_eq!(usage.contains("--tailscale"), cfg!(feature = "tailscale"));

    // Exercise sg genkey | sg pubkey without writing the private key to disk.
    let mut generator = Command::new(SG)
        .env_clear()
        .arg("genkey")
        .stdout(Stdio::piped())
        .spawn()?;
    let public = Command::new(SG)
        .env_clear()
        .arg("pubkey")
        .stdin(generator.stdout.take().unwrap())
        .output()?;
    assert!(generator.wait()?.success() && public.status.success());
    let line = std::str::from_utf8(&public.stdout)?;
    assert_eq!(Base64::decode_vec(line.trim()).unwrap().len(), 32);
    Ok(())
}

#[cfg(feature = "tailscale")]
#[test]
fn embedded_route_checks_local_requirements_before_enrollment() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("client");
    run(dir.path(), SG, &["--config-dir", "client", "init"])?;
    let rejected = |args: &[&str], expected: &str| -> Result<()> {
        let probe = Command::new(SG)
            .env_clear()
            .current_dir(dir.path())
            .args(["--config-dir", "client"])
            .args(args)
            .output()?;
        assert!(!probe.status.success());
        assert!(probe.stdout.is_empty());
        let error = String::from_utf8(probe.stderr)?;
        assert!(error.contains(expected), "expected {expected}, got {error}");
        Ok(())
    };

    rejected(
        &["--tailscale", "me@absent.invalid"],
        "interactive terminal",
    )?;
    let ping = ["ping", "--tailscale", "absent.invalid"];
    rejected(&ping, "peer.pub")?;
    fs::copy(config.join("public.key"), config.join("peer.pub"))?;
    rejected(&ping, "peer key is our own key")?;
    fs::write(config.join("peer.pub"), Base64::encode_string(&[0; 32]))?;
    rejected(&ping, "low-order public key")?;
    fs::write(config.join("peer.pub"), Base64::encode_string(&[42; 32]))?;
    fs::set_permissions(config.join("peer.pub"), fs::Permissions::from_mode(0o600))?;
    rejected(&ping, "tailscale.authkey")
}

#[test]
fn genkey_protects_files_and_rejects_shared_redirection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("new.key");
    let generate = || {
        Command::new(SG)
            .env_clear()
            .args(["genkey", "--output"])
            .arg(&path)
            .output()
    };
    let first = generate()?;
    assert!(first.status.success() && first.stdout.is_empty());
    assert_eq!(path.metadata()?.permissions().mode() & 0o077, 0);
    assert!(!generate()?.status.success());

    // Shell redirection can create a readable file before sg even starts.
    // Confirm a refusal leaves it empty and suggests the protected option.
    let shared = fs::File::create(dir.path().join("shared"))?;
    shared.set_permissions(fs::Permissions::from_mode(0o644))?;
    let result = Command::new(SG)
        .env_clear()
        .arg("genkey")
        .stdout(shared.try_clone()?)
        .output()?;
    assert!(!result.status.success());
    assert_eq!(shared.metadata()?.len(), 0);
    assert!(String::from_utf8(result.stderr)?.contains("--output"));
    Ok(())
}

enum Identity {
    Ed25519,
    P384,
    MlDsa(Algorithm),
}

fn issue_certificate(
    client: &Path,
    server: &Path,
    principal: &str,
    identity: &Identity,
) -> Result<&'static str> {
    // Keep OpenSSH interoperability coverage for both classical algorithms.
    // Use ssh-key for standalone and composite ML-DSA so these tests work
    // independently of the algorithms supported by the system's ssh-keygen.
    let (name, options): (&str, &[&str]) = match identity {
        Identity::Ed25519 => ("id_ed25519", &["-t", "ed25519"]),
        Identity::P384 => ("id_ecdsa", &["-t", "ecdsa", "-b", "384"]),
        Identity::MlDsa(algorithm) => {
            let mut rng = rand::rng();
            let ca = PrivateKey::random(&mut rng, algorithm.clone())?;
            let key = PrivateKey::random(&mut rng, algorithm.clone())?;
            ca.public_key()
                .write_openssh_file(server.join("user_ca.pub"))?;
            key.write_openssh_file(client.join("id_mldsa"), LineEnding::LF)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let mut cert =
                Builder::new_with_random_nonce(&mut rng, key.public_key(), now - 60, now + 300)?;
            cert.valid_principal(principal)?
                .extension("permit-pty", "")?;
            cert.sign(&ca)?
                .write_file(&client.join("id_mldsa-cert.pub"))?;
            return Ok("id_mldsa");
        }
    };
    for (dir, key) in [(client, name), (server, "user_ca")] {
        let args = [options, &["-q", "-N", "", "-f", key]].concat();
        run(dir, "ssh-keygen", &args)?;
    }
    run(
        client,
        "ssh-keygen",
        &[
            "-q",
            "-s",
            "../server/user_ca",
            "-I",
            "loopback",
            "-n",
            principal,
            "-V",
            "-1m:+5m",
            &format!("{name}.pub"),
        ],
    )?;
    Ok(name)
}

#[test]
fn openssh_signs_the_login_transcript() -> Result<()> {
    use shellguard_protocol::{SessionRequest, auth::Authority};

    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        eprintln!("requires OpenSSH ssh-keygen");
        return Ok(());
    }
    fn field(buf: &mut Vec<u8>, value: &[u8]) {
        buf.extend_from_slice(&(value.len() as u32).to_be_bytes());
        buf.extend_from_slice(value);
    }
    let temp = tempfile::tempdir()?;
    let client = temp.path().join("client");
    let server = temp.path().canonicalize()?.join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    issue_certificate(&client, &server, "alice", &Identity::Ed25519)?;
    let cert_path = client.join("id_ed25519-cert.pub");
    let cert = fs::read_to_string(&cert_path)?;
    let cert = Base64::decode_vec(cert.split_whitespace().nth(1).context("certificate")?)
        .map_err(|_| anyhow::anyhow!("invalid OpenSSH certificate encoding"))?;
    let authority = Authority::load(&server.join("user_ca.pub"))?;
    let identity =
        shellguard_protocol::auth::Identity::load(&client.join("id_ed25519"), &cert_path)?;
    let binding = [4u8; 32];
    let nonce = [5u8; 32];
    // Use literal wire bytes, with no shared transcript or selector codec.
    for (request, selector) in [
        (SessionRequest::New(None), b"\x00\x00".as_slice()),
        (
            SessionRequest::New(Some("job".parse().unwrap())),
            b"\x00\x01\x03job",
        ),
        (SessionRequest::Resume(None), b"\x01\x00"),
        (
            SessionRequest::Resume(Some("job".parse().unwrap())),
            b"\x01\x01\x00\x03job",
        ),
        (
            SessionRequest::Resume(Some("2".parse().unwrap())),
            b"\x01\x01\x01\x02",
        ),
        (SessionRequest::List, b"\x02"),
    ] {
        let mut transcript = 5u32.to_be_bytes().to_vec();
        transcript.extend_from_slice(&binding);
        transcript.extend_from_slice(&nonce);
        field(&mut transcript, b"alice");
        field(&mut transcript, &cert);
        field(&mut transcript, selector);
        fs::write(client.join("transcript"), transcript)?;
        run(
            &client,
            "ssh-keygen",
            &[
                "-Y",
                "sign",
                "-f",
                "id_ed25519",
                "-n",
                "shellguard-auth@iqlusion.io",
                "-O",
                "hashalg=sha512",
                "transcript",
            ],
        )?;
        let path = client.join("transcript.sig");
        let armored = fs::read_to_string(&path)?;
        fs::remove_file(path)?;
        let encoded: String = armored
            .lines()
            .filter(|s| !s.starts_with("-----"))
            .collect();
        let signature = Base64::decode_vec(&encoded)
            .map_err(|_| anyhow::anyhow!("invalid OpenSSH signature encoding"))?;
        let mut proof = Vec::new();
        field(&mut proof, &cert);
        proof.extend_from_slice(&signature);
        authority.verify(&binding, &nonce, "alice", &proof, request)?;
        // Both signers use SHA-512 and deterministic Ed25519.
        ensure!(
            identity.sign(&binding, &nonce, "alice", request)? == proof,
            "proof encoding mismatch"
        );
    }
    Ok(())
}

#[test]
fn login_recovers_the_current_screen_after_loss() -> Result<()> {
    login(Identity::Ed25519)
}

#[test]
fn openssh_p384_login() -> Result<()> {
    login(Identity::P384)
}

#[test]
fn mldsa44_login_recovers_a_lost_fragment() -> Result<()> {
    login(Identity::MlDsa(Algorithm::MlDsa44))
}

#[test]
fn mldsa65_login_recovers_a_lost_fragment() -> Result<()> {
    login(Identity::MlDsa(Algorithm::MlDsa65))
}

#[test]
fn mldsa87_login_recovers_a_lost_fragment() -> Result<()> {
    login(Identity::MlDsa(Algorithm::MlDsa87))
}

#[test]
fn mldsa44_ed25519_login_recovers_a_lost_fragment() -> Result<()> {
    login(Identity::MlDsa(Algorithm::MlDsa44Ed25519))
}

#[test]
fn mldsa87_p384_login_recovers_a_lost_fragment() -> Result<()> {
    login(Identity::MlDsa(Algorithm::MlDsa87P384))
}

fn login(identity: Identity) -> Result<()> {
    login_with_policy(identity, true)
}

fn login_with_policy(identity: Identity, no_new_privs: bool) -> Result<()> {
    let mldsa = matches!(identity, Identity::MlDsa(_));
    if Uid::effective().is_root() {
        eprintln!("requires a non-root user");
        return Ok(());
    }
    if !mldsa && Command::new("ssh-keygen").arg("-?").output().is_err() {
        eprintln!("requires OpenSSH ssh-keygen");
        return Ok(());
    }
    let user = User::from_uid(Uid::effective())?.context("local account")?;
    let temp = tempfile::tempdir()?;
    let client = temp.path().join("client");
    let server = temp.path().join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    run(&client, SG, &["--config-dir", ".", "init"])?;
    let daemon = support::server().to_str().context("path to sgd")?;
    run(&server, daemon, &["--config-dir", ".", "init"])?;
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    let status = run(&client, SG, &["--config-dir", ".", "status"])?;
    assert_eq!(status, run(&client, SG, &["--config-dir", ".", "show"])?);
    for file in ["public.key", "peer.pub"] {
        assert!(status.contains(fs::read_to_string(client.join(file))?.trim()));
    }
    assert!(!status.contains(fs::read_to_string(client.join("private.key"))?.trim()));
    let key = issue_certificate(&client, &server, &user.name, &identity)?;

    let relay = UdpSocket::bind(LOCAL)?;
    relay.set_nonblocking(true)?;
    let target = UdpSocket::bind(LOCAL)?.local_addr()?;
    let mut listener = Process(Box::new(
        listener_command(no_new_privs)
            .args(["--config-dir", ".", "--listen", &target.to_string()])
            .env_clear()
            .env("SHELL", "/bin/sh")
            .env("HOME", &server)
            .current_dir(&server)
            .spawn()?,
    ));
    let pong = run(
        &client,
        SG,
        &["--config-dir", ".", "ping", &target.to_string()],
    )?;
    assert!(pong.contains(&format!("pong from {target}")));

    let pair = native_pty_system().openpty(PtySize::default())?;
    let mut cmd = CommandBuilder::new(SG);
    cmd.env_clear();
    cmd.env("HOME", &client);
    cmd.env("SHELL", "/bin/sh");
    cmd.env("TERM", "xterm-256color");
    cmd.cwd(&client);
    cmd.args(["--config-dir", "."]);
    if matches!(identity, Identity::Ed25519) {
        cmd.args(["-S", "build"]);
    } else {
        cmd.args(["-i", key]);
    }
    cmd.arg(format!("{}@{}", user.name, relay.local_addr()?));
    let mut session = Process(pair.slave.spawn_command(cmd)?);
    drop(pair.slave);
    let fd = pair.master.as_raw_fd().context("PTY descriptor")?;
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut output = pair.master.try_clone_reader()?;
    let mut input = pair.master.take_writer()?;

    // Forward only these two local peers. Stop delivering replies while the
    // shell changes the display, losing both screen updates and input ACKs.
    let mut source = None;
    let mut challenge: Option<Vec<u8>> = None;
    let mut retried = false;
    let mut lost_fragment = false;
    let mut lost_welcome = false;
    let mut drops = 0;
    let mut display = Vec::new();
    let mut prepared = false;
    let mut sent = false;
    let mut restore = None;
    let mut closing = false;
    let mut lost_exit_reply = false;
    let witness = server.join("witness");
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let mut buf = [0; 4096];
        for _ in 0..64 {
            let (n, from) = match relay.recv_from(&mut buf) {
                Ok(packet) => packet,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            };
            if from == target {
                if sent && restore.is_none_or(|time| Instant::now() < time) {
                    drops += 1;
                } else if closing && !lost_exit_reply {
                    // Closed must confirm the final input if its ACK was lost.
                    lost_exit_reply = true;
                } else if let Some(addr) = source {
                    // WireGuard type 4 with more than its 32 bytes of overhead
                    // carries application data. Let the handshake through,
                    // but hold the first Challenge until a retried Hello has
                    // elicited another. Only deliver the original Challenge.
                    if !retried && buf[0] == 4 && n > 32 {
                        if let Some(first) = challenge.take() {
                            relay.send_to(&first, addr)?;
                            retried = true;
                        } else {
                            challenge = Some(buf[..n].to_vec());
                        }
                    } else if matches!(identity, Identity::Ed25519)
                        && !lost_welcome
                        && buf[0] == 4
                        && n > 32
                    {
                        // A single-packet Ed25519 proof needs no fragment ACK.
                        // Drop the first Welcome. Retrying a named login must
                        // return that PTY, without creating or refusing it.
                        lost_welcome = true;
                    } else {
                        relay.send_to(&buf[..n], addr)?;
                    }
                }
            } else if from.ip().is_loopback() && from == *source.get_or_insert(from) {
                // After the challenge, the only large client traffic before
                // the shell prompt is the certificate and SSHSIG proof.
                if mldsa && retried && !sent && !lost_fragment && n > 900 {
                    lost_fragment = true;
                    continue;
                }
                relay.send_to(&buf[..n], target)?;
            }
        }
        match output.read(&mut buf) {
            Ok(n) => display.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        ensure!(display.len() < 128 * 1024, "unbounded client output");
        let seen = String::from_utf8_lossy(&display);
        if !prepared && seen.contains('$') {
            // Each test uses the same algorithm for the user and issuer.
            // A mixed deployment can therefore warn about either role alone.
            let warnings = seen.matches("is not post-quantum secure").count();
            assert_eq!(warnings, if mldsa { 0 } else { 2 }, "{seen:?}");
            // Inspect the interactive shell itself, independently of PTY echo.
            #[cfg(target_os = "linux")]
            input.write_all(b"cat /proc/$$/status > shell-status; ")?;
            // Allow every part of the pasted command to be acknowledged.
            // Otherwise a split PTY read can strand the rest of the line
            // behind an ACK we drop until the line creates the witness.
            input.write_all(
                b"printf 'armed-%s\\n' frame; read -r trigger; \
                  printf 'old-%s\\n' frame; sleep 1; \
                  printf '\\033[2J\\033[Hnew-%s\\n' frame; \
                  printf x >> witness\r",
            )?;
            prepared = true;
        }
        if prepared && !sent && seen.contains("armed-frame") {
            // A single byte triggers the screen change under reply loss.
            input.write_all(b"\r")?;
            sent = true;
        }
        if restore.is_none() && witness.exists() {
            // Queue a second input while the first still lacks an ACK.
            input.write_all(b"printf y >> witness; printf 'done-%s\\n' frame\r")?;
            restore = Some(Instant::now() + Duration::from_millis(250));
        }
        ensure!(!seen.contains("old-frame"), "obsolete output was replayed");
        if !closing && seen.contains("new-frame") && seen.contains("done-frame") {
            input.write_all(b"exit\r")?;
            closing = true;
        }
        let client_exit = session.0.try_wait()?;
        let server_exit = listener.0.try_wait()?;
        if let Some(status) = &client_exit {
            ensure!(
                closing && status.success(),
                "client exited ({status}): {seen:?}"
            );
        }
        if let Some(status) = &server_exit {
            ensure!(
                closing && status.success(),
                "server exited ({status}): {seen:?}"
            );
        }
        if client_exit.is_some() && server_exit.is_some() {
            ensure!(drops > 0, "no packets dropped");
            ensure!(retried, "login did not retry");
            ensure!(!mldsa || lost_fragment, "no login fragment dropped");
            ensure!(
                !matches!(identity, Identity::Ed25519) || lost_welcome,
                "no welcome dropped"
            );
            ensure!(lost_exit_reply, "no reply dropped on logout");
            assert_eq!(fs::read(witness)?, b"xy", "input repeated or reordered");
            #[cfg(target_os = "linux")]
            check_no_new_privs(
                "shell",
                &fs::read_to_string(server.join("shell-status"))?,
                no_new_privs,
            )?;
            return Ok(());
        }
        thread::sleep(Duration::from_millis(3));
    }
    anyhow::bail!(
        "timed out after {drops} dropped replies: {:?}",
        String::from_utf8_lossy(&display)
    )
}
