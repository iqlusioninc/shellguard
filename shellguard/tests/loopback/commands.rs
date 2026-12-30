//! Use real stdin and stdout pipes, separate from the PTY harness.

use super::*;
use std::io::{BufRead, BufReader};
use std::process::Output;

#[path = "jobs.rs"]
mod jobs;

struct Pair {
    _root: tempfile::TempDir,
    key: &'static str,
    client: std::path::PathBuf,
    server: std::path::PathBuf,
}

impl Pair {
    fn new() -> Result<Self> {
        Self::with_identity(&Identity::MlDsa(Algorithm::MlDsa44))
    }

    fn with_identity(identity: &Identity) -> Result<Self> {
        let root = tempfile::tempdir()?;
        let client = root.path().join("client");
        let server = root.path().join("server");
        for dir in [&client, &server] {
            fs::DirBuilder::new().mode(0o700).create(dir)?;
            run(dir, SG, &["--config-dir", ".", "init"])?;
        }
        fs::copy(client.join("public.key"), server.join("peer.pub"))?;
        fs::copy(server.join("public.key"), client.join("peer.pub"))?;
        let key = issue_certificate(&client, &server, &shellguard_protocol::account()?, identity)?;
        Ok(Self {
            _root: root,
            key,
            client,
            server,
        })
    }

    fn start(&self) -> Result<(Process, String)> {
        self.start_with(Command::new(support::server()))
    }

    fn start_with(&self, program: Command) -> Result<(Process, String)> {
        self.start_at(program, LOCAL)
    }

    fn start_at(&self, mut program: Command, listen: &str) -> Result<(Process, String)> {
        let mut daemon = program
            .args(["--config-dir", ".", "--listen", listen])
            .env_clear()
            .env("HOME", &self.server)
            .env("PRIVATE", "hidden")
            .env("SHELL", "/bin/sh")
            .current_dir(&self.server)
            .stderr(Stdio::piped())
            .spawn()?;
        let mut log = BufReader::new(daemon.stderr.take().unwrap());
        let guard = Process(Box::new(daemon));
        for line in log.by_ref().lines() {
            if let Some((addr, _)) = line?
                .strip_prefix("Listening on ")
                .and_then(|s| s.split_once(" for "))
            {
                // The daemon can still emit key warnings during login.
                thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
                return Ok((guard, addr.to_owned()));
            }
        }
        anyhow::bail!("listener exited")
    }

    fn client(&self, addr: &str) -> Command {
        let mut cmd = Command::new(SG);
        cmd.env_clear()
            .env("HOME", &self.client)
            .current_dir(&self.client)
            .args(["--config-dir", ".", "-i", self.key, addr]);
        cmd
    }

    fn run(&self, args: &[&str]) -> Result<Output> {
        let (_guard, addr) = self.start()?;
        Ok(self.client(&addr).args(args).output()?)
    }
}

#[cfg(feature = "ml-kem")]
#[path = "fragmented.rs"]
mod fragmented;

#[cfg(feature = "ml-kem")]
#[test]
fn hybrid_ping_and_signed_command() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let mut daemon = Command::new(support::server());
    daemon.arg("--ml-kem");
    let (_listener, addr) = pair.start_with(daemon)?;
    let pong = run(
        &pair.client,
        SG,
        &["--config-dir", ".", "ping", "--ml-kem", &addr],
    )?;
    assert!(pong.contains(&format!("pong from {addr}")));
    let result = pair
        .client(&addr)
        .args(["--ml-kem", "--", "printf", "hybrid"])
        .output()?;
    ensure!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"hybrid");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn listener_and_pipe_command_have_no_new_privs() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    check_pipe_policy(true)
}

#[cfg(target_os = "linux")]
#[test]
fn no_new_privs_opt_out_reaches_pipe_and_shell() -> Result<()> {
    if Uid::effective().is_root() || nix::sys::prctl::get_no_new_privs()? {
        eprintln!("opt-out requires an unprivileged runner with NoNewPrivs initially clear");
        return Ok(());
    }
    check_pipe_policy(false)?;
    login_with_policy(Identity::MlDsa(Algorithm::MlDsa44), false)
}

#[cfg(target_os = "linux")]
#[test]
fn inherited_no_new_privs_rejects_opt_out() -> Result<()> {
    let mut cmd = listener_command(false);
    // Set the irreversible bit on a disposable thread. Even with no
    // credentials available, startup must fail specifically on policy.
    let out = thread::spawn(move || -> Result<Output> {
        nix::sys::prctl::set_no_new_privs()?;
        Ok(cmd
            .env_clear()
            .args(["--config-dir", "/dev/null"])
            .output()?)
    })
    .join()
    .unwrap()?;
    ensure!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("cannot be cleared"),
        "{out:?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_pipe_policy(enabled: bool) -> Result<()> {
    let pair = Pair::new()?;
    let (listener, addr) = pair.start_with(listener_command(enabled))?;
    let pid = listener.0.process_id().context("listener PID")?;
    check_no_new_privs(
        "listener",
        &fs::read_to_string(format!("/proc/{pid}/status"))?,
        enabled,
    )?;
    // The command reads its own kernel state after the worker's final exec.
    let result = pair
        .client(&addr)
        .args(["--", "cat", "/proc/self/status"])
        .output()?;
    ensure!(result.status.success(), "command exited {}", result.status);
    check_no_new_privs("command", std::str::from_utf8(&result.stdout)?, enabled)
}

#[test]
fn independent_listeners_keep_named_jobs_separate() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    // Both listeners run as the test UID. This covers V0.1 endpoint and
    // issuer selection. Cross-UID isolation needs a separate deployment.
    let first = Pair::new()?;
    let second = Pair::new()?;
    let (mut listener, a) = first.start()?;
    let (_other, b) = second.start()?;
    assert_ne!(a, b);
    fs::write(first.server.join("endpoint"), b"A")?;
    fs::write(second.server.join("endpoint"), b"B")?;

    // The correct device pairing alone cannot authorize the other CA's
    // certificate, even though both name the same local account.
    let denied = Command::new(SG)
        .env_clear()
        .arg("--config-dir")
        .arg(&first.client)
        .args(["sessions", "-i"])
        .arg(second.client.join(second.key))
        .arg(&a)
        .output()?;
    assert!(!denied.status.success() && denied.stdout.is_empty());
    assert!(String::from_utf8(denied.stderr)?.contains("login refused"));

    // Wait for B's marker before starting A. Keep B's stdin open so the
    // two commands named "build" necessarily overlap.
    let mut job = second
        .client(&b)
        .args(["--job", "build", "--timeout", "30"])
        .args(["--", "cat", "endpoint", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut output = job.stdout.take().unwrap();
    let mut input = job.stdin.take().unwrap();
    let mut job = Process(Box::new(job));
    let mut marker = [0];
    output.read_exact(&mut marker)?;
    assert_eq!(&marker, b"B");

    let result = first
        .client(&a)
        .args(["--job", "build", "--", "cat", "endpoint"])
        .output()?;
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"A");
    let deadline = Instant::now() + Duration::from_secs(5);
    while listener.0.try_wait()?.is_none() {
        ensure!(Instant::now() < deadline, "first listener did not exit");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(listener.0.wait()?.success());

    // Exercise both directions again after A's listener has exited.
    input.write_all(b"still running")?;
    drop(input);
    let mut rest = Vec::new();
    output.read_to_end(&mut rest)?;
    assert!(job.0.wait()?.success());
    assert_eq!(rest, b"still running");
    Ok(())
}

#[test]
fn inherited_ignored_sigchld_preserves_the_real_exit_code() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    // dash resets SIGCHLD on exec even after an explicit ignore.
    // Bash preserves the requested disposition in the new process.
    let bash = std::path::Path::new("/bin/bash");
    if !bash.exists() {
        return Ok(());
    }
    let p = Pair::new()?;
    let mut parent = Command::new(bash);
    parent
        .args(["-c", r#"trap '' CHLD; exec "$@""#, "parent"])
        .arg(support::server());
    let (_guard, addr) = p.start_with(parent)?;
    let result = p
        .client(&addr)
        .args(["--", "/bin/sh", "-c", "exit 42"])
        .output()?;
    assert_eq!(result.status.code(), Some(42), "{result:?}");
    Ok(())
}

/// Start the listener as `nohup sgd &` in a script would, with the signals
/// blocked as well. Every shell and command must still get the defaults.
#[test]
fn inherited_signal_state_reaches_neither_shells_nor_commands() -> Result<()> {
    use nix::sys::signal::{SigSet, SigmaskHow, Signal::*};

    let bash = std::path::Path::new("/bin/bash");
    if Uid::effective().is_root() || !bash.exists() {
        return Ok(());
    }
    let signals = [SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP, SIGTTIN, SIGTTOU];
    let p = Pair::new()?;
    // An ordinary listener exits after its last shell or its one command.
    let start = || -> Result<(Process, String)> {
        let mut parent = Command::new(bash);
        parent
            .args([
                "-c",
                r#"trap '' HUP INT QUIT TERM TSTP TTIN TTOU; exec "$@""#,
                "parent",
            ])
            .arg(support::server());
        let original = SigSet::from_iter(signals).thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        let started = p.start_with(parent);
        original.thread_set_mask()?;
        started
    };
    let (guard, addr) = start()?;

    // Read the kernel's record. A shell could reset its own signals.
    #[cfg(target_os = "linux")]
    let inherited = |status: &str| -> Result<u64> {
        let mut bits = 0;
        for name in ["SigBlk:", "SigIgn:"] {
            let line = status.lines().find_map(|l| l.strip_prefix(name));
            bits |= u64::from_str_radix(line.context("signal state")?.trim(), 16)?;
        }
        Ok(signals
            .iter()
            .fold(0, |seen, &s| seen | bits & 1 << (s as i32 - 1)))
    };
    #[cfg(target_os = "linux")]
    {
        // Check the setup too, or a changed harness would pass vacuously.
        let pid = guard.0.process_id().context("listener pid")?;
        let listener = fs::read_to_string(format!("/proc/{pid}/status"))?;
        assert_eq!(inherited(&listener)?.count_ones() as usize, signals.len());
    }

    // Press Ctrl-C at a real terminal. The same line then asks for the
    // status because an interactive shell may drop the rest of its list.
    let status = interactive::connect(
        &p.client,
        &addr,
        &["-i", p.key],
        &[
            (
                "$",
                "cat /proc/self/status >state; sh -c 'printf up-%s now; exec sleep 30'\n",
            ),
            ("up-now", "\x03echo got-$?\n"),
            ("got-130", "exit\n"),
        ],
    )?;
    assert!(status.success(), "{status:?}");
    #[cfg(target_os = "linux")]
    assert_eq!(inherited(&fs::read_to_string(p.server.join("state"))?)?, 0);

    drop(guard);
    let (_guard, addr) = start()?;
    let result = p
        .client(&addr)
        .args(["--", "/bin/sh", "-c"])
        .arg("cat /proc/self/status 2>/dev/null; kill -INT $$; exit 7")
        .output()?;
    assert_eq!(result.status.code(), Some(130), "{result:?}");
    #[cfg(target_os = "linux")]
    assert_eq!(inherited(std::str::from_utf8(&result.stdout)?)?, 0);
    Ok(())
}

#[test]
fn inherited_blocked_sigchld_cannot_hide_exit_after_both_pipes_close() -> Result<()> {
    use nix::sys::signal::{SigSet, SigmaskHow, Signal};

    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let mut mask = SigSet::empty();
    mask.add(Signal::SIGCHLD);
    let original = mask.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
    let started = pair.start();
    original.thread_set_mask()?;
    let (_guard, addr) = started?;
    // Close both pipes first. A supervisor waiting for control input
    // alone would turn a normal exit into an expired command.
    let result = pair
        .client(&addr)
        .args([
            "--timeout",
            "5",
            "--",
            "/bin/sh",
            "-c",
            "exec 1>&- 2>&-; sleep 0.1; exit 42",
        ])
        .output()?;
    assert_eq!(result.status.code(), Some(42), "{result:?}");
    Ok(())
}

#[test]
fn pipe_does_not_inherit_the_listeners_controlling_terminal() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let p = Pair::new()?;
    let tty = native_pty_system().openpty(PtySize::default())?;
    let mut launch = CommandBuilder::new(support::server());
    launch.env_clear();
    launch.env("HOME", &p.server);
    launch.cwd(&p.server);
    launch.args(["--config-dir", ".", "--listen", LOCAL]);
    launch.set_controlling_tty(true);
    let _guard = Process(tty.slave.spawn_command(launch)?);
    drop(tty.slave);
    let mut log = BufReader::new(tty.master.try_clone_reader()?);
    let addr = loop {
        let mut line = String::new();
        ensure!(log.read_line(&mut line)? > 0, "listener exited");
        if let Some((addr, _)) = line
            .strip_prefix("Listening on ")
            .and_then(|s| s.split_once(" for "))
        {
            break addr.to_owned();
        }
    };
    // Opening the controlling terminal must fail even when the daemon
    // itself is attached to a PTY. Never write to an operator's terminal.
    let result = p
        .client(&addr)
        .args([
            "--",
            "/bin/sh",
            "-c",
            "if (: </dev/tty) 2>/dev/null; then exit 23; fi; printf isolated",
        ])
        .output()?;
    assert!(
        result.status.success() && result.stdout == b"isolated",
        "{result:?}"
    );
    Ok(())
}

#[test]
fn binary_tar_in_both_directions() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let payload: Vec<_> = (0..=255).cycle().take(512 * 1024 + 7).collect();
    fs::write(pair.server.join("payload"), &payload)?;

    let (_guard, addr) = pair.start()?;
    let mut export = pair
        .client(&addr)
        .args(["--timeout", "15", "--", "tar", "-cf", "-", "payload"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let extract = Command::new("tar")
        .current_dir(&pair.client)
        .args(["-xf", "-"])
        .stdin(export.stdout.take().unwrap())
        .status()?;
    assert!(export.wait()?.success() && extract.success());
    assert_eq!(fs::read(pair.client.join("payload"))?, payload);

    fs::remove_file(pair.server.join("payload"))?;
    let (_guard, addr) = pair.start()?;
    let mut archive = Command::new("tar")
        .current_dir(&pair.client)
        .args(["-cf", "-", "payload"])
        .stdout(Stdio::piped())
        .spawn()?;
    let import = pair
        .client(&addr)
        .args(["--timeout", "15", "--", "tar", "-xf", "-"])
        .stdin(archive.stdout.take().unwrap())
        .output()?;
    assert!(
        archive.wait()?.success() && import.status.success(),
        "{import:?}"
    );
    assert!(import.stdout.is_empty() && import.stderr.is_empty());
    assert_eq!(fs::read(pair.server.join("payload"))?, payload);
    Ok(())
}

#[test]
fn argv_output_and_exit_are_independent() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let arg = "a b; $(exit 99) * ".repeat(1750);
    let result = pair.run(&["--", "printf", "<%s>", &arg, "", "--help"])?;
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, format!("<{arg}><><--help>").as_bytes());
    assert!(result.stderr.is_empty());

    let result = pair.run(&[
        "--",
        "sh",
        "-c",
        r#"test -z "$PRIVATE$TERM" || exit 1
printf 'a\000b\033\377'
printf 'err\000\376' >&2
exit 42"#,
    ])?;
    assert_eq!(result.status.code(), Some(42), "{result:?}");
    assert_eq!(result.stdout, b"a\0b\x1b\xff");
    assert_eq!(result.stderr, b"err\0\xfe");
    assert_eq!(pair.run(&["--", "./missing"])?.status.code(), Some(127));
    assert_eq!(
        pair.run(&["--", "sh", "-c", "kill -TERM $$"])?
            .status
            .code(),
        Some(143)
    );
    assert_eq!(
        pair.run(&["--timeout", "1", "--", "sleep", "10"])?
            .status
            .code(),
        Some(124)
    );
    Ok(())
}

#[test]
fn fresh_login_recovers_only_the_remaining_output() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let (_guard, addr) = pair.start()?;
    let file = pair.client.join("out");
    // The remote cat waits for EOF. Killing the client loses its stdin
    // without sending either EOF or cancellation to the daemon.
    let mut original = pair
        .client(&addr)
        .args([
            "--job",
            "build",
            "--timeout",
            "45",
            "--",
            "sh",
            "-c",
            "printf x >> witness; printf head; cat; printf tail; printf log >&2; exit 9",
        ])
        .stdin(Stdio::piped())
        .stdout(fs::File::create(&file)?)
        .spawn()?;
    let start = Instant::now();
    while file.metadata()?.len() < 4 {
        ensure!(
            original.try_wait()?.is_none() && start.elapsed() < Duration::from_secs(10),
            "missing prefix"
        );
        thread::sleep(Duration::from_millis(10));
    }
    original.kill()?;
    original.wait()?;
    assert_eq!(fs::read(&file)?, b"head");
    // Wait for the same quiet period as a fresh PTY login.
    thread::sleep(Duration::from_secs(16));
    let bad = pair
        .client(&addr)
        .args(["--recover", "build", "--stdout-offset", "5"])
        .output()?;
    assert_eq!(bad.status.code(), Some(255));
    assert!(bad.stdout.is_empty());

    let rest = pair
        .client(&addr)
        .args([
            "--recover",
            "build",
            "--stdout-offset",
            "4",
            "--stderr-offset",
            "0",
        ])
        .output()?;
    assert_eq!(rest.status.code(), Some(9), "{rest:?}");
    assert_eq!(rest.stdout, b"tail");
    assert_eq!(rest.stderr, b"log");
    assert_eq!(fs::read(pair.server.join("witness"))?, b"x");
    Ok(())
}

#[test]
fn closing_the_local_reader_cancels_the_writer() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let (mut guard, addr) = pair.start()?;
    let mut proc = pair
        .client(&addr)
        .args(["--timeout", "12", "--", "yes"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut buf = [0; 128];
    proc.stdout.take().unwrap().read_exact(&mut buf)?;
    assert_eq!(proc.wait()?.code(), Some(255));
    let start = Instant::now();
    while guard.0.try_wait()?.is_none() {
        ensure!(
            start.elapsed() < Duration::from_secs(5),
            "command was not cancelled"
        );
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

#[test]
fn stdout_eof_can_drive_stdin_before_exit() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let (_guard, addr) = pair.start()?;
    let mut proc = pair
        .client(&addr)
        .args([
            "--timeout",
            "5",
            "--",
            "sh",
            "-c",
            "printf ready; exec 1>&-; cat >&2",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut prefix = Vec::new();
    proc.stdout.take().unwrap().read_to_end(&mut prefix)?;
    assert_eq!(prefix, b"ready");
    proc.stdin.take().unwrap().write_all(b"response")?;
    let result = proc.wait_with_output()?;
    assert!(result.status.success());
    assert_eq!(result.stderr, b"response");
    Ok(())
}

#[test]
fn diagnostics_can_be_kept_out_of_the_remote_byte_stream() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let pair = Pair::with_identity(&Identity::Ed25519)?;
    let result = pair.run(&[
        "--log-file",
        "sg.log",
        "--",
        "sh",
        "-c",
        "printf 'x\\000y' >&2",
    ])?;
    let log = fs::read_to_string(pair.client.join("sg.log"))?;
    assert!(result.status.success(), "{log}");
    assert!(log.contains("user key") && log.contains("certificate issuer"));
    assert_eq!(result.stderr, b"x\0y");
    assert!(result.stdout.is_empty());
    Ok(())
}

#[test]
fn interrupt_cancels_a_silent_process() -> Result<()> {
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let (mut guard, addr) = pair.start()?;
    let mut proc = pair
        .client(&addr)
        .args([
            "--timeout",
            "10",
            "--",
            "sh",
            "-c",
            "printf x; exec sleep 10",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut buf = [0];
    proc.stdout.take().unwrap().read_exact(&mut buf)?;
    assert_eq!(buf[0], b'x');
    kill(Pid::from_raw(proc.id() as i32), Signal::SIGINT)?;
    let start = Instant::now();
    while guard.0.try_wait()?.is_none() {
        ensure!(
            start.elapsed() < Duration::from_secs(5),
            "interrupt did not cancel the job"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(proc.wait()?.code(), Some(255));
    Ok(())
}

#[test]
fn no_implicit_shell_for_unrecognized_program() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let p = Pair::new()?;
    let path = p.server.join("plain");
    fs::write(&path, b"printf implicit-shell-ran\n")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let result = p.run(&["--", "./plain"])?;
    assert!(
        result.stdout.is_empty() && result.status.code() == Some(127),
        "{result:?}"
    );
    Ok(())
}

#[cfg(feature = "tailscale")]
#[test]
fn failed_enrollment_discards_typeahead_before_returning_the_terminal() -> Result<()> {
    use nix::poll::{PollFd, PollFlags, poll};
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    use std::{fs::File, os::fd::AsFd};

    let pair = Pair::new()?;
    // A missing auth key fails in the real worker before any external I/O.
    for args in [
        &["--tailscale", "app01"][..],
        &["--tailscale", "app01", "--", "true"],
        &["--tailscale", "--recover", "build", "app01"],
    ] {
        let tty = nix::pty::openpty(None, None)?;
        let mut master = File::from(tty.master);
        let slave = File::from(tty.slave);
        let readable = |ms: u16| poll(&mut [PollFd::new(slave.as_fd(), PollFlags::POLLIN)], ms);
        // Keep the master empty so TCSAFLUSH does not wait for echoed output.
        let mut original = tcgetattr(&slave)?;
        original
            .local_flags
            .remove(LocalFlags::ECHO | LocalFlags::ECHONL);
        tcsetattr(&slave, SetArg::TCSANOW, &original)?;
        master.write_all(b"remote-only\n")?;
        assert_eq!(readable(1000)?, 1);
        let out = Command::new(SG)
            .env_clear()
            .current_dir(&pair.client)
            .args(["--config-dir", ".", "-i", pair.key])
            .args(args)
            .stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .output()?;
        assert!(!out.status.success());
        let message = String::from_utf8(out.stderr)?;
        assert!(message.contains("tailscale.authkey"), "{args:?}: {message}");
        assert_eq!(tcgetattr(&slave)?, original);
        assert_eq!(
            readable(0)?,
            0,
            "left input for the calling shell: {args:?}"
        );
    }
    Ok(())
}

#[test]
fn recover_discards_typeahead_on_return() -> Result<()> {
    use nix::poll::{PollFd, PollFlags, poll};
    use std::{
        fs::File,
        os::fd::{AsFd, AsRawFd},
    };

    fn expect(reader: &mut (impl Read + AsFd), bytes: &[u8]) -> Result<()> {
        let mut buf = [0; 16];
        let mut n = 0;
        while n < bytes.len() {
            let mut fds = [PollFd::new(reader.as_fd(), PollFlags::POLLIN)];
            ensure!(poll(&mut fds, 10_000u16)? != 0, "missing command output");
            let read = reader.read(&mut buf[n..bytes.len()])?;
            ensure!(read > 0, "unexpected EOF");
            n += read;
        }
        assert_eq!(&buf[..n], bytes);
        Ok(())
    }

    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let (_guard, addr) = pair.start()?;
    let mut original = pair
        .client(&addr)
        .args([
            "--job",
            "quiet",
            "--timeout",
            "45",
            "--",
            "sh",
            "-c",
            "printf ready; cat >/dev/null; printf continued; sleep 1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    expect(&mut original.stdout.take().unwrap(), b"ready")?;
    original.kill()?;
    original.wait()?;
    thread::sleep(Duration::from_secs(16));

    let tty = nix::pty::openpty(None, None)?;
    let mut master = File::from(tty.master);
    let mut slave = File::from(tty.slave);
    let recover = pair
        .client(&addr)
        .args(["--recover", "quiet", "--stdout-offset", "5"])
        .stdin(slave.try_clone()?)
        .stdout(slave.try_clone()?)
        .stderr(Stdio::piped())
        .spawn()?;
    let mut recover = Process(Box::new(recover));
    expect(&mut master, b"continued")?;
    // Model the invoking shell with the retained slave descriptor. Never execute input.
    master.write_all(b"private-queued-line\n")?;
    let start = Instant::now();
    loop {
        if let Some(status) = recover.0.try_wait()? {
            assert!(status.success());
            break;
        }
        ensure!(
            start.elapsed() < Duration::from_secs(10),
            "stalled recovery"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let fd = slave.as_raw_fd();
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut buf = [0; 64];
    match slave.read(&mut buf) {
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(()),
        Ok(n) => anyhow::bail!(
            "invoking shell could read {:?}",
            String::from_utf8_lossy(&buf[..n])
        ),
        Err(e) => Err(e.into()),
    }
}
