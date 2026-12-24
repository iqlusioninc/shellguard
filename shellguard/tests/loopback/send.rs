use super::*;

#[test]
fn send_delivers_exact_bytes_from_arg_and_stdin_and_preserves_shell() -> Result<()> {
    let pair = commands::Pair::new()?;
    let (_server, target) = pair.start()?;
    let marker = pair.server.join("send-marker.txt");

    // Start and detach a named shell.
    let status = interactive::connect(
        &pair.client,
        &target,
        &["-i", pair.key, "-S", "target"],
        &[("$", "echo READY\r"), ("READY", "\x1d")],
    )?;
    ensure!(status.success(), "initial shell detach failed: {status:?}");

    // Send exact bytes as a positional argument (no TTY required).
    let arg_cmd = format!("echo SENT_OK > {}\n", marker.display());
    let out = Command::new(SG)
        .env_clear()
        .env("HOME", &pair.client)
        .current_dir(&pair.client)
        .args([
            "--config-dir",
            ".",
            "send",
            "-i",
            pair.key,
            "-S",
            "target",
            &target,
            &arg_cmd,
        ])
        .output()?;
    ensure!(
        out.status.success(),
        "sg send arg failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while !marker.exists() {
        ensure!(Instant::now() < deadline, "SENT_OK marker never appeared");
        thread::sleep(Duration::from_millis(20));
    }
    ensure!(fs::read_to_string(&marker)?.contains("SENT_OK"));

    // Send exact bytes via stdin pipe.
    let stdin_cmd = format!("echo STDIN_OK >> {}\n", marker.display());
    let mut child = Command::new(SG)
        .env_clear()
        .env("HOME", &pair.client)
        .current_dir(&pair.client)
        .args([
            "--config-dir",
            ".",
            "send",
            "-i",
            pair.key,
            "-S",
            "target",
            &target,
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_cmd.as_bytes())?;
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success(),
        "sg send stdin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while !fs::read_to_string(&marker)?.contains("STDIN_OK") {
        ensure!(Instant::now() < deadline, "STDIN_OK marker never appeared");
        thread::sleep(Duration::from_millis(20));
    }

    // Missing shell fails.
    let missing = Command::new(SG)
        .env_clear()
        .env("HOME", &pair.client)
        .current_dir(&pair.client)
        .args([
            "--config-dir",
            ".",
            "send",
            "-i",
            pair.key,
            "-S",
            "missing",
            &target,
            "hi\n",
        ])
        .output()?;
    ensure!(
        !missing.status.success(),
        "expected missing selector to fail"
    );

    // Empty payload fails before login.
    let empty = Command::new(SG)
        .env_clear()
        .env("HOME", &pair.client)
        .current_dir(&pair.client)
        .args([
            "--config-dir",
            ".",
            "send",
            "-i",
            pair.key,
            "-S",
            "target",
            &target,
            "",
        ])
        .output()?;
    ensure!(!empty.status.success(), "expected empty payload to fail");

    // Shell still responds on resume and exits cleanly.
    let status = interactive::connect(
        &pair.client,
        &target,
        &["-i", pair.key, "-r", "-S", "target"],
        &[("STDIN_OK", "echo ALIVE\r"), ("ALIVE", "exit\r")],
    )?;
    ensure!(status.success(), "resume after send failed: {status:?}");
    Ok(())
}
