use super::*;

#[test]
fn shared_readonly_viewer_observes_output_ignores_typing_and_detaches() -> Result<()> {
    let pair = commands::Pair::new()?;
    let (_server, target) = pair.start()?;
    let forbidden = pair.server.join("should-not-exist");

    // Start a named shell that prints an initial marker and a delayed marker.
    let setup_cmd = "echo VIEWER_INITIAL; (sleep 2; echo VIEWER_LATE) &\r";
    let status = interactive::connect(
        &pair.client,
        &target,
        &["-i", pair.key, "-S", "shared"],
        &[("$", setup_cmd), ("VIEWER_INITIAL", "\x1d")],
    )?;
    ensure!(status.success(), "initial shell detach failed: {status:?}");

    // Attach read-only, try to create a file and exit the shell, observe late output, detach.
    let attempt_write = format!("touch {}; exit\r", forbidden.display());
    let status = interactive::connect(
        &pair.client,
        &target,
        &["-i", pair.key, "-x", "--read-only", "-S", "shared"],
        &[("VIEWER_INITIAL", &attempt_write), ("VIEWER_LATE", "\x1d")],
    )?;
    ensure!(status.success(), "viewer detach failed: {status:?}");
    ensure!(
        !forbidden.exists(),
        "read-only viewer unexpectedly modified the remote shell"
    );

    // Shell must still be alive and detached.
    let list = Command::new(SG)
        .env_clear()
        .env("HOME", &pair.client)
        .current_dir(&pair.client)
        .args(["--config-dir", ".", "sessions", "-i", pair.key, &target])
        .output()?;
    let listing = String::from_utf8(list.stdout)?;
    ensure!(
        list.status.success() && listing.contains("shared") && listing.contains("detached"),
        "expected detached shared shell, got {listing:?}"
    );

    // Missing selector fails.
    let missing = interactive::connect(
        &pair.client,
        &target,
        &["-i", pair.key, "-x", "--read-only", "-S", "missing"],
        &[],
    )?;
    ensure!(
        !missing.success(),
        "expected missing viewer selector to fail"
    );

    // Create a second shell so unqualified -x --read-only is ambiguous.
    let status = interactive::connect(
        &pair.client,
        &target,
        &["-i", pair.key, "-S", "second"],
        &[("$", "echo SECOND_READY\r"), ("SECOND_READY", "\x1d")],
    )?;
    ensure!(status.success());
    let ambig = interactive::connect(
        &pair.client,
        &target,
        &["-i", pair.key, "-x", "--read-only"],
        &[],
    )?;
    ensure!(
        !ambig.success(),
        "expected ambiguous viewer selector to fail"
    );

    // Resume the original shell and confirm it still responds before exiting.
    let status = interactive::connect(
        &pair.client,
        &target,
        &["-i", pair.key, "-r", "-S", "shared"],
        &[
            ("VIEWER_LATE", "echo STILL_ALIVE\r"),
            ("STILL_ALIVE", "exit\r"),
        ],
    )?;
    ensure!(status.success(), "resume after viewer failed: {status:?}");
    Ok(())
}
