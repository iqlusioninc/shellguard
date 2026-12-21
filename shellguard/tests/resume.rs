//! Reconnect fresh clients to named and anonymous shells on one listener.

#![cfg(unix)]

#[path = "support/interactive.rs"]
mod interactive;
mod support;

use anyhow::{Context, Result, ensure};
use interactive::{connect, wait};
use nix::unistd::{Uid, User};
use std::{
    fs,
    net::UdpSocket,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::Path,
    process::Command,
};
use support::{Process, run};

const SG: &str = env!("CARGO_BIN_EXE_sg");
const DETACH: &str = "\x1d";
const EXIT: &str = "exit\r";

#[test]
fn detach_resume_and_select_shells() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        eprintln!("requires a non-root user and OpenSSH ssh-keygen");
        return Ok(());
    }
    let user = User::from_uid(Uid::effective())?.context("local account")?;
    let temp = tempfile::tempdir()?;
    let client = temp.path().join("client");
    let server = temp.path().join("server");
    for dir in [&client, &server] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        run(dir, SG, &["--config-dir", ".", "init"])?;
    }
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;

    let keygen = |dir: &Path, key: &str| {
        run(
            dir,
            "ssh-keygen",
            &["-q", "-t", "ed25519", "-N", "", "-f", key],
        )
    };
    keygen(&server, "user_ca")?;
    for key in ["id_ed25519", "other"] {
        keygen(&client, key)?;
        run(
            &client,
            "ssh-keygen",
            &[
                "-q",
                "-s",
                "../server/user_ca",
                "-I",
                "resume",
                "-n",
                &user.name,
                "-V",
                "-1m:+5m",
                &format!("{key}.pub"),
            ],
        )?;
    }

    // A valid executable mode does not guarantee the kernel can exec the
    // shell. This fixture names an absent interpreter and contains no body.
    let program = server.canonicalize()?.join("login-shell");
    fs::write(&program, b"#!/nonexistent/shellguard-test-interpreter\n")?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;

    let addr = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.to_string();
    let listener = Process(Box::new(
        Command::new(support::server())
            .args(["--config-dir", ".", "--listen", &addr])
            .env_clear()
            .env("SHELL", &program)
            .env("HOME", &server)
            .current_dir(&server)
            .spawn()?,
    ));
    let target = format!("{}@{addr}", user.name);
    let shell = |options: &[&str], command: &str, marker: &str, end: &str| -> Result<()> {
        let status = connect(&client, &target, options, &[("$", command), (marker, end)])?;
        ensure!(status.success(), "sg {options:?} exited with {status}");
        Ok(())
    };
    let reject = |options: &[&str], reason: &str| -> Result<()> {
        let status = connect(&client, &target, options, &[(reason, "")])?;
        ensure!(!status.success(), "sg {options:?} unexpectedly succeeded");
        Ok(())
    };

    // No Welcome, no reserved name, and no need to restart the listener.
    reject(&["-S", "build"], "session unavailable")?;
    let list = run(&client, SG, &["--config-dir", ".", "sessions", &target])?;
    assert_eq!(list.trim(), "No sessions");
    fs::remove_file(&program)?;
    symlink("/bin/sh", &program)?;

    // An unexported variable belongs to the shell. Each expanded marker is
    // unique so an echoed command or a restored screen cannot satisfy it.
    shell(
        &["-S", "build"],
        "tag=one; echo created-$tag\r",
        "created-one",
        DETACH,
    )?;
    reject(&["-i", "other", "-r", "-S", "build"], "refused")?;
    reject(&["-S", "build"], "already exists")?;
    reject(&["-r", "-S", "missing"], "unavailable")?;

    // Listing is noninteractive and requires the same subject as reattachment.
    let denied = Command::new(SG)
        .args(["--config-dir", ".", "sessions", "-i", "other", &target])
        .env_clear()
        .env("HOME", &client)
        .current_dir(&client)
        .output()?;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("refused"));
    assert!(denied.stdout.is_empty());

    // Leave a foreground command blocked on the original terminal while
    // other shells run. Only EOF on that same PTY can release the command.
    shell(
        &["-r"],
        "echo resumed-$tag; cat; echo returned-$tag\r",
        "resumed-one",
        DETACH,
    )?;
    shell(
        &[],
        "tag=${tag-two}; echo created-$tag\r",
        "created-two",
        DETACH,
    )?;
    shell(
        &["-S", "logs"],
        "tag=three; echo created-$tag\r",
        "created-three",
        DETACH,
    )?;
    shell(&[], "tag=four; echo created-$tag\r", "created-four", DETACH)?;
    reject(&[], "session limit reached")?;
    reject(&["-r"], "multiple detached sessions")?;
    let list = run(&client, SG, &["--config-dir", ".", "sessions", &target])?;
    assert_eq!(list.matches("detached").count(), 4, "{list}");
    for name in ["build", "logs"] {
        assert!(list.contains(name), "{list}");
    }
    shell(
        &["-r", "-S", "logs"],
        "echo third-$tag\r",
        "third-three",
        EXIT,
    )?;
    shell(
        &["-r", "-S", "4"],
        "echo fourth-$tag\r",
        "fourth-four",
        EXIT,
    )?;
    let resumed = connect(
        &client,
        &target,
        &["-r", "-S", "build"],
        &[("resumed-one", "\x04"), ("returned-one", EXIT)],
    )?;
    assert!(resumed.success(), "failed to return to the foreground job");
    shell(&["-r"], "echo last-$tag\r", "last-two", EXIT)?;
    assert!(wait(listener)?.success());
    Ok(())
}
