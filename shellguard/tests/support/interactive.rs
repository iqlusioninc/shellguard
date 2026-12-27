//! Drive a real sg process on a private PTY. Each step waits for a screen
//! marker before submitting input. Bound session time and captured output.

use super::support::{Process, sg};
use anyhow::{Context, Result, ensure};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use portable_pty::{CommandBuilder, ExitStatus, PtySize, native_pty_system};
use std::{
    io::{ErrorKind, Read, Write},
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub(crate) fn wait(process: &mut Process, mut output: impl Read) -> Result<ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = process.0.try_wait()? {
            return Ok(status);
        }
        ensure!(Instant::now() < deadline, "process did not exit");
        // On macOS, restoring the TTY with TCSAFLUSH waits for the master
        // to consume the final repaint. Keep draining after the last reply.
        match output.read(&mut [0; 4096]) {
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(e) => return Err(e.into()),
        }
        thread::sleep(Duration::from_millis(5));
    }
}

// Wait for each marker before sending the next input. In particular, Ctrl-]
// has to arrive by itself, after the shell has evaluated the previous line.
pub(crate) fn connect(
    dir: &Path,
    target: &str,
    options: &[&str],
    steps: &[(&str, &str)],
) -> Result<ExitStatus> {
    let pair = native_pty_system().openpty(PtySize::default())?;
    let mut cmd = CommandBuilder::new(sg());
    cmd.env_clear();
    cmd.env("HOME", dir);
    cmd.env("SHELL", "/bin/sh");
    cmd.env("TERM", "xterm-256color");
    cmd.cwd(dir);
    cmd.args(["--config-dir", "."]);
    cmd.args(options);
    cmd.arg(target);
    let mut process = Process(pair.slave.spawn_command(cmd)?);
    drop(pair.slave);

    // On errors, close all master handles before Process waits for sg.
    let master = pair.master;
    let fd = master.as_raw_fd().context("PTY descriptor")?;
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    let mut output = master.try_clone_reader()?;
    let mut input = master.take_writer()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    for &(marker, reply) in steps {
        let mut display = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let eof = match output.read(&mut buf) {
                Ok(0) => true,
                Ok(n) => {
                    display.extend_from_slice(&buf[..n]);
                    false
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => false,
                Err(e) => return Err(e.into()),
            };
            let seen = String::from_utf8_lossy(&display);
            if seen.contains(marker) {
                break;
            }
            ensure!(
                !eof && Instant::now() < deadline && display.len() < 128 * 1024,
                "sg {options:?} expected {marker:?}, got {seen:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
        input.write_all(reply.as_bytes())?;
    }
    wait(&mut process, output)
}
