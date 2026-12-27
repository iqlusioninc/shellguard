//! Disposable VM fixture. Only this local driver provisions transient units.
//! Run as root inside a fresh guest as described in sgd/tests/privsep.md.

mod job;

use super::supervision::{Slot, wait_until};
use anyhow::{Context, Result, ensure};
use nix::{
    poll::{PollFd, PollFlags, poll},
    pty::{Winsize, openpty},
    unistd::{Group, Uid, User},
};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt};
use shellguard_protocol::keys::random;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::{DirBuilderExt, MetadataExt},
    },
    process::{Child, Command, ExitStatus, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const BASE: &str = "/run/sglab";
const SG: &str = "/usr/local/bin/sg";
const SGD: &str = "/usr/local/bin/sgd";
const PROBE: &str = "/usr/local/bin/privsep";
const CLIENT: &str = "sglab-client";

pub(super) fn job(mode: &str) -> Result<()> {
    job::run(mode)
}

fn account(name: &str) -> Result<User> {
    let u = User::from_name(name)?.context("missing test account")?;
    ensure!(u.name == name && !u.uid.is_root() && u.gid.as_raw() != 0);
    Ok(u)
}

fn program(bin: &str) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LANG", "C")
        .current_dir("/")
        .stdin(Stdio::null());
    cmd
}

fn as_user(user: &str, bin: &str) -> Result<Command> {
    let u = account(user)?;
    let mut cmd = program("/usr/bin/setpriv");
    cmd.env("HOME", u.dir)
        .arg("--reuid")
        .arg(u.uid.to_string())
        .arg("--regid")
        .arg(u.gid.to_string())
        .args(["--clear-groups", "--", bin]);
    Ok(cmd)
}

fn checked(cmd: &mut Command) -> Result<Vec<u8>> {
    let out = cmd.output()?;
    ensure!(
        out.status.success(),
        "{cmd:?} failed: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(out.stdout)
}

// Neither read nor write paths inside a fixture user's directory as root.
fn pin(src: &str, reader: &str, dst: &str, writer: &str) -> Result<()> {
    let data = checked(as_user(reader, "cat")?.arg(src))?;
    let mut copy = as_user(writer, "tee")?
        .arg(dst)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    copy.stdin.take().context("pin pipe")?.write_all(&data)?;
    ensure!(copy.wait()?.success(), "copy public pin");
    Ok(())
}

struct Process(Child);
impl Process {
    fn require_running(&mut self, role: &str) -> Result<()> {
        if let Some(status) = self.0.try_wait()? {
            let mut diagnostic = Vec::new();
            if let Some(stderr) = self.0.stderr.as_mut() {
                // A descendant may still hold the writer after systemd-run exits.
                rustix::fs::fcntl_setfl(&*stderr, rustix::fs::OFlags::NONBLOCK)?;
                let _ = stderr.take(4096).read_to_end(&mut diagnostic);
            }
            anyhow::bail!(
                "{role} failed during startup ({status}): {:?}",
                String::from_utf8_lossy(&diagnostic)
            );
        }
        Ok(())
    }

    fn wait(&mut self) -> Result<ExitStatus> {
        wait_until("process exit", || Ok(self.0.try_wait()?.is_some()))?;
        Ok(self.0.wait()?)
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn expect(fd: &mut (impl AsFd + Read), marker: &str) -> Result<()> {
    let start = Instant::now();
    let mut seen = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
        ensure!(
            start.elapsed() < Duration::from_secs(20),
            "timeout waiting for {marker}"
        );
        if poll(&mut fds, 200_u16)? == 0 {
            continue;
        }
        // A terminal reports EIO once its last program has gone. Show what
        // that program said.
        let n = fd.read(&mut buf).with_context(|| {
            format!(
                "closed before {marker}: {:?}",
                String::from_utf8_lossy(&seen)
            )
        })?;
        ensure!(
            n != 0,
            "EOF before {marker}: {:?}",
            String::from_utf8_lossy(&seen)
        );
        seen.extend_from_slice(&buf[..n]);
        if seen.windows(marker.len()).any(|s| s == marker.as_bytes()) {
            return Ok(());
        }
        if seen.len() > 8192 {
            seen.drain(..seen.len() - 4096);
        }
    }
}

fn channel() -> Result<(OwnedFd, OwnedFd)> {
    let (left, right) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    for fd in [&left, &right] {
        sockopt::set_socket_passcred(fd, true)?;
    }
    Ok((left, right))
}

struct Pair {
    client: String,
    keys: String,
    guard: String,
    login: String,
    pts: String,
    tty: String,
    gid: String,
    addr: String,
    host: String,
    subject: String,
    reader: String,
}

impl Pair {
    fn provision(label: &str, port: u16) -> Result<Self> {
        let guard = format!("sglab-guard-{label}");
        let login = format!("sglab-job-{label}");
        let tty = format!("sglab-tty-{label}");
        let gid = Group::from_name(&tty)?
            .context("tty group")?
            .gid
            .to_string();
        let addr = format!("127.0.0.1:{port}");
        let host = format!("{login}@{addr}");
        let keys = format!("{BASE}/host-{label}");
        let client = format!("{BASE}/client-{label}");
        let pts = format!("{BASE}/pts-{label}");
        fs::create_dir(&pts)?;
        checked(program("mount").args([
            "-t",
            "devpts",
            "devpts",
            &pts,
            "-o",
            "newinstance,mode=0600,ptmxmode=0666",
        ]))?;
        for (who, dir, bin) in [(CLIENT, &client, SG), (guard.as_str(), &keys, SGD)] {
            fs::DirBuilder::new().mode(0o700).create(dir)?;
            nix::unistd::chown(dir.as_str(), Some(account(who)?.uid), None)?;
            checked(as_user(who, bin)?.args(["--config-dir", dir, "init"]))?;
        }
        pin(
            &format!("{client}/public.key"),
            CLIENT,
            &format!("{keys}/peer.pub"),
            &guard,
        )?;
        pin(
            &format!("{keys}/public.key"),
            &guard,
            &format!("{client}/peer.pub"),
            CLIENT,
        )?;
        let ca = format!("{client}/ca");
        for name in ["ca", "id_ed25519", "wrong", "local", "reader"] {
            let key = format!("{client}/{name}");
            checked(
                as_user(CLIENT, "ssh-keygen")?.args(["-q", "-N", "", "-t", "ed25519", "-f", &key]),
            )?;
            if name == "reader" {
                checked(as_user(CLIENT, "ssh-keygen")?.args([
                    "-q",
                    "-s",
                    &ca,
                    "-I",
                    "reader",
                    "-n",
                    &format!("shellguard-status:{login}"),
                    "-O",
                    "clear",
                    "-V",
                    "-1m:+15m",
                    &format!("{key}.pub"),
                ]))?;
            } else if name != "ca" {
                let principal = if name == "local" { &guard } else { &login };
                checked(as_user(CLIENT, "ssh-keygen")?.args([
                    "-q",
                    "-s",
                    &ca,
                    "-I",
                    "lab",
                    "-n",
                    principal,
                    "-V",
                    "-1m:+15m",
                    &format!("{key}.pub"),
                ]))?;
            }
        }
        pin(
            &format!("{ca}.pub"),
            CLIENT,
            &format!("{keys}/user_ca.pub"),
            &guard,
        )?;
        let fingerprint = |file: &str| -> Result<String> {
            let bytes = checked(as_user(CLIENT, "ssh-keygen")?.args([
                "-E",
                "sha256",
                "-lf",
                &format!("{client}/{file}.pub"),
            ]))?;
            Ok(std::str::from_utf8(&bytes)?
                .split_whitespace()
                .nth(1)
                .context("missing fingerprint")?
                .to_owned())
        };
        let subject = fingerprint("id_ed25519")?;
        let reader = fingerprint("reader")?;
        Ok(Self {
            client,
            keys,
            guard,
            login,
            pts,
            tty,
            gid,
            addr,
            host,
            subject,
            reader,
        })
    }

    fn client(&self) -> Result<Command> {
        let mut cmd = as_user(CLIENT, SG)?;
        cmd.args(["--config-dir", &self.client]);
        Ok(cmd)
    }

    fn ordinary(&self) -> Result<()> {
        ensure!(
            !rustix::thread::no_new_privs()?,
            "VM must start unrestricted"
        );
        for enabled in [true, false] {
            let mut cmd = as_user(&self.guard, SGD)?;
            cmd.args(["--config-dir", &self.keys, "--listen", &self.addr]);
            if !enabled {
                cmd.arg("--no-new-privs=false");
            }
            let mut start = || -> Result<Process> {
                let mut listener = Process(cmd.stderr(Stdio::piped()).spawn()?);
                expect(
                    listener.0.stderr.as_mut().context("listener stderr")?,
                    &format!("mode=ordinary, job no_new_privs={enabled}"),
                )?;
                check_bit(listener.0.id(), enabled)?;
                Ok(listener)
            };
            let local = || -> Result<Command> {
                let mut client = self.client()?;
                client.args([
                    "-i",
                    &format!("{}/local", self.client),
                    &format!("{}@{}", self.guard, self.addr),
                ]);
                Ok(client)
            };

            let mut listener = start()?;
            let result = checked(local()?.args(["--", "cat", "/proc/self/status"]))?;
            verify_bit(std::str::from_utf8(&result)?, enabled)?;
            ensure!(listener.wait()?.success());

            let mut listener = start()?;
            let (mut client, mut master) = Self::viewer(local()?, "started session")?;
            check_shell_bit(&mut master, enabled)?;
            master.write_all(b"exit 0\r")?;
            ensure!(client.wait()?.success() && listener.wait()?.success());
        }
        // Reject a conflict before using any channel or credential file.
        for role in [
            &[][..],
            &["pipe-worker"],
            &[
                "slot-worker",
                "--listener",
                &self.guard,
                "--tty-gid",
                &self.gid,
            ],
        ] {
            let out = as_user(&self.guard, "setpriv")?
                .args(["--no-new-privs", "--", SGD, "--no-new-privs=false"])
                .args(role)
                .output()?;
            ensure!(
                !out.status.success()
                    && String::from_utf8_lossy(&out.stderr).contains("cannot be cleared")
            );
        }
        println!("PASS ordinary listener, PTY, pipe and inherited policy conflicts");
        Ok(())
    }

    fn unit(&self, name: &str, user: &str, socket: OwnedFd, nnp: bool) -> Command {
        let mut cmd = program("/usr/bin/systemd-run");
        cmd.args([
            "--quiet",
            "--pipe",
            "--wait",
            "--service-type=exec",
            "--unit",
            name,
        ])
        .args([
            "-p",
            &format!("User={user}"),
            "-p",
            &format!("SupplementaryGroups={}", self.tty),
            "-p",
            &format!("BindPaths={}:/dev/pts", self.pts),
            "-p",
            if nnp {
                "NoNewPrivileges=yes"
            } else {
                "NoNewPrivileges=no"
            },
            "-p",
            "CapabilityBoundingSet=",
            "-p",
            "UMask=0077",
            "-p",
            "KillMode=control-group",
            "-p",
            "TimeoutStopSec=1s",
            "-p",
            "RuntimeMaxSec=150s",
            "-p",
            "TasksMax=32",
            "-p",
            "LimitCORE=0",
        ])
        .stdin(socket)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        cmd
    }

    fn start(&self, enabled: bool, worker_enabled: bool) -> Result<Units> {
        self.start_with(enabled, worker_enabled, &[])
    }

    fn start_with(&self, enabled: bool, worker_enabled: bool, flags: &[&str]) -> Result<Units> {
        let name = format!("sglab-{:016x}.service", u64::from_be_bytes(random()?));
        let slot = format!("sglab-worker-{name}");
        let timer = format!("sglab-timer-{name}");
        let monitor_user = self.guard.replace("-guard-", "-timer-");
        let (server, clock) = channel()?;
        let (a, b) = channel()?;
        let mut listener = self.unit(&name, &self.guard, a, true);
        listener
            .stdout(server)
            .args([SGD, "--config-dir", &self.keys, "--listen", &self.addr])
            .args(flags)
            .args([
                "privsep",
                "--monitor",
                &monitor_user,
                "--login",
                &self.login,
                "--subject",
                &self.subject,
                "--tty-gid",
                &self.gid,
            ]);
        if !enabled {
            listener.arg("--no-new-privs=false");
        }
        let mut guard = Process(listener.spawn()?);
        drop(listener);
        wait_until("listener unit", || {
            guard.require_running("listener")?;
            Ok(program("systemctl")
                .args(["is-active", "--quiet", &name])
                .status()?
                .success())
        })?;
        let mut monitor = Process(
            program("/usr/bin/systemd-run")
                .args([
                    "--quiet",
                    "--pipe",
                    "--wait",
                    "--service-type=exec",
                    "--unit",
                    &timer,
                    "-p",
                    &format!("User={monitor_user}"),
                    "-p",
                    &format!("BindsTo={name}"),
                    "-p",
                    &format!("After={name}"),
                    "-p",
                    "CapabilityBoundingSet=",
                    "-p",
                    "NoNewPrivileges=yes",
                    "-p",
                    "WatchdogSec=4s",
                    "-p",
                    "WatchdogSignal=SIGKILL",
                    "-p",
                    "TimeoutStopSec=1s",
                    "-p",
                    "NotifyAccess=main",
                    "-p",
                    "RuntimeMaxSec=150s",
                    "-p",
                    "LimitCORE=0",
                    SGD,
                    "slot-monitor",
                    "--listener",
                    &self.guard,
                    "--max-seconds",
                    "145",
                ])
                .stdin(clock)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?,
        );
        wait_until("timer unit", || {
            monitor.require_running("monitor")?;
            Ok(program("systemctl")
                .args(["is-active", "--quiet", &timer])
                .status()?
                .success())
        })?;
        let mut worker = self.unit(&slot, &self.login, b, worker_enabled);
        worker.args([
            "-p",
            &format!("BindsTo={timer}"),
            "-p",
            &format!("After={timer}"),
            "-p",
            &format!("BindsTo={name}"),
            "-p",
            &format!("After={name}"),
            SGD,
            "slot-worker",
            "--listener",
            &self.guard,
            "--tty-gid",
            &self.gid,
        ]);
        if !worker_enabled {
            worker.arg("--no-new-privs=false");
        }
        let worker = Process(worker.spawn()?);
        let mut units = Units {
            timer,
            monitor,
            guard,
            worker,
            name,
            slot,
        };
        if enabled == worker_enabled {
            expect(
                units.guard.0.stderr.as_mut().context("listener stderr")?,
                &format!("mode=privsep, job no_new_privs={enabled}"),
            )?;
            for (unit, expected) in [
                (&units.name, true),
                (&units.slot, enabled),
                (&units.timer, true),
            ] {
                let pid =
                    checked(program("systemctl").args(["show", "-p", "MainPID", "--value", unit]))?;
                check_bit(std::str::from_utf8(&pid)?.trim().parse()?, expected)?;
            }
        }
        Ok(units)
    }

    fn mismatch(&self) -> Result<()> {
        for enable in [true, false] {
            let mut units = self.start(enable, !enable)?;
            ensure!(!units.worker.wait()?.success() && !units.guard.wait()?.success());
            let mut log = String::new();
            units
                .worker
                .0
                .stderr
                .as_mut()
                .context("worker stderr")?
                .read_to_string(&mut log)?;
            ensure!(
                log.contains("wrong slot registration"),
                "unexpected error: {log:?}"
            );
        }
        println!("PASS privsep rejected both policy mismatches before UDP admission");
        Ok(())
    }

    fn denied(&self, occupied: bool) -> Result<()> {
        let result = self
            .client()?
            .args([
                "sessions",
                "-i",
                &format!("{}/wrong", self.client),
                &self.host,
            ])
            .output()?;
        check_denial(result, "login refused")?;
        if occupied {
            check_denial(
                self.client()?
                    .args([&self.host, "--", "/bin/echo", "unexpected"])
                    .output()?,
                "listener busy",
            )?;
            // The existing shell is already detached. Creating a second
            // shell must point the operator to inventory and resume.
            let mut viewer = self.client()?;
            viewer.arg(&self.host);
            let (mut denied, _master) =
                Self::viewer(viewer, "sg sessions HOST` to list shells or `sg -r HOST")?;
            ensure!(!denied.wait()?.success(), "second shell accepted");
        }
        Ok(())
    }

    fn viewer(mut viewer: Command, marker: &str) -> Result<(Process, File)> {
        let size = Winsize {
            ws_row: 24,
            ws_col: 90,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pair = openpty(Some(&size), None)?;
        let mut master = File::from(pair.master);
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC)?;
        viewer
            .stdin(pair.slave.try_clone()?)
            .stdout(pair.slave.try_clone()?)
            .stderr(pair.slave);
        let proc = Process(viewer.spawn()?);
        drop(viewer);
        expect(&mut master, marker)?;
        thread::sleep(Duration::from_millis(300));
        Ok((proc, master))
    }

    fn shell(&self, resume: bool, enabled: bool) -> Result<()> {
        let mut viewer = self.client()?;
        if resume {
            viewer.arg("-r");
        }
        viewer.args(["-S", "lab", &self.host]);
        let marker = if resume {
            "resumed session"
        } else {
            "started session"
        };
        let (mut proc, mut master) = Self::viewer(viewer, marker)?;
        check_shell_bit(&mut master, enabled)?;
        if resume {
            master.write_all(b"printf 'resumed-%s\\n' \"$saved\"\r")?;
            expect(&mut master, &format!("resumed-retained-{}", self.login))?;
            master.write_all(b"exit\r")?;
        } else {
            let mode = if enabled { "tty-on" } else { "tty-off" };
            write!(master, "saved=retained-$USER; {PROBE} {mode}\r")?;
            expect(&mut master, &format!("reopened-{}", self.login))?;
            let token = u64::from_be_bytes(random()?);
            write!(master, "{token:016x}\r")?;
            let label = self.login.strip_prefix("sglab-job-").context("bad label")?;
            expect(&mut master, &format!("verified-{label}-{token:016x}"))?;
            rustix::termios::tcsetwinsize(
                &master,
                rustix::termios::Winsize {
                    ws_row: 30,
                    ws_col: 100,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                },
            )?;
            thread::sleep(Duration::from_millis(400));
            master.write_all(b"stty size\r")?;
            expect(&mut master, "30 100")?;
            master.write_all(&[0x1d])?;
        }
        ensure!(proc.wait()?.success(), "viewer failed");
        Ok(())
    }

    fn pipes(&self, enabled: bool) -> Result<()> {
        let mode = if enabled { "pipe-on" } else { "pipe-off" };
        let mut proc = self
            .client()?
            .args([&self.host, "--timeout", "30", "--", PROBE, mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        proc.stdin
            .take()
            .context("command stdin")?
            .write_all(b"payload")?;
        let result = proc.wait_with_output()?;
        ensure!(
            result.status.code() == Some(23)
                && result.stdout == format!("payload:{}\n", self.login).as_bytes()
                && String::from_utf8_lossy(&result.stderr).contains("error stream"),
            "{result:?}"
        );
        Ok(())
    }

    // Keep the original worker cgroup open. Neither a Stop reply nor
    // a final pipe status establishes that the manager removed its tasks.
    fn staged(&self) -> Result<()> {
        let client = || -> Result<Command> {
            let mut cmd = self.client()?;
            cmd.args(["jobs", &self.host]);
            Ok(cmd)
        };
        let call = |args: &[&str]| -> Result<String> {
            Ok(String::from_utf8(checked(client()?.args(args))?)?
                .trim()
                .to_owned())
        };
        for fault in [
            Staged::Missing,
            Staged::Stop,
            Staged::WorkerDeath,
            Staged::MonitorDeath,
            Staged::BeforeArm,
            Staged::StalledWorker,
        ] {
            println!("Testing staged command with {fault:?}");
            let mut units = self.start_with(
                true,
                true,
                &[
                    "--jobs",
                    "--status-reader",
                    &self.reader,
                    "--status-seconds",
                    "120",
                ],
            )?;
            let observer = || -> Result<Command> {
                let mut cmd = self.client()?;
                cmd.args(["jobs", "-i", &format!("{}/reader", self.client), &self.host]);
                Ok(cmd)
            };
            check_denial(observer()?.arg("prepare").output()?, "denied")?;
            let slot = Slot::capture(units.slot.clone(), "--system")?;
            let monitor = Slot::capture(units.timer.clone(), "--system")?;
            let listener = Slot::capture(units.name.clone(), "--system")?;
            let op = call(&["prepare"])?;
            // The default budget exceeds this monitor's lifetime. The
            // refused reservation must leave the operation and slot free.
            let denied = client()?
                .args(["submit", &op, "--job", "demo", "--", "/bin/true"])
                .output()?;
            check_denial(denied, "try a shorter --timeout")?;
            let mut args = vec!["submit", &op, "--job", "demo", "--timeout", "60", "--"];
            // An independent witness counts real launches, including a
            // duplicate that might otherwise leave the same stdout prefix.
            // Only the login UID ever opens this path.
            let witness = format!("{}/launches-{fault:?}", account(&self.login)?.dir.display());
            checked(as_user(&self.login, "touch")?.arg(&witness))?;
            if fault == Staged::Missing {
                args.push("/run/sglab/missing");
            } else {
                args.extend([
                    "/bin/sh",
                    "-c",
                    r#"printf x >> "$1" || exit 1; sleep 90 & printf ready; wait"#,
                    "probe",
                    &witness,
                ]);
            }
            let job = call(&args)?;
            ensure!(checked(observer()?.args(["status", &job]))? == b"pending\n");
            check_denial(observer()?.args(["inspect", &job]).output()?, "denied")?;
            let inspect = || -> Result<serde_json::Value> {
                Ok(serde_json::from_str(&call(&["inspect", &job, "--json"])?)?)
            };
            let ready = inspect()?;
            let token = ready["ready"].as_str().context("missing start token")?;
            // Stall each side of the handoff in turn. The listener must
            // bound startup even when it cannot tell whether exec ran.
            match fault {
                Staged::BeforeArm => freeze(&units.timer, &monitor, 1)?,
                Staged::StalledWorker => freeze(&units.slot, &slot, 1)?,
                _ => {}
            }
            ensure!(call(&["start", &job])? == job);
            let launched = matches!(
                fault,
                Staged::Stop | Staged::WorkerDeath | Staged::MonitorDeath
            );
            if launched {
                wait_until("retained prefix", || Ok(inspect()?["stdout"]["end"] == 5))?;
                if fault == Staged::Stop {
                    call(&["stop", &job])?;
                } else {
                    freeze(&units.slot, &slot, 3)?;
                    let victim = if fault == Staged::WorkerDeath {
                        &units.slot
                    } else {
                        &units.timer
                    };
                    kill_main(victim)?;
                }
            }
            wait_until("one-use worker teardown", || slot.retired())?;
            wait_until("monitor teardown", || monitor.retired())?;
            ensure!(listener.status()?.contains("ActiveState=active"));
            let result = inspect()?;
            match fault {
                Staged::Missing => ensure!(result["exit"]["kind"] == "launch-failed", "{result}"),
                Staged::Stop => ensure!(result["termination"] == "stopped", "{result}"),
                _ => ensure!(
                    result["termination"] == "io-error"
                        && result.get("exit").is_some_and(serde_json::Value::is_null),
                    "uncertain outcome must not invent an exit: {result}"
                ),
            }
            ensure!(checked(observer()?.args(["status", &job]))? == b"complete\n");
            check_denial(observer()?.args(["discard", &job]).output()?, "denied")?;
            ensure!(call(&["lookup", &op])? == job);
            ensure!(call(&["start", &job, token])? == job);
            let out = client()?.args(["recover", &job]).output()?;
            let code = if fault == Staged::Missing { 127 } else { 255 };
            let expected = if launched { "ready" } else { "" };
            ensure!(
                out.status.code() == Some(code) && out.stdout == expected.as_bytes(),
                "{out:?}"
            );
            ensure!(
                units.guard.wait()?.success(),
                "listener failed after collection"
            );
            // Two bytes suffice to distinguish zero, one and duplicate runs.
            let count = checked(as_user(&self.login, "head")?.args(["-c", "2", &witness]))?;
            let expected_count: &[u8] = if launched { b"x" } else { b"" };
            ensure!(
                count == expected_count,
                "unexpected launch witness: {count:?}"
            );
            println!(
                "PASS {fault:?} teardown and retry, {} executions, {} bytes recovered, client exit {code}",
                count.len(),
                out.stdout.len()
            );
        }
        Ok(())
    }

    fn stopped(&self, scenario: Failure) -> Result<()> {
        let mut units = self.start(true, true)?;
        let listener = Slot::capture(units.name.clone(), "--system")?;
        let timer = Slot::capture(units.timer.clone(), "--system")?;
        let deadline = matches!(scenario, Failure::Deadline | Failure::StalledListener);
        let job = format!("timed-{:016x}", u64::from_be_bytes(random()?));
        let started = Instant::now();
        let mut client = Process(
            self.client()?
                .args([
                    self.host.as_str(),
                    "--job",
                    &job,
                    "--timeout",
                    if deadline { "7" } else { "50" },
                    "--",
                    "/bin/sh",
                    "-c",
                    "sleep 90 & printf ready; wait",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?,
        );
        expect(client.0.stdout.as_mut().context("missing stdout")?, "ready")?;
        // Stop the client from completing the job or delivering a final ACK.
        // The listener must retain the result for authenticated recovery.
        client.0.kill()?;
        client.wait()?;
        let evidence = Slot::capture(units.slot.clone(), "--system")?;
        freeze(&units.slot, &evidence, 3)?;
        timer.status()?;
        match scenario {
            Failure::Listener => kill_main(&units.name)?,
            Failure::Deadline => {}
            Failure::StalledListener => freeze(&units.name, &listener, 1)?,
            Failure::Monitor => freeze(&units.timer, &timer, 1)?,
        }
        wait_until("independent teardown", || evidence.retired())?;
        if matches!(scenario, Failure::Listener) {
            wait_until("listener teardown", || listener.retired())?;
            wait_until("monitor teardown after listener death", || timer.retired())?;
        }
        if matches!(scenario, Failure::StalledListener) {
            ensure!(
                all_stopped(&members(&listener)?)?,
                "listener resumed before teardown"
            );
            checked(program("systemctl").args([
                "kill",
                "--kill-whom=all",
                "--signal=CONT",
                &units.name,
            ]))?;
        }
        if !matches!(scenario, Failure::Listener) {
            ensure!(
                listener.status()?.contains("ActiveState=active"),
                "listener restarted or died"
            );
            self.denied(false)?;
            checked(self.client()?.args(["sessions", &self.host]))?;
            if deadline {
                ensure!(started.elapsed() >= Duration::from_secs(7));
                ensure!(units.monitor.wait()?.success());
                let mut log = String::new();
                units
                    .monitor
                    .0
                    .stderr
                    .as_mut()
                    .context("missing timer stderr")?
                    .read_to_string(&mut log)?;
                ensure!(
                    log.contains("slot timer expired"),
                    "timer did not fire: {log:?}"
                );
                // Allow the old attachment to go quiet, including any polls
                // queued while the listener was stopped. Recover the result
                // after the worker and monitor are gone. We saw "ready".
                thread::sleep(Duration::from_secs(16));
                let result = self
                    .client()?
                    .args([&self.host, "--recover", &job, "--stdout-offset", "5"])
                    .output()?;
                ensure!(
                    result.status.code() == Some(124) && result.stdout.is_empty(),
                    "expected recovered timeout: {result:?}"
                );
                ensure!(
                    units.guard.wait()?.success(),
                    "listener failed after recovery"
                );
                println!("PASS {scenario:?} recovered exit 124 without repeating output");
            } else {
                ensure!(
                    timer.status()?.lines().any(|s| s == "Result=watchdog"),
                    "missing watchdog failure"
                );
            }
        }
        println!("PASS {scenario:?} emptied the original stopped worker cgroup");
        Ok(())
    }
}

// Only signal the main process. Systemd must clean up any descendants.
fn kill_main(unit: &str) -> Result<()> {
    checked(program("systemctl").args(["kill", "--kill-whom=main", "--signal=KILL", unit]))?;
    Ok(())
}

// A running command must have at least the worker, shell and one descendant.
// Keep the original invocation and cgroup open across the fault.
fn freeze(unit: &str, evidence: &Slot, minimum: usize) -> Result<()> {
    let pids = members(evidence)?;
    ensure!(
        pids.len() >= minimum,
        "expected {minimum} tasks in {unit}: {pids:?}"
    );
    checked(program("systemctl").args(["kill", "--kill-whom=all", "--signal=STOP", unit]))?;
    wait_until("stopped unit", || all_stopped(&pids))?;
    evidence.status()?;
    ensure!(
        members(evidence)? == pids,
        "tasks changed while stopping {unit}"
    );
    Ok(())
}

fn members(unit: &Slot) -> Result<BTreeSet<u32>> {
    let pids = unit
        .read("cgroup.procs")?
        .lines()
        .map(str::parse::<u32>)
        .collect::<Result<BTreeSet<_>, _>>()?;
    ensure!(
        !pids.is_empty() && !pids.contains(&0),
        "invalid service group"
    );
    Ok(pids)
}

fn all_stopped(pids: &BTreeSet<u32>) -> Result<bool> {
    for pid in pids {
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        if !status.lines().any(|l| l.starts_with("State:\tT")) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn check_denial(out: Output, message: &str) -> Result<()> {
    ensure!(
        !out.status.success()
            && out.stdout.is_empty()
            && String::from_utf8_lossy(&out.stderr).contains(message),
        "unexpected response: {out:?}"
    );
    Ok(())
}

// Read the shell's own status using Bash builtins. A fresh suffix keeps
// a retained screen from satisfying the check after a resume. The literal
// $v in the terminal echo cannot match the expanded value.
fn check_shell_bit(master: &mut File, enabled: bool) -> Result<()> {
    let nonce = u64::from_be_bytes(random()?);
    write!(
        master,
        "while read k v; do [[ $k = NoNewPrivs: ]] && echo bit-$v-{nonce:016x}; done </proc/self/status\r"
    )?;
    expect(master, &format!("bit-{}-{nonce:016x}", u8::from(enabled)))
}

fn check_bit(pid: u32, expected: bool) -> Result<()> {
    verify_bit(
        &fs::read_to_string(format!("/proc/{pid}/status"))?,
        expected,
    )
}

fn verify_bit(status: &str, expected: bool) -> Result<()> {
    let bit = status
        .lines()
        .find_map(|l| l.strip_prefix("NoNewPrivs:"))
        .map(str::trim);
    ensure!(
        bit == Some(if expected { "1" } else { "0" }),
        "unexpected NoNewPrivs: {bit:?}"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Staged {
    Missing,
    Stop,
    WorkerDeath,
    MonitorDeath,
    BeforeArm,
    StalledWorker,
}

#[derive(Clone, Copy, Debug)]
enum Failure {
    Listener,
    Deadline,
    StalledListener,
    Monitor,
}

struct Units {
    timer: String,
    monitor: Process,
    guard: Process,
    worker: Process,
    name: String,
    slot: String,
}

impl Units {
    fn finish(mut self) -> Result<()> {
        ensure!(
            self.guard.wait()?.success() && self.worker.wait()?.success(),
            "unit failed"
        );
        Ok(())
    }
}

impl Drop for Units {
    fn drop(&mut self) {
        for (unit, proc) in [
            (&self.slot, &mut self.worker),
            (&self.timer, &mut self.monitor),
            (&self.name, &mut self.guard),
        ] {
            if matches!(proc.0.try_wait(), Ok(None)) {
                let _ = program("systemctl").args(["stop", unit]).output();
            }
        }
    }
}

pub(super) fn run() -> Result<()> {
    ensure!(
        Uid::current().is_root() && Uid::effective().is_root(),
        "use the dedicated VM fixture"
    );
    fs::create_dir(BASE).context("requires a fresh disposable guest")?;
    let a = Pair::provision("a", 51701)?;
    let b = Pair::provision("b", 51702)?;
    a.ordinary()?;
    b.mismatch()?;
    let first = a.start(true, true)?;
    a.denied(false)?;
    a.shell(false, true)?;
    a.denied(true)?;
    println!("PASS subject pin, single-use slot, reopened PTY traffic and resize");
    let second = b.start(false, false)?;
    b.shell(false, false)?;
    let ttys = [&a.pts, &b.pts].map(|dir| fs::metadata(format!("{dir}/0")));
    let [left, right] = ttys;
    ensure!(left?.dev() != right?.dev(), "same devpts instance");
    b.shell(true, false)?;
    second.finish()?;
    println!("PASS same-number PTYs, both job policies, cross-account denial and resume");
    for enabled in [true, false] {
        let pair = b.start(enabled, enabled)?;
        // The default one-day request cannot fit this fixture. A fresh
        // short command must still reach the same worker under either policy.
        let denied = b
            .client()?
            .args([&b.host, "--", "/bin/echo", "unexpected"])
            .output()?;
        ensure!(denied.status.code() == Some(255), "{denied:?}");
        check_denial(denied, "try a shorter --timeout")?;
        b.pipes(enabled)?;
        pair.finish()?;
    }
    println!("PASS rejected default timeout then ran a shorter pipe command under both policies");
    let pair = b.start(true, true)?;
    let failed = b
        .client()?
        .args([&b.host, "--timeout", "30", "--", "/run/sglab/missing"])
        .output()?;
    ensure!(
        failed.status.code() == Some(127) && failed.stdout.is_empty(),
        "{failed:?}"
    );
    pair.finish()?;
    println!("PASS privsep exec failure returned 127");
    for scenario in [
        Failure::Listener,
        Failure::Deadline,
        Failure::StalledListener,
        Failure::Monitor,
    ] {
        b.stopped(scenario)?;
    }
    a.shell(true, true)?;
    first.finish()?;
    println!("PASS resumed first shell after independent teardown");
    // Give the sibling a fresh service lifetime for the staged cases.
    let sibling = a.start(true, true)?;
    a.shell(false, true)?;
    b.staged()?;
    a.shell(true, true)?;
    sibling.finish()?;
    println!("PASS resumed sibling shell after staged failures");
    for pts in [a.pts, b.pts] {
        checked(program("umount").arg(pts))?;
    }
    Ok(())
}
