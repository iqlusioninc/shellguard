//! Opt-in Linux experiment. The standalone probe uses the caller's user manager.
//! This measures independent deadlines and teardown under a single UID.

use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{Mode, OFlags, openat},
    io::Errno,
};
use shellguard_protocol::keys::random;
use std::{
    env,
    fs::File,
    io::{ErrorKind, Read},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const ROOT: &str = "/sys/fs/cgroup";

/// Spawn only a second instance of this probe. Both processes stay in the unit.
pub(super) fn worker() -> Result<()> {
    let status = Command::new("/proc/self/exe")
        .arg("slot-child")
        .stdin(Stdio::null())
        .status()?;
    ensure!(status.success(), "probe child failed");
    Ok(())
}

pub(super) fn child() -> Result<()> {
    // A finite fallback longer than either service's deadline.
    thread::sleep(Duration::from_secs(60));
    Ok(())
}

fn manager(command: &mut Command) -> Result<String> {
    let mut process = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("cannot start systemd user manager client")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while process.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            process.kill()?;
            process.wait()?;
            bail!("systemd user manager client timed out");
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = process.wait_with_output()?;
    ensure!(
        output.status.success(),
        "systemd user manager request failed"
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn control(action: &str, unit: &str) -> Result<String> {
    manager(Command::new("/usr/bin/systemctl").args([
        "--user",
        "--no-pager",
        "--no-ask-password",
        action,
        unit,
    ]))
}

fn show(unit: &str, scope: &str) -> Result<String> {
    manager(Command::new("/usr/bin/systemctl").args([
        scope,
        "--no-pager",
        "show",
        "--property=InvocationID,ActiveState,Result,ControlGroup",
        unit,
    ]))
}

fn field<'a>(report: &'a str, name: &str) -> Result<&'a str> {
    report
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(key, value)| (key == name && !value.is_empty()).then_some(value))
        .with_context(|| format!("manager did not report {name}"))
}

fn group_path(group: &str, unit: &str) -> Result<PathBuf> {
    let relative = Path::new(group).strip_prefix("/")?;
    ensure!(
        relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
            && relative.file_name() == Some(unit.as_ref()),
        "unexpected unit control group"
    );
    Ok(Path::new(ROOT).join(relative))
}

// Never use a worker's report or an empty PID list as evidence of teardown.
// cgroup.events includes descendants, even in nested groups.
fn populated(events: &str) -> Result<bool> {
    match events
        .lines()
        .find_map(|line| line.strip_prefix("populated "))
    {
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        _ => bail!("missing or invalid population state"),
    }
}

// Interpret a read through the original directory descriptor. The caller has
// already read cgroup.events there while the unit was running.
fn emptied(events: std::io::Result<String>) -> Result<bool> {
    match events {
        Ok(events) => Ok(!populated(&events)?),
        // A removed cgroup loses this kernel-provided file. Opening it then
        // fails with ENOENT. If the removal falls between the open and the
        // read, the read fails with ENODEV instead.
        Err(e)
            if e.kind() == ErrorKind::NotFound
                || e.raw_os_error() == Some(Errno::NODEV.raw_os_error()) =>
        {
            Ok(true)
        }
        Err(e) => Err(e.into()),
    }
}

pub(super) struct Slot {
    name: String,
    scope: &'static str,
    invocation: String,
    group: File,
}

impl Slot {
    pub(super) fn capture(name: String, scope: &'static str) -> Result<Self> {
        let report = show(&name, scope)?;
        let group = group_path(field(&report, "ControlGroup")?, &name)?;
        let slot = Self {
            name,
            scope,
            invocation: field(&report, "InvocationID")?.to_owned(),
            group: File::open(group).context("cannot open unit cgroup")?,
        };
        slot.status()?;
        ensure!(populated(&slot.read("cgroup.events")?)?, "empty unit");
        Ok(slot)
    }

    pub(super) fn status(&self) -> Result<String> {
        let report = show(&self.name, self.scope)?;
        ensure!(
            field(&report, "InvocationID")? == self.invocation,
            "service invocation changed"
        );
        Ok(report)
    }

    // Read relative to the original directory descriptor even if systemd
    // subsequently removes that group and reuses its path.
    pub(super) fn read(&self, file: &str) -> std::io::Result<String> {
        let fd = openat(
            &self.group,
            file,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let mut text = String::new();
        File::from(fd).read_to_string(&mut text)?;
        Ok(text)
    }

    fn active_pair(&self) -> Result<bool> {
        ensure!(
            field(&self.status()?, "ActiveState")? == "active",
            "unit inactive"
        );
        let pids = self.read("cgroup.procs")?;
        let mut members = pids
            .lines()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()?;
        // cgroup.procs can repeat a PID while the file is being read.
        members.sort_unstable();
        members.dedup();
        Ok(members.len() == 2 && !members.contains(&0) && populated(&self.read("cgroup.events")?)?)
    }

    pub(super) fn retired(&self) -> Result<bool> {
        emptied(self.read("cgroup.events"))
    }

    fn expired(&self) -> Result<bool> {
        let report = self.status()?;
        if field(&report, "ActiveState")? != "failed" {
            return Ok(false);
        }
        ensure!(
            field(&report, "Result")? == "timeout",
            "unexpected service failure"
        );
        self.retired()
    }

    fn cleanup(&self) -> Result<()> {
        let report = self.status()?;
        if field(&report, "ActiveState")? == "failed" {
            control("reset-failed", &self.name)?;
        } else {
            control("stop", &self.name)?;
        }
        wait_until("service cleanup", || self.retired())
    }
}

pub(super) fn wait_until(stage: &str, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(12);
    while !ready()? {
        ensure!(Instant::now() < deadline, "timed out during {stage}");
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn with_slot(limit: &str, check: impl FnOnce(&Slot) -> Result<()>) -> Result<()> {
    let name = format!("sg-probe-{:032x}.service", u128::from_be_bytes(random()?));
    let executable = env::current_exe()?;
    let path = executable.to_str().context("probe path must be UTF-8")?;
    ensure!(
        !path.contains(['$', '%']),
        "systemd expansion in probe path"
    );

    // Type=exec waits for the actual executable. Do not use --collect, since
    // the failed unit must retain the manager's result until we read it.
    manager(Command::new("/usr/bin/systemd-run").args([
        "--user",
        "--quiet",
        "--no-ask-password",
        "--unit",
        &name,
        "--service-type=exec",
        "--property=NoNewPrivileges=yes",
        "--property=KillMode=control-group",
        "--property=Restart=no",
        "--property=TimeoutStopSec=2s",
        "--property=Delegate=no",
        &format!("--property=RuntimeMaxSec={limit}"),
        "--",
        path,
        "slot-worker",
    ]))?;

    let slot = Slot::capture(name, "--user")?;
    let result =
        wait_until("worker and child startup", || slot.active_pair()).and_then(|()| check(&slot));
    slot.cleanup().context("cannot confirm probe cleanup")?;
    result
}

pub(super) fn probe() -> Result<()> {
    ensure!(
        !nix::unistd::Uid::effective().is_root(),
        "run as an ordinary user"
    );
    ensure!(
        Path::new(ROOT).join("cgroup.controllers").is_file(),
        "requires cgroup v2"
    );
    with_slot("30s", |sibling| {
        with_slot("5s", |first| {
            ensure!(sibling.active_pair()?, "second slot was not concurrent");
            wait_until("independent unit timeout", || first.expired())?;
            ensure!(sibling.active_pair()?, "second slot lost a process");
            Ok(())
        })?;
        ensure!(
            sibling.active_pair()?,
            "second slot did not survive cleanup"
        );
        Ok(())
    })?;
    println!(
        "manager timeout confirmed, first subtree retired, second pair stayed active, both cleaned up"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_explicit_population_evidence() {
        assert!(populated("populated 1\nfrozen 0\n").unwrap());
        assert!(!populated("frozen 1\npopulated 0\n").unwrap());
        for events in ["", "frozen 0", "populated 2", "populated 00"] {
            assert!(populated(events).is_err());
        }
    }

    #[test]
    fn scope_manager_evidence_to_the_expected_slot() {
        let unit = "probe.service";
        let path = group_path("/user.slice/probe.service", unit).unwrap();
        assert_eq!(path, Path::new(ROOT).join("user.slice/probe.service"));
        for group in ["probe.service", "/../probe.service", "/other.service"] {
            assert!(group_path(group, unit).is_err());
        }
        assert_eq!(field("Result=timeout\n", "Result").unwrap(), "timeout");
        assert!(field("ExecStart=Result=timeout\nResult=\n", "Result").is_err());
    }

    #[test]
    fn only_a_removed_or_empty_cgroup_counts_as_retired() {
        let events = |n| Ok(format!("populated {n}\nfrozen 0\n"));
        assert!(emptied(events(0)).unwrap());
        assert!(!emptied(events(1)).unwrap());
        for gone in [Errno::NOENT, Errno::NODEV] {
            assert!(emptied(Err(gone.into())).unwrap());
        }
        for unknown in [Errno::IO, Errno::ACCESS] {
            assert!(emptied(Err(unknown.into())).is_err());
        }
        assert!(emptied(Ok(String::new())).is_err());
    }
}
