//! The fixed test program inside a login. No system manager access.

use super::{BASE, account};
use anyhow::{Context, Result, bail, ensure};
use nix::unistd::{Gid, Group, Uid};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

fn denied(path: &Path, write: bool) -> Result<()> {
    match OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(nix::libc::O_NOCTTY | nix::libc::O_NOFOLLOW)
        .open(path)
    {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        _ => bail!("expected permission denial for {}", path.display()),
    }
}

fn check_job(who: &str, restricted: bool) -> Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let field = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };
    ensure!(
        rustix::thread::no_new_privs()? == restricted,
        "job privilege policy changed"
    );
    for key in ["CapEff:", "CapPrm:", "CapInh:", "CapBnd:", "CapAmb:"] {
        ensure!(u64::from_str_radix(field(key).context("missing capability field")?, 16)? == 0);
    }
    let user = account(who)?;
    ensure!(Gid::current() == user.gid);
    for id in field("Uid:").context("missing UIDs")?.split_whitespace() {
        ensure!(id.parse::<u32>()? == user.uid.as_raw());
    }

    // Close the directory iterator before checking the FDs. read_link also
    // sees anonymous files, pipes and sockets with no filesystem target.
    let fds = fs::read_dir("/proc/self/fd")?
        .map(|e| e.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()?;
    for path in fds {
        let name = path.file_name().context("missing FD")?.to_string_lossy();
        if name.parse::<i32>()? > 2 {
            ensure!(
                fs::read_link(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
                "job inherited extra descriptor"
            );
        }
    }
    for label in ["a", "b"] {
        denied(
            &Path::new(BASE).join(format!("host-{label}/private.key")),
            false,
        )?;
    }
    if who == "sglab-job-b" {
        denied(&Path::new(BASE).join("pts-a/0"), true)?;
    }
    Ok(())
}

pub(in crate::vm) fn run(mode: &str) -> Result<()> {
    let user = nix::unistd::User::from_uid(Uid::current())?.context("unknown job user")?;
    let label = match user.name.as_str() {
        "sglab-job-a" => "a",
        "sglab-job-b" => "b",
        _ => bail!("expected the dedicated test job UID"),
    };
    check_job(&user.name, mode.ends_with("-on"))?;
    let input = io::stdin();
    if mode.starts_with("pipe-") {
        ensure!(!rustix::termios::isatty(&input));
        let mut payload = Vec::new();
        input.take(64).read_to_end(&mut payload)?;
        ensure!(payload == b"payload");
        println!("payload:{}", user.name);
        eprintln!("error stream");
        std::process::exit(23);
    }

    use rustix::{
        fs::fstat,
        termios::{tcgetpgrp, ttyname},
    };
    let expected = fstat(&input)?;
    let owner = account(&format!("sglab-guard-{label}"))?;
    let group = Group::from_name(&format!("sglab-tty-{label}"))?.context("tty group")?;
    ensure!(expected.st_uid == owner.uid.as_raw() && expected.st_gid == group.gid.as_raw());
    ensure!(expected.st_mode & 0o7777 == 0o660);
    let mounted = fs::metadata(format!("{BASE}/pts-{label}/0"))?;
    ensure!((mounted.dev(), mounted.ino()) == (expected.st_dev, expected.st_ino));
    let foreground = rustix::process::getpgrp();
    ensure!(tcgetpgrp(&input)? == foreground && tcgetpgrp(File::open("/dev/tty")?)? == foreground);
    let path = ttyname(&input, Vec::new())?;
    ensure!(path.to_bytes() == b"/dev/pts/0");
    let mut reopened = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(nix::libc::O_NOCTTY | nix::libc::O_NOFOLLOW)
        .open("/dev/pts/0")?;
    let actual = fstat(&reopened)?;
    ensure!((expected.st_dev, expected.st_ino) == (actual.st_dev, actual.st_ino));
    ensure!(tcgetpgrp(&reopened)? == foreground);

    // Only the reopened FD carries these bytes. The real sg client must
    // see the prompt and send a fresh line back to the correct terminal.
    writeln!(reopened, "reopened-{}", user.name)?;
    let mut line = String::new();
    BufReader::new((&reopened).take(64)).read_line(&mut line)?;
    let token = line.trim_end();
    ensure!(token.len() == 16 && token.bytes().all(|b| b.is_ascii_hexdigit()));
    writeln!(reopened, "verified-{label}-{token}")?;
    Ok(())
}
