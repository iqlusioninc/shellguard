//! One TCP stream, one local file and one explicit publication result.
//! Keep each name relative to the directory descriptor we checked.
use super::{Run, State};
use anyhow::{Context, Result, ensure};
use rustix::fs::{self, AtFlags, Mode, OFlags};
use std::{
    ffi::OsStr,
    fs::File,
    io::{Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const PUBLISHED: &[u8] = b"published\n";
const OPEN: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

// Trust the current UID, root and their directories. Treat a root-owned
// sticky directory as an intermediate component only, as for key files.
fn parent(path: &Path) -> Result<(File, &OsStr)> {
    let name = path.file_name().context("missing filename")?;
    ensure!(
        path.as_os_str().as_bytes().ends_with(name.as_bytes()),
        "invalid filename"
    );
    let flags = OPEN | OFlags::DIRECTORY | OFlags::RDONLY;
    let anchor = if path.is_absolute() { "/" } else { "." };
    let mut dir = File::from(fs::open(anchor, flags, Mode::empty())?);
    let uid = nix::unistd::Uid::effective().as_raw();
    for part in path.parent().context("missing parent")?.components() {
        let child = match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(child) => child,
            _ => anyhow::bail!("parent traversal in file path"),
        };
        let m = dir.metadata()?;
        let sticky = m.uid() == 0 && m.mode() & 0o1000 != 0;
        ensure!(
            (m.uid() == 0 || m.uid() == uid) && (m.mode() & 0o022 == 0 || sticky),
            "untrusted file ancestor"
        );
        dir = File::from(fs::openat(&dir, child, flags, Mode::empty())?);
    }
    let m = dir.metadata()?;
    ensure!(
        m.uid() == uid && m.mode() & 0o022 == 0,
        "expected an owned, non-shared directory"
    );
    Ok((dir, name))
}

pub(super) fn send(run: &mut Run, path: &Path, mut remaining: u64) -> Result<()> {
    run.check()?;
    let (dir, name) = parent(path)?;
    let mut source = File::from(fs::openat(
        &dir,
        name,
        OPEN | OFlags::RDONLY,
        Mode::empty(),
    )?);
    let meta = source.metadata()?;
    ensure!(
        meta.is_file() && meta.len() == remaining,
        "expected a regular file of the agreed length"
    );
    let mut buf = Zeroizing::new([0; 16384]);
    while remaining > 0 {
        run.check()?;
        let n = remaining.min(buf.len() as u64) as usize;
        source.read_exact(&mut buf[..n])?;
        run.write(&buf[..n])?;
        remaining -= n as u64;
    }
    ensure!(source.read(&mut buf[..1])? == 0, "source grew during copy");
    run.step()?;
    ensure!(
        !run.stream().can_recv() && run.stream().state() == State::Established,
        "premature file result"
    );
    run.stream().close();
    let mut receipt = [0; PUBLISHED.len()];
    run.read(&mut receipt)?;
    ensure!(receipt == PUBLISHED, "invalid publication result");
    // A prefix followed by junk, RST or silence is never success. Only
    // TIME-WAIT attests to the peer FIN and acknowledgment of our FIN.
    loop {
        ensure!(!run.stream().can_recv(), "trailing publication data");
        match run.stream().state() {
            State::TimeWait => break,
            State::FinWait1 | State::FinWait2 | State::Closing => {
                run.wait(None)?;
                run.step()?;
            }
            _ => anyhow::bail!("missing publication FIN"),
        }
    }
    run.check()?;
    eprintln!("Publication confirmed");
    // A short linger lets us ACK a retransmission of the peer's FIN.
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until && run.wait(Some(until)).is_ok() && run.step().is_ok() {}
    Ok(())
}

// With a private parent and no competing writers under this UID, a new
// random name plus linkat gives an atomic no-replace commit on Unix.
// A crash can leave the private staging name behind.
struct Staging<'a> {
    dir: &'a File,
    name: String,
    file: File,
}

impl<'a> Staging<'a> {
    fn create(dir: &'a File) -> Result<Self> {
        let id = u128::from_ne_bytes(shellguard_protocol::keys::random()?);
        let name = format!(".sg-{id:032x}");
        let file = fs::openat(
            dir,
            &name,
            OPEN | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        )?;
        Ok(Self {
            dir,
            name,
            file: file.into(),
        })
    }
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        let _ = fs::unlinkat(self.dir, &self.name, AtFlags::empty());
    }
}

pub(super) fn publish(run: &mut Run, path: &Path, mut remaining: u64) -> Result<()> {
    run.check()?;
    let (dir, name) = parent(path)?;
    run.check()?;
    let mut temp = Staging::create(&dir)?;
    let mut buf = Zeroizing::new([0; 16384]);
    while remaining > 0 {
        let n = remaining.min(buf.len() as u64) as usize;
        run.read(&mut buf[..n])?;
        run.check()?;
        temp.file.write_all(&buf[..n])?;
        remaining -= n as u64;
    }

    // Only a peer FIN gives CLOSE-WAIT. A reset can also make may_recv
    // false and must never authorize publication.
    loop {
        run.step()?;
        ensure!(!run.stream().can_recv(), "extra file data");
        if run.stream().state() == State::CloseWait {
            break;
        }
        ensure!(
            run.stream().state() == State::Established,
            "missing file FIN"
        );
        run.wait(None)?;
    }
    temp.file.flush()?;
    run.check()?;
    fs::linkat(&dir, &temp.name, &dir, name, AtFlags::empty())?;
    Ok(())
}

pub(super) fn receive(run: &mut Run, path: &Path, size: u64) -> Result<()> {
    publish(run, path, size)?;
    eprintln!("Published locally");
    run.write(PUBLISHED)?;
    run.stream().close();
    while run.stream().state() == State::LastAck {
        run.wait(None)?;
        run.step()?;
    }
    Ok(())
}
