//! A small async interface to one local file. Block reads and writes move
//! an owned file and buffer to a blocking task. Only the trusted selector can
//! walk a path. Once selected, every operation uses an open descriptor.
//!
//! Publication stays separate from staging. Cancelling a future can leave
//! a syscall running, so a write task must never own a way to install a
//! directory entry under the final name.

use super::driver::Pool;
use anyhow::{Context, Result, ensure};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, MetadataExt, OpenOptions, OpenOptionsExt};
use rustix::fs::OFlags;
use std::{
    ffi::OsString,
    io::{Read, Write},
    os::unix::ffi::OsStrExt,
    path::{Component, Path},
};
use zeroize::Zeroizing;

// Match the private TCP window. Reuse a single allocation and pass its
// ownership across the thread boundary to avoid copying plaintext.
const BLOCK: usize = 16 * 1024;
type Buffer = Zeroizing<Vec<u8>>;

fn options(flags: OFlags) -> OpenOptions {
    // Even an in-directory symlink is outside the local selection policy.
    // Keep special files from waiting for a writer or acquiring a terminal
    // before we can check the opened descriptor.
    let mut opts = OpenOptions::new();
    opts.follow(FollowSymlinks::No)
        .custom_flags((flags | OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32);
    opts
}

/// Only this function uses ambient authority. Keep the old Unix policy
/// in addition to cap-std's directory boundary. In particular, every
/// ancestor must be readable and only a root-owned sticky intermediate
/// directory can be writable by others.
fn select(path: &Path) -> Result<(Dir, OsString)> {
    let name = path.file_name().context("missing filename")?;
    ensure!(
        path.as_os_str().as_bytes().ends_with(name.as_bytes()),
        "invalid filename"
    );
    let anchor = if path.is_absolute() { "/" } else { "." };
    let mut directory = options(OFlags::DIRECTORY);
    directory.read(true);
    let root = File::open_ambient_with(anchor, &directory, cap_std::ambient_authority())?;
    let mut dir = Dir::from_std_file(root.into_std());
    let uid = nix::unistd::Uid::effective().as_raw();
    for part in path.parent().context("missing parent")?.components() {
        let child = match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(child) => child,
            _ => anyhow::bail!("parent traversal in file path"),
        };
        let m = dir.dir_metadata()?;
        let sticky = m.uid() == 0 && m.mode() & 0o1000 != 0;
        ensure!(
            (m.uid() == 0 || m.uid() == uid) && (m.mode() & 0o022 == 0 || sticky),
            "untrusted file ancestor"
        );
        // Request O_RDONLY | O_DIRECTORY explicitly. A path-only handle
        // on Linux would also let us traverse an unreadable directory.
        dir = Dir::from_std_file(dir.open_with(child, &directory)?.into_std());
    }
    check_parent(&dir)?;
    Ok((dir, name.to_owned()))
}

fn check_parent(dir: &Dir) -> Result<()> {
    let m = dir.dir_metadata()?;
    ensure!(
        m.is_dir() && m.uid() == nix::unistd::Uid::effective().as_raw() && m.mode() & 0o022 == 0,
        "expected an owned, non-shared directory"
    );
    Ok(())
}

/// Read one regular file in order, up to the agreed length. An open
/// descriptor pins the object, though another writer can change its data.
pub(super) struct Source {
    file: File,
    remaining: u64,
    buffer: Buffer,
}

impl Source {
    pub(super) async fn open(pool: &Pool, path: &Path, size: u64) -> Result<Self> {
        let path = path.to_owned();
        pool.blocking(move || {
            let (dir, name) = select(&path)?;
            let file = dir.open_with(name, options(OFlags::empty()).read(true))?;
            let meta = file.metadata()?;
            ensure!(
                meta.is_file() && meta.len() == size,
                "expected a regular file of the agreed length"
            );
            Ok(Self {
                file,
                remaining: size,
                buffer: Zeroizing::new(Vec::with_capacity(BLOCK)),
            })
        })
        .await
    }

    /// Return the same source with its next block. A final empty block
    /// confirms exact EOF, including for a zero-length source.
    pub(super) async fn read(mut self, pool: &Pool) -> Result<Self> {
        pool.blocking(move || {
            let n = self.remaining.min(BLOCK as u64) as usize;
            self.buffer.resize(n, 0);
            if n == 0 {
                ensure!(self.file.read(&mut [0])? == 0, "source grew during copy");
            } else {
                self.file.read_exact(&mut self.buffer)?;
                self.remaining -= n as u64;
            }
            Ok(self)
        })
        .await
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.buffer
    }
}

/// A checked parent and exactly one leaf, fixed before allocating the
/// staging file. No later method accepts a path.
pub(super) struct Target {
    dir: Dir,
    leaf: OsString,
    size: u64,
}

impl Target {
    pub(super) async fn open(pool: &Pool, path: &Path, size: u64) -> Result<Self> {
        let path = path.to_owned();
        pool.blocking(move || {
            let (dir, leaf) = select(&path)?;
            Ok(Self { dir, leaf, size })
        })
        .await
    }

    /// The creation task knows only the temporary name. Keep the final
    /// leaf with the owner even if the task outlives its caller.
    pub(super) async fn stage(self, pool: &Pool) -> Result<Staged> {
        let Self { dir, leaf, size } = self;
        let id = u128::from_ne_bytes(shellguard_protocol::keys::random()?);
        let name = format!(".sg-{id:032x}");
        ensure!(leaf != name.as_str(), "staging name matches destination");
        let (entry, file) = pool
            .blocking(move || {
                check_parent(&dir)?;
                let file = dir.open_with(
                    &name,
                    options(OFlags::empty())
                        .write(true)
                        .create_new(true)
                        .mode(0o600),
                )?;
                Ok((Entry { dir, name }, file))
            })
            .await?;
        Ok(Staged {
            remaining: size,
            owner: Owner {
                entry,
                leaf,
                local: std::marker::PhantomData,
            },
            file,
            buffer: Zeroizing::new(vec![0; BLOCK]),
        })
    }
}

struct Entry {
    dir: Dir,
    name: String,
}

impl Drop for Entry {
    fn drop(&mut self) {
        // This name is expendable even after a successful link. A crash
        // or filesystem error can leave it behind.
        let _ = self.dir.remove_file(&self.name);
    }
}

// Neither the stage nor the finished publication can be moved to a
// blocking thread. One object carries the same entry through every
// write and flush. There is no independent receipt to swap or replay.
struct Owner {
    entry: Entry,
    leaf: OsString,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

pub(super) struct Staged {
    owner: Owner,
    file: File,
    buffer: Buffer,
    remaining: u64,
}

impl Staged {
    pub(super) fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Fill the entire returned slice from the authenticated stream.
    pub(super) fn block(&mut self) -> &mut [u8] {
        let n = self.remaining.min(BLOCK as u64) as usize;
        &mut self.buffer[..n]
    }

    /// Leave the directory and cleanup guard with the awaiting owner.
    /// If cancelled here, even a late write can only reach the private file.
    pub(super) async fn write(self, pool: &Pool) -> Result<Self> {
        let Self {
            owner,
            mut file,
            buffer,
            remaining,
        } = self;
        let n = remaining.min(BLOCK as u64) as usize;
        ensure!(n != 0, "file already complete");
        let (file, buffer) = pool
            .blocking(move || -> Result<_> {
                file.write_all(&buffer[..n])?;
                Ok((file, buffer))
            })
            .await?;
        Ok(Self {
            owner,
            file,
            buffer,
            remaining: remaining - n as u64,
        })
    }

    /// Finish all writes before returning the one-shot publication handle.
    pub(super) async fn finish(self, pool: &Pool) -> Result<Publication> {
        ensure!(self.remaining == 0, "incomplete file");
        let mut file = self.file;
        pool.blocking(move || Ok(file.flush()?)).await?;
        Ok(Publication(self.owner))
    }
}

/// Held by the connection owner until the final live-grant check. No
/// detached blocking task can ever complete the no-replace commit.
pub(super) struct Publication(Owner);

impl Publication {
    // Metadata can block. Perform this check before the owner's final
    // grant check so the latter is adjacent to the actual link.
    pub(super) fn check_parent(&self) -> Result<()> {
        check_parent(&self.0.entry.dir)
    }

    pub(super) fn commit(self) -> Result<()> {
        let Owner { entry, leaf, .. } = self.0;
        entry.dir.hard_link(&entry.name, &entry.dir, leaf)?;
        Ok(())
    }
}
