//! Unix file transfers relative to an open [`Dir`]. The caller selects a
//! trusted parent and one literal filename. This crate never walks a path,
//! follows a symlink or chooses a parent from the working directory.
//!
//! [`Source`] reads one open regular file. [`Target`] creates one private
//! staging file. [`Staged`] moves only a file and a bounded buffer through
//! the blocking pool during writes. [`Publication`] is the sole way to
//! install the completed file, synchronously on the owner's thread.
//!
//! The parent must remain private throughout the transfer. Ownership and
//! mode checks cannot prevent another process with write access, including
//! one with the same UID, from replacing the staging entry. A source file
//! is pinned by descriptor but its contents can still change in place.
//! Publication does not imply crash durability. Cleanup is best effort.

#![cfg(unix)]

mod pool;

pub use pool::Pool;

use anyhow::{Context, Result, ensure};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, MetadataExt, OpenOptions, OpenOptionsExt};
use rand::{TryRng, rngs::SysRng};
use rustix::fs::OFlags;
use std::{
    ffi::{OsStr, OsString},
    io::{Read, Write},
    os::unix::ffi::OsStrExt,
};
use zeroize::Zeroizing;

const BLOCK: usize = 16 * 1024;
type Buffer = Zeroizing<Vec<u8>>;

fn check_leaf(name: &OsStr) -> Result<()> {
    // Path components would normalize away "./" or trailing separators.
    let bytes = name.as_bytes();
    ensure!(
        !matches!(bytes, b"" | b"." | b"..") && !bytes.contains(&b'/') && !bytes.contains(&0),
        "expected one filename"
    );
    Ok(())
}

fn check_parent(dir: &Dir) -> Result<()> {
    let m = dir.dir_metadata()?;
    ensure!(
        m.is_dir() && m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o022 == 0,
        "expected an owned, non-shared directory"
    );
    Ok(())
}

fn options() -> OpenOptions {
    // Even an in-directory symlink is outside the local selection policy.
    // Keep special files from waiting for a writer or acquiring a terminal
    // before we can check the opened descriptor.
    let mut opts = OpenOptions::new();
    opts.follow(FollowSymlinks::No)
        .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32);
    opts
}

/// Read one regular file in order, up to the agreed length.
pub struct Source {
    pool: Pool,
    file: File,
    remaining: u64,
    buffer: Buffer,
}

impl Source {
    /// Open one literal filename in the supplied parent, checking its type
    /// and initial length. No later operation resolves the name again.
    pub async fn open(pool: &Pool, dir: Dir, leaf: OsString, size: u64) -> Result<Self> {
        check_leaf(&leaf)?;
        let file = pool
            .blocking(move || {
                check_parent(&dir)?;
                let file = dir.open_with(leaf, options().read(true))?;
                let meta = file.metadata()?;
                ensure!(
                    meta.is_file() && meta.len() == size,
                    "expected a regular file of the agreed length"
                );
                Ok(file)
            })
            .await?;
        Ok(Self {
            pool: pool.clone(),
            file,
            remaining: size,
            buffer: Zeroizing::new(Vec::with_capacity(BLOCK)),
        })
    }

    /// Return the same source with its next block. Read until an empty
    /// block confirms exact EOF, including for a zero-length source.
    pub async fn read(self) -> Result<Self> {
        let Self {
            pool,
            mut file,
            remaining,
            mut buffer,
        } = self;
        let n = remaining.min(BLOCK as u64) as usize;
        let (file, buffer) = pool
            .blocking(move || {
                buffer.resize(n, 0);
                if n == 0 {
                    ensure!(file.read(&mut [0])? == 0, "source grew during copy");
                } else {
                    file.read_exact(&mut buffer)?;
                }
                Ok((file, buffer))
            })
            .await?;
        Ok(Self {
            pool,
            file,
            remaining: remaining - n as u64,
            buffer,
        })
    }

    /// The most recently read block, initially empty.
    pub fn bytes(&self) -> &[u8] {
        &self.buffer
    }
}

/// A checked parent and exactly one leaf, fixed before allocating the
/// staging file. No later method accepts a path.
pub struct Target {
    pool: Pool,
    dir: Dir,
    leaf: OsString,
    size: u64,
}

impl Target {
    /// Select a single destination of the given length. This neither
    /// creates nor reserves the final name.
    pub async fn open(pool: &Pool, dir: Dir, leaf: OsString, size: u64) -> Result<Self> {
        check_leaf(&leaf)?;
        let dir = pool
            .blocking(move || {
                check_parent(&dir)?;
                Ok(dir)
            })
            .await?;
        Ok(Self {
            pool: pool.clone(),
            dir,
            leaf,
            size,
        })
    }

    /// Create a private file. The creation task knows only the temporary
    /// name. Keep the final leaf with the owner even if the task outlives
    /// its caller.
    pub async fn stage(self) -> Result<Staged> {
        let Self {
            pool,
            dir,
            leaf,
            size,
        } = self;
        let mut nonce = [0; 16];
        SysRng.try_fill_bytes(&mut nonce).context("OS randomness")?;
        let name = format!(".sg-{:032x}", u128::from_ne_bytes(nonce));
        ensure!(leaf != name.as_str(), "staging name matches destination");
        let (entry, file) = pool
            .blocking(move || {
                check_parent(&dir)?;
                let file =
                    dir.open_with(&name, options().write(true).create_new(true).mode(0o600))?;
                Ok((Entry { dir, name }, file))
            })
            .await?;
        Ok(Staged {
            remaining: size,
            owner: Owner {
                pool,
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
    pool: Pool,
    entry: Entry,
    leaf: OsString,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

/// A private file under construction. Dropping it unlinks the temporary
/// name on a best-effort basis, even if a write is still running.
pub struct Staged {
    owner: Owner,
    file: File,
    buffer: Buffer,
    remaining: u64,
}

impl Staged {
    /// Bytes left to write before the file can be finished.
    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Fill the entire returned slice before calling [`Self::write`].
    pub fn block(&mut self) -> &mut [u8] {
        let n = self.remaining.min(BLOCK as u64) as usize;
        &mut self.buffer[..n]
    }

    /// Write one full block, retaining the cleanup guard with the awaiting
    /// owner. If cancelled, a late write can only reach the private file.
    pub async fn write(self) -> Result<Self> {
        let Self {
            owner,
            mut file,
            buffer,
            remaining,
        } = self;
        let n = remaining.min(BLOCK as u64) as usize;
        ensure!(n != 0, "file already complete");
        let (file, buffer) = owner
            .pool
            .blocking(move || {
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

    /// Check the length and flush before returning the one-shot publication.
    pub async fn finish(self) -> Result<Publication> {
        ensure!(self.remaining == 0, "incomplete file");
        let mut file = self.file;
        self.owner.pool.blocking(move || Ok(file.flush()?)).await?;
        Ok(Publication(self.owner))
    }
}

/// One completed file and the authority to publish it once on this thread.
#[must_use = "dropping the publication abandons the staged file"]
pub struct Publication(Owner);

impl Publication {
    /// Recheck the parent and bound policy, then ask the owner to authorize
    /// the final no-replace hard link. All three checks must succeed.
    /// The callback runs immediately before the link. Revocation racing
    /// that syscall cannot undo a successful publication.
    pub fn commit(self, authorize: impl FnOnce() -> Result<()>) -> Result<()> {
        let Owner {
            pool, entry, leaf, ..
        } = self.0;
        check_parent(&entry.dir)?;
        pool.check()?;
        authorize()?;
        entry.dir.hard_link(&entry.name, &entry.dir, leaf)?;
        Ok(())
    }
}
