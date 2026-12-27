//! Descriptor-based file checks for Unix key files.

use anyhow::{Context, Result, ensure};
use nix::{
    fcntl::{OFlag, openat},
    sys::stat::{Mode, SFlag, fstat},
    unistd::{self, Uid},
};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, RawFd},
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path},
};

// nix 0.28 returns a raw descriptor from openat. Give it a single owner
// immediately so every return path, including a failed check, closes it.
pub(super) struct Handle(RawFd);

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unistd::close(self.0);
    }
}

impl Read for Handle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        unistd::read(self.0, buf).map_err(Into::into)
    }
}

pub(super) fn trusted_owner(uid: u32) -> bool {
    uid == 0 || uid == Uid::effective().as_raw()
}

impl Handle {
    fn check_directory(&self, intermediate: bool) -> Result<()> {
        let stat = fstat(self.0)?;
        // A root-owned sticky directory such as /tmp may contain a private
        // subtree. Never accept shared write access to the pin directory.
        let sticky = intermediate && stat.st_uid == 0 && stat.st_mode & 0o1000 != 0;
        ensure!(
            trusted_owner(stat.st_uid) && (stat.st_mode & 0o022 == 0 || sticky),
            "untrusted owner or permissions on key directory"
        );
        Ok(())
    }

    pub(super) fn open(path: &Path) -> Result<Self> {
        // Anchor relative paths at the actual working directory. Open one
        // component at a time from its checked parent, rejecting symlinks
        // throughout. A rename cannot redirect a descriptor already held.
        let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
        let directory = flags | OFlag::O_DIRECTORY;
        let anchor = if path.is_absolute() { "/" } else { "." };
        let mut dir = Self(openat(None, anchor, directory, Mode::empty())?);
        for component in path.parent().context("missing key directory")?.components() {
            match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => {
                    dir.check_directory(true)?;
                    dir = Self(openat(Some(dir.0), name, directory, Mode::empty())?);
                }
                _ => anyhow::bail!("parent traversal is not allowed in key paths"),
            }
        }
        dir.check_directory(false)?;

        // O_NONBLOCK keeps an unexpected FIFO from blocking startup before
        // fstat. Read from exactly the descriptor whose metadata we checked.
        let name = path.file_name().context("missing key filename")?;
        let file = Self(openat(
            Some(dir.0),
            name,
            flags | OFlag::O_NONBLOCK | OFlag::O_NOCTTY,
            Mode::empty(),
        )?);
        let stat = fstat(file.0)?;
        ensure!(
            stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFREG.bits(),
            "key must be a regular file"
        );
        ensure!(
            trusted_owner(stat.st_uid) && stat.st_mode & 0o022 == 0,
            "untrusted owner or permissions on key file"
        );
        Ok(file)
    }

    pub(super) fn owner_only(&self) -> Result<bool> {
        Ok(fstat(self.0)?.st_mode & 0o077 == 0)
    }
}

/// Create exclusively. The caller's umask can only remove permissions.
pub(super) fn create_new(path: &Path, private: bool) -> io::Result<File> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(if private { 0o600 } else { 0o644 })
        .open(path)
}

pub(super) fn create_dir(dir: &Path) -> Result<()> {
    DirBuilder::new().mode(0o700).recursive(true).create(dir)?;
    ensure!(
        fs::metadata(dir)?.permissions().mode() & 0o022 == 0,
        "config directory must not be writable by group or others"
    );
    Ok(())
}

/// Pipes are fine. A regular file must belong to us alone.
pub(super) fn keeps_secret(out: &io::Stdout) -> Result<bool> {
    let stat = fstat(out.as_raw_fd())?;
    Ok(stat.st_mode & SFlag::S_IFMT.bits() != SFlag::S_IFREG.bits()
        || (stat.st_uid == Uid::effective().as_raw() && stat.st_mode & 0o077 == 0))
}
