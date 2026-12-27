use anyhow::{Result, ensure};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{MetadataExt, OpenOptions, OpenOptionsExt};
use rustix::fs::OFlags;
use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

pub use cap_std::fs::Dir;
pub use cap_std::fs::File;

pub fn check_leaf(name: &OsStr) -> Result<()> {
    // Path components would normalize away "./" or trailing separators.
    let bytes = name.as_bytes();
    ensure!(
        !matches!(bytes, b"" | b"." | b"..") && !bytes.contains(&b'/') && !bytes.contains(&0),
        "expected one filename"
    );
    Ok(())
}

pub fn check_parent(dir: &Dir) -> Result<()> {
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

pub fn read(dir: &Dir, leaf: &OsStr) -> Result<File> {
    Ok(dir.open_with(leaf, options().read(true))?)
}

pub struct Entry {
    dir: Dir,
    name: String,
}

impl Entry {
    pub fn create(dir: Dir, name: String) -> Result<(Self, File)> {
        let file = dir.open_with(&name, options().write(true).create_new(true).mode(0o600))?;
        Ok((Self { dir, name }, file))
    }

    pub fn dir(&self) -> &Dir {
        &self.dir
    }

    pub fn publish(self, leaf: &OsStr) -> Result<()> {
        Ok(self.dir.hard_link(&self.name, &self.dir, leaf)?)
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        // This name is expendable even after a successful link. A crash
        // or filesystem error can leave it behind.
        let _ = self.dir.remove_file(&self.name);
    }
}
