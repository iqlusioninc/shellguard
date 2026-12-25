use anyhow::{Result, ensure};
use shellguard_winpal::dir::{self, Staged};
use std::ffi::OsStr;

pub use shellguard_winpal::dir::Dir;
pub use std::fs::File;

pub fn check_leaf(name: &OsStr) -> Result<()> {
    ensure!(dir::check_leaf(name).is_ok(), "expected one filename");
    Ok(())
}

pub fn check_parent(dir: &Dir) -> Result<()> {
    Ok(dir.check()?)
}

pub fn read(dir: &Dir, leaf: &OsStr) -> Result<File> {
    Ok(dir.read(leaf)?)
}

/// Windows removes the file when this and the writer have both closed.
pub struct Entry {
    dir: Dir,
    staged: Staged,
}

impl Entry {
    pub fn create(dir: Dir, name: String) -> Result<(Self, File)> {
        let (staged, file) = dir.stage(name.as_ref())?;
        Ok((Self { dir, staged }, file))
    }

    pub fn dir(&self) -> &Dir {
        &self.dir
    }

    pub fn publish(self, leaf: &OsStr) -> Result<()> {
        Ok(self.staged.publish(&self.dir, leaf)?)
    }
}
