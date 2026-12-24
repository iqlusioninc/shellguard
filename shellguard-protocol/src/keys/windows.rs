//! Handle-based file checks for Windows key files.

use anyhow::Result;
use shellguard_winpal::{
    fs,
    security::{self, Rule},
};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub(super) struct Handle(File);

impl Read for Handle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Handle {
    pub(super) fn open(path: &Path) -> Result<Self> {
        Ok(Self(fs::open_trusted(path, Rule::ReadOnly)?))
    }

    pub(super) fn owner_only(&self) -> Result<bool> {
        match security::check(&self.0, Rule::Private) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// The public half needs no wider access. Copy its text to the peer.
pub(super) fn create_new(path: &Path, _private: bool) -> io::Result<File> {
    fs::create_private(path)
}

pub(super) fn create_dir(dir: &Path) -> Result<()> {
    Ok(fs::create_private_dir(dir)?)
}

/// Pipes are fine. A regular file must be private to us.
pub(super) fn keeps_secret(out: &io::Stdout) -> Result<bool> {
    Ok(!fs::is_disk(out) || security::check(out, Rule::Private).is_ok())
}
