//! The local operator supplies a path. Only this module opens it with
//! ambient authority. Pass one pinned directory and one leaf to cap-async.

use anyhow::{Context, Result, ensure};
use cap_async::{Pool, Source, Target};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, MetadataExt, OpenOptions, OpenOptionsExt};
use rustix::fs::OFlags;
use std::{
    ffi::OsString,
    os::unix::ffi::OsStrExt,
    path::{Component, Path},
};

pub(super) async fn source(pool: &Pool, path: &Path, size: u64) -> Result<Source> {
    let path = path.to_owned();
    let (dir, leaf) = pool.blocking(move || open_parent(&path)).await?;
    Source::open(pool, dir, leaf, size).await
}

pub(super) async fn target(pool: &Pool, path: &Path, size: u64) -> Result<Target> {
    let path = path.to_owned();
    let (dir, leaf) = pool.blocking(move || open_parent(&path)).await?;
    Target::open(pool, dir, leaf, size).await
}

// Every ancestor must be readable and only a root-owned sticky
// intermediate directory can be writable by others. Source and Target
// independently enforce the stricter immediate parent policy.
pub(crate) fn open_parent(path: &Path) -> Result<(Dir, OsString)> {
    let name = path.file_name().context("missing filename")?;
    ensure!(
        path.as_os_str().as_bytes().ends_with(name.as_bytes()),
        "invalid filename"
    );
    let anchor = if path.is_absolute() { "/" } else { "." };
    let mut directory = OpenOptions::new();
    let flags = OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::NOCTTY;
    directory
        .read(true)
        .follow(FollowSymlinks::No)
        .custom_flags(flags.bits() as i32);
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
    Ok((dir, name.to_owned()))
}
