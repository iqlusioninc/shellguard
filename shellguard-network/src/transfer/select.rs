//! The local operator supplies a path. Only this module opens it with
//! ambient authority. Pass one pinned directory and one leaf to cap-async.

#[cfg_attr(unix, path = "select/unix.rs")]
#[cfg_attr(windows, path = "select/windows.rs")]
mod os;

use anyhow::Result;
use cap_async::{Pool, Source, Target};
use os::select;
use std::path::Path;

pub(super) async fn source(pool: &Pool, path: &Path, size: u64) -> Result<Source> {
    let path = path.to_owned();
    let (dir, leaf) = pool.blocking(move || select(&path)).await?;
    Source::open(pool, dir, leaf, size).await
}

pub(super) async fn target(pool: &Pool, path: &Path, size: u64) -> Result<Target> {
    let path = path.to_owned();
    let (dir, leaf) = pool.blocking(move || select(&path)).await?;
    Target::open(pool, dir, leaf, size).await
}
