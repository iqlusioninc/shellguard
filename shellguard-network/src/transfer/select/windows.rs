use anyhow::Result;
use cap_async::Dir;
use std::{ffi::OsString, path::Path};

// The walk accepts a local disk only. SYSTEM, Administrators and this user
// may replace an ancestor. Others may at most add entries to one.
pub(super) fn select(path: &Path) -> Result<(Dir, OsString)> {
    Ok(Dir::select(path)?)
}
