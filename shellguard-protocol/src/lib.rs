//! ShellGuard's WireGuard link, SSH certificate login, and screen protocol.
//!
//! Only this crate talks to sanstun. Both endpoints share the message codec,
//! proof fragmentation, and acknowledged screen state. Each binary owns its
//! own terminal I/O and session policy.

pub mod auth;
pub mod display;
pub mod handover;
pub mod keys;
pub mod proof;
mod protocol;
mod session;
mod transport;

pub use protocol::*;
pub use session::*;
#[cfg(feature = "test-driver")]
pub use transport::TestAction;
pub use transport::{Delivery, Link, Packet};

use anyhow::{Context, Result};
use nix::unistd::{Uid, User};
use std::{env, path::PathBuf};

/// Default UDP port on the server's internal interface.
pub const PORT: u16 = 51821;

/// The effective local account supplies the default principal on each side.
pub fn account() -> Result<String> {
    Ok(User::from_uid(Uid::effective())?
        .context("no local account for effective UID")?
        .name)
}

/// Resolve the key directory only for commands that use persistent keys.
pub fn config_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    match dir {
        Some(path) => Ok(path),
        None => Ok(
            PathBuf::from(env::var_os("HOME").context("set --config-dir or HOME")?)
                .join(".config/shellguard"),
        ),
    }
}
