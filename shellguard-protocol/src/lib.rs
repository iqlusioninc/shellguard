#![doc = include_str!("../README.md")]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

extern crate alloc;

#[cfg(feature = "std")]
pub mod auth;
#[cfg(feature = "terminal")]
pub mod display;
pub mod firewall;
pub mod handover;
pub mod history;
pub mod jobs;
#[cfg(feature = "std")]
pub mod keys;
#[cfg(feature = "network")]
pub mod network;
pub mod pipe;
pub mod proof;
mod protocol;
mod session;
pub mod signals;
mod transport;
pub mod workflow;

pub use protocol::*;
pub use session::*;
#[cfg(feature = "network")]
pub use transport::IP_MTU;
#[cfg(feature = "std")]
pub use transport::Link;
#[cfg(feature = "test-driver")]
pub use transport::TestAction;
pub use transport::{HandshakeProtocol, MAX_DATAGRAM, Packet, Peer, Timestamp};

#[cfg(feature = "std")]
use anyhow::{Context, Result};
#[cfg(feature = "std")]
use nix::unistd::{Uid, User};
#[cfg(feature = "std")]
use std::{env, path::PathBuf};

/// Default UDP port on the destination host. The Unix daemon listens on
/// loopback unless explicitly configured with a different address.
pub const PORT: u16 = 51821;

/// Resolve the effective Unix account through the local user database.
/// The client uses it as the default when the host has no `user@` prefix.
/// The ordinary listener serves its own account. The server still checks
/// that the user certificate explicitly names the requested principal.
#[cfg(feature = "std")]
pub fn account() -> Result<String> {
    Ok(User::from_uid(Uid::effective())?
        .context("no local account for effective UID")?
        .name)
}

/// Resolve the key directory only for commands that use persistent keys.
///
/// Pass the directory already chosen by the CLI or environment. `None`
/// selects `$HOME/.config/shellguard`. Resolution alone checks neither
/// ownership nor permissions. [`keys`] checks the files when opening them.
#[cfg(feature = "std")]
pub fn config_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    match dir {
        Some(path) => Ok(path),
        None => Ok(
            PathBuf::from(env::var_os("HOME").context("set --config-dir or HOME")?)
                .join(".config/shellguard"),
        ),
    }
}
