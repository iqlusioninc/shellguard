#![doc = include_str!("../README.md")]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

extern crate alloc;

#[cfg(feature = "std")]
pub mod auth;
#[cfg(feature = "terminal")]
pub mod display;
pub mod handover;
pub mod jobs;
#[cfg(feature = "std")]
pub mod keys;
pub mod pipe;
pub mod proof;
mod protocol;
mod session;
mod transport;

pub use protocol::*;
pub use session::*;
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

/// Default UDP port on the server's internal interface.
pub const PORT: u16 = 51821;

/// The effective local account supplies the default principal on each side.
#[cfg(feature = "std")]
pub fn account() -> Result<String> {
    Ok(User::from_uid(Uid::effective())?
        .context("no local account for effective UID")?
        .name)
}

/// Resolve the key directory only for commands that use persistent keys.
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
