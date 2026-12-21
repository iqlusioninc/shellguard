#![no_std]
#![doc = include_str!("../README.md")]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub use shellguard_protocol as protocol;

pub mod continuity;
pub mod jobs;
pub mod login;
pub mod pipe;
#[cfg(feature = "terminal")]
pub mod terminal;

/// Interval between retries on an unreliable link.
pub const RETRY: core::time::Duration = core::time::Duration::from_millis(180);
