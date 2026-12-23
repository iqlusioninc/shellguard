#![no_std]
#![doc = include_str!("../README.md")]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub use shellguard_protocol as protocol;

pub mod handover;
pub mod jobs;
pub mod login;
pub mod pipe;
#[cfg(feature = "terminal")]
pub mod session;
pub mod tunnel;

/// Minimum time between verification starts across peers, independently
/// for login signatures and handover proofs.
pub const VERIFY_INTERVAL: core::time::Duration = core::time::Duration::from_millis(100);
