#![no_std]
//! Keep a ShellGuard client alive across packet loss, changing networks,
//! and transport rekeys. Your program owns the sockets, clock, and I/O.
//! This crate remembers what the server has confirmed and what to retry.
//!
#![doc = include_str!("../README.md")]

extern crate alloc;
#[cfg(test)]
extern crate std;

/// Wire messages and the WireGuard transport used by these state machines.
pub use shellguard_protocol as protocol;

pub mod activity;
pub mod continuity;
pub mod jobs;
pub mod login;
pub mod pipe;
#[cfg(feature = "terminal")]
pub mod terminal;
pub mod tunnel;
pub mod workflow;

/// Normal interval between login, handover, and terminal retries and
/// periodic pipe polls. Keep driving the loop between retries. A challenge,
/// a local write, or the transport's own timer can require an earlier send.
/// Pipe data frames and staged job uploads have separate retry timers.
pub const RETRY: core::time::Duration = core::time::Duration::from_millis(180);
