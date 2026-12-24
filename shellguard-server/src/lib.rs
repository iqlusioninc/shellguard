#![no_std]
#![doc = include_str!("../README.md")]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub use shellguard_protocol as protocol;

pub mod handover;
#[cfg(feature = "terminal")]
pub mod history;
pub mod jobs;
pub mod login;
pub mod pipe;
#[cfg(feature = "terminal")]
pub mod session;
