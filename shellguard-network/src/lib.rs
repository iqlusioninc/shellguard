//! A shared UDP readiness adapter. The optional Unix service owns
//! authentication, its private TCP stack and all host effects.

pub mod udp;

#[cfg(feature = "services")]
#[path = "service.rs"]
mod service;
#[cfg(feature = "services")]
pub use service::{Service, ShellAgentSocket};
