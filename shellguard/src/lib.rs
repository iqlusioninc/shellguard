//! Host integration for ShellGuard clients.
//!
//! Use `default-features = false` and enable `tokio` to drive a paired
//! endpoint from an existing runtime. The default `cli` feature builds
//! the `sg` executable. The `tailscale` feature adds an embedded client.
//! Only `network` enables private TCP services.

pub use shellguard_client as client;
pub use shellguard_protocol as protocol;

#[cfg(feature = "tokio")]
pub mod tokio;

/// Validate a complete terminal repaint before display.
pub mod render;

#[cfg(feature = "network")]
pub mod network {
    //! One independently authorized Unix service in a dedicated process.
    pub use shellguard_network::Service;
}
