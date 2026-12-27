//! Exercise the production interactive loop on a real PTY against an sgd process.
//! The test transport can discard selected records and request a real WireGuard
//! handshake. It cannot manufacture a successful handover or a PTY input ACK.

// With harness = false, cfg(test) includes unit test imports but omits #[test]
// bodies. The ordinary sg binary suite checks these modules without allowances.
#[cfg(unix)]
#[allow(dead_code, unused_imports)]
#[path = "../src/client.rs"]
mod client;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/exec.rs"]
mod exec;
#[cfg(unix)]
#[path = "rekey/live.rs"]
mod live;
#[cfg(unix)]
mod support;

fn main() -> anyhow::Result<()> {
    #[cfg(unix)]
    live::main()?;
    Ok(())
}
