//! Executable policy traces and opt-in deployment tests. See sgd/tests/privsep.md.

mod accounts;
#[cfg(target_os = "linux")]
mod supervision;
#[cfg(target_os = "linux")]
mod vm;

use anyhow::{Result, bail};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "accounts".into());
    if args.next().is_some() {
        bail!("expected one experiment name");
    }
    match mode.as_str() {
        "accounts" => {
            accounts::probe()?;
            println!("two-account model passed using synthetic credentials and manager events");
            Ok(())
        }
        #[cfg(target_os = "linux")]
        "supervision" => supervision::probe(),
        #[cfg(target_os = "linux")]
        "slot-worker" => supervision::worker(),
        #[cfg(target_os = "linux")]
        "slot-child" => supervision::child(),
        #[cfg(target_os = "linux")]
        "vm" => vm::run(),
        #[cfg(target_os = "linux")]
        "tty-on" | "tty-off" | "pipe-on" | "pipe-off" => vm::job(&mode),
        _ => bail!("choose accounts or, on Linux, supervision or vm"),
    }
}
