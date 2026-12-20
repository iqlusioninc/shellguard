//! One unprivileged server for a paired WireGuard peer and Unix account.

mod exec;
mod handover;
mod handshake;
mod pipe_worker;
mod reply;
mod server;
mod terminal;
mod worker;

use std::{
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use nix::unistd::Uid;
use shellguard_protocol::{Link, account, auth::Authority, config_dir, keys};

/// Serve ShellGuard terminals and commands as the current unprivileged account.
#[derive(Parser)]
#[command(name = "sgd", version)]
struct Cli {
    /// Directory containing local keys and the peer pin [default: ~/.config/shellguard].
    #[arg(long, global = true, env = "SHELLGUARD_DIR", value_name = "DIR")]
    config_dir: Option<PathBuf>,
    /// UDP endpoint on this host. Bind the internal address for subnet routing.
    #[arg(long, default_value = "127.0.0.1:51821")]
    listen: SocketAddr,
    /// OpenSSH user CA public key [default: DIR/user_ca.pub].
    ///
    /// The CA can use any algorithm listed by `sg --help`, independently
    /// of the user key. Bare Ed25519 and P-384 CAs are not post-quantum secure.
    #[arg(long)]
    user_ca: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Create local WireGuard keys, print the public key, and exit.
    Init,
    // Private entry point. The daemon supplies a socket and a PTY. Keep
    // the normal UID checks ahead of dispatch, even for local invocation.
    #[command(hide = true)]
    PtyWorker {
        #[arg(long)]
        interactive: bool,
    },
    #[command(hide = true)]
    PipeWorker,
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    PipeExec,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let uid = Uid::effective();
    ensure!(
        !uid.is_root() && Uid::current() == uid,
        "sgd requires an unprivileged Unix account"
    );
    // Do this before dispatch. Both kinds of worker also own child waits.
    worker::keep_exit_status()?;
    if let Some(Command::PtyWorker { interactive }) = cli.command {
        return worker::run(interactive);
    }
    if matches!(cli.command, Some(Command::PipeWorker)) {
        return pipe_worker::run();
    }
    #[cfg(target_os = "linux")]
    if matches!(cli.command, Some(Command::PipeExec)) {
        return pipe_worker::launch::exec();
    }
    let dir = config_dir(cli.config_dir)?;
    if matches!(cli.command, Some(Command::Init)) {
        return keys::init(&dir);
    }
    worker::close_on_exec()?;
    let authority = Authority::load(&cli.user_ca.unwrap_or_else(|| dir.join("user_ca.pub")))?;
    let socket = UdpSocket::bind(cli.listen).with_context(|| format!("bind {}", cli.listen))?;
    let bound = socket.local_addr()?;
    let link = Link::new(socket, None, keys::secret(&dir)?, keys::peer(&dir)?)?;
    let user = account()?;
    eprintln!("Listening on {bound} for {user}");
    server::serve(link.into(), authority, &user)
}
