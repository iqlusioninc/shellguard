//! Interactive ShellGuard client.

mod client;
mod render;

use std::{
    env,
    ffi::OsString,
    net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process,
};

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use shellguard_protocol::{
    Link, PORT, Selector, SessionRequest, account, auth::Identity, config_dir, keys,
};

/// ShellGuard, an interactive terminal over WireGuard.
#[derive(Parser)]
#[command(
    name = "sg",
    version,
    arg_required_else_help = true,
    override_usage = "sg [OPTIONS] [USER@]HOST[:PORT]\n       sg [--config-dir DIR] <COMMAND>",
    subcommand_negates_reqs = true
)]
struct Cli {
    /// Directory containing local keys and the peer pin [default: ~/.config/shellguard].
    #[arg(long, global = true, env = "SHELLGUARD_DIR", value_name = "DIR")]
    config_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    login: Login,
}

#[derive(Args, Default, PartialEq)]
struct Login {
    #[command(flatten)]
    destination: Destination,
    /// Resume a detached shell. If several exist, list them and require -S.
    #[arg(short = 'r', long)]
    resume: bool,
    /// Name a new shell, or select an existing name or number with -r.
    #[arg(short = 'S', long, value_name = "NAME")]
    session: Option<Selector>,
}

#[derive(Args, Default, PartialEq)]
struct Destination {
    /// Paired ShellGuard host and optional Unix account.
    #[arg(value_name = "[USER@]HOST[:PORT]", required = true)]
    target: Option<String>,
    /// Server UDP port [default: 51821].
    #[arg(short, long, value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    /// Unencrypted OpenSSH key [default: DIR/id_ed25519].
    ///
    /// Supports standalone ML-DSA-44, ML-DSA-65, and ML-DSA-87,
    /// ssh-mldsa44-ed25519, ssh-mldsa87-p384, Ed25519, and ECDSA P-384.
    /// Bare Ed25519 and P-384 are not post-quantum secure.
    #[arg(short, long)]
    identity: Option<PathBuf>,
    /// OpenSSH user certificate [default: IDENTITY-cert.pub].
    #[arg(long)]
    certificate: Option<PathBuf>,
}

impl Login {
    fn request(&self) -> Result<SessionRequest> {
        match (self.resume, self.session) {
            (true, selector) => Ok(SessionRequest::Resume(selector)),
            (false, None) => Ok(SessionRequest::New(None)),
            (false, Some(Selector::Name(name))) => Ok(SessionRequest::New(Some(name))),
            (false, Some(Selector::Number(_))) => anyhow::bail!(
                "numeric slots require -r, choose a nonnumeric name for a new session"
            ),
        }
    }

    fn run(self, dir: &Path) -> Result<()> {
        let request = self.request()?;
        self.destination.run(dir, request)
    }
}

impl Destination {
    fn run(self, dir: &Path, request: SessionRequest) -> Result<()> {
        let target = self.target.context("missing host")?;
        let (user, host) = match target.rsplit_once('@') {
            Some((user, host)) => (user.to_owned(), host),
            None => (account()?, target.as_str()),
        };
        ensure!(!user.is_empty(), "missing login name");
        let addr = resolve(host, self.port)?;
        let key = self.identity.unwrap_or_else(|| dir.join("id_ed25519"));
        let cert = self.certificate.unwrap_or_else(|| {
            let mut path = key.as_os_str().to_owned();
            path.push("-cert.pub");
            path.into()
        });
        let identity = Identity::load(&key, &cert)?;
        client::login(connect(dir, addr)?, &user, identity, request)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create a local WireGuard key pair and print the public key.
    Init,
    /// Generate a WireGuard private key. Prefer init for local configuration.
    Genkey {
        /// Create a new owner-only file. Without this option, write to a pipe.
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
    /// Read a WireGuard private key from stdin and print its public key.
    Pubkey,
    /// Show the local configuration without printing private keys.
    #[command(visible_alias = "show")]
    Status,
    /// Check the encrypted route to the pinned peer without opening a shell.
    Ping {
        #[arg(value_name = "HOST[:PORT]")]
        host: String,
    },
    /// List sessions for the authenticated user without opening a terminal.
    Sessions(Destination),
    // Keep the first spike's invocation working without advertising a second syntax.
    #[command(hide = true, alias = "connect")]
    Ssh(Login),
    /// Forward to the separately installed sgd server.
    #[command(disable_help_flag = true, trailing_var_arg = true)]
    Serve {
        #[arg(allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

fn resolve(host: &str, port: Option<u16>) -> Result<SocketAddr> {
    ensure!(!host.is_empty(), "missing host");
    let addr = if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port.unwrap_or(PORT))
    } else if host.contains(':') {
        ensure!(port.is_none(), "specify the port only once");
        host.to_socket_addrs()?
            .next()
            .context("host has no addresses")?
    } else {
        (host, port.unwrap_or(PORT))
            .to_socket_addrs()?
            .next()
            .context("host has no addresses")?
    };
    ensure!(
        !addr.ip().is_unspecified() && addr.port() != 0,
        "expected a destination address and nonzero port"
    );
    Ok(addr)
}

fn connect(dir: &Path, addr: SocketAddr) -> Result<Link> {
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    Link::new(socket, Some(addr), keys::secret(dir)?, keys::peer(dir)?)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // A global --config-dir is allowed on either side of a subcommand.
    // Never silently discard a login target or its options on a utility command.
    ensure!(
        cli.command.is_none() || cli.login == Login::default(),
        "login arguments cannot be combined with a subcommand"
    );
    let dir = || config_dir(cli.config_dir);
    match cli.command {
        None => cli.login.run(&dir()?),
        Some(Command::Ssh(login)) => login.run(&dir()?),
        Some(Command::Sessions(destination)) => destination.run(&dir()?, SessionRequest::List),
        Some(Command::Init) => keys::init(&dir()?),
        Some(Command::Genkey { output }) => keys::genkey(output.as_deref()),
        Some(Command::Pubkey) => keys::pubkey(),
        Some(Command::Status) => keys::show(&dir()?),
        Some(Command::Ping { host }) => {
            let addr = resolve(&host, None)?;
            client::ping(connect(&dir()?, addr)?, addr)
        }
        Some(Command::Serve { args }) => {
            let daemon = env::current_exe()?.with_file_name("sgd");
            let error = process::Command::new(daemon)
                .arg("--config-dir")
                .arg(dir()?)
                .args(args)
                .exec();
            Err(error).context("install sgd alongside sg to use sg serve")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn client_options() {
        Cli::command().debug_assert();
        let cli = Cli::try_parse_from(["sg", "-i", "key", "-p", "2222", "me@host"]).unwrap();
        assert_eq!(cli.login.request().unwrap(), SessionRequest::New(None));
        assert_eq!(cli.login.destination.port, Some(2222));
        assert_eq!(
            cli.login.destination.identity.as_deref(),
            Some(Path::new("key"))
        );
        let request = |args: &[&str]| Cli::try_parse_from(args).unwrap().login.request();
        let name = "build".parse().unwrap();
        assert_eq!(
            request(&["sg", "-S", "build", "host"]).unwrap(),
            SessionRequest::New(Some(name))
        );
        assert_eq!(
            request(&["sg", "-r", "host"]).unwrap(),
            SessionRequest::Resume(None)
        );
        for (resume, session) in [("-r", "-S"), ("--resume", "--session")] {
            assert_eq!(
                request(&["sg", resume, session, "build", "host"]).unwrap(),
                SessionRequest::Resume(Some(Selector::Name(name)))
            );
        }
        assert_eq!(
            request(&["sg", "-r", "-S", "1", "host"]).unwrap(),
            SessionRequest::Resume(Some("1".parse().unwrap()))
        );
        assert!(request(&["sg", "-S", "1", "host"]).is_err());
        for flag in ["-x", "-n", "--new"] {
            assert!(Cli::try_parse_from(["sg", flag, "host"]).is_err());
        }
        assert!(Cli::try_parse_from(["sg", "-r", "-S", "0", "host"]).is_err());
        assert!(Cli::try_parse_from(["sg", "-r"]).is_err());
        assert!(matches!(
            Cli::try_parse_from(["sg", "sessions", "-p", "22", "host"])
                .unwrap()
                .command,
            Some(Command::Sessions(_))
        ));
        assert!(
            Cli::try_parse_from(["sg", "--config-dir", ".", "init"])
                .unwrap()
                .command
                .is_some()
        );
        assert!(matches!(
            Cli::try_parse_from(["sg", "ssh", "host"]).unwrap().command,
            Some(Command::Ssh(_))
        ));
    }

    #[test]
    fn address_and_port() {
        assert_eq!(resolve("::1", Some(42)).unwrap().port(), 42);
        assert_eq!(resolve("[::1]:42", None).unwrap().port(), 42);
        assert!(resolve("127.0.0.1:42", Some(43)).is_err());
        assert!(resolve("0.0.0.0", None).is_err());
    }
}
