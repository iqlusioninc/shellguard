//! `sg` connects a Unix terminal or pipeline to a remote account.
//!
//! # Follow a command
//!
//! With both ends [configured][setup], try `sg -S build alice@host`.
//! Start a build, press `Ctrl-]` on its own, and run `sg sessions alice@host`.
//! The server still owns the shell and its pseudo-terminal (PTY). To see
//! the current screen, run `sg -r -S build alice@host`. Resuming requires
//! a new login even though the shell process survived.
//!
//! 1. [Parse the invocation](Cli::invocation) and [choose an operation](Login::request).
//!    `-S build` names a new shell. Adding `-r` changes the signed request
//!    to a resume. A missing shell makes that request fail.
//! 2. [Prepare the destination](Destination::prepare). WireGuard authenticates
//!    the paired device. [Login](shellguard::tokio::Link::terminal) uses the user's
//!    key to sign a request for this operation on this encrypted channel.
//! 3. [Drive the terminal](client::login). Send ordered keystrokes, pull
//!    the latest screen, and [check the repaint](shellguard::render) before displaying it.
//!    A [handover](shellguard_client::continuity) lets this same invocation continue
//!    through a WireGuard rekey, including any unacknowledged input.
//!
//! # Which command do I need?
//!
//! | Goal | Command | Follow the code |
//! | --- | --- | --- |
//! | Check local key configuration | `sg status` | [Local files](keys::show) |
//! | Reach the paired device | `sg ping host` | [Encrypted round trip](client::ping) |
//! | List shells without a terminal | `sg sessions host` | [Authenticated listing](client::login) |
//! | Collect exact bytes | `sg host -- cat report >copy` | [Pipes](exec) |
//! | Identify one operation before submitting it | `sg jobs host prepare` | [Experimental jobs](jobs) |
//!
//! The [client library](shellguard_client) owns the protocol state. The
//! [Tokio driver](shellguard::tokio) schedules that state machine for
//! each connection. This binary supplies the pairing, local signing
//! identity, destination and Unix I/O.
//!
//! [setup]: https://github.com/iqlusioninc/shellguard#try-it

mod client;
mod exec;
mod jobs;

use std::{
    env,
    ffi::OsString,
    fs::{File, OpenOptions},
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    os::unix::process::CommandExt,
    os::{fd::AsFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process,
};

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use shellguard::tokio::Link;
use shellguard_protocol::{
    HandshakeProtocol, PORT, Selector, SessionName, SessionRequest, account, auth::Identity,
    config_dir, keys, pipe,
};

/// ShellGuard, interactive terminals and piped commands over WireGuard.
#[derive(Parser)]
#[command(
    name = "sg",
    version,
    arg_required_else_help = true,
    override_usage = "sg [OPTIONS] [USER@]HOST[:PORT] [-- PROGRAM [ARG]...]\n       sg [--config-dir DIR] <COMMAND>",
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

// A top-level invocation can request a shell, run a program, or recover
// a command. The argument vector after `--` selects pipe mode.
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
    /// Run an exact argument vector with pipes, without a PTY or implicit shell.
    #[arg(num_args = 1.., value_name = "PROGRAM", conflicts_with_all = ["session", "resume", "recover"])]
    argv: Vec<OsString>,
    /// Append local command diagnostics to FILE, leaving stderr for remote bytes.
    #[arg(long, value_name = "FILE")]
    log_file: Option<PathBuf>,
    /// Name this command for recovery after a disconnect (default random).
    #[arg(long, requires = "argv", value_name = "NAME")]
    job: Option<SessionName>,
    /// Server runtime limit in seconds, including argv transfer (default 86400).
    #[arg(long, requires = "argv", value_parser = clap::value_parser!(u32).range(1..=86400))]
    timeout: Option<u32>,
    /// Retrieve a retained command's remaining output and exit status. Closes stdin.
    #[arg(long, value_name = "NAME", conflicts_with_all = ["session", "resume"])]
    recover: Option<SessionName>,
    /// Resume at this absolute stdout byte offset (default first unacknowledged).
    #[arg(long, requires = "recover")]
    stdout_offset: Option<u64>,
    /// Resume at this absolute stderr byte offset (default first unacknowledged).
    #[arg(long, requires = "recover")]
    stderr_offset: Option<u64>,
}

// Where to send packets, which account to request, and how to sign for it.
#[derive(Args, Default, PartialEq)]
struct Destination {
    #[command(flatten)]
    transport: Transport,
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
    /// Select a shell by intent. Numbers identify slots assigned by the
    /// listener, so only an existing shell can be selected by number.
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

    async fn run(self, dir: &Path) -> Result<()> {
        // A recovery supplies two independent read positions and no program.
        // An interrupted caller can ask for the remaining result without
        // granting permission to run the original command again.
        let (id, request, header) = if let Some(id) = self.recover {
            (
                id,
                SessionRequest::Recover(id, [self.stdout_offset, self.stderr_offset]),
                Vec::new(),
            )
        } else if !self.argv.is_empty() {
            let id = match self.job {
                Some(id) => id,
                None => {
                    // Keep 120 random bits (30 hex digits). A leading 'j'
                    // makes even an all-decimal draw an unambiguous name.
                    let value = u128::from_be_bytes(keys::random()?) >> 8;
                    format!("j{value:030x}").parse().expect("valid job name")
                }
            };

            // The login signs a compact description including the length
            // and digest of argv. Send the exact encoded bytes as the first
            // part of the reliable input stream after admission.
            let (spec, header) =
                pipe::Command::encode(id, &self.argv, self.timeout.unwrap_or(pipe::MAX_SECONDS))?;
            (id, SessionRequest::Exec(spec), header)
        } else {
            ensure!(
                self.log_file.is_none(),
                "--log-file requires a command or --recover"
            );
            let request = self.request()?;
            return self.destination.run(dir, request).await;
        };

        self.destination
            .run_pipe(
                dir,
                request,
                header,
                self.log_file,
                format_args!("job {id}"),
            )
            .await
    }
}

impl Destination {
    /// Run a command or collect its result. A successful exchange yields
    /// the remote status. A link failure and a remote program can both
    /// return 255, so the exit code alone cannot tell us whether a launch happened.
    async fn run_pipe(
        self,
        dir: &Path,
        request: SessionRequest,
        header: Vec<u8>,
        log_file: Option<PathBuf>,
        description: impl std::fmt::Display,
    ) -> Result<()> {
        let remote_stderr = redirect_diagnostics(log_file)?;
        let result = async {
            let (route, user, identity) = self.prepare(dir)?;
            exec::run(
                route.link(),
                &user,
                identity,
                request,
                header,
                remote_stderr,
            )
            .await
        }
        .await;
        match result {
            Ok(code) => process::exit(code),
            Err(error) => {
                eprintln!("sg: {description}: {error:#}");
                process::exit(255)
            }
        }
    }

    async fn run_observe(
        self,
        dir: &Path,
        job: shellguard_protocol::jobs::JobRef,
        offsets: [Option<u64>; 2],
        log_file: Option<PathBuf>,
    ) -> Result<()> {
        let remote_stderr = redirect_diagnostics(log_file)?;
        let result = async {
            let (route, user, identity) = self.prepare(dir)?;
            exec::observe(route.link(), &user, identity, job, offsets, remote_stderr).await
        }
        .await;
        match result {
            Ok(code) => process::exit(code),
            Err(error) => {
                eprintln!("sg: observe failed: {error:#}");
                process::exit(255)
            }
        }
    }

    async fn run(self, dir: &Path, request: SessionRequest) -> Result<()> {
        // Fail before enrolling an ephemeral node when a shell cannot
        // use this terminal. The client rechecks before taking it over.
        #[cfg(feature = "tailscale")]
        if self.transport.tailscale && request != SessionRequest::List {
            use std::io::IsTerminal;
            ensure!(
                io::stdin().is_terminal() && io::stdout().is_terminal(),
                "sg requires an interactive terminal"
            );
        }
        let (route, user, identity) = self.prepare(dir)?;
        client::login(route.link(), &user, identity, request).await
    }

    /// Complete synchronous file and native resolver work first. The
    /// caller guards its terminal before starting asynchronous enrollment.
    fn prepare(self, dir: &Path) -> Result<(Route, String, Identity)> {
        let target = self.target.context("missing host")?;
        let (user, host) = match target.rsplit_once('@') {
            Some((user, host)) => (user.to_owned(), host),
            None => (account()?, target.as_str()),
        };
        ensure!(!user.is_empty(), "missing login name");

        let (key, cert) = identity_paths(dir, self.identity, self.certificate);
        let identity = Identity::load(&key, &cert)?;
        let route = self.transport.prepare(dir, host, self.port)?;
        Ok((route, user, identity))
    }
}

// Append the OpenSSH suffix without replacing extensions or converting
// a possibly non-UTF-8 path. Login and networking share these defaults.
fn identity_paths(
    dir: &Path,
    identity: Option<PathBuf>,
    certificate: Option<PathBuf>,
) -> (PathBuf, PathBuf) {
    let key = identity.unwrap_or_else(|| dir.join("id_ed25519"));
    let cert = certificate.unwrap_or_else(|| {
        let mut path = key.as_os_str().to_owned();
        path.push("-cert.pub");
        path.into()
    });
    (key, cert)
}

#[derive(Subcommand)]
enum Command {
    /// Run one certificate-authorized network service without a shell.
    #[cfg(feature = "network")]
    Network {
        #[command(flatten)]
        handshake: Handshake,
        /// Numeric UDP address of the dedicated sgd network process.
        #[arg(long)]
        connect: SocketAddr,
        /// Unencrypted OpenSSH key [default: DIR/id_ed25519].
        #[arg(short, long)]
        identity: Option<PathBuf>,
        /// OpenSSH user certificate [default: IDENTITY-cert.pub].
        #[arg(long)]
        certificate: Option<PathBuf>,
        #[command(flatten)]
        service: shellguard::network::Service,
    },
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
        #[command(flatten)]
        transport: Transport,
        #[arg(value_name = "HOST[:PORT]")]
        host: String,
    },
    /// List sessions for the authenticated user without opening a terminal.
    Sessions(Destination),
    /// Experimental signed job operations. Requires a jobs-enabled listener.
    Jobs(jobs::Jobs),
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

fn redirect_diagnostics(log_file: Option<PathBuf>) -> Result<Option<File>> {
    // Keep the original pipe exclusively for the remote program. Route
    // diagnostics before loading the identity so key warnings stay local.
    if let Some(path) = log_file {
        let log = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(path)
            .context("open diagnostic log")?;
        let stderr = File::from(io::stderr().as_fd().try_clone_to_owned()?);
        rustix::stdio::dup2_stderr(log)?;
        Ok(Some(stderr))
    } else {
        Ok(None)
    }
}

/// Parse a bare IPv6 address before treating a colon as a port separator.
/// Use `[::1]:51821` for an inline port or `-p 51821 ::1` for a separate one.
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

// Select one handshake before connecting. Enabling the `ml-kem` Cargo
// feature makes the experimental flag available. Both peers still need
// to select it explicitly. Routing over Tailscale does not select it.
#[derive(Args, Default, PartialEq)]
struct Handshake {
    /// Require X25519 + ML-KEM-768 with ShellGuard framing on both ends.
    #[cfg(feature = "ml-kem")]
    #[arg(long)]
    ml_kem: bool,
}

impl Handshake {
    fn protocol(&self) -> HandshakeProtocol {
        #[cfg(feature = "ml-kem")]
        if self.ml_kem {
            return HandshakeProtocol::TailscaleHybrid;
        }
        HandshakeProtocol::WireGuard
    }
}

#[derive(Args, Default, PartialEq)]
struct Transport {
    #[command(flatten)]
    handshake: Handshake,
    /// Use an ephemeral Tailscale node with DIR/tailscale.authkey (experimental).
    #[cfg(feature = "tailscale")]
    #[arg(long)]
    tailscale: bool,
}

struct Route {
    endpoint: Endpoint,
    secret: keys::Secret,
    pin: [u8; 32],
    protocol: HandshakeProtocol,
}

enum Endpoint {
    Native(SocketAddr),
    #[cfg(feature = "tailscale")]
    Tailnet(shellguard::tokio::tailscale::Target, PathBuf),
}

impl Transport {
    fn prepare(&self, dir: &Path, host: &str, port: Option<u16>) -> Result<Route> {
        let secret = keys::secret(dir)?;
        let pin = keys::peer(dir)?;
        // A tailnet name must never reach the system resolver.
        #[cfg(feature = "tailscale")]
        let endpoint = if self.tailscale {
            let target = shellguard::tokio::tailscale::Target::parse(host, port)?;
            // Decoding two keys does not establish that they form a usable
            // pair. Run the transport's own checks before spending a one-off
            // auth key. No address, socket or handshake is needed here.
            // Start the real peer with fresh timers and entropy after setup.
            shellguard_protocol::Peer::new_with_protocol(
                None,
                secret.clone(),
                pin,
                keys::random::<32>()?.into(),
                shellguard_protocol::Timestamp::now(),
                self.handshake.protocol(),
            )?;
            Endpoint::Tailnet(target, dir.to_owned())
        } else {
            Endpoint::Native(resolve(host, port)?)
        };
        #[cfg(not(feature = "tailscale"))]
        let endpoint = Endpoint::Native(resolve(host, port)?);
        Ok(Route {
            endpoint,
            secret,
            pin,
            protocol: self.handshake.protocol(),
        })
    }
}

impl Route {
    async fn link(self) -> Result<Link> {
        self.connect().await.map(|(link, _)| link)
    }

    async fn connect(self) -> Result<(Link, SocketAddr)> {
        let Self {
            endpoint,
            secret,
            pin,
            protocol,
        } = self;
        let (mut link, addr) = match endpoint {
            #[cfg(feature = "tailscale")]
            Endpoint::Tailnet(target, dir) => {
                let (socket, addr) = target.connect(&dir).await?;
                (
                    Link::initiator_with_datagrams(socket, addr, secret, pin, protocol)?,
                    addr,
                )
            }
            Endpoint::Native(addr) => {
                let socket = tokio::net::UdpSocket::bind(if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                })
                .await?;
                (
                    Link::initiator(socket, addr, secret, pin, protocol).await?,
                    addr,
                )
            }
        };
        link.connect()?;
        Ok((link, addr))
    }
}

impl Cli {
    /// Preserve the exact boundary between the local CLI and remote argv.
    /// In `sg host -- cat 'a b'`, the local shell has already removed the
    /// quotes. Forward the resulting single filename without splitting it.
    fn invocation(args: &[OsString]) -> clap::error::Result<Self> {
        // A bare "--" before the host still escapes a subcommand name
        // (sg -- status). Clap's last positional mode would steal that host.
        let cli = Self::try_parse_from(args)?;
        let login = match &cli.command {
            None => &cli.login,
            Some(Command::Ssh(login)) => login,
            _ => return Ok(cli),
        };

        // Clap has already counted the program and its arguments. Count
        // back from the end to check the separator, even if a later argument
        // is itself the literal string "--".
        if (!login.argv.is_empty() && args[args.len() - login.argv.len() - 1] != "--")
            || (login.argv.is_empty() && args.last().is_some_and(|a| a == "--"))
        {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::InvalidValue,
                "use sg [OPTIONS] HOST -- PROGRAM [ARG]...\n",
            ));
        }
        Ok(cli)
    }
}

// One runtime for the foreground client. Keep utilities, exec of sgd
// and the dedicated Unix service outside it.
fn drive(task: impl Future<Output = Result<()>>) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?
        .block_on(task)
}

fn main() -> Result<()> {
    let cli = Cli::invocation(&env::args_os().collect::<Vec<_>>()).unwrap_or_else(|e| e.exit());

    // A global --config-dir is allowed on either side of a subcommand.
    // Never silently discard a login target or its options on a utility command.
    ensure!(
        cli.command.is_none() || cli.login == Login::default(),
        "login arguments cannot be combined with a subcommand"
    );

    // Key filters like `sg pubkey` work entirely on stdin and stdout.
    // Resolve a configuration directory only for a command that needs one.
    let dir = || config_dir(cli.config_dir);
    match cli.command {
        None => drive(cli.login.run(&dir()?)),
        Some(Command::Ssh(login)) => drive(login.run(&dir()?)),
        Some(Command::Sessions(destination)) => {
            drive(destination.run(&dir()?, SessionRequest::List))
        }
        Some(Command::Jobs(jobs)) => drive(jobs.run(&dir()?)),
        #[cfg(feature = "network")]
        Some(Command::Network {
            handshake,
            connect,
            identity,
            certificate,
            service,
        }) => {
            let dir = dir()?;
            let (key, cert) = identity_paths(&dir, identity, certificate);
            service.connect(&dir, connect, &key, &cert, handshake.protocol())
        }
        Some(Command::Init) => keys::init(&dir()?),
        Some(Command::Genkey { output }) => keys::genkey(output.as_deref()),
        Some(Command::Pubkey) => keys::pubkey(),
        Some(Command::Status) => keys::show(&dir()?),
        Some(Command::Ping { host, transport }) => {
            let dir = dir()?;
            drive(async {
                let (link, addr) = transport.prepare(&dir, &host, None)?.connect().await?;
                client::ping(link, addr, transport.handshake.protocol()).await
            })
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
    fn embedded_route_is_explicit_and_independent_of_handshake() {
        for args in [
            &["sg", "--tailscale", "me@app01"][..],
            &["sg", "--tailscale", "-r", "me@app01"],
            &["sg", "--tailscale", "app01", "--", "whoami"],
            &["sg", "--tailscale", "--recover", "build", "app01"],
            &["sg", "ping", "--tailscale", "app01"],
            &["sg", "sessions", "--tailscale", "app01"],
            &["sg", "jobs", "--tailscale", "app01", "prepare"],
        ] {
            assert_eq!(
                Cli::try_parse_from(args).is_ok(),
                cfg!(feature = "tailscale"),
                "{args:?}"
            );
        }
        #[cfg(feature = "tailscale")]
        {
            let route = |args: &[&str]| {
                Cli::try_parse_from(args)
                    .unwrap()
                    .login
                    .destination
                    .transport
            };
            assert!(!route(&["sg", "app01"]).tailscale);
            let transport = route(&["sg", "--tailscale", "app01"]);
            assert!(transport.tailscale);
            assert_eq!(transport.handshake.protocol(), HandshakeProtocol::WireGuard);
            #[cfg(feature = "ml-kem")]
            assert_eq!(
                route(&["sg", "--tailscale", "--ml-kem", "app01"])
                    .handshake
                    .protocol(),
                HandshakeProtocol::TailscaleHybrid
            );
        }
    }

    #[cfg(feature = "network")]
    #[test]
    fn network_services_require_a_native_route() {
        let args = [
            "sg",
            "network",
            "--connect",
            "127.0.0.1:51821",
            "--name",
            "example",
            "--user",
            "alice",
            "--download",
            "output",
            "--bytes",
            "5",
        ];
        assert!(Cli::try_parse_from(args).is_ok());
        assert!(Cli::try_parse_from(args.into_iter().chain(["--tailscale"])).is_err());
        assert_eq!(
            Cli::try_parse_from(args.into_iter().chain(["--ml-kem"])).is_ok(),
            cfg!(feature = "ml-kem")
        );
    }

    #[test]
    fn handshake_selection() {
        let cli = Cli::try_parse_from(["sg", "host"]).unwrap();
        assert_eq!(
            cli.login.destination.transport.handshake.protocol(),
            HandshakeProtocol::WireGuard
        );
        for args in [
            &["sg", "--ml-kem", "host"][..],
            &["sg", "ping", "--ml-kem", "host"],
            &["sg", "sessions", "--ml-kem", "host"],
            &["sg", "jobs", "--ml-kem", "host", "prepare"],
        ] {
            assert_eq!(
                Cli::try_parse_from(args).is_ok(),
                cfg!(feature = "ml-kem"),
                "{args:?}"
            );
        }
    }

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
    fn command_options() {
        let parse =
            |args: &[&str]| Cli::invocation(&args.iter().map(OsString::from).collect::<Vec<_>>());
        let cli = parse(&[
            "sg", "--job", "build", "host", "--", "tar", "-cf", "-", "a b", "", "--",
        ])
        .unwrap();
        assert_eq!(
            cli.login.argv,
            ["tar", "-cf", "-", "a b", "", "--"].map(OsString::from)
        );
        assert_eq!(
            parse(&["sg", "--", "status"])
                .unwrap()
                .login
                .destination
                .target
                .as_deref(),
            Some("status")
        );
        assert!(parse(&["sg", "--recover", "build", "--stdout-offset", "0", "host"]).is_ok());
        for args in [
            &["sg", "host", "tar"][..],
            &["sg", "host", "--"],
            &["sg", "host", "--job", "build"],
            &["sg", "-r", "host", "--", "tar"],
            &["sg", "-S", "build", "host", "--", "tar"],
            &["sg", "host", "--recover", "build", "--", "tar"],
            &["sg", "host", "--timeout", "0", "--", "tar"],
            &["sg", "host", "--stdout-offset", "1"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn observe_options() {
        let job = "00000000000000000000000000000001";
        let cli = Cli::try_parse_from([
            "sg",
            "jobs",
            "host",
            "observe",
            job,
            "--stdout-offset",
            "50",
            "--stderr-offset",
            "0",
            "--log-file",
            "sg.log",
        ]);
        assert!(cli.is_ok());
        assert!(Cli::try_parse_from(["sg", "jobs", "host", "observe", "bad"]).is_err());
    }

    #[test]
    fn address_and_port() {
        assert_eq!(resolve("::1", Some(42)).unwrap().port(), 42);
        assert_eq!(resolve("[::1]:42", None).unwrap().port(), 42);
        assert!(resolve("127.0.0.1:42", Some(43)).is_err());
        assert!(resolve("0.0.0.0", None).is_err());
    }
}
