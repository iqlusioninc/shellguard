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
//! 1. [Parse the invocation](Cli::invocation) and [choose an operation](Login::run).
//!    `-S build` names a new shell. Adding `-r` changes the signed request
//!    to a resume. A missing shell makes that request fail.
//! 2. [Open the destination](Destination::open_client). WireGuard authenticates
//!    the paired device. [Login](client::authenticate) uses the user's
//!    key to sign a request for this operation on this encrypted channel.
//! 3. [Drive the terminal](client::login). Send ordered keystrokes, pull
//!    the latest screen, and [check the repaint](render) before displaying it.
//!    A [handover](client::continuity) lets this same invocation continue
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
//! The [client library](shellguard_client) owns the protocol state. This
//! binary supplies a clock, entropy, signing keys, UDP, and Unix I/O. Start
//! with the library to build another client, or follow this adapter to see
//! where each event and acknowledgment comes from.
//!
//! [setup]: https://github.com/iqlusioninc/shellguard#try-it

mod client;
mod control;
mod cp;
mod exec;
mod forward;
mod jobs;
mod mux;
mod render;
mod transport;

use std::{
    env,
    ffi::OsString,
    fs::{File, OpenOptions},
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket},
    os::unix::process::CommandExt,
    os::{fd::AsFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process,
};

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use shellguard_protocol::{
    HandshakeProtocol, Link, PORT, Selector, SessionName, SessionRequest, account, auth::Identity,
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
    /// Forward a local TCP port to a remote target (`[bind_addr:]port:host:hostport`).
    #[arg(short = 'L', long = "local-forward", value_parser = forward::parse_local_spec, conflicts_with_all = ["recover", "argv"])]
    local_forward: Vec<forward::ForwardSpec>,
    /// Forward a remote TCP port to a local target (`[bind_addr:]port:host:hostport`).
    #[arg(short = 'R', long = "remote-forward", value_parser = forward::parse_remote_spec, conflicts_with_all = ["recover", "argv"])]
    remote_forward: Vec<forward::ForwardSpec>,
    /// Do not open a remote shell or command (useful with -L / -R / -A).
    #[arg(short = 'N', long = "no-command", conflicts_with_all = ["session", "resume", "recover", "argv"])]
    no_command: bool,
    /// Forward the local SSH agent (`$SSH_AUTH_SOCK`). Requires `shellguard-agent:<user>` or `permit-agent-forwarding`.
    #[arg(short = 'A', long = "forward-agent", conflicts_with_all = ["recover", "argv"])]
    forward_agent: bool,
    /// Override the local SSH agent socket path for `-A`.
    #[arg(long, requires = "forward_agent", value_name = "PATH")]
    agent_socket: Option<PathBuf>,
    /// Start a new shell detached without attaching a local terminal.
    #[arg(short = 'd', long = "detach-start", conflicts_with_all = ["resume", "recover", "argv", "no_command", "shared"])]
    detach_start: bool,
    /// Attach as a shared viewer alongside any existing viewer (never displaces).
    #[arg(short = 'x', long = "shared", conflicts_with_all = ["recover", "argv", "no_command", "detach_start"])]
    shared: bool,
    /// With `-x`, disable local keyboard input and window resizes.
    #[arg(long, requires = "shared")]
    read_only: bool,
    /// Opt in to applying validated write-only OSC 52 clipboard updates.
    #[arg(long)]
    allow_clipboard: bool,
    /// Opt in to opening validated http(s):// OSC 7578 URLs locally.
    #[arg(long)]
    allow_open_url: bool,
    /// Override the local URL opener executable (used with `--allow-open-url`).
    #[arg(long, requires = "allow_open_url", hide = true, value_name = "PATH")]
    url_opener: Option<PathBuf>,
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
    /// Connect through a local `sg mux` Unix domain socket.
    #[arg(long, env = "SHELLGUARD_MUX", value_name = "PATH")]
    mux: Option<PathBuf>,
}

impl Login {
    /// Select a shell by intent. Numbers identify slots assigned by the
    /// listener, so only an existing shell can be selected by number.
    #[cfg(test)]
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
            let mut forwards = self.local_forward;
            forwards.extend(self.remote_forward);
            if self.forward_agent {
                forwards.push(forward::ForwardSpec::Agent {
                    agent_socket: resolve_agent_socket(self.agent_socket)?,
                });
            }
            if self.detach_start {
                let name = match self.session {
                    None => None,
                    Some(Selector::Name(name)) => Some(name),
                    Some(Selector::Number(_)) => anyhow::bail!(
                        "numeric slots require -r, choose a nonnumeric name for a new session"
                    ),
                };
                let size = crossterm::terminal::size()
                    .ok()
                    .filter(|&(c, r)| shellguard_protocol::valid_size(c, r))
                    .unwrap_or((80, 24));
                let (link, user, identity) = self.destination.open_client(dir)?;
                return control::start_detached(link, &user, identity, name, size);
            }
            if self.no_command {
                ensure!(
                    !forwards.is_empty(),
                    "-N requires at least one -L, -R, or -A"
                );
                let (link, user, identity) = self.destination.open_client(dir)?;
                return forward::run_forward(link, &user, identity, forwards);
            }
            let request = if self.shared {
                SessionRequest::Control(
                    shellguard_protocol::control::ControlRequest::AttachShared {
                        target: self.session,
                        read_only: self.read_only,
                    },
                )
            } else {
                match (self.resume, self.session) {
                    (true, selector) => SessionRequest::Resume(selector),
                    (false, None) => SessionRequest::New(None),
                    (false, Some(Selector::Name(name))) => SessionRequest::New(Some(name)),
                    (false, Some(Selector::Number(_))) => anyhow::bail!(
                        "numeric slots require -r, choose a nonnumeric name for a new session"
                    ),
                }
            };
            let opts = client::ClientOptions {
                forwards,
                shared_read_only: self.read_only,
                allow_clipboard: self.allow_clipboard,
                allow_open_url: self.allow_open_url,
                url_opener: self.url_opener,
            };
            return self.destination.run_with_options(dir, request, opts);
        };

        self.destination.run_pipe(
            dir,
            request,
            header,
            self.log_file,
            format_args!("job {id}"),
        )
    }
}

impl Destination {
    /// Run a command or collect its result. A successful exchange yields
    /// the remote status. A link failure and a remote program can both
    /// return 255, so the exit code alone cannot tell us whether a launch happened.
    fn run_pipe(
        self,
        dir: &Path,
        request: SessionRequest,
        header: Vec<u8>,
        log_file: Option<PathBuf>,
        description: impl std::fmt::Display,
    ) -> Result<()> {
        let remote_stderr = redirect_diagnostics(log_file)?;
        let result = self.open_client(dir).and_then(|(link, user, identity)| {
            exec::run(link, &user, identity, request, header, remote_stderr)
        });
        match result {
            Ok(code) => process::exit(code),
            Err(error) => {
                eprintln!("sg: {description}: {error:#}");
                process::exit(255)
            }
        }
    }

    fn run_observe(
        self,
        dir: &Path,
        job: shellguard_protocol::jobs::JobRef,
        offsets: [Option<u64>; 2],
        log_file: Option<PathBuf>,
    ) -> Result<()> {
        let remote_stderr = redirect_diagnostics(log_file)?;
        let result = self.open_client(dir).and_then(|(link, user, identity)| {
            exec::observe(link, &user, identity, job, offsets, remote_stderr)
        });
        match result {
            Ok(code) => process::exit(code),
            Err(error) => {
                eprintln!("sg: observe failed: {error:#}");
                process::exit(255)
            }
        }
    }

    fn run(self, dir: &Path, request: SessionRequest) -> Result<()> {
        let (link, user, identity) = self.open_client(dir)?;
        client::login(link, &user, identity, request)
    }

    fn run_with_options(
        self,
        dir: &Path,
        request: SessionRequest,
        opts: client::ClientOptions,
    ) -> Result<()> {
        let (link, user, identity) = self.open_client(dir)?;
        client::login_with_options(link, &user, identity, request, opts)
    }

    /// Load the user's SSH signing identity and connect via either a local
    /// `sg mux` socket or a direct WireGuard UDP link.
    fn open_client(self, dir: &Path) -> Result<(transport::ClientLink, String, Identity)> {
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
        let link = match self.mux {
            Some(ref path) => transport::ClientLink::from(mux::MuxClient::connect(path)?),
            None => transport::ClientLink::from(self.transport.connect(dir, addr)?),
        };
        Ok((link, user, identity))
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
        #[command(flatten)]
        transport: Transport,
        #[arg(long, env = "SHELLGUARD_MUX", value_name = "PATH")]
        mux: Option<PathBuf>,
        #[arg(value_name = "HOST[:PORT]")]
        host: String,
    },
    /// List sessions for the authenticated user without opening a terminal.
    Sessions(Destination),
    /// Copy files or directories to or from a remote host (`host:path`).
    Cp(cp::Cp),
    /// Manage TCP port forwarding (`-L`, `-R`, `open`, `share`).
    Forward(ForwardCmd),
    /// Run or stop a local WireGuard transport multiplexer (`AF_UNIX`).
    Mux(MuxCmd),
    /// Capture a PTY's screen (plain text or validated VT) without attaching.
    Capture {
        #[command(flatten)]
        destination: Destination,
        /// Target shell name or numeric slot.
        #[arg(short = 'S', long, value_name = "SELECTOR")]
        session: Selector,
        /// Output validated VT repaint instead of stripped plain text.
        #[arg(long)]
        vt: bool,
        /// Include up to N scrollback lines in plain-text capture (0..=500).
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=500))]
        scrollback: u16,
    },
    /// Inject input bytes into a PTY without attaching.
    Send {
        #[command(flatten)]
        destination: Destination,
        /// Target shell name or numeric slot.
        #[arg(short = 'S', long, value_name = "SELECTOR")]
        session: Selector,
        /// Literal text to send (reads stdin if omitted).
        text: Option<String>,
    },
    /// Wait until a PTY exits, returns to prompt (OSC 133;A), or signals attention.
    Wait {
        #[command(flatten)]
        destination: Destination,
        /// Target shell name or numeric slot.
        #[arg(short = 'S', long, value_name = "SELECTOR")]
        session: Selector,
        /// Condition to wait for.
        #[arg(long, value_enum, default_value_t = WaitTarget::Exit)]
        until: WaitTarget,
        /// Maximum seconds to wait (1..=86400).
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..=86400))]
        timeout: u32,
    },
    /// Emit a validated http(s):// OSC 7578 open-url sequence (usable as `$BROWSER`).
    OpenUrl {
        /// Safe `http://` or `https://` URL to ask the client to open.
        url: String,
    },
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

/// CLI subcommand wrapper for `sg forward`.
#[derive(Args)]
struct ForwardCmd {
    #[command(subcommand)]
    action: ForwardAction,
}

#[derive(Subcommand)]
enum ForwardAction {
    /// Forward one or more ports (`-L` / `-R`) without opening a shell.
    New {
        #[command(flatten)]
        destination: Destination,
        /// Forward local port to remote target (`[bind_addr:]port:host:hostport`).
        #[arg(short = 'L', long = "local-forward", value_parser = forward::parse_local_spec)]
        local: Vec<forward::ForwardSpec>,
        /// Forward remote port to local target (`[bind_addr:]port:host:hostport`).
        #[arg(short = 'R', long = "remote-forward", value_parser = forward::parse_remote_spec)]
        remote: Vec<forward::ForwardSpec>,
    },
    /// Forward a remote loopback port to a local port and print its URL.
    Open {
        #[command(flatten)]
        destination: Destination,
        /// Remote loopback port to open locally.
        remote_port: u16,
        /// Local port to bind (default 0, OS-assigned).
        #[arg(long, default_value_t = 0)]
        local_port: u16,
    },
    /// Share a local port with the remote host over a reverse forward.
    Share {
        #[command(flatten)]
        destination: Destination,
        /// Local `[host:]port` to expose on remote loopback.
        local: String,
        /// Remote loopback port to bind (default: same as local port).
        #[arg(long)]
        remote_port: Option<u16>,
    },
    /// Forward the local SSH agent (`$SSH_AUTH_SOCK`) to the remote host.
    SshAgent {
        #[command(flatten)]
        destination: Destination,
        /// Override the local SSH agent Unix socket path.
        #[arg(long, value_name = "PATH")]
        agent_socket: Option<PathBuf>,
    },
    /// List active forwards registered with a running `sg mux` daemon.
    Ls {
        /// Override the mux Unix socket path.
        #[arg(long, env = "SHELLGUARD_MUX", value_name = "PATH")]
        mux: Option<PathBuf>,
        /// Output JSON instead of a table.
        #[arg(long)]
        json: bool,
        /// Remote host (used when --mux is omitted).
        host: Option<String>,
    },
    /// Close one registered forward by numeric ID, or `all`.
    Close {
        /// Override the mux Unix socket path.
        #[arg(long, env = "SHELLGUARD_MUX", value_name = "PATH")]
        mux: Option<PathBuf>,
        /// Forward ID or `all`.
        target: String,
        /// Remote host (used when --mux is omitted).
        host: Option<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum WaitTarget {
    Exit,
    Prompt,
    Attention,
}

fn resolve_agent_socket(override_path: Option<PathBuf>) -> Result<PathBuf> {
    let path = match override_path {
        Some(p) => p,
        None => PathBuf::from(
            env::var_os("SSH_AUTH_SOCK").context("SSH_AUTH_SOCK not set; pass --agent-socket")?,
        ),
    };
    let meta = std::fs::symlink_metadata(&path)
        .with_context(|| format!("stat SSH agent socket {}", path.display()))?;
    use std::os::unix::fs::FileTypeExt;
    ensure!(
        meta.file_type().is_socket(),
        "{} is not a Unix domain socket",
        path.display()
    );
    Ok(path)
}

fn resolve_mux_socket(
    dir: &Path,
    explicit: Option<PathBuf>,
    host: Option<String>,
) -> Result<PathBuf> {
    match (explicit, host) {
        (Some(p), _) => Ok(p),
        (None, Some(h)) => {
            let addr = resolve(&h, None)?;
            Ok(mux::default_socket_path(dir, &addr.to_string()))
        }
        (None, None) => anyhow::bail!("specify --mux/--socket PATH or HOST"),
    }
}

impl ForwardCmd {
    fn run(self, dir: &Path) -> Result<()> {
        match self.action {
            ForwardAction::New {
                destination,
                mut local,
                remote,
            } => {
                local.extend(remote);
                ensure!(!local.is_empty(), "specify at least one -L or -R forward");
                let (link, user, identity) = destination.open_client(dir)?;
                forward::run_forward(link, &user, identity, local)
            }
            ForwardAction::Open {
                destination,
                remote_port,
                local_port,
            } => {
                ensure!(remote_port != 0, "remote port must be nonzero");
                let spec = forward::ForwardSpec::Local {
                    bind: SocketAddr::from(([127, 0, 0, 1], local_port)),
                    target: SocketAddr::from(([127, 0, 0, 1], remote_port)),
                };
                let (link, user, identity) = destination.open_client(dir)?;
                forward::run_forward(link, &user, identity, vec![spec])
            }
            ForwardAction::Share {
                destination,
                local,
                remote_port,
            } => {
                let target = forward::parse_local_endpoint(&local)?;
                let rport = remote_port.unwrap_or(target.port());
                ensure!(rport != 0, "remote port must be nonzero");
                let spec = forward::ForwardSpec::Remote {
                    bind: SocketAddr::from(([127, 0, 0, 1], rport)),
                    local_target: target,
                };
                let (link, user, identity) = destination.open_client(dir)?;
                forward::run_forward(link, &user, identity, vec![spec])
            }
            ForwardAction::SshAgent {
                destination,
                agent_socket,
            } => {
                let spec = forward::ForwardSpec::Agent {
                    agent_socket: resolve_agent_socket(agent_socket)?,
                };
                let (link, user, identity) = destination.open_client(dir)?;
                forward::run_forward(link, &user, identity, vec![spec])
            }
            ForwardAction::Ls { mux, json, host } => {
                let socket = resolve_mux_socket(dir, mux, host)?;
                let list = mux::list_forwards(&socket)?;
                if json {
                    println!("{}", serde_json::to_string(&list)?);
                } else if list.is_empty() {
                    println!("No active forwards");
                } else {
                    println!("ID    FORWARD");
                    for f in list {
                        println!("{:<4}  {}", f.id, f.description);
                    }
                }
                Ok(())
            }
            ForwardAction::Close { mux, target, host } => {
                let socket = resolve_mux_socket(dir, mux, host)?;
                let id = if target == "all" {
                    None
                } else {
                    Some(
                        target
                            .parse::<u64>()
                            .context("expected numeric ID or 'all'")?,
                    )
                };
                let closed = mux::close_forward(&socket, id)?;
                println!("closed {closed}");
                Ok(())
            }
        }
    }
}

/// CLI subcommand wrapper for `sg mux`.
#[derive(Args)]
struct MuxCmd {
    /// Override the Unix socket path.
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    action: MuxAction,
}

#[derive(Subcommand)]
enum MuxAction {
    /// Run the local transport multiplexer in the foreground.
    Start {
        #[command(flatten)]
        transport: Transport,
        /// Remote ShellGuard host (e.g. `10.0.0.42` or `host:51821`).
        #[arg(value_name = "HOST[:PORT]")]
        host: String,
        /// Server UDP port [default: 51821].
        #[arg(short, long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
    },
    /// Query status of a running mux daemon.
    Status {
        /// Output JSON instead of text.
        #[arg(long)]
        json: bool,
        /// Remote ShellGuard host (used when --socket is omitted).
        #[arg(value_name = "HOST[:PORT]")]
        host: Option<String>,
    },
    /// Request a running mux daemon to stop cleanly.
    Stop {
        /// Remote ShellGuard host (used when --socket is omitted).
        #[arg(value_name = "HOST[:PORT]")]
        host: Option<String>,
    },
}

impl MuxCmd {
    fn run(self, dir: &Path) -> Result<()> {
        match self.action {
            MuxAction::Start {
                transport,
                host,
                port,
            } => {
                let addr = resolve(&host, port)?;
                let socket_path = self
                    .socket
                    .unwrap_or_else(|| mux::default_socket_path(dir, &addr.to_string()));
                let link = transport.connect(dir, addr)?;
                eprintln!("sg: mux listening on {} for {addr}", socket_path.display());
                mux::serve(link, &socket_path)
            }
            MuxAction::Status { json, host } => {
                let socket_path = resolve_mux_socket(dir, self.socket, host)?;
                let info = mux::status(&socket_path)?;
                if json {
                    println!("{}", serde_json::to_string(&info)?);
                } else {
                    println!(
                        "pid={} connected={} clients={} forwards={}",
                        info.pid, info.connected, info.clients, info.forwards
                    );
                }
                Ok(())
            }
            MuxAction::Stop { host } => {
                let socket_path = resolve_mux_socket(dir, self.socket, host)?;
                mux::stop(&socket_path)
            }
        }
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
struct Transport {
    /// Require X25519 + ML-KEM-768 with ShellGuard framing on both ends.
    #[cfg(feature = "ml-kem")]
    #[arg(long)]
    ml_kem: bool,
}

impl Transport {
    fn protocol(&self) -> HandshakeProtocol {
        #[cfg(feature = "ml-kem")]
        if self.ml_kem {
            return HandshakeProtocol::TailscaleHybrid;
        }
        HandshakeProtocol::WireGuard
    }

    fn connect(&self, dir: &Path, addr: SocketAddr) -> Result<Link> {
        let socket = UdpSocket::bind(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        Link::new_with_protocol(
            socket,
            Some(addr),
            keys::secret(dir)?,
            keys::peer(dir)?,
            self.protocol(),
        )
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
        None => cli.login.run(&dir()?),
        Some(Command::Ssh(login)) => login.run(&dir()?),
        Some(Command::Sessions(destination)) => destination.run(&dir()?, SessionRequest::List),
        Some(Command::Cp(cp)) => cp.run(&dir()?),
        Some(Command::Forward(forward)) => forward.run(&dir()?),
        Some(Command::Mux(mux)) => mux.run(&dir()?),
        Some(Command::Capture {
            destination,
            session,
            vt,
            scrollback,
        }) => {
            let (link, user, identity) = destination.open_client(&dir()?)?;
            control::capture(link, &user, identity, session, !vt, scrollback)
        }
        Some(Command::Send {
            destination,
            session,
            text,
        }) => {
            use std::io::Read as _;
            let bytes = match text {
                Some(t) => t.into_bytes(),
                None => {
                    let mut buf = Vec::new();
                    io::stdin()
                        .take(shellguard_protocol::MAX_INPUT as u64 + 1)
                        .read_to_end(&mut buf)?;
                    buf
                }
            };
            let (link, user, identity) = destination.open_client(&dir()?)?;
            control::send_input(link, &user, identity, session, &bytes)
        }
        Some(Command::Wait {
            destination,
            session,
            until,
            timeout,
        }) => {
            use shellguard_protocol::control::{WaitKind, WaitOutcome};
            let kind = match until {
                WaitTarget::Exit => WaitKind::Exit,
                WaitTarget::Prompt => WaitKind::Prompt,
                WaitTarget::Attention => WaitKind::Attention,
            };
            let (link, user, identity) = destination.open_client(&dir()?)?;
            let outcome = control::wait_session(link, &user, identity, session, kind, timeout)?;
            if outcome == WaitOutcome::TimedOut {
                process::exit(124);
            }
            Ok(())
        }
        Some(Command::OpenUrl { url }) => control::open_url_emit(&url),
        Some(Command::Jobs(jobs)) => jobs.run(&dir()?),
        Some(Command::Init) => keys::init(&dir()?),
        Some(Command::Genkey { output }) => keys::genkey(output.as_deref()),
        Some(Command::Pubkey) => keys::pubkey(),
        Some(Command::Status) => keys::show(&dir()?),
        Some(Command::Ping {
            host,
            mux,
            transport,
        }) => {
            let addr = resolve(&host, None)?;
            let link = match mux {
                Some(ref path) => transport::ClientLink::from(mux::MuxClient::connect(path)?),
                None => transport::ClientLink::from(transport.connect(&dir()?, addr)?),
            };
            client::ping(link, addr, transport.protocol())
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
    fn handshake_selection() {
        let cli = Cli::try_parse_from(["sg", "host"]).unwrap();
        assert_eq!(
            cli.login.destination.transport.protocol(),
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
        for flag in ["-n", "--new"] {
            assert!(Cli::try_parse_from(["sg", flag, "host"]).is_err());
        }
        assert!(
            Cli::try_parse_from(["sg", "-x", "host"])
                .unwrap()
                .login
                .shared
        );
        assert!(
            Cli::try_parse_from(["sg", "-x", "--read-only", "host"])
                .unwrap()
                .login
                .read_only
        );
        assert!(
            Cli::try_parse_from(["sg", "-d", "-S", "build", "host"])
                .unwrap()
                .login
                .detach_start
        );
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

    #[test]
    fn forward_cp_and_mux_options() {
        assert!(Cli::try_parse_from(["sg", "-N", "-L", "8080:127.0.0.1:3000", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "-N", "-R", "9000:127.0.0.1:4000", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "-L", "8080:127.0.0.1:3000", "host"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "sg",
                "-N",
                "-S",
                "build",
                "-L",
                "8080:127.0.0.1:3000",
                "host"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["sg", "cp", "-r", "dir", "host:dest"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "cp", "only_one"]).is_err());
        assert!(Cli::try_parse_from(["sg", "forward", "open", "host", "3000"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "forward", "share", "host", "3000"]).is_ok());
        assert!(
            Cli::try_parse_from(["sg", "forward", "new", "-L", "8080:127.0.0.1:3000", "host"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["sg", "mux", "start", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "mux", "stop", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "mux", "status", "--json", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "forward", "ls", "--json", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "forward", "close", "all", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "forward", "ssh-agent", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "-A", "-N", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "-d", "-S", "work", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "-x", "--read-only", "-S", "work", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "--read-only", "host"]).is_err());
        assert!(
            Cli::try_parse_from(["sg", "capture", "-S", "work", "--scrollback", "50", "host"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["sg", "send", "-S", "work", "host", "ls\n"]).is_ok());
        assert!(
            Cli::try_parse_from(["sg", "wait", "-S", "work", "--until", "prompt", "host"]).is_ok()
        );
        assert!(Cli::try_parse_from(["sg", "open-url", "https://example.com"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "-L", "8080:/run/app.sock", "host"]).is_ok());
        assert!(Cli::try_parse_from(["sg", "-R", "/run/r.sock:127.0.0.1:8080", "host"]).is_ok());
    }
}
