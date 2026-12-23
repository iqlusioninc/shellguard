//! Run the Unix end of a ShellGuard session.
//!
//! Open a shell with `sg -S build host`, run `make`, detach with `Ctrl-]`,
//! then return with `sg -r -S build host`. Who read the compiler's output
//! while your laptop was asleep? The listener kept draining a pseudoterminal
//! (PTY) into a terminal emulator. The next client can ask for the current
//! screen even though it missed every line of the build log.
//!
//! # Follow the first keystroke
//!
//! 1. [Startup](fn@main) selects one Unix account, paired devices, and a
//!    trusted user CA. In [the event loop](server::serve), a successful
//!    ping demonstrates a working transport. Opening a shell takes a
//!    [separate, signed request](handshake).
//! 2. [Admission](server::Sessions::login) checks whose shells are present
//!    and which operation the user signed. For a new shell, the
//!    [terminal](terminal::Terminal) keeps the PTY master. A [worker]
//!    starts the shell on the other end and reports launch over a separate
//!    socket. The listener can now welcome the viewer.
//! 3. [Session state](shellguard_server::session::Session) tracks exactly
//!    how many input bytes the PTY accepted. If the write stops halfway,
//!    the daemon can retry the suffix. The viewer asks for [screen
//!    updates](shellguard_protocol::display::Screens) independently.
//! 4. The [reply path](reply) ties each response to its WireGuard handshake.
//!    On rekey, [handover] can keep this attachment and its input sequence.
//!    After detach, resuming means a fresh login to the same running shell.
//!
//! For the complete log, use a [piped command](exec). Each output stream
//! has its own byte offsets, so the client can account for every byte it
//! writes. The experimental `--jobs` listener also tracks a signed
//! operation across separate requests to reserve, start, and inspect it.
//!
//! # What belongs here?
//!
//! The [portable server](shellguard_server) decides what can happen next.
//! This binary supplies the clocks, keys, worker processes, and Unix I/O.
//! With an ordinary listener, the shell runs as the daemon's own user and
//! can read its keys. Use an isolated test account and disposable keys.
//! The Linux `privsep` experiment needs [separately provisioned services][vm].
//!
//! [vm]: https://github.com/iqlusioninc/shellguard/blob/main/sgd/tests/privsep.md

mod exec;
mod handover;
mod handshake;
mod pipe_worker;
mod reply;
mod server;
#[cfg(target_os = "linux")]
mod slot;
mod terminal;
mod tunnel_worker;
mod verifier;
mod worker;

use std::{
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use nix::unistd::Uid;
use shellguard_protocol::{
    Link, account,
    auth::{Authority, Owner},
    config_dir, keys,
};

/// Serve ShellGuard terminals and commands under a fixed unprivileged account.
#[derive(Parser)]
#[command(name = "sgd", version)]
struct Cli {
    /// Directory containing local keys and the peer pin [default: ~/.config/shellguard].
    #[arg(long, global = true, env = "SHELLGUARD_DIR", value_name = "DIR")]
    config_dir: Option<PathBuf>,
    /// Require X25519 + ML-KEM-768 with ShellGuard framing on both ends.
    #[cfg(feature = "ml-kem")]
    #[arg(long)]
    ml_kem: bool,
    /// Run the opt-in jobs experiment for one operation instead of ordinary logins.
    #[arg(long)]
    jobs: bool,
    /// Pin the job owner's SHA256 fingerprint even before the first window.
    /// Required with --status-reader in ordinary mode. Privsep uses --subject.
    #[arg(long, requires = "jobs", value_name = "FINGERPRINT")]
    job_owner: Option<Owner>,
    /// Allow this distinct certified key to read coarse job status only.
    #[arg(long, requires_all = ["jobs", "status_seconds"], value_name = "FINGERPRINT")]
    status_reader: Option<Owner>,
    /// Status grant lifetime from job claim, in seconds (1..=86400).
    #[arg(long, requires = "status_reader", value_parser = clap::value_parser!(u32).range(1..=86400))]
    status_seconds: Option<u32>,
    /// Allow this distinct certified key to observe job output read-only.
    #[arg(long, requires_all = ["jobs", "observe_seconds"], value_name = "FINGERPRINT")]
    output_observer: Option<Owner>,
    /// Output observer grant lifetime from job claim, in seconds (1..=86400).
    #[arg(long, requires = "output_observer", value_parser = clap::value_parser!(u32).range(1..=86400))]
    observe_seconds: Option<u32>,
    /// Only expose output collected by the listener after the first successful join.
    #[arg(long, requires = "output_observer")]
    observe_live: bool,
    /// Bounded FIFO retention per output stream for the observer (960..=1048576).
    #[arg(long, requires = "output_observer", default_value_t = 65536, value_parser = clap::value_parser!(u32).range(960..=1_048_576))]
    observe_bytes: u32,
    /// Additional pinned peer WireGuard public key files (up to 15 extra peers).
    /// All devices share the same account and login policy. Unavailable with privsep.
    #[arg(long = "extra-peer", value_name = "PATH")]
    extra_peer: Vec<PathBuf>,
    /// Accept OSC 7577 resume hints for this exact program ID. Repeat to
    /// allow more IDs. Ordinary PTYs only. This never launches a program.
    #[arg(long, value_name = "ID", value_parser = resume_id)]
    resume_allow: Vec<String>,
    /// Allow local port forwarding (`-L`) to this exact `IP:PORT`. Repeatable.
    #[arg(long, value_name = "IP:PORT")]
    allow_forward: Vec<SocketAddr>,
    /// Allow local port forwarding (`-L`) to any loopback address.
    #[arg(long)]
    allow_loopback_forward: bool,
    /// Allow reverse port forwarding (`-R`) to bind this exact `IP:PORT`. Repeatable.
    #[arg(long, value_name = "IP:PORT")]
    allow_reverse_forward: Vec<SocketAddr>,
    /// Allow reverse port forwarding (`-R`) to bind any loopback address.
    #[arg(long)]
    allow_loopback_reverse_forward: bool,
    /// Allow local Unix socket forwarding (`-L`) to this exact absolute path. Repeatable.
    #[arg(long, value_name = "PATH")]
    allow_unix_forward: Vec<shellguard_protocol::tunnel::SocketPath>,
    /// Allow reverse Unix socket forwarding (`-R`) to bind this exact absolute path. Repeatable.
    #[arg(long, value_name = "PATH")]
    allow_unix_reverse_forward: Vec<shellguard_protocol::tunnel::SocketPath>,
    /// Allow gated SSH agent forwarding (`ForwardKind::Agent`) bound to this socket path.
    #[arg(long, value_name = "PATH")]
    allow_agent_forward: Option<shellguard_protocol::tunnel::SocketPath>,
    /// Forward write-only OSC 52 clipboard updates from ordinary PTYs over SGC.
    #[arg(long)]
    allow_clipboard: bool,
    /// Forward validated http(s):// OSC 7578 open-url notifications over SGC.
    #[arg(long)]
    allow_open_url: bool,
    /// UDP endpoint on this host. Bind the internal address for subnet routing.
    #[arg(long, default_value = "127.0.0.1:51821")]
    listen: SocketAddr,
    /// OpenSSH user CA public key [default: DIR/user_ca.pub].
    ///
    /// The CA can use any algorithm listed by `sg --help`, independently
    /// of the user key. Bare Ed25519 and P-384 CAs are not post-quantum secure.
    #[arg(long)]
    user_ca: Option<PathBuf>,
    /// Prevent privilege gains through exec in Linux jobs.
    ///
    /// Set false only by local policy. An inherited restriction cannot be
    /// cleared. Configure the privsep listener and worker identically. The
    /// listener and monitor themselves always run with no_new_privs.
    #[cfg(target_os = "linux")]
    #[arg(long, global = true, action = clap::ArgAction::Set, default_value_t = true)]
    no_new_privs: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

fn resume_id(id: &str) -> Result<String, &'static str> {
    if shellguard_protocol::signals::valid_program_id(id) {
        Ok(id.to_owned())
    } else {
        Err("expected an opaque program ID without a path or arguments")
    }
}

impl Cli {
    fn validate_resume_allow(&self) -> Result<()> {
        ensure!(
            self.resume_allow.is_empty() || self.command.is_none(),
            "--resume-allow requires an ordinary listener"
        );
        Ok(())
    }

    fn forward_policy(&self) -> Result<server::ForwardPolicy> {
        let policy = server::ForwardPolicy {
            allow_local: self.allow_forward.clone(),
            allow_loopback_local: self.allow_loopback_forward,
            allow_remote: self.allow_reverse_forward.clone(),
            allow_loopback_remote: self.allow_loopback_reverse_forward,
            allow_local_unix: self.allow_unix_forward.clone(),
            allow_remote_unix: self.allow_unix_reverse_forward.clone(),
            allow_agent: self.allow_agent_forward,
        };
        if policy.enabled() {
            ensure!(
                self.command.is_none() && !self.jobs,
                "port forwarding flags require an ordinary non-jobs listener"
            );
        }
        Ok(policy)
    }

    fn aux_policy(&self) -> Result<server::AuxPolicy> {
        let policy = server::AuxPolicy {
            allow_clipboard: self.allow_clipboard,
            allow_open_url: self.allow_open_url,
        };
        if policy.allow_clipboard || policy.allow_open_url {
            ensure!(
                self.command.is_none() && !self.jobs,
                "--allow-clipboard and --allow-open-url require an ordinary non-jobs listener"
            );
        }
        Ok(policy)
    }

    /// Select one transport before reading any network data. Compiling in
    /// the hybrid handshake still leaves the ordinary handshake as default.
    fn protocol(&self) -> shellguard_protocol::HandshakeProtocol {
        use shellguard_protocol::HandshakeProtocol;

        #[cfg(feature = "ml-kem")]
        if self.ml_kem {
            return HandshakeProtocol::TailscaleHybrid;
        }
        HandshakeProtocol::WireGuard
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create local WireGuard keys, print the public key, and exit.
    Init,
    /// Run a privilege-separated listener for one shell or command.
    ///
    /// The service manager must provision a worker on stdin and a
    /// deadline monitor on stdout under separate unprivileged accounts.
    #[cfg(target_os = "linux")]
    Privsep {
        /// Dedicated monitor account. Provide the private socket on stdout.
        #[arg(long)]
        monitor: String,
        /// Canonical Unix account of the already running worker.
        #[arg(long)]
        login: String,
        /// Enrolled OpenSSH SHA256 fingerprint of the user key.
        #[arg(long)]
        subject: Owner,
        /// Dedicated supplementary group shared only with this worker.
        #[arg(long)]
        tty_gid: u32,
    },
    /// Wait for one launch from the provisioned listener on stdin.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    SlotWorker {
        /// Canonical Unix account of the listener.
        #[arg(long)]
        listener: String,
        /// Dedicated supplementary group shared only with this listener.
        #[arg(long)]
        tty_gid: u32,
    },
    /// Guard one preassigned unit by exiting when its absolute deadline expires.
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    SlotMonitor {
        /// Listener account on the private socket passed as stdin.
        #[arg(long)]
        listener: String,
        /// Lifetime ceiling from monitor startup, including idle time.
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..))]
        max_seconds: u32,
    },
    // Private entry point. The daemon supplies a socket and a PTY. Keep
    // the normal UID checks ahead of dispatch, even for local invocation.
    #[command(hide = true)]
    PtyWorker {
        #[arg(long)]
        interactive: bool,
        #[arg(long)]
        valid_after: u64,
        #[arg(long)]
        valid_before: u64,
    },
    #[command(hide = true)]
    PipeWorker,
    #[command(hide = true)]
    TunnelWorker,
    #[command(hide = true)]
    FsSend {
        #[arg(short = 'r', long)]
        recursive: bool,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    #[command(hide = true)]
    FsRecv {
        #[arg(long)]
        multi: bool,
        dest: PathBuf,
    },
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    PipeExec,
}

// This is a per-thread, irreversible flag. Install it before creating any
// threads or parsing requests, including on a freshly invoked worker.
#[cfg(target_os = "linux")]
fn restrict_exec(required: bool) -> Result<()> {
    use nix::unistd::{getresgid, getresuid};
    use rustix::thread::{capabilities, no_new_privs, set_no_new_privs};

    if required {
        set_no_new_privs(true).context("set no_new_privs")?;
    }
    ensure!(
        no_new_privs()? == required,
        "no_new_privs does not match local policy (an inherited flag cannot be cleared)"
    );
    let uid = getresuid()?;
    let gid = getresgid()?;
    ensure!(
        uid.real == uid.effective
            && uid.real == uid.saved
            && gid.real == gid.effective
            && gid.real == gid.saved,
        "sgd refuses changed or saved credentials"
    );
    let caps = capabilities(None)?;
    ensure!(
        caps.effective.is_empty() && caps.permitted.is_empty() && caps.inheritable.is_empty(),
        "sgd requires empty process capability sets"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ObserverConfig {
    subject: Owner,
    lifetime: Duration,
    live_only: bool,
    max_bytes: usize,
}

/// Local enrollment for the experimental jobs listener.
///
/// The owner may operate the job. A separately enrolled reader has a
/// time-limited view of coarse status. Enabling that second identity
/// requires pinning the first so that their roles are unambiguous even
/// before anyone submits work.
#[derive(Debug, Default, Eq, PartialEq)]
struct JobPolicy {
    owner: Option<Owner>,
    reader: Option<(Owner, Duration)>,
    observer: Option<ObserverConfig>,
}

impl Cli {
    fn job_policy(&self) -> Result<JobPolicy> {
        let owner = match &self.command {
            None => self.job_owner,
            #[cfg(target_os = "linux")]
            Some(Command::Privsep { subject, .. }) => {
                ensure!(
                    self.job_owner.is_none(),
                    "privsep uses --subject for the job owner"
                );
                Some(*subject)
            }
            _ => {
                ensure!(
                    self.job_owner.is_none()
                        && self.status_reader.is_none()
                        && self.output_observer.is_none(),
                    "job policy requires a listener"
                );
                None
            }
        };
        ensure!(
            owner.is_none_or(|key| key.is_sha256()),
            "expected a SHA256 subject fingerprint"
        );
        let reader = if let Some(subject) = self.status_reader {
            let pin = owner.context("--status-reader requires --job-owner")?;
            ensure!(
                subject.is_sha256() && subject != pin,
                "expected a distinct SHA256 reader fingerprint"
            );
            let seconds = self.status_seconds.context("missing status lifetime")?;
            Some((subject, Duration::from_secs(seconds.into())))
        } else {
            None
        };
        let observer = if let Some(subject) = self.output_observer {
            let pin = owner.context("--output-observer requires --job-owner")?;
            ensure!(
                subject.is_sha256() && subject != pin,
                "expected a distinct SHA256 observer fingerprint"
            );
            let seconds = self.observe_seconds.context("missing observer lifetime")?;
            Some(ObserverConfig {
                subject,
                lifetime: Duration::from_secs(seconds.into()),
                live_only: self.observe_live,
                max_bytes: self.observe_bytes as usize,
            })
        } else {
            None
        };
        Ok(JobPolicy {
            owner,
            reader,
            observer,
        })
    }

    fn validate_extra_peer(&self) -> Result<()> {
        if !self.extra_peer.is_empty() {
            ensure!(
                self.command.is_none(),
                "--extra-peer requires an ordinary listener"
            );
            ensure!(
                self.extra_peer.len() < shellguard_protocol::MAX_PEERS,
                "too many --extra-peer entries (max {})",
                shellguard_protocol::MAX_PEERS - 1
            );
        }
        Ok(())
    }
}

/// Establish the process role before opening the listener's key files.
///
/// Several cooperating processes enter through this binary. The service
/// manager or a local parent chooses the role. Only a listener goes on to
/// bind a UDP socket and admit remote operations.
fn main() -> Result<()> {
    let cli = Cli::parse();
    cli.validate_resume_allow()?;
    let forward_policy = cli.forward_policy()?;
    let aux_policy = cli.aux_policy()?;
    let policy = cli.job_policy()?;
    cli.validate_extra_peer()?;

    // Apply the local execution policy even when a helper was invoked
    // directly. In privsep the listener and monitor keep their restriction
    // independently of the policy chosen for the worker's children.
    #[cfg(target_os = "linux")]
    restrict_exec(
        cli.no_new_privs
            || matches!(
                cli.command,
                Some(Command::Privsep { .. } | Command::SlotMonitor { .. } | Command::Init)
            ),
    )?;
    let uid = Uid::effective();
    ensure!(
        !uid.is_root() && Uid::current() == uid,
        "sgd requires an unprivileged Unix account"
    );

    // Do this before dispatch. Both kinds of worker also own child waits.
    worker::keep_exit_status()?;

    // Helpers inherit a private control channel on fd 0. Return here so
    // a helper never proceeds to initialize the network peer.
    if let Some(Command::PtyWorker {
        interactive,
        valid_after,
        valid_before,
    }) = cli.command
    {
        return worker::run(interactive, handshake::Validity(valid_after..valid_before));
    }
    if matches!(cli.command, Some(Command::PipeWorker)) {
        return pipe_worker::run();
    }
    if matches!(cli.command, Some(Command::TunnelWorker)) {
        return tunnel_worker::run();
    }
    if let Some(Command::FsSend { recursive, paths }) = &cli.command {
        let mut out = std::io::stdout().lock();
        return shellguard_protocol::fs::send_paths(paths, *recursive, &mut out);
    }
    if let Some(Command::FsRecv { multi, dest }) = &cli.command {
        let mut input = std::io::stdin().lock();
        return shellguard_protocol::fs::recv_archive(dest, *multi, &mut input);
    }
    #[cfg(target_os = "linux")]
    if matches!(cli.command, Some(Command::PipeExec)) {
        return pipe_worker::launch::exec();
    }
    #[cfg(target_os = "linux")]
    if let Some(Command::SlotMonitor {
        listener,
        max_seconds,
    }) = &cli.command
    {
        return slot::monitor::run(listener, *max_seconds);
    }
    #[cfg(target_os = "linux")]
    if let Some(Command::SlotWorker { listener, tty_gid }) = &cli.command {
        return slot::run(listener, *tty_gid, cli.no_new_privs);
    }

    let protocol = cli.protocol();
    let dir = config_dir(cli.config_dir)?;
    if matches!(cli.command, Some(Command::Init)) {
        return keys::init(&dir);
    }

    // Freeze the mapping from the certified principal to a local account.
    // Ordinary jobs inherit our UID. A split listener can only use the
    // fixed worker that the manager provisioned for this account.
    worker::close_on_exec()?;
    #[cfg(target_os = "linux")]
    let mode = if matches!(cli.command, Some(Command::Privsep { .. })) {
        "privsep"
    } else {
        "ordinary"
    };
    let (user, mut sessions) = match cli.command {
        #[cfg(target_os = "linux")]
        Some(Command::Privsep {
            monitor,
            login,
            subject,
            tty_gid,
        }) => {
            let slot = slot::Slot::connect(&login, tty_gid, cli.no_new_privs, &monitor)?;
            (login, server::Sessions::split(subject, slot))
        }
        None => (
            account()?,
            server::Sessions::ordinary_with_policies(cli.resume_allow, forward_policy, aux_policy),
        ),
        _ => anyhow::bail!("invalid listener mode"),
    };

    if cli.jobs {
        let reader = policy.reader;
        let observer = policy.observer;
        sessions.enable_jobs(policy)?;
        if let Some((_, lifetime)) = reader {
            eprintln!(
                "sgd: status reader enabled for {}s from claim, SIGUSR1 revokes",
                lifetime.as_secs()
            );
        }
        if let Some(obs) = observer {
            eprintln!(
                "sgd: output observer enabled for {}s from claim (live_only={}, retain={}B), SIGUSR1 revokes",
                obs.lifetime.as_secs(),
                obs.live_only,
                obs.max_bytes
            );
        }
        eprintln!("sgd: experimental jobs listener, one operation per instance");
    }

    // The CA verifies user requests. The device pin authenticates the
    // transport. Leave the UDP return address unset until the transport
    // learns where it can reach that peer.
    let authority = Authority::load(&cli.user_ca.unwrap_or_else(|| dir.join("user_ca.pub")))?;
    let socket = UdpSocket::bind(cli.listen).with_context(|| format!("bind {}", cli.listen))?;
    let bound = socket.local_addr()?;
    let secret = keys::secret(&dir)?;
    let mut peers = vec![keys::peer(&dir)?];
    for path in &cli.extra_peer {
        let key = keys::peer_file(path)?;
        ensure!(
            !peers.contains(&key),
            "duplicate peer key in {}",
            path.display()
        );
        peers.push(key);
    }
    let link = if peers.len() == 1 {
        Link::new_with_protocol(socket, None, secret, peers[0], protocol)?
    } else {
        Link::new_server_with_peers(socket, secret, &peers, protocol)?
    };

    #[cfg(target_os = "linux")]
    eprintln!(
        "Listening on {bound} for {user} (mode={mode}, job no_new_privs={})",
        cli.no_new_privs
    );
    #[cfg(not(target_os = "linux"))]
    eprintln!("Listening on {bound} for {user}");
    server::serve(link.into(), authority, &user, sessions)
}

#[test]
fn handshake_selection() {
    use shellguard_protocol::HandshakeProtocol;

    let cli = Cli::try_parse_from(["sgd"]).unwrap();
    assert_eq!(cli.protocol(), HandshakeProtocol::WireGuard);
    let hybrid = Cli::try_parse_from(["sgd", "--ml-kem"]);
    #[cfg(feature = "ml-kem")]
    assert_eq!(
        hybrid.unwrap().protocol(),
        HandshakeProtocol::TailscaleHybrid
    );
    #[cfg(not(feature = "ml-kem"))]
    assert!(hybrid.is_err());
}

#[test]
fn extra_peer_is_repeatable() {
    let cli = Cli::try_parse_from([
        "sgd",
        "--extra-peer",
        "/etc/shellguard/peer-b.pub",
        "--extra-peer",
        "/etc/shellguard/peer-c.pub",
    ])
    .unwrap();
    assert_eq!(
        cli.extra_peer,
        vec![
            PathBuf::from("/etc/shellguard/peer-b.pub"),
            PathBuf::from("/etc/shellguard/peer-c.pub"),
        ]
    );
}

#[test]
fn forward_policy_is_default_deny_and_ordinary_only() {
    let default_cli = Cli::try_parse_from(["sgd"]).unwrap();
    assert!(!default_cli.forward_policy().unwrap().enabled());

    let enabled = Cli::try_parse_from([
        "sgd",
        "--allow-loopback-forward",
        "--allow-forward",
        "127.0.0.1:3000",
        "--allow-loopback-reverse-forward",
        "--allow-reverse-forward",
        "127.0.0.1:8080",
        "--allow-unix-forward",
        "/tmp/app.sock",
        "--allow-agent-forward",
        "/tmp/agent.sock",
        "--allow-clipboard",
        "--allow-open-url",
    ])
    .unwrap();
    let policy = enabled.forward_policy().unwrap();
    assert!(policy.enabled());
    assert!(policy.allow_loopback_local && policy.allow_loopback_remote);
    assert_eq!(policy.allow_local.len(), 1);
    assert_eq!(policy.allow_remote.len(), 1);
    assert_eq!(policy.allow_local_unix.len(), 1);
    assert!(policy.allow_agent.is_some());
    let aux = enabled.aux_policy().unwrap();
    assert!(aux.allow_clipboard && aux.allow_open_url);

    let jobs_conflict = Cli::try_parse_from(["sgd", "--jobs", "--allow-loopback-forward"]).unwrap();
    assert!(jobs_conflict.forward_policy().is_err());
    let aux_conflict = Cli::try_parse_from(["sgd", "--jobs", "--allow-clipboard"]).unwrap();
    assert!(aux_conflict.aux_policy().is_err());

    #[cfg(target_os = "linux")]
    {
        let fp = shellguard_protocol::auth::Owner::Sha256([1; 32]).to_string();
        let privsep_conflict = Cli::try_parse_from([
            "sgd",
            "--allow-loopback-forward",
            "privsep",
            "--monitor",
            "mon",
            "--login",
            "alice",
            "--subject",
            &fp,
            "--tty-gid",
            "1000",
        ])
        .unwrap();
        assert!(privsep_conflict.forward_policy().is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn output_observer_requires_explicit_scoped_enrollment() {
        let owner = Owner::Sha256([1; 32]).to_string();
        let observer = Owner::Sha256([3; 32]).to_string();
        let args = [
            "sgd",
            "--jobs",
            "--output-observer",
            &observer,
            "--observe-seconds",
            "60",
        ];
        let parse =
            |extra: &[&str]| Cli::try_parse_from(args.iter().copied().chain(extra.iter().copied()));
        assert!(parse(&[]).unwrap().job_policy().is_err());
        assert!(
            parse(&["--job-owner", &observer])
                .unwrap()
                .job_policy()
                .is_err()
        );
        let ok = parse(&[
            "--job-owner",
            &owner,
            "--observe-live",
            "--observe-bytes",
            "4096",
        ])
        .unwrap()
        .job_policy()
        .unwrap();
        let cfg = ok.observer.unwrap();
        assert!(cfg.live_only);
        assert_eq!(cfg.max_bytes, 4096);
        assert_eq!(cfg.lifetime, Duration::from_secs(60));
        assert!(
            Cli::try_parse_from(args.iter().copied().chain([
                "--job-owner",
                &owner,
                "--observe-bytes",
                "959"
            ]))
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "sgd",
                "--output-observer",
                &observer,
                "--observe-seconds",
                "60"
            ])
            .is_err()
        );
    }

    #[test]
    fn resume_hints_require_explicit_local_ids_and_an_ordinary_listener() {
        assert!(
            Cli::try_parse_from(["sgd"])
                .unwrap()
                .resume_allow
                .is_empty()
        );
        let args = ["sgd", "--resume-allow", "demo", "--resume-allow", "second"];
        let cli = Cli::try_parse_from(args).unwrap();
        assert_eq!(cli.resume_allow, ["demo", "second"]);
        assert!(cli.validate_resume_allow().is_ok());
        for id in [
            "",
            "/tmp/untrusted/demo",
            "../demo",
            "demo --arg",
            "demo:cwd=tmp",
            &"x".repeat(65),
        ] {
            assert!(Cli::try_parse_from(["sgd", "--resume-allow", id]).is_err());
        }
        let owner = Owner::Sha256([1; 32]).to_string();
        let commands: &[&[&str]] = &[
            &["init"],
            &[
                "privsep",
                "--login",
                "alice",
                "--subject",
                &owner,
                "--tty-gid",
                "42",
                "--monitor",
                "monitor",
            ],
            &["slot-worker", "--listener", "guard", "--tty-gid", "42"],
            &["slot-monitor", "--listener", "guard", "--max-seconds", "60"],
            &["pty-worker", "--valid-after", "1", "--valid-before", "2"],
            &["pipe-worker"],
            &["pipe-exec"],
        ];
        for command in commands {
            let cli = Cli::try_parse_from(args.into_iter().chain(command.iter().copied())).unwrap();
            assert!(cli.validate_resume_allow().is_err());
        }
    }

    #[test]
    fn status_reader_requires_explicit_scoped_enrollment() {
        let owner = Owner::Sha256([1; 32]).to_string();
        let reader = Owner::Sha256([2; 32]).to_string();
        let args = [
            "sgd",
            "--jobs",
            "--status-reader",
            &reader,
            "--status-seconds",
            "60",
        ];
        let parse =
            |extra: &[&str]| Cli::try_parse_from(args.iter().copied().chain(extra.iter().copied()));
        assert!(parse(&[]).unwrap().job_policy().is_err());
        assert!(
            parse(&["--job-owner", &reader])
                .unwrap()
                .job_policy()
                .is_err()
        );
        assert!(
            parse(&["--job-owner", &owner, "init"])
                .unwrap()
                .job_policy()
                .is_err()
        );
        let ordinary = parse(&["--job-owner", &owner])
            .unwrap()
            .job_policy()
            .unwrap();
        assert!(ordinary.reader.is_some());
        let solo = Cli::try_parse_from(["sgd", "--jobs", "--job-owner", &owner])
            .unwrap()
            .job_policy()
            .unwrap();
        assert_eq!(solo.owner, ordinary.owner);
        assert!(solo.reader.is_none());
        let privsep = [
            "privsep",
            "--login",
            "alice",
            "--subject",
            &owner,
            "--tty-gid",
            "42",
            "--monitor",
            "watcher",
        ];
        assert_eq!(ordinary, parse(&privsep).unwrap().job_policy().unwrap());
        assert!(
            parse(&[&["--job-owner", &owner][..], &privsep].concat())
                .unwrap()
                .job_policy()
                .is_err()
        );
        assert!(Cli::try_parse_from(&args[..4]).is_err());
        assert!(
            Cli::try_parse_from(["sgd", "--status-reader", &reader, "--status-seconds", "60"])
                .is_err()
        );
        for invalid in ["0", "86401"] {
            assert!(Cli::try_parse_from(args[..5].iter().copied().chain([invalid])).is_err());
        }
    }

    #[test]
    fn privsep_is_explicit_and_helpers_are_hidden() {
        use clap::CommandFactory;

        let cli = Cli::command();
        let visible = cli
            .get_subcommands()
            .filter(|command| !command.is_hide_set())
            .map(|command| command.get_name())
            .collect::<Vec<_>>();
        assert_eq!(visible, ["init", "privsep"]);
        assert!(Cli::try_parse_from(["sgd"]).unwrap().command.is_none());
        assert!(Cli::try_parse_from(["sgd", "privsep"]).is_err());
        let subject = shellguard_protocol::auth::Owner::Sha256([1; 32]).to_string();
        let cli = Cli::try_parse_from([
            "sgd",
            "privsep",
            "--login",
            "alice",
            "--subject",
            &subject,
            "--tty-gid",
            "42",
            "--monitor",
            "timer",
        ])
        .unwrap();
        assert!(matches!(cli.command, Some(Command::Privsep { .. })));
        assert!(cli.no_new_privs);
    }

    #[test]
    fn no_new_privs_defaults_on_and_requires_an_explicit_value() {
        assert!(Cli::try_parse_from(["sgd"]).unwrap().no_new_privs);
        assert!(
            Cli::try_parse_from(["sgd", "--no-new-privs=true"])
                .unwrap()
                .no_new_privs
        );
        assert!(
            !Cli::try_parse_from(["sgd", "--no-new-privs=false"])
                .unwrap()
                .no_new_privs
        );
        for arg in ["--no-new-privs", "--no-new-privs=maybe"] {
            assert!(Cli::try_parse_from(["sgd", arg]).is_err());
        }
        let args = [
            "sgd",
            "slot-worker",
            "--listener",
            "guard",
            "--tty-gid",
            "42",
        ];
        assert!(Cli::try_parse_from(args).unwrap().no_new_privs);
        assert!(
            !Cli::try_parse_from(args.into_iter().chain(["--no-new-privs=false"]))
                .unwrap()
                .no_new_privs
        );
    }

    #[test]
    fn extra_peer_rejected_on_privsep_and_helpers() {
        let subject = Owner::Sha256([1; 32]).to_string();

        // Permitted on ordinary listener
        let ordinary = Cli::try_parse_from(["sgd", "--extra-peer", "/etc/sg/b.pub"]).unwrap();
        assert!(ordinary.validate_extra_peer().is_ok());

        // Privsep enrollment authorizes a single device.
        let privsep = Cli::try_parse_from([
            "sgd",
            "--extra-peer",
            "/etc/sg/b.pub",
            "privsep",
            "--login",
            "alice",
            "--subject",
            &subject,
            "--tty-gid",
            "42",
            "--monitor",
            "watcher",
        ])
        .unwrap();
        assert!(privsep.validate_extra_peer().is_err());

        // Rejected on all non-listener subcommands
        let helpers: &[&[&str]] = &[
            &["init"],
            &["slot-worker", "--listener", "guard", "--tty-gid", "42"],
            &["slot-monitor", "--listener", "guard", "--max-seconds", "60"],
            &[
                "pty-worker",
                "--interactive",
                "--valid-after",
                "1",
                "--valid-before",
                "2",
            ],
            &["pipe-worker"],
            &["pipe-exec"],
        ];
        for sub in helpers {
            let cli = Cli::try_parse_from(
                ["sgd", "--extra-peer", "/etc/sg/b.pub"]
                    .into_iter()
                    .chain(sub.iter().copied()),
            )
            .unwrap();
            let err = cli.validate_extra_peer().unwrap_err();
            assert!(
                err.to_string()
                    .contains("--extra-peer requires an ordinary listener"),
                "unexpected error for {sub:?}: {err}"
            );
        }
    }
}
