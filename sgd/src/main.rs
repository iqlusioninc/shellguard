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
//! 1. [Startup](fn@main) selects one Unix account, a paired device, and a
//!    trusted user CA. In [the event loop](server::serve), a successful
//!    ping demonstrates a working transport. Opening a shell takes a
//!    [separate, signed request](handshake).
//! 2. [Admission](server::Sessions::login) checks whose shells are present
//!    and which operation the user signed. For a new shell, the
//!    terminal adapter keeps the PTY master. A [worker]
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
//! The `privsep` experiment needs [separately provisioned services][vm].
//!
//! [vm]: https://github.com/iqlusioninc/shellguard/blob/main/sgd/tests/privsep.md

mod exec;
mod handover;
mod handshake;
#[cfg_attr(windows, path = "pipe_worker/windows.rs")]
mod pipe_worker;
#[cfg_attr(windows, path = "reactor/windows.rs")]
mod reactor;
mod reply;
mod server;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[cfg_attr(windows, path = "slot/windows.rs")]
mod slot;
#[cfg(any(target_os = "macos", windows, all(test, target_os = "linux")))]
#[cfg_attr(target_os = "linux", allow(dead_code))]
#[cfg_attr(windows, path = "supervisor/windows.rs")]
mod supervisor;
mod verification;
#[cfg_attr(windows, path = "worker/windows.rs")]
mod worker;

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
#[cfg(unix)]
use nix::unistd::Uid;
use shellguard_protocol::{
    Peer, Timestamp, account,
    auth::{Authority, Owner},
    config_dir, keys,
};

/// Serve ShellGuard terminals and commands under a fixed unprivileged account.
#[derive(Parser)]
#[command(name = "sgd", version)]
struct Cli {
    /// Directory containing local keys and the peer pin
    #[cfg_attr(unix, doc = "[default: ~/.config/shellguard].")]
    #[cfg_attr(windows, doc = "[default: %LOCALAPPDATA%\\shellguard].")]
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
    /// Required with --status-reader or --output-observer in ordinary mode.
    /// Privsep uses --subject.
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
    /// Retain up to this many primary-screen rows per PTY (0 disables, maximum 4096).
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=4096))]
    scrollback_lines: u16,
    /// Accept OSC 7577 resume hints for this exact program ID. Repeat to
    /// allow more IDs. Ordinary PTYs only. This never launches a program.
    #[arg(long, value_name = "ID", value_parser = resume_id)]
    resume_allow: Vec<String>,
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
    /// Approve one certified network service without shell or job access.
    #[cfg(feature = "network")]
    Network(shellguard_network::Service),
    /// Create local WireGuard keys, print the public key, and exit.
    Init,
    /// Revoke the status reader and output observer of a running listener.
    #[cfg(windows)]
    Revoke {
        /// Process ID of a --jobs listener under this account.
        #[arg(long)]
        pid: u32,
    },
    /// Run a privilege-separated listener for one shell or command.
    ///
    /// The service manager must provision a worker on stdin and a
    /// deadline monitor on stdout under separate unprivileged accounts.
    /// On Windows only `sgd supervise` can start this.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Privsep {
        /// Dedicated monitor account. Provide the private socket on stdout.
        #[cfg(unix)]
        #[arg(long)]
        monitor: String,
        /// Canonical local account of the already running worker.
        #[arg(long)]
        login: String,
        /// Enrolled OpenSSH SHA256 fingerprint of the user key.
        #[arg(long)]
        subject: Owner,
        /// Dedicated supplementary group shared only with this worker.
        #[cfg(unix)]
        #[arg(long)]
        tty_gid: u32,
    },
    /// Provision one privilege-separated slot and supervise it.
    ///
    /// Start this as root from launchd, or as SYSTEM from the Windows Task
    /// Scheduler. It creates the private channels, runs the listener,
    /// monitor and worker under their accounts, and stops the worker's
    /// processes when either of the others fails. It exits after one shell
    /// or command.
    #[cfg(any(target_os = "macos", windows))]
    Supervise {
        /// Unprivileged account that owns the keys and the UDP socket.
        #[arg(long)]
        listener: String,
        /// Unprivileged account of the deadline monitor.
        #[arg(long)]
        monitor: String,
        /// Account that shells and commands run under.
        #[arg(long)]
        login: String,
        /// Dedicated group for the terminals of this listener and login.
        #[cfg(target_os = "macos")]
        #[arg(long)]
        tty_gid: u32,
        /// Enrolled OpenSSH SHA256 fingerprint of the user key.
        #[arg(long)]
        subject: Owner,
        /// Lifetime ceiling of the slot, including idle time.
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..=604_800))]
        max_seconds: u32,
        /// Nobody else uses the login account. Kill all its processes at the end.
        #[cfg(target_os = "macos")]
        #[arg(long)]
        dedicated_login: bool,
        /// Provision a fresh slot whenever one ends.
        #[cfg(windows)]
        #[arg(long)]
        repeat: bool,
        /// Options for the listener, such as --config-dir and --listen.
        #[arg(last = true)]
        options: Vec<std::ffi::OsString>,
    },
    /// Wait for one launch from the provisioned listener on stdin.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[command(hide = true)]
    SlotWorker {
        /// Canonical Unix account of the listener.
        #[cfg(unix)]
        #[arg(long)]
        listener: String,
        /// Dedicated supplementary group shared only with this listener.
        #[cfg(unix)]
        #[arg(long)]
        tty_gid: u32,
    },
    /// Guard one preassigned unit by exiting when its absolute deadline expires.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[command(hide = true)]
    SlotMonitor {
        /// Listener account on the private socket passed as stdin.
        #[cfg(unix)]
        #[arg(long)]
        listener: String,
        /// Lifetime ceiling from monitor startup, including idle time.
        #[arg(long, value_parser=clap::value_parser!(u32).range(1..))]
        max_seconds: u32,
    },
    // Private entry point. The daemon supplies a socket and a PTY. Keep
    // the normal UID checks ahead of dispatch, even for local invocation.
    #[cfg(unix)]
    #[command(hide = true)]
    PtyWorker {
        #[arg(long)]
        interactive: bool,
        #[arg(long)]
        valid_after: u64,
        #[arg(long)]
        valid_before: u64,
    },
    #[cfg(unix)]
    #[command(hide = true)]
    PipeWorker,
    #[cfg(unix)]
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

/// macOS has neither no_new_privs nor capability sets. Refuse a changed
/// group and keep keys and handover secrets out of core files. Lower only
/// the soft limit. A user can still opt in for programs in their own shell.
#[cfg(target_os = "macos")]
fn restrict_process() -> Result<()> {
    use nix::unistd::Gid;
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    ensure!(
        Gid::current() == Gid::effective(),
        "sgd refuses changed credentials"
    );
    let limit = Rlimit {
        current: Some(0),
        ..getrlimit(Resource::Core)
    };
    setrlimit(Resource::Core, limit).context("disable core files")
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
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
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
}

/// Helpers inherit a private control channel on fd 0. They never proceed to
/// initialize the network peer.
#[cfg(unix)]
fn run_helper(cli: &Cli) -> Option<Result<()>> {
    // Do this before dispatch. Both kinds of worker also own child waits.
    if let Err(e) = worker::keep_exit_status() {
        return Some(Err(e.into()));
    }
    match &cli.command {
        Some(Command::PtyWorker {
            interactive,
            valid_after,
            valid_before,
        }) => Some(worker::run(
            *interactive,
            handshake::Validity(*valid_after..*valid_before),
        )),
        Some(Command::PipeWorker) => Some(pipe_worker::run()),
        Some(Command::PipeExec) => Some(pipe_worker::launch::exec()),
        _ => None,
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
    let policy = cli.job_policy()?;

    // The only role with privileges. It never reads a packet or a key.
    #[cfg(target_os = "macos")]
    if let Some(Command::Supervise {
        listener,
        monitor,
        login,
        tty_gid,
        subject,
        max_seconds,
        dedicated_login,
        options,
    }) = cli.command
    {
        restrict_process()?;
        return supervisor::run(supervisor::Plan {
            listener,
            monitor,
            login,
            tty_gid,
            subject: subject.to_string(),
            seconds: max_seconds,
            dedicated: dedicated_login,
            options,
        });
    }

    #[cfg(windows)]
    if let Some(Command::Supervise {
        listener,
        monitor,
        login,
        subject,
        max_seconds,
        repeat,
        options,
    }) = cli.command
    {
        shellguard_winpal::process::disable_error_dialogs();
        return supervisor::run(supervisor::Plan {
            listener,
            monitor,
            login,
            subject: subject.to_string(),
            seconds: max_seconds,
            repeat,
            options,
        });
    }

    // macOS has no such restriction. Both sides must agree on that.
    #[cfg(target_os = "macos")]
    let no_new_privs = false;
    #[cfg(target_os = "linux")]
    let no_new_privs = cli.no_new_privs;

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
    #[cfg(unix)]
    {
        let uid = Uid::effective();
        ensure!(
            !uid.is_root() && Uid::current() == uid,
            "sgd requires an unprivileged Unix account"
        );
    }
    #[cfg(windows)]
    {
        ensure!(
            !shellguard_winpal::identity::elevated()?,
            "sgd refuses SYSTEM and elevated administrators, start it from an ordinary prompt"
        );
        shellguard_winpal::process::disable_error_dialogs();
    }
    #[cfg(target_os = "macos")]
    restrict_process()?;

    #[cfg(unix)]
    if let Some(result) = run_helper(&cli) {
        return result;
    }
    #[cfg(windows)]
    if let Some(Command::Revoke { pid }) = cli.command {
        return reactor::revoke(pid).context("no revocable listener with this process ID");
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let Some(Command::SlotMonitor {
        #[cfg(unix)]
        listener,
        max_seconds,
    }) = &cli.command
    {
        #[cfg(unix)]
        return slot::monitor::run(listener, *max_seconds);
        #[cfg(windows)]
        return slot::monitor::run(*max_seconds);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(Command::SlotWorker { listener, tty_gid }) = &cli.command {
        return slot::run(listener, *tty_gid, no_new_privs);
    }
    #[cfg(windows)]
    if let Some(Command::SlotWorker {}) = &cli.command {
        return slot::run();
    }

    let protocol = cli.protocol();
    let dir = config_dir(cli.config_dir)?;
    if matches!(cli.command, Some(Command::Init)) {
        return keys::init(&dir);
    }

    #[cfg(feature = "network")]
    if let Some(Command::Network(service)) = cli.command {
        ensure!(!cli.jobs, "network cannot run jobs");
        #[cfg(target_os = "linux")]
        ensure!(cli.no_new_privs, "network requires no_new_privs");
        let pin = cli
            .user_ca
            .context("network requires an explicit --user-ca")?;
        return service.listen(&dir, cli.listen, &pin, protocol);
    }

    // Freeze the mapping from the certified principal to a local account.
    // Ordinary jobs inherit our UID. A split listener can only use the
    // fixed worker that the manager provisioned for this account.
    #[cfg(unix)]
    worker::close_on_exec()?;
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let mode = if matches!(cli.command, Some(Command::Privsep { .. })) {
        "privsep"
    } else {
        "ordinary"
    };
    let (user, mut sessions) = match cli.command {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        Some(Command::Privsep {
            #[cfg(unix)]
            monitor,
            login,
            subject,
            #[cfg(unix)]
            tty_gid,
        }) => {
            #[cfg(unix)]
            let slot = slot::Slot::connect(&login, tty_gid, no_new_privs, &monitor)?;
            #[cfg(windows)]
            let slot = slot::Slot::connect(&login)?;
            (login, server::Sessions::split(subject, slot))
        }
        None => (account()?, server::Sessions::ordinary(cli.resume_allow)),
        _ => anyhow::bail!("invalid listener mode"),
    };

    sessions.set_scrollback_lines(cli.scrollback_lines);
    if cli.jobs {
        let reader = policy.reader;
        let observer = policy.observer;
        let revoke = if cfg!(windows) {
            format!("sgd revoke --pid {} revokes", std::process::id())
        } else {
            "SIGUSR1 revokes".to_owned()
        };
        sessions.enable_jobs(policy)?;
        if let Some((_, lifetime)) = reader {
            eprintln!(
                "sgd: status reader enabled for {}s from claim, {revoke}",
                lifetime.as_secs()
            );
        }
        if let Some(obs) = observer {
            eprintln!(
                "sgd: output observer enabled for {}s from claim (live_only={}, retain={}B), {revoke}",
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
    let peer = Peer::new_with_protocol(
        None,
        keys::secret(&dir)?,
        keys::peer(&dir)?,
        keys::random::<32>()?.into(),
        Timestamp::now(),
        protocol,
    )?;

    // Only an enrolled listener needs a reactor. Worker and monitor
    // entry points have returned before any runtime threads can start.
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .max_blocking_threads(1)
        .build()?
        .block_on(async move {
            let socket = tokio::net::UdpSocket::bind(cli.listen)
                .await
                .with_context(|| format!("bind {}", cli.listen))?;
            #[cfg(windows)]
            shellguard_winpal::net::ignore_port_unreachable(&socket)?;
            socket.writable().await?;
            let bound = socket.local_addr()?;
            let link = reply::ServerLink::new(socket, peer);
            #[cfg(target_os = "linux")]
            eprintln!(
                "Listening on {bound} for {user} (mode={mode}, job no_new_privs={})",
                cli.no_new_privs
            );
            #[cfg(any(target_os = "macos", windows))]
            eprintln!("Listening on {bound} for {user} (mode={mode})");
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            eprintln!("Listening on {bound} for {user}");
            server::serve(link, authority, &user, sessions).await
        })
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

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn scrollback_is_bounded_and_opt_in() {
        assert_eq!(Cli::try_parse_from(["sgd"]).unwrap().scrollback_lines, 0);
        assert!(Cli::try_parse_from(["sgd", "--scrollback-lines", "4096"]).is_ok());
        assert!(Cli::try_parse_from(["sgd", "--scrollback-lines", "4097"]).is_err());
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
        assert_eq!(
            visible,
            [
                #[cfg(feature = "network")]
                "network",
                "init",
                "privsep",
                #[cfg(target_os = "macos")]
                "supervise"
            ]
        );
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
        #[cfg(target_os = "linux")]
        assert!(cli.no_new_privs);
    }

    #[cfg(target_os = "linux")]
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
}
