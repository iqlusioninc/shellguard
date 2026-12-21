//! Turn a stream of terminal output into a screen that a viewer can pull.
//!
//! A Unix pseudoterminal (PTY) has two connected ends. The shell uses
//! the **slave** for stdin, stdout, and stderr. The daemon holds the
//! **master**. A write to the master behaves like typing at the terminal.
//! A read returns output, including any echo produced by the terminal
//! driver. A shell can put another process group in the foreground to
//! receive input and terminal signals while a command runs.
//!
//! As in Mosh (Winstein and Balakrishnan, USENIX ATC 2012, sections 2 and 3),
//! every output byte updates a local terminal emulator. The network can skip
//! any number of repaints without losing the effects of earlier escape codes.
//!
//! For example, a progress meter prints `10%\r20%\r30%`. Each carriage
//! return moves the cursor back to column zero. [`drain`] processes each
//! byte, but the next [snapshot](Terminal::snapshot) needs only the cells
//! showing `30%` and the resulting terminal state. For exact output bytes
//! use the [pipe path](crate::exec) instead.

use crate::{
    handshake::Validity,
    worker::{Reaper, Worker},
};
use std::fs::File;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::num::NonZeroU16;
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::unistd::{Uid, User};
use rustix::termios::{Winsize, tcgetpgrp, tcsetwinsize};
use shellguard_protocol::signals::{ResumeContext, SignalParser, TerminalSignals};
use zeroize::Zeroizing;

/// Local service allowlist for `OSC 7577` program resume descriptors.
/// Empty by default (deny-all) so untrusted output or shells cannot register
/// restart commands unless explicitly permitted by local daemon policy.
#[derive(Clone, Debug, Default)]
pub struct ResumePolicy {
    allowed: Vec<String>,
}

impl ResumePolicy {
    pub fn new(allowed: Vec<String>) -> Self {
        Self { allowed }
    }

    pub fn allows(&self, argv: &[String], _cwd: Option<&str>) -> bool {
        let Some(prog) = argv.first() else {
            return false;
        };
        if self.allowed.is_empty() {
            return false;
        }
        let base = Path::new(prog)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(prog.as_str());
        self.allowed.iter().any(|rule| {
            if rule.contains('/') {
                rule == prog
            } else {
                rule == base
            }
        })
    }
}

fn generate_osc7577_token() -> Result<Zeroizing<String>> {
    let bytes = shellguard_protocol::keys::random::<32>()?;
    let mut out = Zeroizing::new(String::with_capacity(64));
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut *out, "{b:02x}");
    }
    Ok(out)
}

const DRAIN_BUDGET: Duration = Duration::from_millis(2);

/// Never use a partially updated screen after an unwinding panic. Discard
/// the parser and let the session owner close the PTY on the resulting error.
/// This boundary requires unwinding and cannot contain process aborts.
struct Emulator(Option<vt100::Parser>);

impl Emulator {
    fn new(rows: NonZeroU16, cols: NonZeroU16) -> Result<Self> {
        catch_unwind(|| Self(Some(vt100::Parser::new(rows, cols, 0))))
            .map_err(|_| anyhow::anyhow!("terminal emulator initialization failed"))
    }

    fn with<T>(&mut self, op: impl FnOnce(&mut vt100::Parser) -> T) -> Result<T> {
        let parser = self.0.as_mut().context("terminal emulator unavailable")?;
        // The parser and its pending input both belong to this PTY. After
        // an unwind neither will be used again. Keep the payload out of
        // the returned error. The process panic hook still runs first.
        match catch_unwind(AssertUnwindSafe(|| op(parser))) {
            Ok(value) => Ok(value),
            Err(_) => {
                self.0 = None;
                bail!("terminal emulator failed");
            }
        }
    }
}

enum ShellWorker {
    Local(Worker),
    #[cfg(target_os = "linux")]
    Split(crate::slot::Slot),
}

/// Everything that stays with a shell while its viewer is away.
///
/// A buffered read may end halfway through a control sequence. The reader
/// holds the unread bytes and the emulator remembers the parsed prefix.
/// Both outlive the viewer's network connection.
pub struct Terminal {
    worker: ShellWorker,
    reader: BufReader<File>,
    emulator: Emulator,
    signals: SignalParser,
    osc7577_token: Option<Zeroizing<String>>,
    resume_policy: ResumePolicy,
}

/// Both PTYs and pipe commands run as the same local account, in its
/// home directory, with an explicit environment.
pub(crate) fn configure(cmd: &mut Command) -> Result<()> {
    let uid = Uid::effective();
    ensure!(
        !uid.is_root() && Uid::current() == uid,
        "expected an unprivileged user"
    );
    let user = User::from_uid(uid)?.context("no local account for this UID")?;

    // Only the local account chooses the shell and its environment. In
    // particular, keep inherited service credentials out of the child.
    let shell = std::env::var_os("SHELL")
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| user.shell.into_os_string());
    let home = std::env::var_os("HOME")
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| user.dir.into_os_string());
    cmd.env_clear().current_dir(&home);
    cmd.env("SHELL", &shell);
    cmd.env("USER", &user.name);
    cmd.env("LOGNAME", &user.name);
    cmd.env("HOME", home);
    cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin");
    for key in ["LANG", "LC_CTYPE"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    Ok(())
}

impl Terminal {
    /// Prepare a master and an emulator with the same dimensions, then
    /// obtain launch confirmation from a local or preassigned worker.
    pub fn spawn(
        cols: u16,
        rows: u16,
        reaper: &Reaper,
        grant: &Validity,
        resume_policy: ResumePolicy,
    ) -> Result<Self> {
        #[cfg(target_os = "linux")]
        if reaper.split() {
            let (cols, rows) = dimensions(cols, rows)?;
            let emulator = Emulator::new(rows, cols)?;
            let slot = reaper.take_slot()?;
            let (master, slave) = slot.open_pty()?;
            Self::prepare(&master, cols, rows)?;
            let worker = ShellWorker::Split(slot.shell(slave, grant)?);
            return Ok(Self::new(master, worker, emulator, None, resume_policy));
        }

        // In ordinary mode the local PTY worker inherits the account's
        // environment as assembled by configure. It gets the slave when
        // we start it and can then establish a controlling terminal.
        let token = generate_osc7577_token()?;
        let mut cmd = Worker::command()?;
        configure(&mut cmd)?;
        cmd.arg("--interactive")
            .env("TERM", "xterm-256color")
            .env("OSC7577_TOKEN", token.as_str());
        Self::start(cols, rows, cmd, reaper, grant, Some(token), resume_policy)
    }

    fn start(
        cols: u16,
        rows: u16,
        mut cmd: Command,
        reaper: &Reaper,
        grant: &Validity,
        osc7577_token: Option<Zeroizing<String>>,
        resume_policy: ResumePolicy,
    ) -> Result<Self> {
        let (cols, rows) = dimensions(cols, rows)?;
        let emulator = Emulator::new(rows, cols)?;
        let pair = nix::pty::openpty(None, None)?;
        for fd in [&pair.master, &pair.slave] {
            rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
        }
        let master = File::from(pair.master);
        Self::prepare(&master, cols, rows)?;

        // PTY setup and account lookup can block. The worker rechecks
        // after re-exec, immediately before launching the shell.
        cmd.arg("--valid-after")
            .arg(grant.0.start.to_string())
            .arg("--valid-before")
            .arg(grant.0.end.to_string());
        ensure!(grant.live(), "expired shell grant");
        let worker = ShellWorker::Local(Worker::start(cmd, pair.slave, reaper)?);
        Ok(Self::new(
            master,
            worker,
            emulator,
            osc7577_token,
            resume_policy,
        ))
    }

    /// Publish the initial size before the shell can query it. Only the
    /// listener's end needs nonblocking I/O to service several PTYs.
    fn prepare(master: &File, cols: NonZeroU16, rows: NonZeroU16) -> Result<()> {
        tcsetwinsize(master, size(cols, rows))?;
        let flags = OFlag::from_bits_retain(fcntl(master.as_raw_fd(), FcntlArg::F_GETFL)?);
        fcntl(
            master.as_raw_fd(),
            FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK),
        )?;
        Ok(())
    }

    fn new(
        master: File,
        worker: ShellWorker,
        emulator: Emulator,
        osc7577_token: Option<Zeroizing<String>>,
        resume_policy: ResumePolicy,
    ) -> Self {
        Self {
            worker,
            reader: BufReader::with_capacity(1024, master),
            emulator,
            signals: SignalParser::new(),
            osc7577_token,
            resume_policy,
        }
    }

    pub fn signals(&self) -> &TerminalSignals {
        self.signals.signals()
    }

    /// Make one nonblocking write. The session retains the unwritten suffix.
    pub fn input(&mut self, bytes: &[u8]) -> Result<usize> {
        match self.reader.get_mut().write(bytes) {
            Ok(0) => bail!("PTY stopped accepting input"),
            Ok(n) => Ok(n),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(0),
            Err(e) => Err(e.into()),
        }
    }

    /// Update the kernel window size for the foreground program and the
    /// emulator's grid for its next repaint. The parser takes rows first.
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<()> {
        let (cols, rows) = dimensions(cols, rows)?;
        tcsetwinsize(self.reader.get_ref(), size(cols, rows))?;
        self.emulator.with(|parser| parser.set_size(rows, cols))
    }

    /// With job control, a foreground pipeline gets the terminal until
    /// the shell takes it back. Background jobs and builtins are invisible.
    pub fn shell_in_foreground(&self) -> Option<bool> {
        let group = tcgetpgrp(self.reader.get_ref()).ok()?.as_raw_pid();
        let group = group.try_into().ok()?;
        Some(match &self.worker {
            ShellWorker::Local(worker) => worker.owns_group(group),
            #[cfg(target_os = "linux")]
            ShellWorker::Split(slot) => slot.owns_group(group),
        })
    }

    /// Produce a self-contained repaint. The [display protocol](shellguard_protocol::display)
    /// can then omit bytes already present in the viewer's acknowledged image.
    pub fn snapshot(&mut self) -> Result<Vec<u8>> {
        self.emulator.with(|parser| render(parser.screen()))
    }

    #[cfg(test)]
    pub(crate) fn fail_parser(&mut self) -> Result<()> {
        self.emulator.with(|_| panic!("synthetic terminal failure"))
    }

    /// Poll even while disconnected. Limit each turn so a continuously
    /// readable PTY cannot monopolize the loop that also delivers Ctrl-C.
    pub fn exited(&mut self) -> Result<bool> {
        // Check for exit *before* reading. If the child exits during a read,
        // one more turn will collect its last output before we report exit.
        let exited = match &mut self.worker {
            ShellWorker::Local(worker) => worker.exited()?,
            #[cfg(target_os = "linux")]
            ShellWorker::Split(slot) => slot.try_wait()?.is_some(),
        };

        // A process can finish with output waiting in the kernel. Delay
        // the final snapshot across as many read turns as that requires.
        let start = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let signals = &mut self.signals;
        let token = self.osc7577_token.as_deref().map(String::as_str);
        let policy = &self.resume_policy;
        let drained = self.emulator.with(|parser| {
            let allow = |argv: &[String], cwd: Option<&str>| policy.allows(argv, cwd);
            let ctx = token.map(|tok| ResumeContext {
                token: tok,
                allow: &allow,
            });
            drain(
                parser,
                signals,
                now_unix,
                ctx.as_ref(),
                &mut self.reader,
                || start.elapsed() >= DRAIN_BUDGET,
            )
        })??;
        Ok(exited && drained)
    }
}

/// Return true after draining the output currently available. A single byte
/// can finish a costly terminal command, so check elapsed time after each
/// byte. One parser operation can still overrun this cooperative budget.
fn drain(
    parser: &mut vt100::Parser,
    signals: &mut SignalParser,
    now_unix: u64,
    resume_ctx: Option<&ResumeContext<'_>>,
    reader: &mut impl BufRead,
    mut should_yield: impl FnMut() -> bool,
) -> io::Result<bool> {
    loop {
        let bytes = match reader.fill_buf() {
            Ok([]) => return Ok(true),
            Ok(bytes) => bytes,
            // Linux reports a closed slave as EIO on the master.
            Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => return Ok(true),
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(true),
            Err(e) if e.kind() == ErrorKind::Interrupted => return Ok(false),
            Err(e) => return Err(e),
        };
        let len = bytes.len();
        for (index, byte) in bytes.iter().enumerate() {
            parser.process(std::slice::from_ref(byte));
            signals.feed_byte(*byte, now_unix, resume_ctx);
            if should_yield() {
                // Leave the exact unread suffix buffered for the next turn.
                reader.consume(index + 1);
                return Ok(false);
            }
        }
        reader.consume(len);
    }
}

fn dimensions(cols: u16, rows: u16) -> Result<(NonZeroU16, NonZeroU16)> {
    ensure!(
        shellguard_protocol::valid_size(cols, rows),
        "invalid terminal dimensions"
    );
    Ok((cols.try_into()?, rows.try_into()?))
}

fn size(cols: NonZeroU16, rows: NonZeroU16) -> Winsize {
    Winsize {
        ws_col: cols.get(),
        ws_row: rows.get(),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

fn render(screen: &vt100::Screen) -> Vec<u8> {
    // Repaint cells, attributes, and cursor from scratch. Explicitly set the
    // input modes we support on *every* frame in case a transition was lost.
    // Do not forward raw PTY strings such as clipboard or title requests.
    let mut frame = screen.contents_formatted();

    // Two identical grids can expect different keystrokes. For example,
    // application cursor mode changes what the local terminal sends for
    // the arrow keys. Restore the remote application's input conventions.
    frame.push_str(if screen.application_keypad() {
        "\x1b="
    } else {
        "\x1b>"
    });
    frame.push_str(if screen.application_cursor() {
        "\x1b[?1h"
    } else {
        "\x1b[?1l"
    });
    frame.push_str(if screen.bracketed_paste() {
        "\x1b[?2004h"
    } else {
        "\x1b[?2004l"
    });
    frame.into_bytes()
}

#[cfg(test)]
pub(crate) fn test_terminal(program: &str, args: &[&str]) -> Result<Terminal> {
    let mut cmd = Worker::command()?;
    match args {
        ["-i"] => {
            cmd.arg("--interactive");
        }
        [] => {}
        _ => bail!("unexpected test shell options"),
    }
    cmd.env("HOME", "/");
    cmd.env("SHELL", program);
    cmd.env("PATH", "/usr/bin:/bin");
    let token = generate_osc7577_token()?;
    cmd.env("OSC7577_TOKEN", token.as_str());
    Terminal::start(
        80,
        24,
        cmd,
        &Reaper::default(),
        &Validity(0..u64::MAX),
        Some(token),
        ResumePolicy::new(vec!["claude".into()]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_setup_cannot_outlive_the_shell_grant() -> Result<()> {
        let cmd = Worker::command()?;
        let result = Terminal::start(
            80,
            24,
            cmd,
            &Reaper::default(),
            &Validity(0..1),
            None,
            ResumePolicy::default(),
        );
        assert!(matches!(result, Err(e) if e.to_string() == "expired shell grant"));
        Ok(())
    }

    #[test]
    fn failed_shell_launch_does_not_create_a_terminal() {
        assert!(test_terminal("/dev/null", &["-i"]).is_err());
    }

    #[test]
    fn a_new_attachments_first_record_starts_at_byte_zero() -> Result<()> {
        use shellguard_server::session::Session;
        let mut term = test_terminal("/bin/sh", &[])?;
        // Model a short write on the retired attachment. The first record
        // of the replacement can be shorter than the old prefix.
        let mut prior = Session::new(Duration::ZERO);
        assert!(prior.queue(1, b"prefix"));
        prior.written(4, Duration::ZERO)?;
        prior.discard_input();
        assert!(prior.pending().is_none());

        let mut next = Session::new(Duration::ZERO);
        assert!(next.queue(1, b"x"));
        let count = term.input(next.pending().unwrap())?;
        next.written(count, Duration::ZERO)?;
        assert_eq!(next.accepted(), 1);
        Ok(())
    }

    #[test]
    fn unicode_width_changes_survive_scroll_and_repaint() -> Result<()> {
        // A variation selector can make an already displayed glyph two
        // cells wide. Exercise the wrapping fix through the same byte
        // drain and snapshot operations that drive a real ShellGuard PTY.
        for (cols, rows) in [(1, 2), (80, 24)] {
            let (cols, rows) = dimensions(cols, rows)?;
            let mut emulator = Emulator::new(rows, cols)?;
            let line = format!(
                "{}\u{2764}\u{fe0f}",
                "x".repeat(usize::from(cols.get()) - 1)
            );
            let data = format!("{}{}\r\nz", "\r\n".repeat(usize::from(rows.get())), line);
            let mut reader = BufReader::with_capacity(3, data.as_bytes());
            let mut signals = SignalParser::new();
            emulator
                .with(|parser| drain(parser, &mut signals, 0, None, &mut reader, || false))??;

            // Replaying a misplaced glyph can wrap it again. Check both
            // grids so a correct-looking repaint cannot hide a lost cell.
            let server = emulator.with(|parser| parser.screen().clone())?;
            let mut viewer = vt100::Parser::new(rows, cols, 0);
            viewer.process(&render(&server));
            for screen in [&server, viewer.screen()] {
                let bottom = rows.get() - 1;
                assert_eq!(screen.cell(bottom, 0).unwrap().contents(), "z");
                let heart = screen.cell(bottom - 1, 0).unwrap();
                if cols.get() == 1 {
                    // A two-column glyph cannot fit anywhere in this viewport.
                    assert_eq!(heart.contents(), "");
                    assert!(!heart.is_wide());
                } else {
                    assert_eq!(heart.contents(), "\u{2764}\u{fe0f}");
                    assert!(heart.is_wide());
                    assert!(screen.cell(bottom - 1, 1).unwrap().is_wide_continuation());
                    assert_eq!(
                        screen.cell(bottom - 2, cols.get() - 1).unwrap().contents(),
                        ""
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn yielding_after_each_byte_preserves_text_and_terminal_state() -> Result<()> {
        let data = "first\r\n\x1b[31m\u{754c}\x1b[0m\x1b[3;5Hdone".as_bytes();
        let mut expected = vt100::Parser::default();
        expected.process(data);
        let mut actual = vt100::Parser::default();
        let mut reader = BufReader::with_capacity(7, data);
        let mut signals = SignalParser::new();
        for _ in data {
            assert!(!drain(
                &mut actual,
                &mut signals,
                0,
                None,
                &mut reader,
                || true
            )?);
        }
        assert!(drain(
            &mut actual,
            &mut signals,
            0,
            None,
            &mut reader,
            || unreachable!()
        )?);
        assert_eq!(
            actual.screen().state_formatted(),
            expected.screen().state_formatted()
        );
        Ok(())
    }

    #[test]
    fn parser_failure_permanently_retires_the_affected_terminal() -> Result<()> {
        let mut term = test_terminal("/bin/sh", &[])?;
        assert!(term.fail_parser().is_err());
        assert!(term.exited().is_err());
        assert!(term.snapshot().is_err());
        assert!(term.resize(96, 32).is_err());
        Ok(())
    }

    #[test]
    fn latest_frame_restores_a_stale_screen_without_history() {
        let mut server = vt100::Parser::default();
        let mut client = vt100::Parser::default();
        client.process(b"stale\x1b[22;60Htext\x1b[?1h\x1b[?25l");
        server.process(&b"obsolete\r\n".repeat(4096));
        server.process(b"\x1b]52;c;YWJj\x07\x1b[2J\x1b[H\x1b[31mready\x1b[?2004h");
        let frame = render(server.screen());
        assert!(frame.len() < 128);
        assert!(!frame.windows(2).any(|w| w == b"\x1b]"));
        client.process(&frame);
        assert_eq!(client.screen().contents(), "ready");
        assert_eq!(
            client.screen().state_formatted(),
            server.screen().state_formatted()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn foreground_group_follows_a_silent_job() -> Result<()> {
        let mut term = test_terminal("/bin/sh", &["-i"])?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let await_group = |term: &mut Terminal, shell| -> Result<()> {
            while term.shell_in_foreground() != Some(shell) {
                ensure!(
                    Instant::now() < deadline && !term.exited()?,
                    "foreground group did not change"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        };
        await_group(&mut term, true)?;
        assert_eq!(term.input(b"sleep 10\r")?, b"sleep 10\r".len());
        await_group(&mut term, false)?;
        assert_eq!(term.input(b"\x03")?, 1);
        await_group(&mut term, true)?;
        Ok(())
    }

    #[test]
    fn ctrl_c_interrupts_a_continuously_writing_pty() -> Result<()> {
        let mut term = test_terminal("yes", &[])?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut interrupted = false;
        while !term.exited()? {
            ensure!(Instant::now() < deadline, "PTY did not respond to Ctrl-C");
            if !interrupted && term.snapshot()?.contains(&b'y') {
                interrupted = term.input(b"\x03")? == 1;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(interrupted);
        Ok(())
    }

    #[test]
    fn pty_resize_and_last_output_survive_exit() -> Result<()> {
        let mut term = test_terminal("/bin/sh", &[])?;
        term.resize(96, 32)?;
        // An interactive shell can print "exit" on shutdown. Replace it with
        // a noninteractive shell so the last bytes on the PTY are exactly "done".
        let cmd = b"printf '\\033[2J\\033[H'; exec /bin/sh -c 'stty size; printf done'\r";
        assert_eq!(term.input(cmd)?, cmd.len());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !term.exited()? {
            ensure!(Instant::now() < deadline, "PTY did not exit");
            std::thread::sleep(Duration::from_millis(2));
        }
        let mut client = vt100::Parser::default();
        client.process(&term.snapshot()?);
        assert_eq!(client.screen().contents(), "32 96\ndone");
        Ok(())
    }

    #[test]
    fn parses_osc7501_and_policy_gated_osc7577_from_pty() -> Result<()> {
        use shellguard_protocol::signals::{BlockedKind, ProgramState, osc7577_mac_hex};

        let mut term = test_terminal("/bin/sh", &[])?;
        let token = term.osc7577_token.as_deref().unwrap().to_owned();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let ok_body = format!("pid=99:time={now}:argv=Y2xhdWRl,LS1yZXN1bWU=");
        let ok_mac = osc7577_mac_hex(&ok_body, &token);
        let denied_body = format!("pid=99:time={}:argv=c2g=", now + 1);
        let denied_mac = osc7577_mac_hex(&denied_body, &token);

        let script = format!(
            "printf '\\033]7501;state=blocked:kind=permission:app=claude:msg=QXBwcm92ZT8=\\007'; \
             printf '\\033]9;hello\\007'; \
             printf '\\033]7577;{ok_body}:mac={ok_mac}\\033\\\\'; \
             printf '\\033]7577;{denied_body}:mac={denied_mac}\\033\\\\'; \
             printf '\\033]7577;{ok_body}:mac={}\\033\\\\'; \
             exit 0\r",
            "0".repeat(64)
        );
        assert_eq!(term.input(script.as_bytes())?, script.len());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !term.exited()? {
            ensure!(Instant::now() < deadline, "PTY did not exit");
            std::thread::sleep(Duration::from_millis(2));
        }

        let sigs = term.signals();
        let st = sigs.status.as_ref().expect("OSC 7501 status parsed");
        assert_eq!(st.state, ProgramState::Blocked);
        assert_eq!(st.kind, Some(BlockedKind::Permission));
        assert_eq!(st.app.as_deref(), Some("claude"));
        assert_eq!(st.msg.as_deref(), Some("Approve?"));

        let resume = sigs.resume.as_ref().expect("allowlisted OSC 7577 accepted");
        assert_eq!(resume.pid, 99);
        assert_eq!(resume.argv, ["claude", "--resume"]);
        Ok(())
    }
}
