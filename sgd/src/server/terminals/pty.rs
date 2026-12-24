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
    reactor::{Descriptor, Interests},
    worker::{Reaper, Worker},
};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::num::NonZeroU16;
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::unistd::{Uid, User};
use rustix::termios::{Winsize, tcgetpgrp, tcsetwinsize};
use shellguard_protocol::effects::EffectsParser;
use shellguard_protocol::signals::{ResumeContext, SignalParser, TerminalSignals};
use zeroize::Zeroizing;

/// Local operator policy for opt-in terminal effects (`SGE`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct LocalEffectsPolicy {
    pub allow_clipboard: bool,
    pub allow_open_url: bool,
}

impl LocalEffectsPolicy {
    pub(crate) fn enabled(self) -> bool {
        self.allow_clipboard || self.allow_open_url
    }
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

/// Exact, case-sensitive IDs fixed by local policy before login.
pub(crate) type ResumePrograms = Arc<BTreeSet<String>>;

/// One token per opted-in PTY, retained across attachment changes. Every
/// descendant can inherit it, so a report identifies no executable or user.
struct ResumeSession {
    programs: ResumePrograms,
    token: Zeroizing<String>,
}

impl ResumeSession {
    fn provision(cmd: &mut Command, programs: &ResumePrograms) -> Result<Option<Self>> {
        if programs.is_empty() {
            cmd.env_remove("OSC7577_TOKEN");
            return Ok(None);
        }
        let bytes = Zeroizing::new(shellguard_protocol::keys::random::<32>()?);
        let token = Zeroizing::new(base16ct::lower::encode_string(&*bytes));
        cmd.env("OSC7577_TOKEN", token.as_str());
        Ok(Some(Self {
            programs: programs.clone(),
            token,
        }))
    }
}

/// Everything that stays with a shell while its viewer is away.
///
/// A buffered read may end halfway through a control sequence. The reader
/// holds the unread bytes and the emulator remembers the parsed prefix.
/// Both outlive the viewer's network connection.
pub struct Terminal {
    #[cfg(test)]
    pub(super) input_attempts: usize,
    worker: ShellWorker,
    reader: BufReader<Descriptor>,
    output: Drain,
    emulator: Emulator,
    signals: SignalParser,
    effects: EffectsParser,
    resume: Option<ResumeSession>,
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
        programs: &ResumePrograms,
        effects: LocalEffectsPolicy,
    ) -> Result<Self> {
        #[cfg(target_os = "linux")]
        if reaper.split() {
            ensure!(programs.is_empty(), "resume hints unavailable in privsep");
            ensure!(!effects.enabled(), "local effects unavailable in privsep");
            let (cols, rows) = dimensions(cols, rows)?;
            let emulator = Emulator::new(rows, cols)?;
            let slot = reaper.take_slot()?;
            let (master, slave) = slot.open_pty()?;
            let master = Self::prepare(master, cols, rows)?;
            let worker = ShellWorker::Split(slot.shell(slave, grant)?);
            return Ok(Self::new(master, worker, emulator, None, effects));
        }

        // In ordinary mode the local PTY worker inherits the account's
        // environment as assembled by configure. It gets the slave when
        // we start it and can then establish a controlling terminal.
        let mut cmd = Worker::command()?;
        configure(&mut cmd)?;
        cmd.arg("--interactive").env("TERM", "xterm-256color");
        Self::start(cols, rows, cmd, reaper, grant, programs, effects)
    }

    fn start(
        cols: u16,
        rows: u16,
        mut cmd: Command,
        reaper: &Reaper,
        grant: &Validity,
        programs: &ResumePrograms,
        effects: LocalEffectsPolicy,
    ) -> Result<Self> {
        let (cols, rows) = dimensions(cols, rows)?;
        let emulator = Emulator::new(rows, cols)?;
        let pair = nix::pty::openpty(None, None)?;
        for fd in [&pair.master, &pair.slave] {
            rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
        }
        let master = Self::prepare(pair.master.into(), cols, rows)?;

        let resume = ResumeSession::provision(&mut cmd, programs)?;

        // PTY setup and account lookup can block. The worker rechecks
        // after re-exec, immediately before launching the shell.
        cmd.arg("--valid-after")
            .arg(grant.0.start.to_string())
            .arg("--valid-before")
            .arg(grant.0.end.to_string());
        ensure!(grant.live(), "expired shell grant");
        let worker = ShellWorker::Local(Worker::start(cmd, pair.slave, reaper)?);
        Ok(Self::new(master, worker, emulator, resume, effects))
    }

    /// Publish the initial size before the shell can query it. Only the
    /// listener's end needs nonblocking I/O to service several PTYs.
    fn prepare(master: File, cols: NonZeroU16, rows: NonZeroU16) -> Result<Descriptor> {
        tcsetwinsize(&master, size(cols, rows))?;
        let flags = OFlag::from_bits_retain(fcntl(master.as_raw_fd(), FcntlArg::F_GETFL)?);
        fcntl(
            master.as_raw_fd(),
            FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK),
        )?;
        // Check the master before handing the slave to either kind of worker.
        Ok(Descriptor::new(master)?)
    }

    fn new(
        master: Descriptor,
        worker: ShellWorker,
        emulator: Emulator,
        resume: Option<ResumeSession>,
        effects: LocalEffectsPolicy,
    ) -> Self {
        Self {
            worker,
            #[cfg(test)]
            input_attempts: 0,
            reader: BufReader::with_capacity(1024, master),
            output: Drain::Yielded,
            emulator,
            signals: SignalParser::new(),
            effects: EffectsParser::new(effects.allow_clipboard, effects.allow_open_url),
            resume,
        }
    }

    pub fn signals(&self) -> &TerminalSignals {
        self.signals.signals()
    }

    pub fn clipboard(&self) -> Option<(u64, &str)> {
        self.effects.clipboard()
    }

    pub fn open_url(&self) -> Option<(u64, &str)> {
        self.effects.open_url()
    }

    /// Make one nonblocking write. The session retains the unwritten suffix.
    pub fn input(&mut self, bytes: &[u8]) -> Result<usize> {
        #[cfg(test)]
        {
            self.input_attempts += 1;
        }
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

    /// Request a turn without touching the PTY. Only the session owner
    /// can retry a write after checking the current grant.
    pub fn interests(&self, wait: &mut Interests, write_pending: bool) -> io::Result<()> {
        // The budget can end in a buffered chunk or on its last byte.
        // In both cases more work may exist without another kernel wake.
        if self.output == Drain::Yielded {
            wait.again();
            return Ok(());
        }

        // A split worker reports status on a separate channel. Even if
        // the PTY slave closed first, we still need that notification.
        #[cfg(target_os = "linux")]
        if let ShellWorker::Split(slot) = &self.worker {
            wait.slot(slot)?;
        }

        // HUP can remain readable until the worker reports exit. The
        // next maintenance or child wake also checks a reopened slave.
        if self.output == Drain::Waiting {
            let master = self.reader.get_ref();
            wait.readable(master);
            if write_pending {
                wait.writable(master);
            }
        }
        Ok(())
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
        // One wall-clock sample per drain. Without a Unix time only
        // display signals are eligible.
        let resume = self.resume.as_ref().and_then(|session| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
            Some((session, now.as_secs()))
        });
        self.output = self.emulator.with(|parser| {
            drain(
                parser,
                &mut self.signals,
                &mut self.effects,
                resume,
                &mut self.reader,
                || start.elapsed() >= DRAIN_BUDGET,
            )
        })??;
        Ok(exited && self.output != Drain::Yielded)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Drain {
    Yielded,
    Waiting,
    HungUp,
}

/// A single byte can finish a costly terminal command, so check elapsed
/// time after each byte. One parser operation can still overrun this
/// cooperative budget.
fn drain(
    parser: &mut vt100::Parser,
    signals: &mut SignalParser,
    effects: &mut EffectsParser,
    resume: Option<(&ResumeSession, u64)>,
    reader: &mut impl BufRead,
    mut should_yield: impl FnMut() -> bool,
) -> io::Result<Drain> {
    let allow = |id: &str| resume.is_some_and(|(session, _)| session.programs.contains(id));
    let context = resume.map(|(session, now)| {
        (
            now,
            ResumeContext {
                token: &session.token,
                allow: &allow,
            },
        )
    });
    loop {
        let bytes = match reader.fill_buf() {
            Ok([]) => return Ok(Drain::HungUp),
            Ok(bytes) => bytes,
            // Linux reports a closed slave as EIO on the master.
            Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => return Ok(Drain::HungUp),
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Drain::Waiting),
            Err(e) if e.kind() == ErrorKind::Interrupted => return Ok(Drain::Yielded),
            Err(e) => return Err(e),
        };
        let len = bytes.len();
        for (index, byte) in bytes.iter().enumerate() {
            parser.process(std::slice::from_ref(byte));
            if let Some((now, context)) = &context {
                signals.feed_byte_with_resume(*byte, *now, context);
            } else {
                signals.feed_byte(*byte);
            }
            effects.feed_byte(*byte);
            if should_yield() {
                // Leave the exact unread suffix buffered for the next turn.
                reader.consume(index + 1);
                return Ok(Drain::Yielded);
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
    test_terminal_with_policies(
        program,
        args,
        &ResumePrograms::default(),
        LocalEffectsPolicy::default(),
    )
}

#[cfg(test)]
pub(crate) fn test_terminal_with_effects(
    program: &str,
    args: &[&str],
    effects: LocalEffectsPolicy,
) -> Result<Terminal> {
    test_terminal_with_policies(program, args, &ResumePrograms::default(), effects)
}

#[cfg(test)]
fn test_terminal_with_programs(
    program: &str,
    args: &[&str],
    programs: &ResumePrograms,
) -> Result<Terminal> {
    test_terminal_with_policies(program, args, programs, LocalEffectsPolicy::default())
}

#[cfg(test)]
fn test_terminal_with_policies(
    program: &str,
    args: &[&str],
    programs: &ResumePrograms,
    effects: LocalEffectsPolicy,
) -> Result<Terminal> {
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
    Terminal::start(
        80,
        24,
        cmd,
        &Reaper::default(),
        &Validity(0..u64::MAX),
        programs,
        effects,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_protocol::signals::osc7577_mac_hex;

    fn demo_programs() -> ResumePrograms {
        Arc::new(BTreeSet::from(["demo".into()]))
    }

    #[test]
    fn pty_setup_cannot_outlive_the_shell_grant() -> Result<()> {
        let cmd = Worker::command()?;
        let result = Terminal::start(
            80,
            24,
            cmd,
            &Reaper::default(),
            &Validity(0..1),
            &demo_programs(),
            LocalEffectsPolicy::default(),
        );
        assert!(matches!(result, Err(e) if e.to_string() == "expired shell grant"));
        Ok(())
    }

    #[test]
    fn failed_shell_launch_does_not_create_a_terminal() {
        assert!(test_terminal("/dev/null", &["-i"]).is_err());
        assert!(test_terminal_with_programs("/dev/null", &["-i"], &demo_programs()).is_err());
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
            let mut effects = EffectsParser::new(false, false);
            emulator.with(|parser| {
                drain(
                    parser,
                    &mut signals,
                    &mut effects,
                    None,
                    &mut reader,
                    || false,
                )
            })??;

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
        let mut effects = EffectsParser::new(false, false);
        for _ in data {
            assert_eq!(
                drain(
                    &mut actual,
                    &mut signals,
                    &mut effects,
                    None,
                    &mut reader,
                    || true
                )?,
                Drain::Yielded
            );
        }
        assert_eq!(
            drain(
                &mut actual,
                &mut signals,
                &mut effects,
                None,
                &mut reader,
                || unreachable!()
            )?,
            Drain::HungUp
        );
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

    #[tokio::test]
    async fn pty_wakes_for_output_and_quiets_after_hangup() -> Result<()> {
        async fn ready(term: &Terminal, write: bool) -> io::Result<()> {
            let mut wait = Interests::default();
            term.interests(&mut wait, write)?;
            wait.wait(std::future::pending()).await
        }
        let mut term = test_terminal("/bin/sh", &[])?;
        while term.output == Drain::Yielded {
            tokio::time::timeout(Duration::from_secs(5), ready(&term, false)).await??;
            assert!(!term.exited()?);
        }
        // Clear the echoed command and write a marker that is absent
        // from the echo. No client packet or maintenance wake drives us.
        let cmd = b"printf '\\033[2J\\033[H\\141\\142\\143'; exec /bin/cat\r";
        assert_eq!(term.input(cmd)?, cmd.len());
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                ready(&term, false).await?;
                ensure!(!term.exited()?, "shell exited before repaint");
                if term.emulator.with(|parser| parser.screen().contents())? == "abc" {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        })
        .await??;

        // Simulate EOF before the worker reports exit. A persistent HUP
        // must not schedule a busy loop, even with unwritten input.
        term.output = Drain::HungUp;
        for write in [false, true] {
            assert!(
                tokio::time::timeout(Duration::from_millis(10), ready(&term, write))
                    .await
                    .is_err()
            );
        }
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
    fn resume_hints_require_the_same_pty_and_exact_id_at_drain_time() -> Result<()> {
        let mut cmd = Worker::command()?;
        let session = ResumeSession::provision(&mut cmd, &demo_programs())?.unwrap();
        let other = ResumeSession::provision(&mut cmd, &demo_programs())?.unwrap();
        let mut parser = vt100::Parser::default();
        let mut signals = SignalParser::new();
        let mut effects = EffectsParser::new(false, false);
        let mut report = |body: &str, signer: &ResumeSession, now| -> Result<u64> {
            let mac = osc7577_mac_hex(body, &signer.token);
            let bytes = format!("\x1b]7577;{body}:mac={mac}\x07");
            let mut reader = BufReader::with_capacity(3, bytes.as_bytes());
            while drain(
                &mut parser,
                &mut signals,
                &mut effects,
                Some((&session, now)),
                &mut reader,
                || true,
            )? == Drain::Yielded
            {}
            Ok(signals.signals().rev)
        };
        let set = "time=100:seq=1:program=demo";
        assert_eq!(report(set, &other, 100)?, 0);
        assert_eq!(report(set, &session, 900)?, 0);
        for value in [
            "Demo",
            "/tmp/untrusted/demo",
            "demo:argv=evil",
            "demo:cwd=tmp",
        ] {
            let body = format!("time=100:seq=1:program={value}");
            assert_eq!(report(&body, &session, 100)?, 0);
        }
        assert_eq!(report(set, &session, 100)?, 1);
        assert_eq!(report("time=100:seq=2:clear=1", &other, 100)?, 1);
        assert_eq!(report("time=100:seq=2:clear=1", &session, 100)?, 2);
        assert_eq!(report(set, &session, 100)?, 2);
        assert!(signals.signals().resume.is_none());
        Ok(())
    }

    #[test]
    fn opted_in_shell_inherits_a_token_and_can_set_and_clear_a_hint() -> Result<()> {
        let mut term = test_terminal_with_programs("/bin/sh", &["-i"], &demo_programs())?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        for (seq, field) in [(1, "program=demo"), (2, "clear=1")] {
            let body = format!("time={now}:seq={seq}:{field}");
            let mac = osc7577_mac_hex(&body, &term.resume.as_ref().unwrap().token);
            // The real shell must have a lowercase hex token. Keep its
            // value out of the PTY, command arguments and test output.
            let script = format!(
                "case \"${{OSC7577_TOKEN}}\" in *[!a-f0-9]*) exit 1;; esac; \
                 test \"${{#OSC7577_TOKEN}}\" = 64 && printf '\\033]7577;{body}:mac={mac}\\007'\r"
            );
            assert_eq!(term.input(script.as_bytes())?, script.len());
            let deadline = Instant::now() + Duration::from_secs(5);
            while term.signals().rev < seq {
                ensure!(
                    Instant::now() < deadline && !term.exited()?,
                    "missing PTY hint"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            let hint = term.signals().resume.as_ref();
            assert_eq!(
                hint.map(|r| (r.seq, r.program.as_str())),
                (seq == 1).then_some((1, "demo"))
            );
        }
        Ok(())
    }

    #[test]
    fn pty_metadata_is_display_only() -> Result<()> {
        use shellguard_protocol::signals::{BlockedKind, ProgramState};

        let mut term = test_terminal("/bin/sh", &[])?;
        assert!(term.resume.is_none());
        let script = b"test -z \"${OSC7577_TOKEN+x}\" || exit 1; \
              printf '\\033]7501;state=blocked:kind=permission:app=demo:msg=QXBwcm92ZT8=\\007'; \
                       printf '\\033]7577;pid=99:time=100:argv=ZGVtbw==\\007'; \
                       printf '\\033]7577;clear=1\\007'; \
                       exit 0\r";
        assert_eq!(term.input(script)?, script.len());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !term.exited()? {
            ensure!(Instant::now() < deadline, "PTY did not exit");
            std::thread::sleep(Duration::from_millis(2));
        }

        let sigs = term.signals();
        assert_eq!(sigs.rev, 1);
        let st = sigs.status.as_ref().expect("OSC 7501 status parsed");
        assert_eq!(st.state, ProgramState::Blocked);
        assert_eq!(st.kind, Some(BlockedKind::Permission));
        assert_eq!(st.app.as_deref(), Some("demo"));
        assert_eq!(st.msg.as_deref(), Some("Approve?"));
        Ok(())
    }

    #[test]
    fn malformed_open_url_leaves_both_ptys_usable() -> Result<()> {
        let mut term = test_terminal("/bin/sh", &[])?;
        let mut sibling = test_terminal("/bin/sh", &[])?;
        let deadline = Instant::now() + Duration::from_secs(5);
        for (pty, script) in [
            (
                &mut term,
                "printf '\\033]7578;open;https:/é\\007\\033]133;A\\007'\r",
            ),
            (&mut sibling, "printf '\\033]133;A\\007'\r"),
        ] {
            assert_eq!(pty.input(script.as_bytes())?, script.len());
            while pty.signals().rev == 0 {
                let _ = pty.exited()?;
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            pty.resize(96, 32)?;
            assert!(pty.open_url().is_none());
            assert!(pty.clipboard().is_none());
        }

        // Enabled parser also survives malformed UTF-8 at scheme boundaries
        // and still captures a subsequent valid URL.
        let mut enabled = test_terminal_with_effects(
            "/bin/sh",
            &[],
            LocalEffectsPolicy {
                allow_clipboard: true,
                allow_open_url: true,
            },
        )?;
        let script = "printf '\\033]7578;open;https:/é\\007\\033]52;c;?\\007\\033]7578;open;file:///etc/passwd\\007\\033]52;c;aGVsbG8=\\007\\033]7578;open;https://example.com/ok\\007'\r";
        assert_eq!(enabled.input(script.as_bytes())?, script.len());
        let deadline = Instant::now() + Duration::from_secs(5);
        while enabled.open_url().is_none() || enabled.clipboard().is_none() {
            ensure!(
                Instant::now() < deadline && !enabled.exited()?,
                "missing validated effects from PTY"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(enabled.clipboard(), Some((1, "hello")));
        assert_eq!(enabled.open_url(), Some((1, "https://example.com/ok")));
        enabled.resize(96, 32)?;
        Ok(())
    }
}
