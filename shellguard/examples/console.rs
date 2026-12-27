//! Drive one interactive program on a private terminal, like `expect`.
//!
//! ```text
//! console STEP... -- PROGRAM ARG...
//!   want TEXT        wait for printed text, ignoring all spaces
//!   send TEXT        type a line
//!   repeat TEXT      type a line every second until the next want matches
//!   size ROWSxCOLS   resize the terminal, which starts at 40x120
//! ```
//!
//! The program must end by itself after the last step. Its exit code
//! becomes ours. A step that fails prints the output so far and gives 125.

use anyhow::{Context, Result, bail, ensure};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use std::{
    env,
    io::{Read, Write},
    process::ExitCode,
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(20);

#[derive(Debug, PartialEq)]
enum Step {
    Want(String),
    Send(String),
    Repeat(String),
    Size(u16, u16),
}

fn parse(args: &[String]) -> Result<(Vec<Step>, &[String])> {
    let split = args
        .iter()
        .position(|a| a == "--")
        .context("missing -- PROGRAM")?;
    let (steps, program) = (&args[..split], &args[split + 1..]);
    ensure!(
        !program.is_empty() && steps.len().is_multiple_of(2),
        "expected STEP... -- PROGRAM ARG..."
    );
    let steps = steps
        .chunks(2)
        .map(|step| {
            Ok(match step[0].as_str() {
                "want" => Step::Want(step[1].split_whitespace().collect()),
                "send" => Step::Send(step[1].clone()),
                "repeat" => Step::Repeat(step[1].clone()),
                "size" => {
                    let (rows, cols) = step[1].split_once('x').context("expected ROWSxCOLS")?;
                    Step::Size(rows.parse()?, cols.parse()?)
                }
                other => bail!("unknown step {other}"),
            })
        })
        .collect::<Result<_>>()?;
    Ok((steps, program))
}

/// Printed text without escape sequences or spaces. A repaint may replace
/// spaces with cursor moves.
#[derive(Default)]
struct Text {
    seen: String,
    state: State,
}

#[derive(Default)]
enum State {
    #[default]
    Plain,
    Escape,
    Csi,
    Osc,
}

impl Text {
    fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state = match (&self.state, b) {
                (State::Osc, 7) => State::Plain,
                (_, 0x1b) => State::Escape,
                (State::Escape, b'[') => State::Csi,
                (State::Escape, b']') => State::Osc,
                (State::Osc, _) => State::Osc,
                (State::Csi, 0x20..=0x3f) => State::Csi,
                (State::Csi | State::Escape, _) => State::Plain,
                (State::Plain, _) => {
                    if b.is_ascii_graphic() {
                        self.seen.push(b.into());
                    }
                    State::Plain
                }
            };
        }
    }

    /// Match in order. Each match consumes the text up to its end.
    fn take(&mut self, wanted: &str) -> bool {
        let Some(at) = self.seen.find(wanted) else {
            return false;
        };
        self.seen.drain(..at + wanted.len());
        true
    }
}

fn next(
    output: &Receiver<Vec<u8>>,
    input: &mut dyn Write,
    text: &mut Text,
    end: Instant,
) -> Result<()> {
    let bytes = output.recv_timeout(end.saturating_duration_since(Instant::now()))?;
    // A new Windows console asks where the cursor is and waits.
    if bytes.windows(4).any(|w| w == b"\x1b[6n") {
        input.write_all(b"\x1b[1;1R")?;
    }
    text.feed(&bytes);
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("console: {e:#}");
            ExitCode::from(125)
        }
    }
}

fn run(args: &[String]) -> Result<u8> {
    let (steps, program) = parse(args)?;
    let size = |rows, cols| PtySize {
        rows,
        cols,
        ..Default::default()
    };
    let pty = native_pty_system().openpty(size(40, 120))?;
    let mut cmd = CommandBuilder::new(&program[0]);
    cmd.args(&program[1..]);
    cmd.env("TERM", "xterm-256color");
    let mut child = pty.slave.spawn_command(cmd)?;
    drop(pty.slave);
    let mut reader = pty.master.try_clone_reader()?;
    let mut input = pty.master.take_writer()?;
    let (tx, output) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    });

    let mut text = Text::default();
    let mut script = || -> Result<()> {
        let mut repeat = None;
        for step in &steps {
            match step {
                Step::Want(wanted) => {
                    let end = Instant::now() + LIMIT;
                    let line = repeat.take();
                    let mut again = Instant::now();
                    while !text.take(wanted) {
                        let now = Instant::now();
                        let mut until = end;
                        if let Some(line) = line {
                            if now >= again {
                                again = now + Duration::from_secs(1);
                                input.write_all(format!("{line}\r").as_bytes())?;
                            }
                            until = end.min(again);
                        }
                        if let Err(e) = next(&output, &mut *input, &mut text, until)
                            && (until == end || !e.is::<RecvTimeoutError>())
                        {
                            return Err(
                                e.context(format!("wanted {wanted:?}, got {:?}", text.seen))
                            );
                        }
                    }
                }
                Step::Repeat(line) => repeat = Some(line),
                Step::Send(line) => input.write_all(format!("{line}\r").as_bytes())?,
                Step::Size(rows, cols) => pty.master.resize(size(*rows, *cols))?,
            }
        }
        Ok(())
    };
    if let Err(e) = script() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }

    let end = Instant::now() + LIMIT;
    loop {
        // Keep draining so that the console never blocks the exit.
        while let Ok(bytes) = output.try_recv() {
            text.feed(&bytes);
        }
        if let Some(status) = child.try_wait()? {
            // Never report a code that does not fit as a success.
            return Ok(u8::try_from(status.exit_code()).unwrap_or(124));
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            bail!("the program did not end, got {:?}", text.seen);
        }
        thread::sleep(Duration::from_millis(5));
    }
}
