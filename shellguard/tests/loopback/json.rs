//! Drive a real shell with `sg --json` over plain pipes.

use super::*;
use serde_json::{Value, json};
use std::{
    process::{Child, ChildStdin},
    sync::mpsc,
};

struct Frontend {
    child: Child,
    stdin: Option<ChildStdin>,
    events: mpsc::Receiver<Value>,
}

impl Drop for Frontend {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Frontend {
    fn start(pair: &Pair, addr: &str, args: &[&str]) -> Result<Self> {
        let mut child = pair
            .client(addr)
            .args(["--json", "-S", "ui"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let out = BufReader::new(child.stdout.take().unwrap());
        let (tx, events) = mpsc::channel();
        thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                let _ = tx.send(serde_json::from_str(&line).expect("JSON output"));
            }
        });
        Ok(Self {
            stdin: child.stdin.take(),
            child,
            events,
        })
    }

    fn send(&mut self, value: Value) -> Result<()> {
        Ok(writeln!(self.stdin.as_mut().unwrap(), "{value}")?)
    }

    fn keys(&mut self, data: &str) -> Result<()> {
        self.send(json!({"type": "keys", "data": data}))
    }

    fn until(&self, mut found: impl FnMut(&Value) -> bool) -> Result<Value> {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let event = self.events.recv_timeout(left).context("missing event")?;
            if found(&event) {
                return Ok(event);
            }
        }
    }

    fn screen(&self, text: &str) -> Result<Value> {
        self.until(|e| e["type"] == "screen" && e["data"].as_str().unwrap().contains(text))
    }
}

#[test]
fn a_program_can_type_resize_read_history_detach_and_resume() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let pair = Pair::new()?;
    let mut daemon = Command::new(support::server());
    daemon.args(["--scrollback-lines", "100"]);
    let (_listener, addr) = pair.start_with(daemon)?;

    let mut ui = Frontend::start(
        &pair,
        &addr,
        &["--size", "90x20", "--scrollback-lines", "50"],
    )?;
    let first = ui.until(|_| true)?;
    assert_eq!(first["type"], "attached");
    assert_eq!((&first["version"], &first["cols"]), (&json!(1), &json!(90)));
    assert_eq!(first["resumed"], false);

    // The resize precedes the command in one ordered sequence.
    ui.keys("stty size\r")?;
    ui.screen("20 90")?;
    ui.send(json!({"type": "resize", "cols": 1000, "rows": 10}))?;
    ui.keys("clear; stty size\r")?;
    ui.screen("10 200")?;

    // Ctrl-] is a detach key only at an interactive terminal.
    ui.keys("stty -icanon -echo; dd bs=1 count=1 2>/dev/null | od -An -tx1; stty sane\r")?;
    thread::sleep(Duration::from_millis(500));
    ui.keys("\u{1d}")?;
    ui.screen(" 1d")?;

    ui.keys("clear; i=100; while [ $i -lt 130 ]; do echo row-$i; i=$((i+1)); done\r")?;
    let mut rows = Vec::new();
    ui.until(|e| {
        for row in e["rows"].as_array().into_iter().flatten() {
            rows.push(row["text"].as_str().unwrap().to_owned());
        }
        ["row-100", "row-115"]
            .iter()
            .all(|want| rows.iter().any(|row| row == want))
    })?;
    assert_eq!(rows.iter().filter(|row| *row == "row-110").count(), 1);

    // An unfinished line is dropped. Closing stdin then detaches cleanly,
    // so the listener accepts the next viewer without a quiet period.
    ui.keys("kept=$((40+2))\r")?;
    ui.stdin
        .as_mut()
        .unwrap()
        .write_all(b"{\"type\":\"keys\",\"data\":\"exit\\r\"}")?;
    drop(ui.stdin.take());
    assert_eq!(ui.until(|e| e["type"] == "ended")?["reason"], "detached");
    assert!(ui.child.wait()?.success());

    let mut ui = Frontend::start(&pair, &addr, &["-r"])?;
    assert_eq!(ui.until(|_| true)?["resumed"], true);
    ui.keys("clear; echo still-$kept\r")?;
    ui.screen("still-42")?;
    ui.keys("exit\r")?;
    assert_eq!(ui.until(|e| e["type"] == "ended")?["reason"], "closed");
    assert!(ui.child.wait()?.success());
    Ok(())
}
