//! Drive one shell from another program. Standard input and output carry
//! one JSON object per line, so a frontend needs no pseudo-terminal and
//! never has to find the boundaries between repaints.
//!
//! Authority is unchanged. The same signed request opens the shell, and
//! input lines are ordered local decisions like keystrokes at a TTY.

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use shellguard::{
    client::terminal::{Record, Scrollback},
    tokio::terminal::{End, Event, Host, Input, Shell},
};
use shellguard_protocol::{MAX_COLS, MAX_INPUT, MAX_ROWS};
use std::{
    collections::BTreeSet,
    io::{self, BufRead, Read, Write},
    thread,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

// JSON can escape one byte of text as six. Split a longer paste into lines.
const MAX_LINE: usize = 64 * 1024;

/// How a program asked to drive the shell.
#[derive(Clone, Copy)]
pub struct Options {
    pub size: (u16, u16),
    pub scrollback: u16,
}

#[derive(Debug, PartialEq)]
enum Line {
    Keys(Zeroizing<Vec<u8>>),
    Resize(u16, u16),
    Detach,
}

fn parse(line: &[u8]) -> Result<Line> {
    // Errors name the problem without repeating what the user typed.
    let Ok(Value::Object(mut line)) = serde_json::from_slice(line) else {
        bail!("expected one JSON object per input line")
    };
    let kind = line.remove("type");
    let parsed = match kind.as_ref().and_then(Value::as_str) {
        Some("keys") => match line.remove("data") {
            Some(Value::String(s)) => Line::Keys(Zeroizing::new(s.into_bytes())),
            _ => bail!("keys input requires a data string"),
        },
        Some("resize") => {
            let mut side = |name, max: u16| {
                line.remove(name)
                    .and_then(|v| v.as_u64())
                    .filter(|&n| n > 0)
                    .map(|n| n.min(max.into()) as u16)
                    .context("resize input requires positive cols and rows")
            };
            Line::Resize(side("cols", MAX_COLS)?, side("rows", MAX_ROWS)?)
        }
        Some("detach") => Line::Detach,
        _ => bail!("unknown input type"),
    };
    // A misspelled or newer field must not be silently ignored.
    ensure!(line.is_empty(), "unexpected field in an input line");
    Ok(parsed)
}

fn read(mut input: impl BufRead, mut send: impl FnMut(Result<Line>) -> bool) {
    loop {
        let mut line = Zeroizing::new(Vec::new());
        let result = match input
            .by_ref()
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line)
        {
            // Closing stdin leaves the shell running, like Ctrl-] at a TTY.
            Ok(0) => Ok(Line::Detach),
            Ok(n) if n > MAX_LINE => Err(anyhow::anyhow!("input line exceeds 64 KiB")),
            // Never act on the prefix of a line the frontend did not finish.
            Ok(_) if line.last() != Some(&b'\n') => Ok(Line::Detach),
            Ok(_) => parse(&line),
            Err(error) => Err(error.into()),
        };
        let last = !matches!(result, Ok(Line::Keys(_) | Line::Resize(..)));
        if !send(result) || last {
            return;
        }
    }
}

fn emit(value: &Value) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{value}")?;
    Ok(out.flush()?)
}

struct Frontend {
    lines: mpsc::Receiver<Result<Line>>,
    next: Option<Result<Line>>,
    keys: Zeroizing<Vec<u8>>,
    sent: usize,
    scrollback: u16,
    history: History,
}

impl Host for Frontend {
    fn input(&mut self) -> Result<Option<Input>> {
        if self.sent == self.keys.len() {
            let next = match self.next.take() {
                Some(next) => next,
                None => match self.lines.try_recv() {
                    Ok(next) => next,
                    Err(mpsc::error::TryRecvError::Empty) => return Ok(None),
                    Err(e) => return Err(e).context("stdin reader stopped"),
                },
            };
            match next? {
                Line::Keys(keys) => (self.keys, self.sent) = (keys, 0),
                Line::Resize(cols, rows) => {
                    return Ok(Some(Input::Record(Record::Resize(cols, rows))));
                }
                Line::Detach => return Ok(Some(Input::Detach)),
            }
        }
        let end = self.keys.len().min(self.sent + MAX_INPUT);
        let part = Zeroizing::new(self.keys[self.sent..end].to_vec());
        self.sent = end;
        Ok((!part.is_empty()).then_some(Input::Record(Record::Keys(part))))
    }

    fn event(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Screen(data) => emit(&json!({"type": "screen", "data": data})),
            Event::Resized((cols, rows)) => {
                emit(&json!({"type": "resized", "cols": cols, "rows": rows}))
            }
            Event::Activity(_) => Ok(()),
        }
    }

    fn scrollback_lines(&self) -> u16 {
        self.scrollback
    }

    fn scrollback_depth(&self) -> u16 {
        self.scrollback
    }

    fn scrollback(&mut self, view: &Scrollback) -> Result<()> {
        let rows = |id| view.get(id).map(|row| (row.text.as_str(), row.wrapped));
        match self
            .history
            .update(view.generation(), view.available(), rows)
        {
            Some(update) => emit(&update),
            None => Ok(()),
        }
    }

    async fn ready(&mut self) -> Result<()> {
        // Hold a received line here, so losing this race cannot drop it.
        if self.next.is_none() && self.sent == self.keys.len() {
            self.next = Some(self.lines.recv().await.context("stdin reader stopped")?);
        }
        Ok(())
    }
}

/// Which rows the frontend already has. Report each row once.
#[derive(Default)]
struct History {
    generation: u64,
    bounds: std::ops::Range<u64>,
    known: BTreeSet<u64>,
}

impl History {
    fn update<'a>(
        &mut self,
        generation: u64,
        bounds: std::ops::Range<u64>,
        get: impl Fn(u64) -> Option<(&'a str, bool)>,
    ) -> Option<Value> {
        let same = self.generation == generation && self.bounds == bounds;
        if self.generation != generation {
            self.known.clear();
        }
        self.known = self.known.split_off(&bounds.start);
        self.generation = generation;
        self.bounds = bounds.clone();
        let mut rows = Vec::new();
        for id in bounds.clone() {
            if !self.known.contains(&id)
                && let Some((text, wrapped)) = get(id)
            {
                self.known.insert(id);
                rows.push(json!({"id": id, "text": text, "wrapped": wrapped}));
            }
        }
        (!same || !rows.is_empty()).then(|| {
            json!({
                "type": "scrollback", "generation": generation,
                "first": bounds.start, "end": bounds.end, "rows": rows,
            })
        })
    }
}

/// Report the attachment first, then forward events until the shell ends.
pub async fn run(shell: Shell, options: Options, resumed: bool) -> Result<()> {
    let (cols, rows) = options.size;
    emit(&json!({
        "version": 1, "type": "attached", "session": shell.number(),
        "resumed": resumed, "cols": cols, "rows": rows,
    }))?;
    // The bound applies backpressure to the frontend. The thread may still
    // be blocked in a read at the end and exits with the process.
    let (tx, lines) = mpsc::channel(16);
    thread::Builder::new()
        .name("sg-json".into())
        .spawn(move || read(io::stdin().lock(), |line| tx.blocking_send(line).is_ok()))?;
    let end = shell
        .run(&mut Frontend {
            lines,
            next: None,
            keys: Zeroizing::default(),
            sent: 0,
            scrollback: options.scrollback,
            history: History::default(),
        })
        .await?;
    let reason = match end {
        End::Closed => "closed",
        End::Detached => "detached",
    };
    emit(&json!({"type": "ended", "reason": reason}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8]) -> Vec<Result<Line>> {
        let mut out = Vec::new();
        read(input, |line| {
            out.push(line);
            true
        });
        out
    }

    #[test]
    fn input_lines_are_ordered_decisions() {
        let mut all = lines(
            b"{\"type\":\"keys\",\"data\":\"\\u001d\\u00e9\"}\n\
              {\"type\":\"resize\",\"cols\":9999,\"rows\":24}\n{\"type\":\"detach\"}\nignored",
        )
        .into_iter();
        let mut next = || all.next().unwrap().unwrap();
        // Ctrl-] is an ordinary key here. Only an explicit line detaches.
        assert_eq!(next(), Line::Keys(Zeroizing::new(b"\x1d\xc3\xa9".to_vec())));
        assert_eq!(next(), Line::Resize(MAX_COLS, 24));
        assert_eq!(next(), Line::Detach);
        assert!(all.next().is_none());
    }

    #[test]
    fn a_truncated_line_never_reaches_the_shell() {
        for input in [&b""[..], b"{\"type\":\"keys\",\"data\":\"rm\"}"] {
            assert!(matches!(lines(input)[..], [Ok(Line::Detach)]));
        }
        let long = [b'x'; MAX_LINE + 1];
        assert!(matches!(lines(&long)[..], [Err(_)]));
    }

    #[test]
    fn errors_do_not_repeat_the_input() {
        for input in [
            "{\"type\":\"keys\",\"data\":\"secret\",\"mode\":1}",
            "{\"type\":\"keys\",\"data\":[\"secret\"]}",
            "{\"type\":\"secret\"}",
            "{\"type\":\"resize\",\"cols\":0,\"rows\":24}",
            "{\"type\":\"resize\",\"cols\":80}",
            "secret",
            "[]",
        ] {
            let error = format!("{:#}", parse(input.as_bytes()).unwrap_err());
            assert!(!error.contains("secret"), "{error}");
        }
    }

    #[test]
    fn long_input_splits_at_the_record_limit() -> Result<()> {
        let (tx, lines) = mpsc::channel(4);
        let mut host = Frontend {
            lines,
            next: None,
            keys: Zeroizing::default(),
            sent: 0,
            scrollback: 0,
            history: History::default(),
        };
        let paste = vec![b'a'; MAX_INPUT + 1];
        for line in [
            Line::Keys(Zeroizing::default()),
            Line::Keys(Zeroizing::new(paste)),
            Line::Detach,
        ] {
            tx.try_send(Ok(line))?;
        }
        assert!(host.input()?.is_none());
        for size in [MAX_INPUT, 1] {
            let Some(Input::Record(Record::Keys(keys))) = host.input()? else {
                panic!("expected keys")
            };
            assert_eq!(keys.len(), size);
        }
        assert!(matches!(host.input()?, Some(Input::Detach)));
        assert!(host.input()?.is_none());
        Ok(())
    }

    #[test]
    fn history_reports_each_row_once_per_generation() {
        let text = |id: u64| (id != 2).then_some(("row", false));
        let ids = |v: Value| {
            let rows = v["rows"].as_array().unwrap().clone();
            rows.iter()
                .map(|r| r["id"].as_u64().unwrap())
                .collect::<Vec<_>>()
        };
        let mut history = History::default();
        assert!(history.update(0, 0..0, text).is_none());
        // Row 2 has not arrived. Its gap stays visible to the frontend.
        assert_eq!(ids(history.update(1, 0..4, text).unwrap()), [0, 1, 3]);
        assert!(history.update(1, 0..4, text).is_none());
        let all = |_| Some(("row", false));
        assert_eq!(ids(history.update(1, 1..5, all).unwrap()), [2, 4]);
        let cleared = history.update(2, 0..0, all).unwrap();
        assert_eq!(
            (&cleared["generation"], &cleared["end"]),
            (&json!(2), &json!(0))
        );
        // Numbers restart, so a reused one is a different row.
        assert_eq!(ids(history.update(2, 0..2, all).unwrap()), [0, 1]);
    }
}
