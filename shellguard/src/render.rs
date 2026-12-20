//! Render a complete ShellGuard repaint locally. The server uses
//! vt100 0.18's Screen::contents_formatted followed by three mode switches.
//! Accept just that vocabulary. Build the entire repaint in memory so an
//! invalid suffix cannot leave the terminal partway through a command.

use anyhow::{Context, Result};
use shellguard_protocol::{MAX_COLS, MAX_ROWS};
use std::fmt::Write;

const SHOW: &str = "\x1b[?25h\x1b[m\x1b[H\x1b[J";
const HIDE: &str = "\x1b[?25l\x1b[m\x1b[H\x1b[J";

/// The viewer has already bounded the reconstructed frame to 2 MiB. Each
/// decoded operation emits at most as many bytes as it consumed.
pub fn screen(frame: &[u8]) -> Result<String> {
    let text = str::from_utf8(frame).context("invalid UTF-8 in screen update")?;
    decode(text).context("unsupported terminal command in screen update")
}

fn suffix(text: &mut &str, modes: [&'static str; 2]) -> Option<&'static str> {
    for mode in modes {
        if let Some(rest) = text.strip_suffix(mode) {
            *text = rest;
            return Some(mode);
        }
    }
    None
}

fn decode(frame: &str) -> Option<String> {
    // Visibility and the initial reset belong at the start. The remaining
    // modes must each occur exactly once, in the order emitted by sgd.
    let start = [SHOW, HIDE].into_iter().find(|s| frame.starts_with(s))?;
    let mut body = frame.strip_prefix(start)?;
    let paste = suffix(&mut body, ["\x1b[?2004h", "\x1b[?2004l"])?;
    let cursor = suffix(&mut body, ["\x1b[?1h", "\x1b[?1l"])?;
    let keypad = suffix(&mut body, ["\x1b=", "\x1b>"])?;

    let mut out = String::with_capacity(frame.len());
    out.push_str(start);
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => {
                // vt100 uses this exact save/erase/restore sequence for a
                // cursor just past the right edge of an erased row.
                const WRAP: &str = "7\x08\x1b[X\x1b8";
                if let Some(rest) = chars.as_str().strip_prefix(WRAP) {
                    out.push('\x1b');
                    out.push_str(WRAP);
                    chars = rest.chars();
                } else {
                    chars = csi(chars.as_str().strip_prefix('[')?, &mut out)?.chars();
                }
            }
            '\r' if chars.next() == Some('\n') => out.push_str("\r\n"),
            '\n' | '\x08' => out.push(ch),
            // This also excludes DEL and all Unicode C1 controls.
            c if !c.is_control() => out.push(c),
            _ => return None,
        }
    }
    out.push_str(keypad);
    out.push_str(cursor);
    out.push_str(paste);
    Some(out)
}

/// Decode the numeric portion of a Control Sequence Introducer. Two RGB
/// colors need five parameters each. Intensity, italic, underline, and
/// inverse add one each, for at most 14 decimal values in the range 0..=255.
fn csi<'a>(input: &'a str, out: &mut String) -> Option<&'a str> {
    let mut params = [0_u8; 14];
    let mut n = 0;
    let end = input.find(|c: char| !c.is_ascii_digit() && c != ';')?;
    if end != 0 {
        for field in input[..end].split(';') {
            if field.len() > 3 || (field.len() > 1 && field.starts_with('0')) {
                return None;
            }
            *params.get_mut(n)? = field.parse().ok()?;
            n += 1;
        }
    }
    let mut rest = input[end..].chars();
    let op = rest.next()?;
    let params = &params[..n];
    match (op, params) {
        ('H' | 'K' | 'C' | 'X', []) => {}
        ('H', [row, col])
            if (1..=MAX_ROWS).contains(&u16::from(*row))
                && (1..=MAX_COLS).contains(&u16::from(*col)) => {}
        ('C' | 'X', [count]) if (2..=MAX_COLS).contains(&u16::from(*count)) => {}
        ('m', attrs) if valid_attrs(attrs) => {}
        _ => return None,
    }

    // Re-encode the checked numbers. No peer-provided escape string is
    // copied into the terminal's output stream.
    out.push_str("\x1b[");
    for (i, value) in params.iter().enumerate() {
        if i > 0 {
            out.push(';');
        }
        write!(out, "{value}").ok()?;
    }
    out.push(op);
    Some(rest.as_str())
}

/// vt100 emits SGR changes in a fixed order. Consume color operands as a
/// group so an incomplete color cannot be interpreted as separate styles.
fn valid_attrs(mut attrs: &[u8]) -> bool {
    let mut previous = 0;
    while !attrs.is_empty() {
        let (group, rest) = match attrs {
            [30..=37 | 39 | 90..=97, rest @ ..]
            | [38, 5, 16..=255, rest @ ..]
            | [38, 2, _, _, _, rest @ ..] => (1, rest),
            [40..=47 | 49 | 100..=107, rest @ ..]
            | [48, 5, 16..=255, rest @ ..]
            | [48, 2, _, _, _, rest @ ..] => (2, rest),
            [1 | 2 | 22, rest @ ..] => (3, rest),
            [3 | 23, rest @ ..] => (4, rest),
            [4 | 24, rest @ ..] => (5, rest),
            [7 | 27, rest @ ..] => (6, rest),
            _ => return false,
        };
        if group <= previous {
            return false;
        }
        previous = group;
        attrs = rest;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const NORMAL: &str = "\x1b>\x1b[?1l\x1b[?2004l";

    #[test]
    fn repaints_preserve_text_colors_and_modes() {
        for frame in [
            format!("{SHOW}{NORMAL}"),
            format!("{HIDE}界e\u{301}\r\n\x1b[31;104;1mready\x1b[m\x1b=\x1b[?1h\x1b[?2004h"),
            format!("{SHOW}\x1b[38;2;255;0;1;48;2;1;2;3;22;23;24;27m\x1b[39;48;5;220m{NORMAL}"),
            format!("{SHOW}{}\x1b[80;200H{NORMAL}", "a".repeat(200 * 80)),
            format!("{SHOW}\x1b[C\x1b[20C\x1b[K\x1b[3X\n \x1b7\x08\x1b[X\x1b8\x1b[H{NORMAL}"),
        ] {
            assert_eq!(screen(frame.as_bytes()).unwrap(), frame);
        }
    }

    #[test]
    fn reject_the_entire_frame_on_invalid_text_or_control() {
        for body in [
            "\x00",
            "\u{9b}",
            "\x7f",
            "\r",
            "\x1b",
            "\x1b]",
            "\x1bP",
            "\x1b8",
            "\x1b[?1l",
            "\x1b[?1049h",
            "\x1b[1;201H",
            "\x1b[81;1H",
            "\x1b[201X",
            "\x1b[38;2;1;2m",
            "\x1b[48;5;256m",
            "\x1b[6n",
            "\x1b[1;;4m",
        ] {
            let frame = format!("{SHOW}valid prefix{body}{NORMAL}");
            assert!(screen(frame.as_bytes()).is_err(), "{body:?}");
        }
        let invalid = [SHOW.as_bytes(), b"\xff", NORMAL.as_bytes()].concat();
        assert!(screen(&invalid).is_err());
        assert!(screen(SHOW.as_bytes()).is_err());
        assert!(screen(NORMAL.as_bytes()).is_err());
    }
}
