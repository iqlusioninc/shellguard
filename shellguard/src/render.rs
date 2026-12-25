//! Turn one complete image into a local terminal repaint.
//!
//! The remote program writes to a pseudo-terminal on the server. The
//! server runs those bytes through [iq-vt100](https://docs.rs/iq-vt100)
//! and calls `Screen::contents_formatted` to serialize the screen. It appends
//! three input modes so the next keypad press, cursor key, or paste
//! behaves as the remote application expects.
//!
//! The [viewer](shellguard_protocol::display::Viewer) reconstructs that
//! image from chunks, sometimes using parts of the previous frame. Only
//! then can [the repaint validator](crate::render::screen) check UTF-8
//! and the [repaint grammar][grammar].
//! A chunk can end in the middle of either a character or a cursor command.
//! Build the entire repaint in memory before writing so an invalid suffix
//! cannot leave the terminal partway through a command.
//!
//! [grammar]: https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#repaint-format

use anyhow::{Context, Result};
use shellguard_protocol::{MAX_COLS, MAX_ROWS};
use std::fmt::Write;

const SHOW: &str = "\x1b[?25h\x1b[m\x1b[H\x1b[J";
const HIDE: &str = "\x1b[?25l\x1b[m\x1b[H\x1b[J";

/// Validate a full repaint from the viewer and return its terminal text.
/// The viewer bounds the input to 2 MiB. Each decoded operation emits at
/// most as many bytes as it consumed, so the same limit covers the result.
///
/// Invalid text or an unsupported command rejects the entire image.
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
    // The fixed prefix sets visibility, resets styling, homes the cursor,
    // and erases the old screen. Strip the final mode switches from right
    // to left, leaving just the screen contents for the main decoder.
    let start = [SHOW, HIDE].into_iter().find(|s| frame.starts_with(s))?;
    let mut body = frame.strip_prefix(start)?;
    let paste = suffix(&mut body, ["\x1b[?2004h", "\x1b[?2004l"])?;
    let cursor = suffix(&mut body, ["\x1b[?1h", "\x1b[?1l"])?;
    let keypad = suffix(&mut body, ["\x1b=", "\x1b>"])?;

    // In the body an escape starts either the exact wrap sequence below
    // or a permitted CSI operation. The mode switches we removed cannot
    // appear again inside the text.
    let mut out = String::with_capacity(frame.len());
    out.push_str(start);
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => {
                // iq-vt100 uses this exact save/erase/restore sequence for a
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
    // All cells passed validation. Restore the checked input modes in
    // their original order using just the fixed strings we recognized.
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

    // The final letter determines the units. H addresses a one-based
    // row and column. C moves right and X erases a count of cells.
    // A count of one uses the short form with no explicit parameter.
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

/// Validate Select Graphic Rendition (SGR) changes in the order `iq-vt100`
/// emits them. For example, the operands `38;2;255;0;1` specify one RGB
/// foreground color. Consume all five together so the final 1 cannot be
/// interpreted as an intensity change.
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

        // Group numbers increase from foreground and background through
        // intensity, italic, underline, and inverse. Skipping an unchanged
        // group is legal. Repeating one or going backward is not.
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
