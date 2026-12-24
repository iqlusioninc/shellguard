//! Bind immutable row numbers to iq-vt100's retained primary grid.
//! The parser owns the only copy. Reading history never moves its viewport.

use super::{Frame, MAX_INPUT, NonZeroU16, Parser, Pull};
use anyhow::{Context, Result};
use shellguard_protocol::history::Window;

pub(super) struct Cursor {
    enabled: bool,
    generation: u64,
    base: u64,
    alternate: bool,
}

impl Cursor {
    pub(super) fn new(lines: u16) -> Self {
        Self {
            enabled: lines != 0,
            generation: 1,
            base: 0,
            alternate: false,
        }
    }

    fn invalidate(&mut self) {
        if self.enabled && self.generation != 0 {
            // Zero is reserved for an unknown baseline. Exhaustion must
            // never let a later window reuse a previously issued number.
            self.generation = self.generation.checked_add(1).unwrap_or(0);
            self.base = 0;
        }
    }
}

impl vt100::Callbacks for Cursor {
    fn on_scroll(&mut self, _: vt100::capture::RowContents<'_>, alternate: bool) {
        // The callback reports an eviction, not an append. While the
        // buffer fills, its increasing length alone advances the end.
        if self.enabled && !alternate {
            if let Some(next) = self.base.checked_add(1) {
                self.base = next;
            } else {
                self.generation = 0;
            }
        }
    }

    fn history_cleared(&mut self) {
        // ED3 reports evictions before this hook. RIS can skip them all.
        self.invalidate();
    }
}

pub(super) fn resize(parser: &mut Parser, rows: NonZeroU16, cols: NonZeroU16) {
    // A taller grid can pull retained rows back into live output. Even
    // shrinking can change the boundary between two soft-wrapped rows.
    parser.set_size(rows, cols);
    parser.callbacks_mut().invalidate();
}

pub(super) fn reply<'a>(
    parser: &mut Parser,
    pull: Pull,
    out: &'a mut [u8; MAX_INPUT],
) -> Result<Option<Frame<'a>>> {
    let (screen, cursor) = parser.screen_and_callbacks_mut();
    if screen.alternate_screen() != cursor.alternate {
        cursor.alternate = screen.alternate_screen();
        cursor.invalidate();
    }
    anyhow::ensure!(cursor.generation != 0, "history generation exhausted");

    // Absolute indices survive eviction. A smaller viewer limit hides
    // the oldest rows without changing retention for a future driver.
    let history = screen.history();
    let base = if cursor.alternate { 0 } else { cursor.base };
    let end = base
        .checked_add(u64::try_from(history.len())?)
        .context("history position exhausted")?;
    let window = Window {
        generation: cursor.generation,
        first: base.max(end.saturating_sub(u64::from(pull.lines))),
        end,
    };
    Ok(shellguard_server::history::page(window, pull, out, |id| {
        let row = history.get(usize::try_from(id.checked_sub(base)?).ok()?)?;
        let mut text = String::new();
        for cell in row.cells() {
            // A wide character occupies two cells but has one spelling.
            // Keep interior blanks and combining marks. Never copy PTY
            // control strings or build a stream of terminal commands.
            if cell.is_wide_continuation() {
                continue;
            }
            if cell.has_contents() {
                for c in cell.contents().chars() {
                    text.push(if c.is_control() { ' ' } else { c });
                }
            } else {
                text.push(' ');
            }
        }
        Some((text, row.wrapped()))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parser(lines: u16) -> Parser {
        Parser::new_with_callbacks(
            2u16.try_into().unwrap(),
            5u16.try_into().unwrap(),
            lines.into(),
            Cursor::new(lines),
        )
    }

    fn subscribe(lines: u16) -> Pull {
        Pull {
            lines,
            ..Pull::default()
        }
    }

    #[test]
    fn one_row_history_distinguishes_soft_wrap_from_newline() -> Result<()> {
        // Both inputs leave Z on screen and the same two rows in history.
        // History sends F first. The high bit of the length for abcde tells
        // the viewer whether to join that row to F when copying text.
        for (input, expected) in [
            (b"abcdeF\r\nZ".as_slice(), b"\x00\x01F\x80\x05abcde"),
            (b"abcde\r\nF\r\nZ", b"\x00\x01F\x00\x05abcde"),
        ] {
            let mut parser = parser(2);
            resize(&mut parser, 1u16.try_into()?, 5u16.try_into()?);
            parser.process(input);

            let mut out = [0; MAX_INPUT];
            let known = reply(&mut parser, subscribe(2), &mut out)?.unwrap().window;
            let pull = Pull {
                known,
                before: known.end,
                count: 2,
                ..subscribe(2)
            };
            let frame = reply(&mut parser, pull, &mut out)?.unwrap();
            assert_eq!(frame.bytes, expected);
        }
        Ok(())
    }

    #[test]
    fn eviction_and_narrower_views_leave_the_live_screen_alone() -> Result<()> {
        let mut parser = parser(2);
        parser.process(b"1\r\n2\r\n3\r\n4\r\n5");
        let mut out = [0; MAX_INPUT];
        let known = reply(&mut parser, subscribe(1), &mut out)?.unwrap().window;
        assert_eq!((known.first, known.end), (2, 3));
        let pull = Pull {
            known,
            before: known.end,
            count: 1,
            ..subscribe(1)
        };
        assert_eq!(
            reply(&mut parser, pull, &mut out)?.unwrap().bytes,
            b"\0\x013"
        );
        assert_eq!(parser.screen().history().len(), 2);
        assert_eq!(parser.screen().scrollback(), 0);
        assert_eq!(parser.screen().contents(), "4\n5");
        Ok(())
    }

    #[test]
    fn resize_cannot_retarget_an_in_flight_pull() -> Result<()> {
        let mut parser = parser(4);
        parser.process(b"1\r\n2\r\n3\r\n4");
        let mut out = [0; MAX_INPUT];
        let known = reply(&mut parser, subscribe(4), &mut out)?.unwrap().window;
        let pull = Pull {
            known,
            before: known.end,
            count: 1,
            ..subscribe(4)
        };
        resize(&mut parser, 3u16.try_into()?, 5u16.try_into()?);
        let frame = reply(&mut parser, pull, &mut out)?.unwrap();
        assert!(frame.window.generation > known.generation);
        assert!(frame.bytes.is_empty());
        Ok(())
    }

    #[test]
    fn preserve_soft_wrap_and_wide_cells_without_escape_sequences() -> Result<()> {
        let mut parser = parser(4);
        let mut out = [0; MAX_INPUT];
        parser.process("\x1b[32ma界bcF\r\nZ".as_bytes());
        let known = reply(&mut parser, subscribe(4), &mut out)?.unwrap().window;
        let pull = Pull {
            known,
            before: known.end,
            count: 1,
            ..subscribe(4)
        };
        let frame = reply(&mut parser, pull, &mut out)?.unwrap();
        assert_eq!(frame.bytes, b"\x80\x06a\xe7\x95\x8cbc");
        Ok(())
    }

    #[test]
    fn clear_reset_and_alternate_screen_invalidate_cursors() -> Result<()> {
        let mut parser = parser(4);
        let mut out = [0; MAX_INPUT];
        let mut known = Window::default();
        let changes: &[&[u8]] = &[b"\x1b[3J", b"\x1bc", b"\x1b[?1049h", b"\x1b[?1049l"];
        for change in changes {
            parser.process(b"abcdeF\r\nZ");
            let before = reply(&mut parser, subscribe(4), &mut out)?.unwrap().window;
            assert!(before.generation >= known.generation);
            parser.process(change);
            known = reply(&mut parser, subscribe(4), &mut out)?.unwrap().window;
            assert!(known.generation > before.generation);
            if parser.screen().alternate_screen() {
                assert_eq!(known.first, known.end);
            }
        }
        Ok(())
    }
}
