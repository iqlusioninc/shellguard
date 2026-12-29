use core::ops::ControlFlow;

// A REP can scroll on every character. Bound the work between checks
// independently of the input count, including on one-column terminals.
const REPEAT_BATCH: u16 = 32;

fn take_repeat(pending: &mut Option<(char, u16)>) -> Option<(char, u16)> {
    let (c, remaining) = pending.take()?;
    let count = remaining.min(REPEAT_BATCH);
    if remaining > count {
        *pending = Some((c, remaining - count));
    }
    Some((c, count))
}

/// A parser for terminal output which produces an in-memory representation of
/// the terminal contents.
pub struct Parser<CB: crate::Callbacks = ()> {
    decoder: crate::decoder::Decoder,
    screen: crate::screen::WrappedScreen<CB>,
}

impl Parser {
    /// The default number of rows used when creating a parser with
    /// [`Parser::default`].
    ///
    /// The value of this constant is 24.
    pub const DEFAULT_ROWS: core::num::NonZeroU16 =
        core::num::NonZeroU16::new(24).expect("nonzero default height");

    /// The default number of columns used when creating a parser with
    /// [`Parser::default`].
    ///
    /// The value of this constant is 80.
    pub const DEFAULT_COLS: core::num::NonZeroU16 =
        core::num::NonZeroU16::new(80).expect("nonzero default width");

    /// Creates a new terminal parser of the given size and with the given
    /// amount of scrollback.
    #[must_use]
    pub fn new(
        rows: core::num::NonZeroU16,
        cols: core::num::NonZeroU16,
        scrollback_capacity: usize,
    ) -> Self {
        Self::new_with_callbacks(rows, cols, scrollback_capacity, ())
    }
}

impl<CB: crate::Callbacks> Parser<CB> {
    /// Creates a new terminal parser of the given size and with the given
    /// amount of scrollback. Terminal events will be reported via method
    /// calls on the provided [`Callbacks`](crate::Callbacks) implementation.
    pub fn new_with_callbacks(
        rows: core::num::NonZeroU16,
        cols: core::num::NonZeroU16,
        scrollback_capacity: usize,
        callbacks: CB,
    ) -> Self {
        let screen =
            crate::screen::Screen::new(crate::grid::Size { rows, cols }, scrollback_capacity);
        Self {
            decoder: crate::decoder::Decoder::default(),
            screen: crate::screen::WrappedScreen {
                screen,
                callbacks,
                pending_repeat: None,
            },
        }
    }

    /// Processes the contents of the given byte string, and updates the
    /// in-memory terminal state. This also finishes any work left by
    /// [`process_until`](Self::process_until), even when `bytes` is empty.
    pub fn process(&mut self, bytes: &[u8]) {
        let _ = self.process_until(bytes, |_| false);
    }

    /// Process terminal output until exhausted or the caller asks to yield.
    ///
    /// `should_yield` receives `Some(byte)` once per consumed input byte.
    /// REP (`CSI b`) can request 65,535 copies of a character. Each batch
    /// of at most 32 copies calls `should_yield(None)` without consuming
    /// input. Other commands and callbacks still run to completion.
    ///
    /// A `true` return yields [`ControlFlow::Break`] with the number of
    /// bytes consumed in this call. Resume with the unread suffix, even
    /// if empty. The parser retains pending copies and processes them
    /// before consuming another byte. A resize between calls takes effect
    /// immediately, so the remaining copies use the new dimensions.
    /// [`ControlFlow::Continue`] means all supplied bytes and repetitions
    /// are done. A split escape sequence or UTF-8 scalar can still await
    /// more input.
    #[must_use = "resume with the unread suffix, even when empty"]
    pub fn process_until(
        &mut self,
        bytes: &[u8],
        mut should_yield: impl FnMut(Option<u8>) -> bool,
    ) -> ControlFlow<usize> {
        let mut unread = bytes.iter();
        loop {
            let input = if let Some((c, count)) = take_repeat(&mut self.screen.pending_repeat) {
                for _ in 0..count {
                    self.screen.text(c);
                }
                None
            } else if let Some(&byte) = unread.next() {
                self.decoder.advance(&mut self.screen, byte);
                Some(byte)
            } else {
                return ControlFlow::Continue(());
            };
            if should_yield(input) {
                return ControlFlow::Break(bytes.len().saturating_sub(unread.len()));
            }
        }
    }

    /// Resizes the terminal.
    ///
    /// When the screen height is decreased, this function does the following:
    ///
    /// * If the cursor is not at the bottom of the screen, rows from the
    ///   bottom are discarded until the cursor is at the bottom (or until the
    ///   desired height is reached, whichever is earlier).
    /// * If the screen is still too tall after that, rows from the top of the
    ///   screen are pushed into scrollback. If this would cause scrollback to
    ///   exceed the maximum size, rows from the top of scrollback are
    ///   discarded, and the [`on_scroll`] callback is called for each of them.
    ///
    /// When the screen height is increased, this function does the following:
    ///
    /// * Rows from the bottom of scrollback are pushed to the top of the
    ///   screen and removed from scrollback, until the desired height is
    ///   reached.[^1]
    /// * If, after pushing all scrollback to the top, the screen is still too
    ///   short, blank rows are added to the bottom of the screen until the
    ///   desired height is reached.
    ///
    /// When the screen width is changed, each row is naively truncated or
    /// extended with blank cells as necessary. This does not match the
    /// behavior of most terminals and may be changed in a future
    /// SemVer-incompatible version.
    ///
    /// [^1]: The parser tracks how many rows of scrollback there *would* be if
    /// the scrollback capacity were unbounded. For the purposes of determining
    /// how many rows should be pushed to the top vs. the bottom, this
    /// *theoretical scrollback length* is used rather than the actual length
    /// of the scrollback buffer, which is capped at `scrollback_capacity`.
    /// Assuming a sufficiently large change in height, once the real
    /// scrollback buffer has been emptied, blank rows will continue to be
    /// pushed to the top of the screen until the theoretical scrollback length
    /// is reached, and only then will blank rows be added to the bottom until
    /// the desired height is reached. This behavior is intended to more
    /// closely match the behavior of a real terminal emulator that this parser
    /// might be mirroring.
    ///
    /// [`on_scroll`]: crate::Callbacks::on_scroll
    pub fn set_size(&mut self, rows: core::num::NonZeroU16, cols: core::num::NonZeroU16) {
        self.screen.set_size_with_cb(rows, cols);
    }

    /// Returns a reference to a [`Screen`](crate::Screen) object containing
    /// the terminal state.
    #[must_use]
    pub fn screen(&self) -> &crate::Screen {
        &self.screen.screen
    }

    /// Returns a mutable reference to a [`Screen`](crate::Screen) object
    /// containing the terminal state.
    #[must_use]
    pub fn screen_mut(&mut self) -> &mut crate::Screen {
        &mut self.screen.screen
    }

    /// Returns a reference to the [`Callbacks`](crate::Callbacks) state object
    /// passed into the constructor.
    pub fn callbacks(&self) -> &CB {
        &self.screen.callbacks
    }

    /// Returns a mutable reference to the [`Callbacks`](crate::Callbacks)
    /// state object passed into the constructor.
    pub fn callbacks_mut(&mut self) -> &mut CB {
        &mut self.screen.callbacks
    }

    /// Returns mutable references to both the [screen](Self::screen_mut) and
    /// [callbacks](Self::callbacks_mut).
    pub fn screen_and_callbacks_mut(&mut self) -> (&mut crate::Screen, &mut CB) {
        (&mut self.screen.screen, &mut self.screen.callbacks)
    }
}

impl Default for Parser {
    /// Returns a parser with dimensions 80x24 and no scrollback.
    fn default() -> Self {
        Self::new(Self::DEFAULT_ROWS, Self::DEFAULT_COLS, 0)
    }
}

#[cfg(feature = "std")]
impl std::io::Write for Parser {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.process(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "embedded-io")]
impl embedded_io::ErrorType for Parser {
    type Error = core::convert::Infallible;
}

#[cfg(feature = "embedded-io")]
impl embedded_io::Write for Parser {
    fn write(&mut self, buf: &[u8]) -> core::result::Result<usize, Self::Error> {
        self.process(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> core::result::Result<(), Self::Error> {
        Ok(())
    }
}

#[cfg(feature = "embedded-io")]
impl embedded_io::WriteReady for Parser {
    fn write_ready(&mut self) -> core::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn repeat_batches_preserve_character_and_count() {
        let c: char = kani::any();
        let count: u16 = kani::any();
        kani::assume(count != 0);
        let mut pending = Some((c, count));
        let (glyph, batch) = take_repeat(&mut pending).unwrap_or((c, 0));
        assert!(glyph == c && batch > 0 && batch <= REPEAT_BATCH);
        let remaining = pending.map_or(0, |(_, n)| n);
        assert!(u32::from(count) == u32::from(batch) + u32::from(remaining));
        assert!(pending == (remaining != 0).then_some((c, remaining)));
        kani::cover!(count == u16::MAX && remaining > 0);
        kani::cover!(count == 1 && pending.is_none());
    }
}
