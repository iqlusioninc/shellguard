//! Instantiate the public paths that a library object alone can omit.
//! Inputs and the consumer's scheduling decision stay opaque to LLVM.

#![no_std]

extern crate alloc;
use alloc::string::String;
use core::{num::NonZeroU16, ops::ControlFlow};
use vt100::{Callbacks, Parser, Screen, capture::RowContents};

pub struct History(pub usize);

impl Callbacks for History {
    fn on_scroll(&mut self, _: RowContents<'_>, alternate: bool) {
        if !alternate {
            self.0 = self.0.saturating_add(1);
        }
    }

    fn history_cleared(&mut self) {
        self.0 = 0;
    }
}

pub fn terminal(rows: NonZeroU16, cols: NonZeroU16, lines: usize) -> Parser<History> {
    Parser::new_with_callbacks(rows, cols, lines, History(0))
}

pub fn resize(parser: &mut Parser<History>, rows: NonZeroU16, cols: NonZeroU16) {
    parser.set_size(rows, cols);
}

pub fn consume(
    parser: &mut Parser<History>,
    bytes: &[u8],
    checkpoint: fn(Option<u8>) -> bool,
) -> ControlFlow<usize> {
    parser.process_until(bytes, checkpoint)
}

pub fn repaint(parser: &mut Parser, bytes: &[u8], prev: &Screen) -> (String, String) {
    parser.process(bytes);
    let screen = parser.screen();
    (screen.contents_formatted(), screen.contents_diff(prev))
}

// Keep each lazy iterator in a separate exported function. Passing every
// result to an opaque sink forces the caller to execute the mapping code.
pub fn plain_rows(screen: &Screen, start: u16, width: u16, emit: fn(String)) {
    screen.rows(start, width).for_each(emit);
}

pub fn formatted_rows(screen: &Screen, start: u16, width: u16, emit: fn(String)) {
    screen.rows_formatted(start, width).for_each(emit);
}

pub fn diff_rows(screen: &Screen, prev: &Screen, start: u16, width: u16, emit: fn(String)) {
    screen.rows_diff(prev, start, width).for_each(emit);
}
