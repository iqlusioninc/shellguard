//! Read scrollback independently of the active viewport.

use vt100::capture::{BasicFormattedCaptureState, RowContents};

mod helpers;

fn first(row: RowContents<'_>) -> &str {
    row.cells()[0].contents()
}

#[test]
fn history_follows_eviction_without_moving_the_viewport() {
    let mut parser = helpers::new(2, 5, 2);
    parser.process(b"1\r\n2\r\n3\r\n4\r\n5");
    let screen = parser.screen();
    let history = screen.history();
    assert_eq!(history.len(), screen.scrollback_len());
    assert_eq!(history.len(), 2);
    assert_eq!(first(history.get(0).unwrap()), "2");
    assert_eq!(first(history.get(1).unwrap()), "3");
    assert!(history.get(2).is_none());
    assert!(history.get(usize::MAX).is_none());
    assert!(history.iter().rev().map(first).eq(["3", "2"]));
    assert_eq!(screen.contents(), "4\n5");

    parser.screen_mut().set_scrollback(1);
    let screen = parser.screen();
    let cursor = screen.cursor_position();
    let mut rows = screen.history().iter();
    assert_eq!(rows.len(), 2);
    assert_eq!(first(rows.next().unwrap()), "2");
    assert_eq!(rows.len(), 1);
    let last = rows.next_back().unwrap();
    // The visible cell and the history cell borrow the same storage.
    assert!(std::ptr::eq(&last.cells()[0], screen.cell(0, 0).unwrap()));
    assert!(rows.next().is_none());
    assert_eq!(screen.scrollback(), 1);
    assert_eq!(screen.cursor_position(), cursor);
    assert_eq!(screen.contents(), "3\n4");
}

#[test]
fn one_row_soft_wrap_is_retained_before_scrolling() {
    let mut parser = helpers::new(1, 5, 2);
    parser.process(b"abcdeF");
    assert!(parser.screen().history().get(0).unwrap().wrapped());
    assert_eq!(parser.screen().contents(), "F");
    assert!(!parser.screen().row_wrapped(0));

    parser.process(b"\r\nZ");
    let history = parser.screen().history();
    assert!(history.get(0).unwrap().wrapped());
    assert!(!history.get(1).unwrap().wrapped());
}

#[test]
fn soft_wrap_continues_into_live_grid_then_into_history() {
    let mut parser = helpers::new(2, 5, 4);
    parser.process(b"abcdeF\r\nZ");
    let history = parser.screen().history();
    assert_eq!(history.len(), 1);
    assert!(history.get(0).unwrap().wrapped());
    assert_eq!(parser.screen().cell(0, 0).unwrap().contents(), "F");

    parser.process(b"\r\nQ\r\nR");
    let history = parser.screen().history();
    assert!(!history.get(1).unwrap().wrapped());
    let mut text = String::new();
    let mut state = BasicFormattedCaptureState::default();
    for row in history.iter() {
        row.write_formatted_basic(&mut text, &mut state).unwrap();
    }
    assert_eq!(text, "abcdeF\nZ");
}

#[test]
fn stored_cells_preserve_styling_and_wide_characters() {
    let mut parser = helpers::new(2, 6, 4);
    parser.process("\x1b[32ma界\r\nB\r\nC".as_bytes());
    let cells = parser.screen().history().get(0).unwrap().cells();
    assert_eq!(cells.len(), 3);
    assert_eq!(cells[1].contents(), "界");
    assert_eq!(cells[1].fgcolor(), vt100::Color::Idx(2));
    assert!(cells[1].is_wide());
    assert!(cells[2].is_wide_continuation());
}

#[test]
fn blank_rows_and_styled_spaces_are_distinct() {
    let mut parser = helpers::new(2, 6, 4);
    parser.process(b"\r\n\x1b[44m\x1b[2K\x1b[m\r\nB\r\nC");
    let history = parser.screen().history();
    assert!(history.get(0).unwrap().cells().is_empty());
    let blue = history.get(1).unwrap().cells();
    assert_eq!(blue.len(), 6);
    assert!(blue.iter().all(|c| c.bgcolor() == vt100::Color::Idx(4)));
    assert!(history.get(2).is_none());
}

#[test]
fn resize_moves_rows_between_history_and_the_screen() {
    let mut parser = helpers::new(4, 6, 4);
    parser.process(b"abcdef\r\nB\r\nC\r\nD");
    helpers::set_parser_size(&mut parser, 2, 6);
    assert!(parser.screen().history().iter().map(first).eq(["a", "B"]));
    helpers::set_parser_size(&mut parser, 3, 3);
    assert_eq!(parser.screen().contents(), "B\nC\nD");
    let history = parser.screen().history();
    assert_eq!(history.len(), 1);
    assert_eq!(history.get(0).unwrap().cells()[5].contents(), "f");
}

#[test]
fn history_belongs_to_the_active_screen() {
    let mut parser = helpers::new(2, 5, 4);
    parser.process(b"A\r\nB\r\nC\x1b[?1049hX\r\nY\r\nZ");
    assert!(parser.screen().alternate_screen());
    assert!(parser.screen().history().is_empty());
    assert!(parser.screen().history().get(0).is_none());
    assert_eq!(parser.screen().history().iter().len(), 0);
    parser.process(b"\x1b[3J\x1b[?1049l");
    assert_eq!(first(parser.screen().history().get(0).unwrap()), "A");
    parser.process(b"\x1b[3J");
    assert!(parser.screen().history().is_empty());
    assert_eq!(parser.screen().contents(), "B\nC");
}

#[test]
fn zero_capacity_retains_nothing() {
    let mut parser = helpers::new(2, 5, 0);
    parser.process(b"A\r\nB\r\nC");
    assert!(parser.screen().history().is_empty());
    assert!(parser.screen().history().iter().next().is_none());
}
