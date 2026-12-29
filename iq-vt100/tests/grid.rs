//! Cursor, viewport, and history boundaries.

mod helpers;

#[test]
fn scrolled_repaints_do_not_replay_live_margin_text() {
    for live in ["KEY!", "AB界"] {
        let mut parser = helpers::new(1, 4, 1);
        let blank = parser.screen().clone();
        parser.process(b"old\r\n");
        parser.process(live.as_bytes());
        let current = parser.screen().clone();
        parser.screen_mut().set_scrollback(usize::MAX);
        let history = parser.screen();
        assert_eq!(history.cursor_position(), (0, 4));
        assert_eq!(history.contents(), "old");
        for (base, repaint) in [
            (&blank, history.contents_formatted()),
            (&blank, history.contents_diff(&blank)),
            (&current, history.contents_diff(&current)),
        ] {
            let mut viewer = helpers::new(1, 4, 0);
            viewer.process(base.contents_formatted().as_bytes());
            viewer.process(repaint.as_bytes());
            viewer.process(history.cursor_state_formatted().as_bytes());
            assert_eq!(viewer.screen().contents(), "old");
            assert_eq!(viewer.screen().cursor_position(), (0, 0));

            // Switching back to live output must restore the pending wrap.
            viewer.process(current.contents_diff(history).as_bytes());
            assert_eq!(viewer.screen().contents(), live);
            assert_eq!(viewer.screen().cursor_position(), (0, 4));
        }
    }
}

#[test]
fn pending_wrap_survives_save_and_restore_but_resize_resolves_it() {
    let mut parser = helpers::new(2, 3, 0);
    parser.process(b"abc\x1b7\r\x1b8");
    assert_eq!(parser.screen().cursor_position(), (0, 3));
    parser.process(b"\x1b[65535X\x1b[65535P\x1b[65535@");
    assert_eq!(parser.screen().contents(), "abc");
    parser.process(b"d");
    assert_eq!(parser.screen().contents(), "abcd");
    assert!(parser.screen().row_wrapped(0));

    helpers::set_parser_size(&mut parser, 2, 2);
    parser.process(b"\x1b8");
    assert_eq!(parser.screen().cursor_position(), (0, 1));
    parser.process(b"x");
    assert_eq!(parser.screen().contents(), "ax\nd");
}

#[test]
fn region_motion_leaves_rows_outside_the_margins_unchanged() {
    let mut parser = helpers::new(4, 1, 0);
    parser.process(b"A\r\nB\r\nC\r\nD\x1b[2;3r\x1b[H\x1bM");
    assert_eq!(parser.screen().contents(), "A\nB\nC\nD");
    parser.process(b"\x1b[65535T\x1b[65535S");
    assert_eq!(parser.screen().contents(), "A\n\n\nD");
}

#[test]
fn wrapping_diffs_preserve_unchanged_cells_at_both_edges() {
    let mut parser = helpers::new(2, 2, 0);
    parser.process(b"ABCD");
    let prev = parser.screen();
    for update in ["\x1b[HAXC\x1b[K", "\x1b[HXB❤\u{fe0f}"] {
        let mut target = helpers::new(2, 2, 0);
        target.process(b"ABCD");
        target.process(update.as_bytes());
        let mut viewer = helpers::new(2, 2, 0);
        viewer.process(prev.contents_formatted().as_bytes());
        viewer.process(target.screen().contents_diff(prev).as_bytes());
        assert_eq!(viewer.screen().contents(), target.screen().contents());
        assert_eq!(
            viewer.screen().cursor_position(),
            target.screen().cursor_position()
        );
    }
}

#[test]
fn replacing_a_wide_margin_does_not_break_the_next_rows_wrap() {
    let mut p = helpers::new(2, 3, 0);
    p.process("a界B".as_bytes());
    let prev = p.screen().clone();
    p.process(b"\x1b[1;3H-");
    let mut viewer = helpers::new(2, 3, 0);
    viewer.process(prev.contents_formatted().as_bytes());
    viewer.process(p.screen().contents_diff(&prev).as_bytes());
    assert_eq!(viewer.screen().contents(), p.screen().contents());
    assert!(viewer.screen().row_wrapped(0));
}
