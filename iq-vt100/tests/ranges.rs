mod helpers;

#[test]
fn empty_and_oversized_selections_are_clipped() {
    let mut parser = helpers::new(2, 4, 0);
    let blank = parser.screen().clone();
    parser.process(b"abcd\r\nefgh");
    let screen = parser.screen();
    for (start, width) in [(0, 0), (4, 0), (4, 1), (5, 3), (u16::MAX, u16::MAX)] {
        assert_eq!(screen.rows(start, width).collect::<Vec<_>>(), ["", ""]);
        assert_eq!(
            screen.rows_formatted(start, width).collect::<Vec<_>>(),
            ["", ""]
        );
        assert_eq!(
            screen.rows_diff(&blank, start, width).collect::<Vec<_>>(),
            ["", ""]
        );
    }
    assert_eq!(screen.rows(2, u16::MAX).collect::<Vec<_>>(), ["cd", "gh"]);
    assert_eq!(
        screen.rows_formatted(2, u16::MAX).collect::<Vec<_>>(),
        ["cd", "gh"]
    );
    assert_eq!(
        screen.rows_diff(&blank, 2, u16::MAX).collect::<Vec<_>>(),
        ["cd", "gh"]
    );
    assert_eq!(screen.contents_between(0, 5, 1, 1), "\ne");
    assert_eq!(screen.contents_between(1, 2, 1, u16::MAX), "gh");
    assert_eq!(screen.contents_between(1, 2, 0, u16::MAX), "");
    assert_eq!(screen.contents_between(u16::MAX, 0, u16::MAX, 4), "");
}

#[test]
fn partial_rows_do_not_repair_wrap_or_erase_past_the_selection() {
    let mut parser = helpers::new(2, 4, 0);
    let blank = parser.screen().clone();
    parser.process(b"abcDX");
    let screen = parser.screen();
    assert!(screen.row_wrapped(0));
    assert_eq!(
        screen.rows_diff(&blank, 0, 1).collect::<Vec<_>>(),
        ["a", "X"]
    );
    assert_eq!(
        blank.rows_diff(screen, 1, 2).collect::<Vec<_>>(),
        ["\x1b[2X", ""]
    );
}

#[test]
fn selecting_half_a_wide_glyph_leaves_a_blank() {
    let mut parser = helpers::new(1, 4, 0);
    let blank = parser.screen().clone();
    parser.process("A中B".as_bytes());
    let screen = parser.screen();
    for (start, width, plain, formatted) in [
        (0, 2, "A", "A"),
        (1, 1, "", ""),
        (1, 2, "中", "中"),
        (2, 1, "", ""),
        (2, 2, " B", "\x1b[CB"),
    ] {
        assert_eq!(screen.rows(start, width).next().unwrap(), plain);
        assert_eq!(screen.contents_between(0, start, 0, start + width), plain);
        assert_eq!(
            screen.rows_formatted(start, width).next().unwrap(),
            formatted
        );
        assert_eq!(
            screen.rows_diff(&blank, start, width).next().unwrap(),
            formatted
        );
    }
}

#[test]
fn mismatched_screens_share_a_rectangle_or_use_a_full_repaint() {
    let mut larger = helpers::new(2, 4, 0);
    larger.process(b"abcd\r\nefgh");
    let smaller = helpers::new(1, 2, 0);
    let large = larger.screen();
    let small = smaller.screen();
    assert_eq!(large.rows_diff(small, 0, 4).collect::<Vec<_>>(), ["ab"]);
    assert_eq!(large.rows_diff(small, 2, 2).collect::<Vec<_>>(), [""]);
    assert_eq!(
        small.rows_diff(large, 0, 4).collect::<Vec<_>>(),
        ["\x1b[2X"]
    );
    assert_eq!(large.contents_diff(small), large.contents_formatted());
    assert_eq!(small.contents_diff(large), small.contents_formatted());
}

#[test]
fn clipped_history_does_not_wrap_from_a_missing_wide_glyph() {
    let mut parser = helpers::new(2, 4, 1);
    // Q establishes a soft wrap. Replace it with a blank before the row
    // containing the wide glyph scrolls into history.
    parser.process("ab中Q\r\x1b[X\x1b[2GR\r\n".as_bytes());
    helpers::set_parser_size(&mut parser, 2, 3);
    parser.screen_mut().set_scrollback(1);
    let screen = parser.screen();
    assert!(screen.history().get(0).unwrap().wrapped());
    assert_eq!(screen.rows(0, 3).collect::<Vec<_>>(), ["ab", " R"]);

    let blank = helpers::new(2, 3, 0);
    for repaint in [
        screen.contents_formatted(),
        screen.contents_diff(blank.screen()),
    ] {
        let mut viewer = helpers::new(2, 3, 0);
        viewer.process(repaint.as_bytes());
        assert_eq!(viewer.screen().rows(0, 3).collect::<Vec<_>>(), ["ab", " R"]);
    }
}

#[test]
fn visible_capture_clips_history_but_full_capture_keeps_original_rows() {
    let mut parser = helpers::new(1, 6, 1);
    parser.process(b"abcdef\r\nx");
    helpers::set_parser_size(&mut parser, 1, 3);
    parser.screen_mut().set_scrollback(1);
    let screen = parser.screen();
    assert_eq!(screen.rows(0, u16::MAX).next().unwrap(), "abc");
    assert_eq!(screen.rows_formatted(0, u16::MAX).next().unwrap(), "abc");
    assert_eq!(screen.contents_between(0, 0, 0, u16::MAX), "abc");
    assert_eq!(screen.contents_formatted_basic(), "abc");
    let mut full = String::new();
    let mut state = vt100::capture::BasicFormattedCaptureState::new();
    screen
        .write_contents_formatted_basic(
            &mut full,
            vt100::capture::BasicFormattedCaptureRange::Full(&mut state),
        )
        .unwrap();
    assert_eq!(full, "abcdef\nx");
}
