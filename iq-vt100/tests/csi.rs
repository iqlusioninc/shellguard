mod helpers;

#[test]
fn interrupted_rep_matches_literal_characters_and_evictions() {
    use std::ops::ControlFlow;

    #[derive(Default)]
    struct Evictions(Vec<(Vec<vt100::Cell>, bool)>);
    impl vt100::Callbacks for Evictions {
        fn on_scroll(&mut self, row: vt100::capture::RowContents<'_>, _: bool) {
            self.0.push((row.cells().to_vec(), row.wrapped()));
        }
    }

    for (cols, glyph) in [(1, "x"), (2, "界"), (5, "界")] {
        let new = || helpers::new_with_callbacks(2, cols, 3, Evictions::default());
        let mut expected = new();
        expected.process(format!("{}Z", glyph.repeat(66)).as_bytes());
        let mut actual = new();
        let bytes = format!("{glyph}\x1b[65bZ");
        let mut unread = bytes.as_bytes();
        let mut observed = Vec::new();
        let mut batches = 0;
        while let ControlFlow::Break(consumed) = actual.process_until(unread, |input| {
            if let Some(byte) = input {
                observed.push(byte);
            } else {
                batches += 1;
            }
            true
        }) {
            unread = &unread[consumed..];
            assert!(batches <= 3 && observed.len() <= bytes.len());
        }
        assert!(unread.is_empty());
        assert_eq!(observed, bytes.as_bytes());
        assert_eq!(batches, 3);
        assert_eq!(actual.callbacks().0, expected.callbacks().0);
        let history = |screen: &vt100::Screen| {
            screen
                .history()
                .iter()
                .map(|row| (row.cells().to_vec(), row.wrapped()))
                .collect::<Vec<_>>()
        };
        assert_eq!(history(actual.screen()), history(expected.screen()));
        assert_eq!(
            actual.screen().state_formatted(),
            expected.screen().state_formatted()
        );
    }
}

#[test]
fn resize_between_batches_applies_before_the_remaining_repetitions() {
    use std::ops::ControlFlow;

    let mut parser = helpers::new(1, 40, 0);
    let input = b"x\x1b[35b";
    assert_eq!(
        parser.process_until(input, |byte| byte.is_none()),
        ControlFlow::Break(input.len())
    );
    assert_eq!(parser.screen().cursor_position(), (0, 33));
    helpers::set_parser_size(&mut parser, 1, 35);
    parser.process(&[]);
    assert_eq!(parser.screen().contents(), "x");
    assert_eq!(parser.screen().cursor_position(), (0, 1));
}

#[test]
fn absolute_movement() {
    helpers::fixture("absolute_movement");
}

#[test]
fn horizontal_vertical_position() {
    let mut vt = helpers::new(5, 10, 0);

    vt.process(b"\x1b[3;7fX");
    assert_eq!(vt.screen().cell(2, 6).unwrap().contents(), "X");
    assert_eq!(vt.screen().cursor_position(), (2, 7));

    vt.process(b"\x1b[fY");
    assert_eq!(vt.screen().cell(0, 0).unwrap().contents(), "Y");
}

#[test]
fn row_clamp() {
    let mut vt = vt100::Parser::default();
    assert_eq!(vt.screen().cursor_position(), (0, 0));
    vt.process(b"\x1b[15d");
    assert_eq!(vt.screen().cursor_position(), (14, 0));
    vt.process(b"\x1b[150d");
    assert_eq!(vt.screen().cursor_position(), (23, 0));
}

#[test]
fn relative_movement() {
    helpers::fixture("relative_movement");
}

#[test]
fn ed() {
    helpers::fixture("ed");
}

#[test]
fn el() {
    helpers::fixture("el");
}

#[test]
fn ich_dch_ech() {
    helpers::fixture("ich_dch_ech");
}

#[test]
fn il_dl() {
    helpers::fixture("il_dl");
}

#[test]
fn scroll() {
    helpers::fixture("scroll");
}

#[test]
fn xtwinops() {
    struct Callbacks;
    impl vt100::Callbacks for Callbacks {
        fn resize(&mut self, screen: &mut vt100::Screen, (rows, cols): (u16, u16)) {
            helpers::set_size(screen, rows, cols);
        }
    }

    let mut vt = helpers::new_with_callbacks(24, 80, 0, Callbacks);
    assert_eq!(helpers::size(vt.screen()), (24, 80));
    vt.process(b"\x1b[8;24;80t");
    assert_eq!(helpers::size(vt.screen()), (24, 80));
    vt.process(b"\x1b[8t");
    assert_eq!(helpers::size(vt.screen()), (24, 80));
    vt.process(b"\x1b[8;80;24t");
    assert_eq!(helpers::size(vt.screen()), (80, 24));
    vt.process(b"\x1b[8;24t");
    assert_eq!(helpers::size(vt.screen()), (24, 24));

    let mut vt = helpers::new_with_callbacks(24, 80, 0, Callbacks);
    assert_eq!(helpers::size(vt.screen()), (24, 80));
    vt.process(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(
        vt.screen().rows(0, 80).next().unwrap(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(vt.screen().rows(0, 80).nth(1).unwrap(), "aaaaaaaaaa");
    vt.process(b"\x1b[H\x1b[8;24;15tbbbbbbbbbbbbbbbbbbbb\x1b[8;24;80tcccccccccccccccccccc");
    assert_eq!(vt.screen().rows(0, 80).next().unwrap(), "bbbbbbbbbbbbbbb");
    assert_eq!(
        vt.screen().rows(0, 80).nth(1).unwrap(),
        "bbbbbcccccccccccccccccccc"
    );
}

#[test]
fn hpa() {
    let mut vt = vt100::Parser::default();

    // HPA (CSI `) is equivalent to CHA (CSI G) - Horizontal Position Absolute
    vt.process(b"hello");
    assert_eq!(vt.screen().cursor_position(), (0, 5));

    // Move to column 10 (1-indexed, so position 9)
    vt.process(b"\x1b[10`");
    assert_eq!(vt.screen().cursor_position(), (0, 9));

    // Move to column 1 (default)
    vt.process(b"\x1b[`");
    assert_eq!(vt.screen().cursor_position(), (0, 0));

    // Move to column 50
    vt.process(b"\x1b[50`");
    assert_eq!(vt.screen().cursor_position(), (0, 49));

    // Clamp to screen width (80 columns, so max position is 79)
    vt.process(b"\x1b[500`");
    assert_eq!(vt.screen().cursor_position(), (0, 79));
}

#[test]
fn rep() {
    let mut vt = vt100::Parser::default();

    // REP (CSI b) repeats the last printed character
    vt.process(b"x\x1b[5b");
    assert_eq!(vt.screen().rows(0, 80).next().unwrap(), "xxxxxx");
    assert_eq!(vt.screen().cursor_position(), (0, 6));

    // REP with default count of 1
    vt.process(b"\x1b[Hy\x1b[b");
    assert_eq!(vt.screen().rows(0, 80).next().unwrap(), "yyxxxx");
    assert_eq!(vt.screen().cursor_position(), (0, 2));

    // REP on a new line
    vt.process(b"\x1b[2;1Ha\x1b[3b");
    assert_eq!(vt.screen().rows(0, 80).nth(1).unwrap(), "aaaa");

    // REP should not do anything if no character was printed yet
    let mut vt2 = vt100::Parser::default();
    vt2.process(b"\x1b[5b");
    assert_eq!(vt2.screen().rows(0, 80).next().unwrap(), "");
    assert_eq!(vt2.screen().cursor_position(), (0, 0));
}
