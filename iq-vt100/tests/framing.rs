use vt100::{Callbacks, Screen};

mod helpers;

#[derive(Default)]
struct Events {
    pastes: usize,
    cleared: usize,
    titles: Vec<Vec<u8>>,
}

impl Callbacks for Events {
    fn paste_from_clipboard(&mut self, _: &mut Screen, _: &[u8]) {
        self.pastes += 1;
    }

    fn history_cleared(&mut self) {
        self.cleared += 1;
    }

    fn set_window_title(&mut self, _: &mut Screen, title: &[u8]) {
        self.titles.push(title.to_vec());
    }
}

#[test]
fn dcs_ignores_utf8_continuations_until_the_seven_bit_terminator() {
    // U+2713 is E2 9C 93. Its middle byte is also the eight-bit ST.
    let input = "a\x1bPq✓hidden\x1b\\b".as_bytes();
    for split in 0..=input.len() {
        let mut parser = helpers::new(1, 16, 0);
        let (first, last) = input.split_at(split);
        parser.process(first);
        parser.process(last);
        assert_eq!(parser.screen().contents(), "ab", "split at {split}");
    }

    for cancel in [0x18, 0x1a] {
        let mut parser = helpers::new(1, 16, 0);
        parser.process(b"a\x1bPq\x9chidden");
        parser.process(&[cancel, b'b']);
        assert_eq!(parser.screen().contents(), "ab");
    }
}

#[test]
fn cursor_up_rejects_a_trailing_empty_parameter() {
    let mut parser = helpers::new(8, 10, 0);
    parser.process(b"\x1b[8;1H\x1b[5;A");
    assert_eq!(parser.screen().cursor_position(), (7, 0));
    parser.process(b"\x1b[5A");
    assert_eq!(parser.screen().cursor_position(), (2, 0));
}

#[test]
fn split_utf8_preserves_following_text_and_controls() {
    let bytes = "éXé\x1b[31m界Y".as_bytes();
    for split in 0..=bytes.len() {
        let mut parser = helpers::new(1, 10, 0);
        let (first, last) = bytes.split_at(split);
        parser.process(first);
        parser.process(last);
        assert_eq!(parser.screen().contents(), "éXé界Y", "split at {split}");
        assert_eq!(parser.screen().fgcolor(), vt100::Color::Idx(1));
    }
}

#[test]
fn osc_requires_bel_or_complete_st() {
    let mut parser = helpers::new_with_callbacks(1, 10, 0, Events::default());
    for suffix in [b"\x18".as_slice(), b"\x1a", b"\x1b[H", b"\x1b\x1b\\"] {
        parser.process(b"\x1b]52;c;?");
        parser.process(suffix);
        assert_eq!(parser.callbacks().pastes, 0);
    }
    parser.process(b"\x1b]52;c;?\x1b");
    assert_eq!(parser.callbacks().pastes, 0);
    parser.process(b"\\\x1b]52;c;?\x07");
    assert_eq!(parser.callbacks().pastes, 2);

    // A new escape can also replace an incomplete OSC.
    parser.process(b"\x1b]52;c;?\x1b]2;ok\x07");
    assert_eq!(parser.callbacks().pastes, 2);
    assert_eq!(parser.callbacks().titles, [b"ok"]);
}

#[test]
fn osc_recognition_follows_vte_escape_transitions() {
    // An ESC starts an escape even inside another control string or
    // after incomplete UTF-8. DEL and NUL leave the escape pending.
    for prefix in [
        b"\x1bPqabc".as_slice(),
        b"\x1bX",
        b"\x1b[12",
        b"\x1b]2;pending",
        b"\xc3",
    ] {
        let mut parser = helpers::new_with_callbacks(1, 10, 0, Events::default());
        parser.process(prefix);
        parser.process(b"\x1b\0\x7f]2;ok\x1b\\");
        assert_eq!(parser.callbacks().titles, [b"ok"]);
    }

    // A ']' inside DCS data or following an intermediate cannot start
    // OSC. In particular the next ST must not turn into a bell there.
    let mut parser = helpers::new_with_callbacks(1, 10, 0, Events::default());
    parser.process(b"\x1bPq]2;hidden\x1b\\a\x1b ]b");
    assert!(parser.callbacks().titles.is_empty());
    assert_eq!(parser.screen().contents(), "ab");
}

#[test]
fn malformed_csi_cannot_change_modes_or_erase_history() {
    let mut parser = helpers::new_with_callbacks(1, 10, 1, Events::default());
    parser.process(b"old\r\nnew");
    parser.process(b"\x1b[?2004$h\x1b[?2004;25:1h\x1b[?3$J\x1b[3;0J\x1b[3:0J");
    parser.process(format!("\x1b[3{}J", ";0".repeat(32)).as_bytes());
    assert!(!parser.screen().bracketed_paste());
    assert_eq!(parser.screen().history().len(), 1);
    assert_eq!(parser.callbacks().cleared, 0);

    parser.process(b"\x1b[?2004;1h\x1b[?2004$l\x1b[3J");
    assert!(parser.screen().bracketed_paste());
    assert!(parser.screen().application_cursor());
    assert!(parser.screen().history().is_empty());
    assert_eq!(parser.callbacks().cleared, 1);
}

#[test]
fn non_ascii_bytes_cannot_join_control_fragments() {
    for byte in 0x80..=0xff {
        let mut p = helpers::new_with_callbacks(1, 10, 1, Events::default());
        p.process(b"old\r\nnew");
        p.process(b"\x1b[3");
        p.process(&[byte, b'J']);
        p.process(b"\x1b[?2004");
        p.process(&[byte, b'h']);
        p.process(b"\x1b");
        p.process(&[byte, b']']);
        p.process(b"52;c;?\x07");
        assert_eq!(p.callbacks().cleared, 0, "byte {byte:#x}");
        assert_eq!(p.callbacks().pastes, 0, "byte {byte:#x}");
        assert!(!p.screen().bracketed_paste());
    }

    let mut p = helpers::new_with_callbacks(1, 10, 1, Events::default());
    p.process(b"old\r\nnew");
    for byte in "\x1b[3éJ\x1b[?2004éh\x1bé]52;c;?\x07".as_bytes() {
        p.process(core::slice::from_ref(byte));
    }
    assert_eq!(p.screen().history().len(), 1);
    assert_eq!(p.callbacks().pastes, 0);
    assert!(!p.screen().bracketed_paste());

    p.process("\x1b[?2004h\x1b[3J\x1b]2;é\x07".as_bytes());
    assert!(p.screen().bracketed_paste());
    assert_eq!(p.callbacks().cleared, 1);
    assert_eq!(p.callbacks().titles, ["é".as_bytes()]);
}

#[test]
fn a_malformed_scalar_cannot_consume_the_next_character_or_escape() {
    for prefix in [
        b"\xc3".as_slice(),
        b"\xe2\x82",
        b"\xf0\x9f\x98",
        b"\xff\xff",
        b"\xed\xa0\x80",
    ] {
        let mut parser = helpers::new(1, 8, 0);
        parser.process(prefix);
        parser.process(b"\x1b[31mX");
        parser.process(prefix);
        parser.process("éZ".as_bytes());
        assert_eq!(parser.screen().contents(), "XéZ");
        assert_eq!(
            parser.screen().cell(0, 0).unwrap().fgcolor(),
            vt100::Color::Idx(1)
        );
    }
}

#[test]
fn exact_field_limits_and_recovery_across_reads() {
    #[derive(Default)]
    struct Fields {
        csi: Vec<Vec<Vec<u16>>>,
        osc: Vec<Vec<Vec<u8>>>,
    }

    impl Callbacks for Fields {
        fn unhandled_csi(
            &mut self,
            _: &mut Screen,
            _: Option<u8>,
            _: Option<u8>,
            params: &[&[u16]],
            _: char,
        ) {
            self.csi.push(params.iter().map(|p| p.to_vec()).collect());
        }

        fn unhandled_osc(&mut self, _: &mut Screen, params: &[&[u8]]) {
            self.osc.push(params.iter().map(|p| p.to_vec()).collect());
        }
    }

    let mut parser = helpers::new_with_callbacks(1, 8, 0, Fields::default());
    // Empty trailing fields count. A 33rd number or 16th OSC field drops
    // the complete request, including its otherwise valid prefix.
    let exact_csi = format!("\x1b[999999:2:3{}z", ";".repeat(29));
    let exact_osc = format!("\x1b]9{}\x1b\\", ";".repeat(14));
    let input = format!(
        "{exact_csi}\x1b[1{}z{exact_osc}\x1b]9{}\x07OK",
        ":".repeat(32),
        ";".repeat(15)
    );
    for byte in input.as_bytes() {
        parser.process(core::slice::from_ref(byte));
    }
    let fields = parser.callbacks();
    assert_eq!(fields.csi.len(), 1);
    assert_eq!(fields.csi[0].len(), 30);
    assert_eq!(fields.csi[0][0], [u16::MAX, 2, 3]);
    assert_eq!(fields.csi[0][29], [0]);
    assert_eq!(fields.osc.len(), 1);
    assert_eq!(fields.osc[0].len(), 15);
    assert_eq!(fields.osc[0][0], b"9");
    assert!(fields.osc[0][14].is_empty());
    assert_eq!(parser.screen().contents(), "OK");
}
