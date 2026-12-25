use std::io::Write as _;

mod common;

fn draw_frames(frames: &[Vec<u8>]) {
    let mut stdout = std::io::stdout();
    let mut parser = vt100::Parser::default();
    let mut screen = parser.screen().clone();
    for frame in frames {
        parser.process(frame);
        let new_screen = parser.screen().clone();
        let diff = new_screen.contents_diff(&screen);
        stdout.write_all(diff.as_bytes()).unwrap();
        screen = new_screen;
    }
}

fn main() {
    let frames: Vec<Vec<u8>> = common::read_frames().collect();
    let start = std::time::Instant::now();
    let mut i = 0;
    loop {
        i += 1;
        draw_frames(&frames);
        if (std::time::Instant::now() - start).as_secs() >= 30 {
            break;
        }
    }
    eprintln!("{i} iterations");
}
