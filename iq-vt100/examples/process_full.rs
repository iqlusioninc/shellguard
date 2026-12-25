use std::io::Write as _;

mod common;

fn draw_frames(frames: &[Vec<u8>]) {
    let mut stdout = std::io::stdout();
    let mut parser = vt100::Parser::default();
    for frame in frames {
        parser.process(frame);
        let contents = parser.screen().contents_formatted();
        stdout.write_all(contents.as_bytes()).unwrap();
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
