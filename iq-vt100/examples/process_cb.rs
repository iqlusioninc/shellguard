mod common;

struct Callbacks;
impl vt100::Callbacks for Callbacks {}

fn process_frames(frames: &[Vec<u8>]) {
    let mut parser = vt100::Parser::new_with_callbacks(
        vt100::Parser::DEFAULT_ROWS,
        vt100::Parser::DEFAULT_COLS,
        0,
        Callbacks,
    );
    for frame in frames {
        parser.process(frame);
    }
}

fn main() {
    let frames: Vec<Vec<u8>> = common::read_frames().collect();
    let start = std::time::Instant::now();
    let mut i = 0;
    loop {
        i += 1;
        process_frames(&frames);
        if (std::time::Instant::now() - start).as_secs() >= 30 {
            break;
        }
    }
    eprintln!("{i} iterations");
}
