use std::path::Path;

pub fn read_frames() -> impl Iterator<Item = Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/crawl");
    (1..=7625).map(move |i| std::fs::read(dir.join(format!("crawl{i}"))).unwrap())
}
