use std::io::BufRead as _;
use std::path::{Path, PathBuf};

/// Open the named input before replacing any generated files.
pub fn fixture(output_dir: &str) -> (PathBuf, impl Iterator<Item = Vec<u8>>) {
    let name = std::env::args().nth(1).expect("expected a fixture name");
    let path = Path::new(&name);
    assert_eq!(
        path.file_name(),
        Some(path.as_os_str()),
        "expected a single filename"
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let input = root.join("tests/data/fixtures").join(format!("{name}.in"));
    let lines = std::io::BufReader::new(std::fs::File::open(input).unwrap()).lines();
    (
        root.join(output_dir).join(name),
        lines.map(|line| crate::helpers::unhex(line.unwrap().as_bytes())),
    )
}
