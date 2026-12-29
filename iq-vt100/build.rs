//! Ask unicode-width about the sequences a terminal cell can contain at
//! build time. Only the resulting byte tables run on untrusted PTY input.

use std::{collections::BTreeMap, env, fs, path::PathBuf};
use unicode_width::{UnicodeWidthChar as _, char_iter_width};

// A nibble holds two width bits and two presentation flags. Only a narrow
// base can grow. The second flag covers curly quotes with VS2 already in
// the cell when a later VS16 causes the parser to reevaluate the width.
fn class(code: u32) -> u8 {
    let Some(c) = char::from_u32(code) else {
        return 0;
    };
    match c.width() {
        Some(0) => 0,
        Some(1) => {
            let emoji = char_iter_width([c, '\u{fe0f}'].into_iter()) > 1;
            let quote = char_iter_width([c, '\u{fe01}', '\u{fe0f}'].into_iter()) > 1;
            1 | (u8::from(emoji) << 2) | (u8::from(quote) << 3)
        }
        // The grid can represent a maximum of two cells per glyph.
        Some(_) => 2,
        None => 3,
    }
}

// Most blocks repeat, especially in planes above the BMP. Number distinct
// 64-byte blocks in first-seen order. Fail the build on an index overflow
// if a future Unicode revision needs more than 256 distinct blocks.
fn compact(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), std::num::TryFromIntError> {
    let mut seen = BTreeMap::new();
    let mut index = Vec::new();
    let mut blocks = Vec::new();
    for block in bytes.chunks(64) {
        let id = if let Some(&id) = seen.get(block) {
            id
        } else {
            let id = u8::try_from(seen.len())?;
            seen.insert(block, id);
            blocks.extend_from_slice(block);
            id
        };
        index.push(id);
    }
    Ok((index, blocks))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var("OUT_DIR")?);
    let packed: Vec<_> = (0..=u32::from(char::MAX))
        .step_by(2)
        .map(|code| class(code) | (class(code + 1) << 4))
        .collect();
    let (pages, widths) = compact(&packed)?;
    let (roots, pages) = compact(&pages)?;
    fs::write(out.join("roots.bin"), roots)?;
    fs::write(out.join("pages.bin"), pages)?;
    fs::write(out.join("widths.bin"), widths)?;
    Ok(())
}
