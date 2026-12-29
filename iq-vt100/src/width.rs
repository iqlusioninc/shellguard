//! Widths for a grid where one base scalar owns up to two columns.
//! The host measures each scalar and eligible selector pair with
//! `unicode-width`. The terminal only reads the byte tables from `build.rs`.

const ROOTS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/roots.bin"));
const PAGES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pages.bin"));
const WIDTHS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/widths.bin"));

fn class(c: char) -> Option<u8> {
    // Two nibbles per byte and two levels of 64-byte blocks consume
    // 1 + 6 + 6 low bits. Each block number fits in a byte, so even
    // the largest offset (255 * 64 + 63) fits in a 16-bit usize.
    let code = u32::from(c);
    let root = usize::try_from(code >> 13).ok()?;
    let page = usize::try_from((code >> 7) & 63).ok()?;
    let slot = usize::try_from((code >> 1) & 63).ok()?;
    let group = usize::from(*ROOTS.get(root)?);
    let block = usize::from(*PAGES.get(group * 64 + page)?);
    let pair = WIDTHS.get(block * 64 + slot)?;
    Some((pair >> (4 * (code & 1))) & 15)
}

/// Controls have no printable width. The grid clamps every scalar wider
/// than one column to two, including the three-column Khmer sign U+17D8.
pub fn columns(c: char) -> Option<u16> {
    if (' '..='~').contains(&c) {
        return Some(1);
    }
    match class(c)? & 3 {
        3 => None,
        width => Some(u16::from(width)),
    }
}

/// Given a narrow base and VS16 in its marks, the first mark must
/// select a wider presentation of the base. An intervening combining
/// accent, for example, prevents VS16 from selecting an emoji.
pub fn promotes(cell: &str) -> bool {
    let mut chars = cell.chars();
    let Some(base) = chars.next() else {
        return false;
    };
    let flag = match chars.next() {
        Some('\u{fe0f}') => 4,
        Some('\u{fe01}') => 8,
        _ => return false,
    };
    class(base).is_some_and(|bits| bits & flag != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};

    #[test]
    fn every_scalar_matches_the_host() {
        let mut text = String::with_capacity(10);
        for c in char::MIN..=char::MAX {
            let width = c.width();
            assert_eq!(
                columns(c).map(usize::from),
                width.map(|w| w.min(2)),
                "{c:?}"
            );
            if width == Some(1) {
                for suffix in ["\u{fe0f}", "\u{fe01}\u{fe0f}"] {
                    text.clear();
                    text.push(c);
                    text.push_str(suffix);
                    assert_eq!(promotes(&text), text.width() > 1, "{text:?}");
                }
            }
        }
    }

    #[test]
    fn zero_width_marks_before_the_selector_match_the_host() {
        let mut text = String::with_capacity(11);
        for mark in (char::MIN..=char::MAX).filter(|c| c.width() == Some(0)) {
            for base in ['A', '\u{2764}', '\u{2018}'] {
                text.clear();
                text.extend([base, mark, '\u{fe0f}']);
                assert_eq!(promotes(&text), text.width() > 1, "{text:?}");
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn every_scalar_has_a_bounded_width() {
        let c: char = kani::any();
        assert!(class(c).is_some());
        assert!(columns(c).is_none_or(|width| width <= 2));
        kani::cover!(c == char::MAX, "highest scalar");
        kani::cover!(
            c == '\u{17d8}' && columns(c) == Some(2),
            "three-column scalar"
        );
    }
}
