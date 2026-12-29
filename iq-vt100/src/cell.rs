// chosen to make the size of the cell struct 32 bytes
const CONTENT_BYTES: usize = 22;

const IS_WIDE: u8 = 0b1000_0000;
const IS_WIDE_CONTINUATION: u8 = 0b0100_0000;
const LEN_BITS: u8 = 0b0001_1111;

/// Represents a single terminal cell.
#[derive(Clone, Eq)]
pub struct Cell {
    contents: [u8; CONTENT_BYTES],
    len: u8,
    attrs: crate::attrs::Attrs,
}
const _: () = {
    assert!(core::mem::size_of::<Cell>() == 32);
};

// Neither live text nor the tail of an overwritten glyph belongs in logs.
impl core::fmt::Debug for Cell {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cell")
            .field("len", &self.len())
            .field("wide", &self.is_wide())
            .field("continuation", &self.is_wide_continuation())
            .field("attrs", &self.attrs)
            .finish_non_exhaustive()
    }
}

impl PartialEq<Self> for Cell {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        if self.attrs != other.attrs {
            return false;
        }
        let len = self.len();
        self.contents.get(..len) == other.contents.get(..len)
    }
}

impl Cell {
    pub(crate) const DEFAULT: Self = Self::new();

    pub(crate) const fn new() -> Self {
        Self {
            contents: [0; CONTENT_BYTES],
            len: 0,
            attrs: crate::attrs::Attrs::new(),
        }
    }

    fn len(&self) -> usize {
        usize::from(self.len & LEN_BITS)
    }

    // Layout has already measured the glyph. Use that same width when
    // recording it so the cursor and the row agree on the space consumed.
    pub(crate) fn glyph(c: char, attrs: crate::attrs::Attrs, wide: bool) -> Self {
        let mut glyph = Self {
            attrs,
            ..Self::new()
        };
        glyph.push_scalar(c);
        glyph.set_wide(wide);
        glyph
    }

    pub(crate) fn append(&mut self, c: char) {
        let len = self.len();
        if len >= CONTENT_BYTES - 4 {
            return;
        }
        if len == 0 {
            self.push_scalar(' ');
        }
        self.push_scalar(c);

        // A selector can promote a narrow glyph. Once the row has reserved
        // both columns, a second, conflicting selector must not release the
        // continuation and introduce an extra space on the next repaint.
        if c == '\u{FE0F}' && !self.is_wide() && crate::width::promotes(self.contents()) {
            self.set_wide(true);
        }
    }

    // A Unicode scalar takes at most four bytes. Reserve that whole window
    // before encoding, then advance by the number of bytes actually written.
    // At most 22 bytes fit, so the length cannot carry into the flag bits.
    fn push_scalar(&mut self, c: char) {
        let start = self.len();
        let Some(window) = self
            .contents
            .get_mut(start..)
            .and_then(<[_]>::first_chunk_mut::<4>)
        else {
            return;
        };
        let written = c.encode_utf8(window).len();
        if let Ok(len) = u8::try_from(start + written) {
            self.len = (self.len & !LEN_BITS) | len;
        }
    }

    pub(crate) fn clear(&mut self, attrs: crate::attrs::Attrs) {
        self.len = 0;
        self.attrs = attrs;
    }

    /// Returns the text contents of the cell.
    ///
    /// Can include multiple unicode characters if combining characters are
    /// used, but will contain at most one character with a non-zero character
    /// width.
    #[must_use]
    pub fn contents(&self) -> &str {
        self.contents
            .get(..self.len())
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .unwrap_or_default()
    }

    /// Returns whether the cell contains any text data.
    #[must_use]
    pub fn has_contents(&self) -> bool {
        self.len() > 0
    }

    /// Returns whether the text data in the cell represents a wide character.
    #[must_use]
    pub fn is_wide(&self) -> bool {
        self.len & IS_WIDE != 0
    }

    /// Returns whether the cell contains the second half of a wide character
    /// (in other words, whether the previous cell in the row contains a wide
    /// character)
    #[must_use]
    pub fn is_wide_continuation(&self) -> bool {
        self.len & IS_WIDE_CONTINUATION != 0
    }

    fn set_wide(&mut self, wide: bool) {
        if wide {
            self.len |= IS_WIDE;
        } else {
            self.len &= !IS_WIDE;
        }
    }

    pub(crate) fn set_wide_continuation(&mut self, wide: bool) {
        if wide {
            self.len |= IS_WIDE_CONTINUATION;
        } else {
            self.len &= !IS_WIDE_CONTINUATION;
        }
    }

    pub(crate) fn attrs(&self) -> &crate::attrs::Attrs {
        &self.attrs
    }

    /// Returns the foreground color of the cell.
    #[must_use]
    pub fn fgcolor(&self) -> crate::Color {
        self.attrs.fgcolor
    }

    /// Returns the background color of the cell.
    #[must_use]
    pub fn bgcolor(&self) -> crate::Color {
        self.attrs.bgcolor
    }

    /// Returns whether the cell should be rendered with the bold text
    /// attribute.
    #[must_use]
    pub fn bold(&self) -> bool {
        self.attrs.bold()
    }

    /// Returns whether the cell should be rendered with the dim text
    /// attribute.
    #[must_use]
    pub fn dim(&self) -> bool {
        self.attrs.dim()
    }

    /// Returns whether the cell should be rendered with the italic text
    /// attribute.
    #[must_use]
    pub fn italic(&self) -> bool {
        self.attrs.italic()
    }

    /// Returns whether the cell should be rendered with the underlined text
    /// attribute.
    #[must_use]
    pub fn underline(&self) -> bool {
        self.attrs.underline()
    }

    /// Returns whether the cell should be rendered with the inverse text
    /// attribute.
    #[must_use]
    pub fn inverse(&self) -> bool {
        self.attrs.inverse()
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // Even an arbitrary packed length must not turn the two flag bits into
    // a write offset. The encoding itself is the standard library's UTF-8.
    #[kani::proof]
    fn scalar_storage_preserves_flags_and_fits() {
        let mut cell = Cell::new();
        cell.len = kani::any();
        let c: char = kani::any();
        let before = cell.len;
        let start = cell.len();
        cell.push_scalar(c);
        assert_eq!(before & !LEN_BITS, cell.len & !LEN_BITS);
        if start <= CONTENT_BYTES - 4 {
            assert_eq!(cell.len(), start + c.len_utf8());
            assert!(cell.len() <= CONTENT_BYTES);
        } else {
            assert_eq!(before, cell.len);
        }
        kani::cover!(cell.len() == CONTENT_BYTES && c.len_utf8() == 4);
        kani::cover!(start == CONTENT_BYTES && before == cell.len);
    }

    // The middle two cells can cross two different pairs simultaneously.
    // A rejected wide write at the margin must leave both pairs intact.
    #[kani::proof]
    #[kani::unwind(6)]
    fn placing_a_glyph_repairs_both_edges() {
        let mut row = crate::row::Row::new(4);
        let attrs = crate::attrs::Attrs::default();
        let wide = Cell::glyph('中', attrs, true);
        for col in 0..3 {
            if kani::any() {
                assert!(row.place(col, wide.clone(), attrs));
            }
        }
        let col: u16 = kani::any();
        let pair: bool = kani::any();
        let crosses = row.get(1).is_some_and(Cell::is_wide_continuation)
            && row.get(2).is_some_and(Cell::is_wide);
        let glyph = if pair {
            wide
        } else {
            Cell::glyph('a', attrs, false)
        };
        let accepted = row.place(col, glyph, attrs);
        assert_eq!(accepted, col < if pair { 3 } else { 4 });
        row.assert_wide_pairs();
        kani::cover!(crosses && pair && col == 1);
        kani::cover!(crosses && !accepted && col == 3);
    }
}
