//! Cursor motion in zero-based cell coordinates.

use core::num::NonZeroU16;

/// Drawing in the last column postpones wrapping until the next glyph.
/// Keep that state separate from any column that could index a row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Column {
    Cell(u16),
    WrapPending,
}

impl Default for Column {
    fn default() -> Self {
        Self::Cell(0)
    }
}

impl Column {
    /// Explicit cursor motion stops at the last cell and cancels a wrap.
    pub fn at(col: u16, cols: NonZeroU16) -> Self {
        Self::Cell(col.min(cols.get() - 1))
    }

    pub fn cell(self) -> Option<u16> {
        match self {
            Self::Cell(col) => Some(col),
            Self::WrapPending => None,
        }
    }

    /// The public cursor position and text layout use the distance from
    /// the left margin. After the last cell this is the full line width.
    pub fn offset(self, cols: NonZeroU16) -> u16 {
        self.cell().unwrap_or_else(|| cols.get())
    }

    /// A glyph that fills the row leaves the cursor waiting for a wrap.
    /// Saturation is exact here because the largest width is `u16::MAX`.
    pub fn advance(self, count: u16, cols: NonZeroU16) -> Self {
        let col = self.offset(cols).saturating_add(count);
        if col >= cols.get() {
            Self::WrapPending
        } else {
            Self::Cell(col)
        }
    }

    /// A single backspace while waiting for a wrap reaches the last cell.
    pub fn retreat(self, count: u16, cols: NonZeroU16) -> Self {
        if count == 0 {
            self
        } else {
            Self::Cell(self.offset(cols).saturating_sub(count))
        }
    }
}

/// Test the available space without computing an overflowing end column.
pub fn fits(col: u16, width: u16, cols: u16) -> bool {
    col <= cols && width <= cols - col
}

/// Return the destination row and the number of lines to scroll up.
/// Only the distance to the bottom margin can be spent on cursor motion.
/// Subtracting that distance first also preserves the full scroll count
/// when the original row plus the requested motion exceeds `u16::MAX`.
pub fn advance_row(row: u16, count: u16, bottom: u16) -> (u16, u16) {
    let distance = bottom.saturating_sub(row);
    (
        row.saturating_add(count).min(bottom),
        count.saturating_sub(distance),
    )
}

/// Moving up consumes the distance to the top margin before scrolling down.
pub fn retreat_row(row: u16, count: u16, top: u16) -> (u16, u16) {
    let distance = row.saturating_sub(top);
    (
        row.saturating_sub(count).max(top),
        count.saturating_sub(distance),
    )
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn fit_matches_widened_sum() {
        let col: u16 = kani::any();
        let width: u16 = kani::any();
        let cols: u16 = kani::any();
        let end = u32::from(col) + u32::from(width);
        assert_eq!(fits(col, width, cols), end <= u32::from(cols));
        kani::cover!(end > u32::from(u16::MAX), "sum exceeds the coordinate type");
        kani::cover!(
            width == 2 && col == 0 && cols == 1,
            "wide glyph on one column"
        );
    }

    #[kani::proof]
    fn pending_wrap_is_never_a_cell() {
        let cols = NonZeroU16::new(kani::any()).unwrap_or(NonZeroU16::MIN);
        let col: u16 = kani::any();
        let advance: u16 = kani::any();
        let back: u16 = kani::any();
        let start = Column::at(col, cols);
        let first = col.min(cols.get() - 1);
        assert_eq!(start.cell(), Some(first));

        let drawn = start.advance(advance, cols);
        let end = u32::from(first) + u32::from(advance);
        let width = u32::from(cols.get());
        assert_eq!(u32::from(drawn.offset(cols)), end.min(width));
        assert_eq!(drawn.cell().is_none(), end >= width);

        let moved = drawn.retreat(back, cols);
        let expected = end.min(width).saturating_sub(u32::from(back));
        assert_eq!(u32::from(moved.offset(cols)), expected);
        assert_eq!(moved.cell().is_none(), expected == width);
        kani::cover!(
            cols.get() == u16::MAX && end == width && back == 1,
            "backspace after filling the widest row"
        );
        kani::cover!(end > width && back == 0, "pending wrap preserved");
    }

    #[kani::proof]
    fn row_motion_accounts_for_every_line() {
        let top: u16 = kani::any();
        let row: u16 = kani::any();
        let bottom: u16 = kani::any();
        let count: u16 = kani::any();
        kani::assume(top <= row && row <= bottom);

        let (down, up_scroll) = advance_row(row, count, bottom);
        let (up, down_scroll) = retreat_row(row, count, top);
        assert!(row <= down && down <= bottom);
        assert!(top <= up && up <= row);
        assert!(up_scroll == 0 || down == bottom);
        assert!(down_scroll == 0 || up == top);
        assert_eq!(
            u32::from(down - row) + u32::from(up_scroll),
            u32::from(count)
        );
        assert_eq!(
            u32::from(row - up) + u32::from(down_scroll),
            u32::from(count)
        );
        kani::cover!(top == bottom && count > 0, "one-row screen");
        kani::cover!(
            top > 0 && row < bottom && count == u16::MAX,
            "maximal motion inside a region"
        );
    }
}
