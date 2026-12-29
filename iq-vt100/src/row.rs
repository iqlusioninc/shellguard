use crate::term::BufWrite as _;
use alloc::{string::String, vec::Vec};
use core::ops::Range;

/// Intersect a request for `width` columns starting at `start` with a row.
/// An exclusive end beyond `u16::MAX` is past every possible last column.
fn columns(start: u16, width: u16, cols: u16) -> Range<u16> {
    start.min(cols)..start.saturating_add(width).min(cols)
}

#[derive(Clone, Debug)]
pub struct Row {
    cells: Vec<crate::Cell>,
    wrapped: bool,
}

impl Row {
    pub fn new(cols: u16) -> Self {
        Self {
            cells: vec![crate::Cell::new(); usize::from(cols)],
            wrapped: false,
        }
    }

    fn cols(&self) -> u16 {
        // Both construction and resizing take a u16 column count.
        u16::try_from(self.cells.len()).unwrap_or(u16::MAX)
    }

    pub fn clear(&mut self, attrs: crate::attrs::Attrs) {
        for cell in &mut self.cells {
            cell.clear(attrs);
        }
        self.wrapped = false;
    }

    pub fn reset(&mut self) {
        self.cells.fill(crate::Cell::new());
        self.wrapped = false;
    }

    pub fn cells(&self) -> &[crate::Cell] {
        &self.cells
    }

    pub fn get(&self, col: u16) -> Option<&crate::Cell> {
        self.cells.get(usize::from(col))
    }

    pub fn get_mut(&mut self, col: u16) -> Option<&mut crate::Cell> {
        self.cells.get_mut(usize::from(col))
    }

    /// Inserts empty cells without changing the size of the row.
    ///
    /// Cells at the end are dropped.
    pub fn insert(&mut self, i: u16, count: u16) {
        self.wrapped = false;
        let Some(tail) = self.cells.get_mut(usize::from(i)..) else {
            return;
        };
        let count = usize::from(count).min(tail.len());
        if count == 0 {
            return;
        }

        // Inserting between halves of a glyph leaves its base in place.
        // Keep the continuation next to it instead of shifting it away.
        let continuation = tail.first().is_some_and(crate::Cell::is_wide_continuation);
        if let Some(first) = tail.first_mut() {
            first.set_wide_continuation(false);
        }
        tail.rotate_right(count);
        if let Some(inserted) = tail.get_mut(..count) {
            inserted.fill(crate::Cell::new());
            if let Some(first) = inserted.first_mut() {
                first.set_wide_continuation(continuation);
            }
        }
        self.set_truncated();
    }

    /// Removes cells without changing the size of the row.
    ///
    /// Empty cells are added to the end.
    pub fn remove(&mut self, range: Range<u16>) {
        self.wrapped = false;
        let end = range.end.min(self.cols());
        if range.start >= end {
            return;
        }

        self.clear_wide(range.start);
        let last = end - 1;
        if last != range.start {
            self.clear_wide(last);
        }

        let count = usize::from(end - range.start);
        if let Some(tail) = self.cells.get_mut(usize::from(range.start)..) {
            if let Some(removed) = tail.get_mut(..count) {
                removed.fill(crate::Cell::new());
                tail.rotate_left(count);
            }
        }
    }

    pub fn erase(&mut self, i: u16, attrs: crate::attrs::Attrs) {
        let wide = self.get(i).is_some_and(crate::Cell::is_wide);
        self.clear_wide(i);
        let Some(cell) = self.get_mut(i) else {
            return;
        };
        cell.clear(attrs);
        // `wide` is captured pre-erase on purpose: a 2-wide char occupies the
        // logical last column at cols() - 2. saturating_sub guards the
        // degenerate case of an orphaned wide cell in a one-column row, where
        // cols() - 2 would underflow.
        if i == self.cols().saturating_sub(if wide { 2 } else { 1 }) {
            self.wrapped = false;
        }
    }

    pub fn truncate(&mut self, len: u16) {
        self.cells.truncate(usize::from(len));
        self.set_truncated();
    }

    fn set_truncated(&mut self) {
        self.wrapped = false;
        if let Some(last_cell) = self.cells.last_mut() {
            if last_cell.is_wide() {
                last_cell.clear(*last_cell.attrs());
            }
        }
    }

    /// Like [`Self::resize`], but never decreases the size of the row.
    pub fn grow(&mut self, len: u16, cell: crate::Cell) {
        if self.cells.len() < usize::from(len) {
            self.cells.resize(len.into(), cell);
            self.wrapped = false;
        }
    }

    pub fn resize(&mut self, len: u16, cell: crate::Cell) {
        if usize::from(len) < self.cells.len() {
            self.truncate(len);
        } else {
            self.grow(len, cell);
        }
    }

    /// Trims trailing blank cells from the row.
    pub fn trim(&mut self) {
        let excess = self
            .cells
            .iter()
            .rev()
            .take_while(|c| **c == crate::cell::Cell::DEFAULT)
            .count();
        self.cells.truncate(self.cells.len().saturating_sub(excess));
        self.cells.shrink_to_fit();
    }

    pub fn wrap(&mut self, wrap: bool) {
        self.wrapped = wrap;
    }

    pub fn wrapped(&self) -> bool {
        self.wrapped
    }

    pub fn clear_wide(&mut self, col: u16) {
        let Some(cell) = self.get(col) else {
            return;
        };
        // If a pair was split at an edge, clear the orphan itself.
        let other = if cell.is_wide() {
            col.saturating_add(1).min(self.cols().saturating_sub(1))
        } else if cell.is_wide_continuation() {
            col.saturating_sub(1)
        } else {
            return;
        };
        if let Some(cell) = self.get_mut(other) {
            cell.clear(*cell.attrs());
        }
    }

    // A wide glyph belongs to a selection only if both columns fit. Treat
    // either clipped half as a blank so subsequent text keeps its position.
    fn selected_cell(&self, col: u16, span: &Range<u16>) -> &crate::Cell {
        self.get(col)
            .filter(|cell| {
                !(col == span.start && cell.is_wide_continuation()
                    || col.saturating_add(1) == span.end && cell.is_wide())
            })
            .unwrap_or(&crate::Cell::DEFAULT)
    }

    pub fn write_contents(&self, contents: &mut String, start: u16, width: u16, wrapping: bool) {
        let span = columns(start, width, self.cols());
        let mut prev_col = start;
        for col in span.clone() {
            let cell = self.selected_cell(col, &span);
            if cell.has_contents() {
                for _ in prev_col..col {
                    contents.push(' ');
                }
                contents.push_str(cell.contents());
                prev_col = col.saturating_add(if cell.is_wide() { 2 } else { 1 });
            }
        }
        if prev_col == start && wrapping {
            contents.push('\n');
        }
    }

    pub fn write_contents_formatted(
        &self,
        contents: &mut String,
        start: u16,
        width: u16,
        row: u16,
        wrapping: bool,
        prev_pos: Option<crate::grid::Pos>,
        prev_attrs: Option<crate::attrs::Attrs>,
    ) -> (crate::grid::Pos, crate::attrs::Attrs) {
        let prev_pos = prev_pos.unwrap_or_else(|| {
            if wrapping {
                crate::grid::Pos {
                    row: row.saturating_sub(1),
                    col: self.cols(),
                }
            } else {
                crate::grid::Pos { row, col: start }
            }
        });
        self.write_cells(
            contents,
            None,
            columns(start, width, self.cols()),
            row,
            wrapping,
            false,
            prev_pos,
            prev_attrs.unwrap_or_default(),
        )
    }

    pub fn write_contents_formatted_basic(
        &self,
        writer: &mut impl alloc::fmt::Write,
        current_attrs: &mut crate::attrs::Attrs,
        width: u16,
    ) -> alloc::fmt::Result {
        let mut prev_was_wide = false;
        let mut num_empty = 0_u16;

        let span = columns(0, width, self.cols());
        for col in span.clone() {
            if core::mem::take(&mut prev_was_wide) {
                continue;
            }
            let cell = self.selected_cell(col, &span);
            prev_was_wide = cell.is_wide();

            if *cell == crate::cell::Cell::DEFAULT {
                num_empty = num_empty.saturating_add(1);
                continue;
            }

            for _ in 0..core::mem::take(&mut num_empty) {
                writer.write_char(' ')?;
            }

            let new_attrs = *cell.attrs();
            new_attrs.write_escape_code_diff_fmt(writer, current_attrs)?;
            *current_attrs = new_attrs;
            if cell.has_contents() {
                writer.write_str(cell.contents())?;
            } else {
                writer.write_char(' ')?;
            }
        }
        Ok(())
    }

    pub fn write_contents_diff(
        &self,
        contents: &mut String,
        prev: &Self,
        start: u16,
        width: u16,
        row: u16,
        wrapping: bool,
        prev_wrapping: bool,
        prev_pos: crate::grid::Pos,
        prev_attrs: crate::attrs::Attrs,
    ) -> (crate::grid::Pos, crate::attrs::Attrs) {
        self.write_cells(
            contents,
            Some(prev),
            columns(start, width, self.cols().min(prev.cols())),
            row,
            wrapping,
            prev_wrapping,
            prev_pos,
            prev_attrs,
        )
    }

    // Repaints start from a blank row. Diffs compare the same selected
    // columns of both rows, even if a history row predates a resize.
    fn write_cells(
        &self,
        contents: &mut String,
        prev: Option<&Self>,
        span: Range<u16>,
        row: u16,
        wrapping: bool,
        prev_wrapping: bool,
        mut prev_pos: crate::grid::Pos,
        mut prev_attrs: crate::attrs::Attrs,
    ) -> (crate::grid::Pos, crate::attrs::Attrs) {
        if span.is_empty() {
            return (prev_pos, prev_attrs);
        }
        let prev_cell = |col| prev.map_or(&crate::Cell::DEFAULT, |r| r.selected_cell(col, &span));

        // A retained row may be wider than the viewport. Its soft-wrap
        // flag describes the original layout. Clipping away a wide glyph
        // at the margin can leave the actual cursor short of a wrap.
        // Only trust a pending wrap at the actual margin. Even a wide
        // glyph may begin with a narrow base followed by VS16. Never
        // pad across an unchanged prefix to reach a later erase.
        let first_cell = self.selected_cell(span.start, &span);
        if wrapping
            && !prev_wrapping
            && first_cell == prev_cell(span.start)
            && prev_pos.row.checked_add(1) == Some(row)
            && prev_pos.col >= span.end
        {
            let first_cell_attrs = first_cell.attrs();
            if &prev_attrs != first_cell_attrs {
                first_cell_attrs.write_escape_code_diff(contents, &prev_attrs);
                prev_attrs = *first_cell_attrs;
            }
            let mut cell_contents = first_cell.contents();
            let need_erase = if cell_contents.is_empty() {
                cell_contents = " ";
                true
            } else {
                false
            };
            contents.push_str(cell_contents);
            crate::term::Backspace.write_buf(contents);
            if first_cell.is_wide() {
                crate::term::Backspace.write_buf(contents);
            }
            if need_erase {
                crate::term::EraseChar::new(1).write_buf(contents);
            }
            prev_pos = crate::grid::Pos { row, col: 0 };
        }

        let mut erase: Option<(u16, &crate::attrs::Attrs)> = None;
        let mut prev_was_wide = false;
        for col in span.clone() {
            if core::mem::take(&mut prev_was_wide) {
                continue;
            }
            let cell = self.selected_cell(col, &span);
            prev_was_wide = cell.is_wide();

            let pos = crate::grid::Pos { row, col };

            if let Some((prev_col, attrs)) = erase {
                if cell.has_contents() || cell.attrs() != attrs {
                    let new_pos = crate::grid::Pos { row, col: prev_col };
                    if wrapping
                        && new_pos.col == 0
                        && prev_pos.row.checked_add(1) == Some(new_pos.row)
                        && prev_pos.col >= span.end
                    {
                        contents.push(' ');
                        crate::term::Backspace.write_buf(contents);
                    } else {
                        crate::term::MoveFromTo::new(prev_pos, new_pos).write_buf(contents);
                    }
                    prev_pos = new_pos;
                    if &prev_attrs != attrs {
                        attrs.write_escape_code_diff(contents, &prev_attrs);
                        prev_attrs = *attrs;
                    }
                    crate::term::EraseChar::new(pos.col.saturating_sub(prev_col))
                        .write_buf(contents);
                    erase = None;
                }
            }

            if cell != prev_cell(col) {
                let attrs = cell.attrs();
                if cell.has_contents() {
                    if pos != prev_pos {
                        if !wrapping
                            || prev_pos.row.checked_add(1) != Some(pos.row)
                            || prev_pos.col < span.end
                            || pos.col != 0
                        {
                            crate::term::MoveFromTo::new(prev_pos, pos).write_buf(contents);
                        }
                        prev_pos = pos;
                    }

                    if &prev_attrs != attrs {
                        attrs.write_escape_code_diff(contents, &prev_attrs);
                        prev_attrs = *attrs;
                    }

                    prev_pos.col = col.saturating_add(if cell.is_wide() { 2 } else { 1 });
                    contents.push_str(cell.contents());
                } else if erase.is_none() {
                    erase = Some((pos.col, attrs));
                }
            }
        }
        let full_row =
            span.start == 0 && span.end == self.cols() && prev.is_none_or(|r| span.end == r.cols());
        if let Some((prev_col, attrs)) = erase {
            let new_pos = crate::grid::Pos { row, col: prev_col };
            if wrapping
                && new_pos.col == 0
                && prev_pos.row.checked_add(1) == Some(new_pos.row)
                && prev_pos.col >= span.end
            {
                contents.push(' ');
                crate::term::Backspace.write_buf(contents);
            } else {
                crate::term::MoveFromTo::new(prev_pos, new_pos).write_buf(contents);
            }
            prev_pos = new_pos;
            if &prev_attrs != attrs {
                attrs.write_escape_code_diff(contents, &prev_attrs);
                prev_attrs = *attrs;
            }
            // Erase-to-end would also erase columns outside a clipped view.
            if full_row {
                crate::term::ClearRowForward.write_buf(contents);
            } else {
                crate::term::EraseChar::new(span.end.saturating_sub(prev_col)).write_buf(contents);
            }
        }

        // A wrap transition requires redrawing the last glyph to set or
        // clear pending wrap. Only whole-row diffs may reach that glyph.
        if full_row && prev.is_some_and(|r| self.wrapped != r.wrapped) {
            let last = span.end.saturating_sub(1);
            let continuation = self.selected_cell(last, &span).is_wide_continuation();
            let end_pos = crate::grid::Pos {
                row,
                col: last.saturating_sub(u16::from(continuation)),
            };
            crate::term::MoveFromTo::new(prev_pos, end_pos).write_buf(contents);
            prev_pos = end_pos;
            if !self.wrapped {
                crate::term::EraseChar::new(1).write_buf(contents);
            }
            let end_cell = self.selected_cell(end_pos.col, &span);
            if end_cell.has_contents() {
                let attrs = end_cell.attrs();
                if &prev_attrs != attrs {
                    attrs.write_escape_code_diff(contents, &prev_attrs);
                    prev_attrs = *attrs;
                }
                contents.push_str(end_cell.contents());
                prev_pos.col = prev_pos
                    .col
                    .saturating_add(if end_cell.is_wide() { 2 } else { 1 });
            }
        }

        (prev_pos, prev_attrs)
    }
}

impl Row {
    /// Install one complete glyph, repairing any pairs that cross its edges.
    /// Refuse a partial write before touching the row. In particular a glyph
    /// that grew at the margin must be moved or discarded by the caller.
    pub fn place(&mut self, col: u16, glyph: crate::Cell, attrs: crate::attrs::Attrs) -> bool {
        let Some((left, tail)) = self.cells.split_at_mut_checked(usize::from(col)) else {
            return false;
        };
        let Some((base, right)) = tail.split_first_mut() else {
            return false;
        };
        if glyph.is_wide_continuation() || (glyph.is_wide() && right.is_empty()) {
            return false;
        }

        // Overwriting a continuation invalidates its base to the left.
        if let Some(prev) = left.last_mut().filter(|c| c.is_wide()) {
            prev.clear(*prev.attrs());
        }
        if let Some((next, rest)) = right.split_first_mut() {
            if glyph.is_wide() {
                // A second base inside the new pair loses its continuation.
                if next.is_wide() {
                    if let Some(end) = rest.first_mut() {
                        end.clear(attrs);
                    }
                    if rest.len() == 1 {
                        self.wrapped = false;
                    }
                }
                next.clear(crate::attrs::Attrs::default());
                next.set_wide_continuation(true);
            } else if base.is_wide() {
                // A narrow replacement leaves a painted space behind.
                *next = crate::Cell::glyph(' ', attrs, false);
            }
        }
        *base = glyph;
        true
    }

    #[cfg(any(test, kani))]
    pub fn assert_wide_pairs(&self) {
        let mut after_wide = false;
        for cell in self.cells() {
            assert_eq!(cell.is_wide_continuation(), after_wide);
            assert!(!after_wide || !cell.has_contents());
            assert!(!cell.is_wide() || cell.has_contents());
            after_wide = cell.is_wide();
        }
        assert!(!after_wide);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn clipped_columns_match_intersection() {
        let start: u16 = kani::any();
        let width: u16 = kani::any();
        let cols: u16 = kani::any();
        let col: u16 = kani::any();
        let span = columns(start, width, cols);

        // Compare membership for an arbitrary column using arithmetic wide
        // enough for the largest possible sum of two u16 operands.
        let end = u32::from(start) + u32::from(width);
        assert!(span.start <= span.end && span.end <= cols);
        assert_eq!(
            span.contains(&col),
            col < cols && start <= col && u32::from(col) < end
        );
        kani::cover!(start > cols && span.is_empty(), "start beyond right edge");
        kani::cover!(
            end > u32::from(u16::MAX) && span.contains(&col),
            "overflowing request with a visible column"
        );
    }

    // Up to four cells admit adjacent pairs, a pair at either edge, and a
    // pair between two single cells. Edit offsets stay full u16.
    #[kani::proof]
    #[kani::unwind(6)]
    fn erase_then_truncate_preserves_wide_pairs() {
        let cols: u16 = kani::any();
        kani::assume((1..=4).contains(&cols));
        // A fixed allocation keeps the solver's memory model small while
        // truncation still exercises every row length from one to four.
        let mut row = Row::new(4);
        row.truncate(cols);
        let attrs = crate::attrs::Attrs::default();
        let wide = crate::Cell::glyph('中', attrs, true);
        let mut continuation = false;
        for (col, cell) in row.cells.iter_mut().enumerate() {
            if continuation {
                cell.set_wide_continuation(true);
                continuation = false;
            } else if col + 1 < usize::from(cols) && kani::any() {
                *cell = wide.clone();
                continuation = true;
            }
        }

        let start: u16 = kani::any();
        let end: u16 = kani::any();
        let splits_pair = row
            .get(start)
            .is_some_and(crate::Cell::is_wide_continuation);
        row.erase(start, attrs);
        assert_eq!(row.cells.len(), usize::from(cols));
        let cuts_pair = row.get(end).is_some_and(crate::Cell::is_wide_continuation);
        row.truncate(end);
        assert_eq!(row.cells.len(), usize::from(end.min(cols)));
        row.assert_wide_pairs();
        kani::cover!(splits_pair && end == cols, "erase a continuation");
        kani::cover!(cuts_pair && start == u16::MAX, "truncate inside a pair");
        kani::cover!(cuts_pair && splits_pair, "edit two adjacent pairs");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shifting_cells_preserves_wide_pairs() {
        let attrs = crate::attrs::Attrs::default();
        let wide = crate::Cell::glyph('中', attrs, true);
        for cols in 1..=4 {
            // Each set bit places a wide glyph starting at that column.
            // The final column cannot start a pair.
            for mask in 0..(1 << (cols - 1)) {
                let mut row = Row::new(cols);
                for col in 0..cols - 1 {
                    if mask & (1 << col) != 0 {
                        assert!(row.place(col, wide.clone(), attrs));
                    }
                }
                row.assert_wide_pairs();
                for start in (0..=cols).chain([u16::MAX]) {
                    for count in (0..=cols).chain([u16::MAX]) {
                        let mut inserted = row.clone();
                        inserted.insert(start, count);
                        assert_eq!(inserted.cols(), cols);
                        inserted.assert_wide_pairs();

                        let mut removed = row.clone();
                        removed.remove(start..start.saturating_add(count));
                        assert_eq!(removed.cols(), cols);
                        removed.assert_wide_pairs();
                    }
                }
            }
        }
    }

    // An orphaned wide cell (wide flag set, no continuation) in a
    // one-column row must not make Row::erase underflow when it derives the
    // logical last column as cols() - 2. Covers the Copilot review note on
    // the clear_wide OOB fix: clear_wide itself was hardened, but its caller
    // erase computed cols() - 2 == 1 - 2 from the captured `wide` value.
    #[test]
    fn erase_wide_cell_in_one_column_row_does_not_underflow() {
        let attrs = crate::attrs::Attrs::default();
        let mut row = Row::new(1);
        // A 2-wide char in the only column: a wide cell with no room for a
        // continuation cell.
        *row.get_mut(0).unwrap() = crate::Cell::glyph('中', attrs, true);
        assert!(row.get(0).unwrap().is_wide());

        row.erase(0, attrs);

        let cell = row.get(0).unwrap();
        assert!(!cell.is_wide(), "erased cell must no longer be wide");
        assert!(!cell.has_contents(), "erased cell must be empty");
    }
}
