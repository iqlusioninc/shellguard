use crate::term::BufWrite as _;
use alloc::{string::String, vec::Vec};

mod cursor;
pub use cursor::fits;
use cursor::{Column, advance_row, retreat_row};

/// Both active and saved cursors have a row inside the screen. A pending
/// wrap survives vertical motion, save, and restore. Resizing resolves it
/// to the old offset clamped to the new rightmost cell.
#[derive(Clone, Copy, Debug, Default)]
struct Cursor {
    row: u16,
    col: Column,
}

#[derive(Clone, Debug)]
pub struct Grid {
    size: Size,
    pos: Cursor,
    saved_pos: Cursor,
    rows: Vec<crate::row::Row>,
    scroll_top: u16,
    scroll_bottom: u16,
    origin_mode: bool,
    saved_origin_mode: bool,
    scrollback: Option<ScrollbackState>,
}

#[derive(Clone, Debug)]
struct ScrollbackState {
    rows: alloc::collections::VecDeque<crate::row::Row>,
    capacity: usize,
    offset: usize,
    /// The number of rows of scrollback there *would* be if the scrollback
    /// capacity were unlimited.
    unbounded_len: usize,
}

/// A borrowed view of the physical rows retained in scrollback.
///
/// Row zero is the oldest retained row. The newest may wrap onto the
/// first row of the live screen. Row numbers are relative to this view.
/// Scrolling can evict old rows, and resizing can move rows between the
/// screen and its history.
///
/// Obtain a view with [`Screen::history`](crate::Screen::history).
#[derive(Clone, Copy)]
pub struct History<'a>(Option<&'a ScrollbackState>);

impl<'a> History<'a> {
    /// Returns the number of retained rows, including blank rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.map_or(0, |s| s.rows.len())
    }

    /// Returns whether there are no retained rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrows a row in constant time, counting from the oldest row.
    /// Returns `None` if `index` is out of bounds.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<crate::capture::RowContents<'a>> {
        self.0?.rows.get(index).map(crate::capture::RowContents)
    }

    /// Iterates from oldest to newest. Use `.rev()` to start at the
    /// boundary with the live screen.
    pub fn iter(
        &self,
    ) -> impl DoubleEndedIterator<Item = crate::capture::RowContents<'a>> + ExactSizeIterator + use<'a>
    {
        self.0
            .map(|s| s.rows.iter())
            .unwrap_or_default()
            .map(crate::capture::RowContents)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Scrollback {
    Disabled,
    Enabled { capacity: usize },
}

impl Grid {
    pub fn new(size: Size, scrollback: Scrollback) -> Self {
        let scrollback = match scrollback {
            Scrollback::Disabled => None,
            Scrollback::Enabled { capacity } => Some(ScrollbackState {
                rows: alloc::collections::VecDeque::new(),
                capacity,
                offset: 0,
                unbounded_len: 0,
            }),
        };
        Self {
            size,
            pos: Cursor::default(),
            saved_pos: Cursor::default(),
            rows: Vec::new(),
            scroll_top: 0,
            scroll_bottom: size.rows() - 1,
            origin_mode: false,
            saved_origin_mode: false,
            scrollback,
        }
    }

    pub fn allocate_rows(&mut self) {
        if self.rows.is_empty() {
            self.rows.resize_with(usize::from(self.size.rows()), || {
                crate::row::Row::new(self.size.cols())
            });
        }
    }

    pub fn clear(&mut self) {
        self.pos = Cursor::default();
        self.saved_pos = Cursor::default();
        for row in self.drawing_rows_mut() {
            row.reset();
        }
        self.scroll_top = 0;
        self.scroll_bottom = self.size.rows() - 1;
        self.origin_mode = false;
        self.saved_origin_mode = false;
    }

    pub fn size(&self) -> Size {
        self.size
    }

    pub fn set_size<F>(&mut self, size: Size, on_row: F)
    where
        F: FnMut(&crate::row::Row),
    {
        if size == self.size {
            return;
        }

        // xterm always resets the scroll region and scrollback offset when the
        // screen is resized.
        self.scroll_top = 0;
        self.scroll_bottom = self.size.rows() - 1;
        if let Some(scrollback) = &mut self.scrollback {
            scrollback.offset = 0;
        }

        let new_row = || crate::row::Row::new(size.cols());
        let diff = self.size.rows().abs_diff(size.rows());
        // `rows` might be empty if this is the alternate screen and the rows
        // haven't been allocated (Self::allocate_rows) yet.
        let is_empty = self.rows.is_empty();
        let pos_diff = if is_empty {
            0
        } else if size.rows() < self.size.rows() {
            // Push just enough rows to keep the active cursor in view.
            let num_pushed = self.pos.row.saturating_sub(size.rows() - 1);
            self.scroll_up(num_pushed, on_row);
            self.rows.truncate(size.rows().into());
            num_pushed
        } else if let Some(scrollback) = &mut self.scrollback {
            let num_pulled = u16::try_from(scrollback.unbounded_len)
                .unwrap_or(u16::MAX)
                .min(diff);
            // Pull the newest rows first. Once history runs out the
            // remaining rows are blank. Reverse this suffix to restore
            // display order before rotating it to the top of the screen.
            let old_len = self.rows.len();
            self.rows.extend(
                (0..num_pulled).map(|_| scrollback.rows.pop_back().unwrap_or_else(new_row)),
            );
            if let Some(pulled) = self.rows.get_mut(old_len..) {
                pulled.reverse();
            }
            let restored = self.rows.len().saturating_sub(old_len);
            self.rows.rotate_right(restored);
            self.rows.resize_with(size.rows().into(), new_row);
            scrollback.unbounded_len = scrollback
                .unbounded_len
                .saturating_sub(usize::from(num_pulled));
            num_pulled
        } else {
            self.rows.resize_with(size.rows().into(), new_row);
            0
        };

        if let Some(row) = self.rows.last_mut() {
            // The last row is maintained to always be a valid row
            row.wrap(false);
        }
        for row in &mut self.rows {
            row.resize(size.cols(), crate::Cell::new());
        }

        // Maintain the cursor position relative to the bottom-left corner of
        // the screen.
        for cursor in [&mut self.pos, &mut self.saved_pos] {
            cursor.row = if size.rows() < self.size.rows() {
                cursor.row.saturating_sub(pos_diff).min(size.rows() - 1)
            } else {
                advance_row(cursor.row, pos_diff, size.rows() - 1).0
            };
            cursor.col = Column::at(cursor.col.offset(self.size.cols), size.cols);
        }
        self.scroll_bottom = size.rows() - 1;
        self.size = size;
    }

    pub fn pos(&self) -> Pos {
        Pos {
            row: self.pos.row,
            col: self.pos.col.offset(self.size.cols),
        }
    }

    pub fn set_pos(&mut self, pos: Pos) {
        self.pos.row = if self.origin_mode {
            advance_row(self.scroll_top, pos.row, self.scroll_bottom).0
        } else {
            pos.row.min(self.size.rows() - 1)
        };
        self.col_set(pos.col);
    }

    pub fn save_cursor(&mut self) {
        self.saved_pos = self.pos;
        self.saved_origin_mode = self.origin_mode;
    }

    pub fn restore_cursor(&mut self) {
        self.pos = self.saved_pos;
        self.origin_mode = self.saved_origin_mode;
    }

    pub fn visible_rows(&self) -> impl Iterator<Item = &crate::row::Row> {
        (0..self.size.rows()).filter_map(|row| self.visible_row(row))
    }

    pub fn drawing_rows(&self) -> impl Iterator<Item = &crate::row::Row> {
        self.rows.iter()
    }

    pub fn drawing_rows_mut(&mut self) -> impl Iterator<Item = &mut crate::row::Row> {
        self.rows.iter_mut()
    }

    pub fn visible_row(&self, row: u16) -> Option<&crate::row::Row> {
        if row >= self.size.rows() {
            return None;
        }
        // The top offset rows come from the tail of history. The live
        // grid begins at visible index offset, even on a partial page.
        let index = usize::from(row);
        let offset = self.scrollback();
        if index < offset {
            let history = &self.scrollback.as_ref()?.rows;
            history.get(history.len().checked_sub(offset - index)?)
        } else {
            self.rows.get(index - offset)
        }
    }

    pub fn drawing_row(&self, row: u16) -> Option<&crate::row::Row> {
        self.drawing_rows().nth(usize::from(row))
    }

    pub fn drawing_row_mut(&mut self, row: u16) -> Option<&mut crate::row::Row> {
        self.drawing_rows_mut().nth(usize::from(row))
    }

    pub fn visible_cell(&self, pos: Pos) -> Option<&crate::Cell> {
        self.visible_row(pos.row).and_then(|r| r.get(pos.col))
    }

    pub fn drawing_cell(&self, pos: Pos) -> Option<&crate::Cell> {
        self.drawing_row(pos.row).and_then(|r| r.get(pos.col))
    }

    pub fn scrollback_capacity(&self) -> usize {
        self.scrollback.as_ref().map_or(0, |s| s.capacity)
    }

    pub fn history(&self) -> History<'_> {
        History(self.scrollback.as_ref())
    }

    pub fn scrollback(&self) -> usize {
        self.scrollback.as_ref().map_or(0, |s| s.offset)
    }

    /// Ensures every visible row of scrollback is at least the width of the
    /// screen.
    fn grow_visible_scrollback(scrollback: &mut ScrollbackState, size: Size) {
        let scrollback_len = scrollback.rows.len();
        scrollback
            .rows
            .iter_mut()
            .skip(scrollback_len.saturating_sub(scrollback.offset))
            .take(size.rows().into())
            .for_each(|row| {
                row.grow(size.cols(), crate::cell::Cell::new());
            });
    }

    pub fn set_scrollback(&mut self, rows: usize) {
        let Some(scrollback) = &mut self.scrollback else {
            return;
        };
        scrollback.offset = rows.min(scrollback.rows.len());
        Self::grow_visible_scrollback(scrollback, self.size);
    }

    pub fn write_contents(&self, contents: &mut String) {
        let mut wrapping = false;
        for row in self.visible_rows() {
            row.write_contents(contents, 0, self.size.cols(), wrapping);
            if !row.wrapped() {
                contents.push('\n');
            }
            wrapping = row.wrapped();
        }

        while contents.ends_with('\n') {
            contents.pop();
        }
    }

    pub fn write_contents_formatted(&self, contents: &mut String) -> crate::attrs::Attrs {
        crate::term::ClearAttrs.write_buf(contents);
        crate::term::ClearScreen.write_buf(contents);

        let mut prev_attrs = crate::attrs::Attrs::default();
        let mut prev_pos = Pos::default();
        let mut wrapping = false;

        for (i, row) in (0..self.size.rows()).zip(self.visible_rows()) {
            let (new_pos, new_attrs) = row.write_contents_formatted(
                contents,
                0,
                self.size.cols(),
                i,
                wrapping,
                Some(prev_pos),
                Some(prev_attrs),
            );
            prev_pos = new_pos;
            prev_attrs = new_attrs;
            wrapping = row.wrapped();
        }

        self.write_cursor_position_formatted(contents, Some(prev_pos), Some(prev_attrs));

        prev_attrs
    }

    pub fn write_contents_formatted_basic(
        &self,
        writer: &mut impl alloc::fmt::Write,
        range: crate::capture::BasicFormattedCaptureRange<'_>,
    ) -> alloc::fmt::Result {
        fn write<'a>(
            rows: impl Iterator<Item = &'a crate::row::Row>,
            writer: &mut impl alloc::fmt::Write,
            state: &mut crate::capture::BasicFormattedCaptureState,
        ) -> alloc::fmt::Result {
            rows.map(crate::capture::RowContents)
                .try_for_each(|row| row.write_formatted_basic(writer, state))
        }
        match range {
            crate::capture::BasicFormattedCaptureRange::Full(state) => {
                if let Some(scrollback) = &self.scrollback {
                    write(scrollback.rows.iter(), writer, state)?;
                }
                write(self.rows.iter(), writer, state)
            }
            crate::capture::BasicFormattedCaptureRange::Visible => {
                let mut state = crate::capture::BasicFormattedCaptureState::new();
                self.visible_rows().try_for_each(|row| {
                    crate::capture::RowContents(row).write_formatted_visible(
                        writer,
                        &mut state,
                        self.size.cols(),
                    )
                })
            }
        }
    }

    pub fn write_contents_diff(
        &self,
        contents: &mut String,
        prev: &Self,
        mut prev_attrs: crate::attrs::Attrs,
    ) -> crate::attrs::Attrs {
        // Screen falls back to a full repaint if the dimensions differ.
        let mut prev_pos = prev.repaint_pos();
        let mut wrapping = false;
        let mut prev_wrapping = false;
        for (i, (row, prev_row)) in
            (0..self.size.rows()).zip(self.visible_rows().zip(prev.visible_rows()))
        {
            let before = contents.len();
            let (new_pos, new_attrs) = row.write_contents_diff(
                contents,
                prev_row,
                0,
                self.size.cols(),
                i,
                wrapping,
                prev_wrapping,
                prev_pos,
                prev_attrs,
            );
            prev_pos = new_pos;
            prev_attrs = new_attrs;
            wrapping = row.wrapped();
            // Repairing a wide glyph at the margin can erase a soft wrap.
            // Trust the old wrap only if the row was left untouched.
            prev_wrapping = prev_row.wrapped() && contents.len() == before;
        }

        self.write_cursor_position_formatted(contents, Some(prev_pos), Some(prev_attrs));

        prev_attrs
    }

    /// A reader browsing history has no live cursor. Use home both when
    /// ending that repaint and when starting the next diff. In particular,
    /// never replay live text to restore a pending wrap in a scrolled view.
    fn repaint_pos(&self) -> Pos {
        if self.scrollback() == 0 {
            self.pos()
        } else {
            Pos::default()
        }
    }

    /// Return the base cell of the glyph at the right margin.
    fn last_glyph(&self, row: u16) -> Option<(Pos, &crate::Cell)> {
        let mut pos = Pos {
            row,
            col: self.size.cols() - 1,
        };
        let cell = self.drawing_cell(pos)?;
        if cell.is_wide_continuation() {
            pos.col = pos.col.checked_sub(1)?;
            Some((pos, self.drawing_cell(pos)?))
        } else {
            Some((pos, cell))
        }
    }

    pub fn write_cursor_position_formatted(
        &self,
        contents: &mut String,
        prev_pos: Option<Pos>,
        prev_attrs: Option<crate::attrs::Attrs>,
    ) {
        let move_to = |contents: &mut String, pos| {
            if let Some(prev_pos) = prev_pos {
                crate::term::MoveFromTo::new(prev_pos, pos).write_buf(contents);
            } else {
                crate::term::MoveTo::new(pos).write_buf(contents);
            }
        };
        let target = self.repaint_pos();
        if prev_pos == Some(target) {
            return;
        }
        if target.col < self.size.cols() {
            move_to(contents, target);
            return;
        }

        // Cursor addressing can only reach real cells. Recreate a pending
        // wrap by redrawing the rightmost glyph. A newline preserves the
        // pending wrap, so an earlier row can supply a missing glyph.
        let prev_attrs = prev_attrs.unwrap_or_default();
        for row in (0..=target.row).rev() {
            let Some((pos, cell)) = self.last_glyph(row) else {
                continue;
            };
            if !cell.has_contents() {
                continue;
            }
            if prev_pos
                != Some(Pos {
                    row,
                    col: self.size.cols(),
                })
            {
                move_to(contents, pos);
                cell.attrs().write_escape_code_diff(contents, &prev_attrs);
                contents.push_str(cell.contents());
                prev_attrs.write_escape_code_diff(contents, cell.attrs());
            }
            contents.extend((row..target.row).map(|_| '\n'));
            return;
        }

        // Erasing a row can leave the cursor pending without a glyph to
        // replay. Write a space, save the pending cursor, and restore the
        // empty last cell with its original background before restoring it.
        let pos = Pos {
            row: target.row,
            col: self.size.cols() - 1,
        };
        if let Some(cell) = self.drawing_cell(pos) {
            move_to(contents, pos);
            contents.push(' ');
            cell.attrs().write_escape_code_diff(contents, &prev_attrs);
            crate::term::SaveCursor.write_buf(contents);
            crate::term::Backspace.write_buf(contents);
            crate::term::EraseChar::new(1).write_buf(contents);
            crate::term::RestoreCursor.write_buf(contents);
            prev_attrs.write_escape_code_diff(contents, cell.attrs());
        }
    }

    pub fn erase_all(&mut self, attrs: crate::attrs::Attrs) {
        for row in self.drawing_rows_mut() {
            row.clear(attrs);
        }
    }

    pub fn erase_all_forward(&mut self, attrs: crate::attrs::Attrs) {
        let pos = self.pos;
        for row in self.drawing_rows_mut().skip(usize::from(pos.row) + 1) {
            row.clear(attrs);
        }

        self.erase_row_forward(attrs);
    }

    pub fn erase_all_backward(&mut self, attrs: crate::attrs::Attrs) {
        let pos = self.pos;
        for row in self.drawing_rows_mut().take(usize::from(pos.row)) {
            row.clear(attrs);
        }

        self.erase_row_backward(attrs);
    }

    pub fn erase_all_scrollback<F>(&mut self, mut on_row: F)
    where
        F: FnMut(&crate::row::Row),
    {
        if let Some(scrollback) = &mut self.scrollback {
            scrollback.unbounded_len = 0;
            scrollback.offset = 0;
            while let Some(row) = scrollback.rows.pop_front() {
                on_row(&row);
            }
        }
    }

    pub fn erase_row(&mut self, attrs: crate::attrs::Attrs) {
        if let Some(row) = self.drawing_row_mut(self.pos.row) {
            row.clear(attrs);
        }
    }

    pub fn erase_row_forward(&mut self, attrs: crate::attrs::Attrs) {
        self.erase_cells(self.size.cols(), attrs);
    }

    pub fn erase_row_backward(&mut self, attrs: crate::attrs::Attrs) {
        // At a pending wrap the entire row is behind the cursor.
        let last = self.pos.col.cell().unwrap_or_else(|| self.size.cols() - 1);
        if let Some(row) = self.drawing_row_mut(self.pos.row) {
            for col in 0..=last {
                row.erase(col, attrs);
            }
        }
    }

    pub fn insert_cells(&mut self, count: u16) {
        let pos = self.pos;
        if let Some(row) = self.drawing_row_mut(pos.row) {
            if let Some(col) = pos.col.cell() {
                row.insert(col, count);
            } else {
                row.wrap(false);
            }
        }
    }

    pub fn delete_cells(&mut self, count: u16) {
        let pos = self.pos;
        let cols = self.size.cols();
        if let Some(row) = self.drawing_row_mut(pos.row) {
            if let Some(col) = pos.col.cell() {
                row.remove(col..col.saturating_add(count).min(cols));
            } else {
                row.wrap(false);
            }
        }
    }

    pub fn erase_cells(&mut self, count: u16, attrs: crate::attrs::Attrs) {
        let Some(start) = self.pos.col.cell() else {
            return;
        };
        let end = start.saturating_add(count).min(self.size.cols());
        if let Some(row) = self.drawing_row_mut(self.pos.row) {
            for col in start..end {
                row.erase(col, attrs);
            }
        }
    }

    pub fn insert_lines(&mut self, count: u16) {
        if self.in_scroll_region() {
            self.shift_down(self.pos.row, count);
        }
    }

    pub fn delete_lines(&mut self, count: u16) {
        if !self.in_scroll_region() {
            return;
        }
        let Some(rows) = self
            .rows
            .get_mut(usize::from(self.pos.row)..=usize::from(self.scroll_bottom))
        else {
            return;
        };
        let count = usize::from(count).min(rows.len());
        for row in rows.iter_mut().take(count) {
            row.reset();
        }
        rows.rotate_left(count);
    }

    pub fn scroll_up<F>(&mut self, count: u16, mut on_row: F)
    where
        F: FnMut(&crate::row::Row),
    {
        let Some(rows) = self
            .rows
            .get_mut(usize::from(self.scroll_top)..=usize::from(self.scroll_bottom))
        else {
            return;
        };
        let count = usize::from(count).min(rows.len());

        // Only a region touching the top of the screen contributes history.
        // Alternate screens have no history, but still report evicted rows.
        let at_top = self.scroll_top == 0;
        if let Some(scrollback) = self.scrollback.as_mut().filter(|_| at_top) {
            scrollback.unbounded_len = scrollback.unbounded_len.saturating_add(count);

            // The newest rows have priority. Evict old history before
            // reporting any screen rows that do not fit in the buffer.
            let retained = count.min(scrollback.capacity);
            let remaining = scrollback.capacity.saturating_sub(retained);
            while scrollback.rows.len() > remaining {
                if let Some(row) = scrollback.rows.pop_front() {
                    on_row(&row);
                }
            }
            let discarded = count.saturating_sub(retained);
            for row in rows.iter_mut().take(discarded) {
                on_row(row);
                row.reset();
            }
            for row in rows.iter_mut().skip(discarded).take(retained) {
                row.trim();
                let blank = crate::row::Row::new(self.size.cols());
                scrollback.rows.push_back(core::mem::replace(row, blank));
            }

            if scrollback.offset > 0 {
                scrollback.offset = scrollback
                    .offset
                    .saturating_add(count)
                    .min(scrollback.rows.len());
            }
            Self::grow_visible_scrollback(scrollback, self.size);
        } else {
            for row in rows.iter_mut().take(count) {
                if at_top {
                    on_row(row);
                }
                row.reset();
            }
        }

        // The rows leaving the region are now blank. Reuse them at the bottom.
        rows.rotate_left(count);
    }

    pub fn scroll_down(&mut self, count: u16) {
        self.shift_down(self.scroll_top, count);
    }

    fn shift_down(&mut self, first: u16, count: u16) {
        if count == 0 {
            return;
        }
        let Some(rows) = self
            .rows
            .get_mut(usize::from(first)..=usize::from(self.scroll_bottom))
        else {
            return;
        };
        let count = usize::from(count).min(rows.len());
        rows.rotate_right(count);
        for row in rows.iter_mut().take(count) {
            row.reset();
        }
        if let Some(last) = rows.last_mut() {
            last.wrap(false);
        }
    }

    pub fn set_scroll_region(&mut self, top: u16, bottom: u16) {
        let bottom = bottom.min(self.size().rows() - 1);
        if top < bottom {
            self.scroll_top = top;
            self.scroll_bottom = bottom;
        } else {
            self.scroll_top = 0;
            self.scroll_bottom = self.size().rows() - 1;
        }
        self.pos = Cursor {
            row: self.scroll_top,
            col: Column::default(),
        };
    }

    fn in_scroll_region(&self) -> bool {
        self.pos.row >= self.scroll_top && self.pos.row <= self.scroll_bottom
    }

    pub fn set_origin_mode(&mut self, mode: bool) {
        self.origin_mode = mode;
        self.set_pos(Pos::default());
    }

    fn move_down(&mut self, count: u16) -> u16 {
        if self.in_scroll_region() {
            let (row, lines) = advance_row(self.pos.row, count, self.scroll_bottom);
            self.pos.row = row;
            lines
        } else {
            // Motion outside the margins cannot scroll the region.
            self.pos.row = advance_row(self.pos.row, count, self.size.rows() - 1).0;
            0
        }
    }

    fn move_up(&mut self, count: u16) -> u16 {
        if self.in_scroll_region() {
            let (row, lines) = retreat_row(self.pos.row, count, self.scroll_top);
            self.pos.row = row;
            lines
        } else {
            self.pos.row = self.pos.row.saturating_sub(count);
            0
        }
    }

    pub fn row_inc_clamp(&mut self, count: u16) {
        self.move_down(count);
    }

    pub fn row_inc_scroll<F>(&mut self, count: u16, on_row: F)
    where
        F: FnMut(&crate::row::Row),
    {
        let lines = self.move_down(count);
        if lines != 0 {
            self.scroll_up(lines, on_row);
        }
    }

    pub fn row_dec_clamp(&mut self, count: u16) {
        self.move_up(count);
    }

    pub fn row_dec_scroll(&mut self, count: u16) {
        let lines = self.move_up(count);
        self.scroll_down(lines);
    }

    pub fn row_set(&mut self, i: u16) {
        self.pos.row = i.min(self.size.rows() - 1);
    }

    pub fn col_inc(&mut self, count: u16) {
        self.pos.col = self.pos.col.advance(count, self.size.cols);
    }

    pub fn col_inc_clamp(&mut self, count: u16) {
        self.col_set(self.pos.col.offset(self.size.cols).saturating_add(count));
    }

    pub fn col_dec(&mut self, count: u16) {
        self.pos.col = self.pos.col.retreat(count, self.size.cols);
    }

    pub fn col_tab(&mut self) {
        let col = self.pos.col.offset(self.size.cols);
        self.col_set(col.saturating_add(8 - col % 8));
    }

    pub fn col_set(&mut self, i: u16) {
        self.pos.col = Column::at(i, self.size.cols);
    }

    pub fn col_wrap<F>(&mut self, width: u16, wrap: bool, on_row: F)
    where
        F: FnMut(&crate::row::Row),
    {
        if fits(self.pos.col.offset(self.size.cols), width, self.size.cols()) {
            return;
        }

        // Set the flag before scrolling. On a single-row screen this is
        // the last chance to mark the row before the history callback.
        // Outside the region a cursor on the last row cannot advance.
        let moves = self.in_scroll_region() || self.pos.row < self.size.rows() - 1;
        if let Some(row) = self.drawing_row_mut(self.pos.row) {
            row.wrap(wrap && moves);
        }
        self.pos.col = Column::default();
        self.row_inc_scroll(1, on_row);
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Size {
    pub rows: core::num::NonZeroU16,
    pub cols: core::num::NonZeroU16,
}

impl Size {
    pub fn rows(self) -> u16 {
        self.rows.get()
    }

    pub fn cols(self) -> u16 {
        self.cols.get()
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Pos {
    pub row: u16,
    pub col: u16,
}
