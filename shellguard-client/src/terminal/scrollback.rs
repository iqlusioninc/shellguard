//! A bounded cache for a single authenticated viewer. A screen delta
//! never proves that any row scrolled, so only history frames add rows.

use crate::RETRY;
use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::{ops::Range, time::Duration};
use shellguard_protocol::{
    MAX_INPUT,
    history::{Frame, MAX_LINES, MAX_PAGE, MAX_TEXT, Pull, WRAPPED, Window},
};

/// One physical row. Treat the text as untrusted display data.
#[derive(Debug, Eq, PartialEq)]
pub struct Row {
    /// Plain UTF-8 without terminal control codes or a line terminator.
    pub text: String,
    /// The next row continues this logical line, possibly on the live grid.
    pub wrapped: bool,
}

/// Available row numbers and lazily fetched contents. Row numbers may
/// be reused after a generation change. Drop the view on attachment loss.
#[derive(Default)]
pub struct Scrollback {
    lines: u16,
    depth: u16,
    window: Window,
    rows: VecDeque<Option<Row>>,
    pending: Option<Pull>,
    partial: Vec<u8>,
    due: Duration,
    probes: u8,
    ack: bool,
    changed: bool,
}

impl Scrollback {
    pub(super) fn new(lines: u16) -> Self {
        Self {
            lines: lines.min(MAX_LINES),
            ..Self::default()
        }
    }

    /// Zero until the server reports a window. Forget prior UI state
    /// on a change, including any scroll anchor or cached search results.
    pub fn generation(&self) -> u64 {
        self.window.generation
    }

    /// The available range, oldest first. Positions below the start have
    /// expired. A missing row inside the range is still retrievable.
    pub fn available(&self) -> Range<u64> {
        self.window.first..self.window.end
    }

    /// Borrow a complete row by absolute position. No I/O is performed.
    pub fn get(&self, id: u64) -> Option<&Row> {
        let index = usize::try_from(id.checked_sub(self.window.first)?).ok()?;
        self.rows.get(index)?.as_ref()
    }

    /// Ask for the newest `depth` rows. A depth of zero pauses downloads
    /// but keeps the subscription and previously fetched rows.
    pub(super) fn request(&mut self, depth: u16) {
        let depth = depth.min(self.lines);
        if self.depth != depth {
            self.depth = depth;
            if depth == 0 {
                self.discard_partial();
            }
            self.schedule();
        }
    }

    /// Consume a notification after reading a packet or moving the attachment.
    pub(super) fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    pub(super) fn moved(&mut self) {
        let depth = self.depth;
        *self = Self::new(self.lines);
        self.depth = depth;
        // A host can hold a selection on the live screen alone. Notify
        // it even with history disabled. The limit still gates every pull.
        self.changed = true;
    }

    fn discard_partial(&mut self) {
        self.pending = None;
        self.partial.clear();
    }

    // Find the newest gap and stop before any row we already hold.
    // Keep an in-flight page anchored even when new output arrives.
    fn schedule(&mut self) {
        if self.pending.is_some() || self.depth == 0 {
            return;
        }
        let mut wanted = self.rows.iter().rev().take(usize::from(self.depth));
        let Some(skip) = wanted.position(Option::is_none) else {
            return;
        };
        let rest = wanted
            .take(usize::from(MAX_PAGE - 1))
            .take_while(|r| r.is_none())
            .count();
        self.pending = Some(Pull {
            lines: self.lines,
            known: self.window,
            before: self.window.end - skip as u64,
            offset: 0,
            count: 1 + rest as u8,
        });
        self.due = Duration::ZERO;
    }

    pub(super) fn deadline(&self) -> Duration {
        // Older peers ignore an unknown tag. Bound discovery and never
        // introduce a periodic history poll on an idle attachment.
        if self.lines != 0
            && (self.pending.is_some() || self.ack || (self.probes < 3 && self.generation() == 0))
        {
            self.due
        } else {
            Duration::MAX
        }
    }

    pub(super) fn pull(&mut self, now: Duration) -> Option<Pull> {
        if self.deadline() > now || self.lines == 0 {
            return None;
        }
        self.due = now.saturating_add(RETRY);
        if self.generation() == 0 {
            self.probes = self.probes.saturating_add(1);
        }
        self.ack = false;
        Some(self.pending.unwrap_or(Pull {
            lines: self.lines,
            known: self.window,
            ..Pull::default()
        }))
    }

    // Within a generation both bounds only advance. Preserve overlapping
    // rows, dropping the entire old window on a gap or generation change.
    fn advance(&mut self, next: Window) {
        if next == self.window {
            return;
        }
        if next.generation != self.generation() || next.first >= self.window.end {
            self.rows.clear();
            self.discard_partial();
        } else {
            let expired = (next.first - self.window.first) as usize;
            self.rows.drain(..expired);
            if let Some(p) = &mut self.pending {
                if p.before.saturating_sub(next.first) < u64::from(p.count) {
                    self.discard_partial();
                } else {
                    p.known = next;
                }
            }
        }
        // Both differences are bounded by the validated viewer limit.
        self.rows
            .resize_with((next.end - next.first) as usize, || None);
        self.window = next;
        self.changed = true;
        self.ack = true;
        self.due = Duration::ZERO;
    }

    pub(super) fn accept(&mut self, frame: Frame<'_>) {
        let w = frame.window;
        if self.lines == 0
            || !w.valid(self.lines)
            || w.generation < self.generation()
            || (w.generation == self.generation()
                && (w.first < self.window.first || w.end < self.window.end))
        {
            return;
        }
        if frame.before == 0 {
            if frame.offset == 0 && frame.bytes.is_empty() {
                self.advance(w);
                self.ack = true;
                self.schedule();
            }
            return;
        }

        // A page never initializes a generation. A delayed or duplicate
        // datagram must match the exact cursor of the outstanding read.
        let Some(mut p) = self.pending else { return };
        if w.generation != self.generation()
            || frame.before != p.before
            || frame.offset != p.offset
            || p.before.saturating_sub(w.first) < u64::from(p.count)
            || frame.bytes.is_empty()
            || frame.bytes.len() > MAX_INPUT
        {
            return;
        }
        let mut data = self.partial.clone();
        data.extend_from_slice(frame.bytes);
        let Some((rows, consumed)) = decode(&data, p.count) else {
            return;
        };

        // Validate the entire fragment before publishing even one row.
        self.advance(w);
        self.partial.clear();
        self.partial.extend_from_slice(&data[consumed..]);
        for row in rows {
            p.before -= 1;
            p.count -= 1;
            self.rows[(p.before - w.first) as usize] = Some(row);
            self.changed = true;
        }
        p.known = w;
        p.offset = self.partial.len() as u16;
        self.pending = (p.count != 0).then_some(p);
        self.due = Duration::ZERO;
        self.schedule();
    }
}

// Leave at most one incomplete length-prefixed row. No prefix of an
// incomplete UTF-8 character or control sequence reaches the host.
fn decode(data: &[u8], count: u8) -> Option<(Vec<Row>, usize)> {
    let mut rows = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if rows.len() == usize::from(count) {
            return None;
        }
        let Some(header) = data.get(pos..pos + 2) else {
            break;
        };
        let word = u16::from_be_bytes([header[0], header[1]]);
        let len = usize::from(word & !WRAPPED);
        if len > MAX_TEXT {
            return None;
        }
        let end = pos + 2 + len;
        let Some(bytes) = data.get(pos + 2..end) else {
            break;
        };
        let text = core::str::from_utf8(bytes).ok()?;
        if text.chars().any(char::is_control) {
            return None;
        }
        rows.push(Row {
            text: String::from(text),
            wrapped: word & WRAPPED != 0,
        });
        pos = end;
    }
    Some((rows, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(generation: u64, first: u64, end: u64) -> Frame<'static> {
        Frame {
            window: Window {
                generation,
                first,
                end,
            },
            ..Frame::default()
        }
    }

    #[test]
    fn silent_by_default_and_no_idle_polling() {
        let mut off = Scrollback::default();
        assert!(off.pull(Duration::ZERO).is_none());
        off.accept(info(1, 0, 2));
        assert!(!off.take_changed());
        let mut viewer = Scrollback::new(2);
        for attempt in 0..3 {
            assert_eq!(viewer.pull(RETRY * attempt).unwrap().before, 0);
        }
        assert_eq!(viewer.deadline(), Duration::MAX);
        viewer.accept(info(1, 0, 2));
        assert_eq!(viewer.pull(RETRY * 4).unwrap().count, 0);
        assert_eq!(viewer.deadline(), Duration::MAX);
        viewer.request(1);
        let page = viewer.pull(RETRY * 5).unwrap();
        assert_eq!((page.before, page.count), (2, 1));
        assert_eq!(viewer.pull(RETRY * 6), Some(page));
    }

    #[test]
    fn split_header_utf8_and_duplicates() {
        let data = b"\x80\x03\xe7\x95\x8c\x00\x01a";
        for split in 1..data.len() {
            let mut viewer = Scrollback::new(2);
            viewer.request(2);
            let bounds = info(1, 8, 10);
            viewer.accept(bounds);
            let p = viewer.pull(Duration::ZERO).unwrap();
            let partial = Frame {
                before: p.before,
                bytes: &data[..split],
                ..bounds
            };
            viewer.accept(partial);
            viewer.accept(partial);
            let rest = viewer.pull(RETRY).unwrap();
            viewer.accept(Frame {
                before: rest.before,
                offset: rest.offset,
                bytes: &data[split..],
                ..bounds
            });
            assert_eq!(viewer.get(8).unwrap().text, "a");
            assert_eq!(viewer.get(9).unwrap().text, "界");
            assert!(viewer.get(9).unwrap().wrapped);
            assert_eq!(viewer.deadline(), Duration::MAX);
        }
    }

    #[test]
    fn no_partial_publication_or_resurrection() {
        let mut viewer = Scrollback::new(2);
        viewer.request(2);
        let old = info(1, 0, 2);
        viewer.accept(old);
        viewer.pull(Duration::ZERO).unwrap();
        for bytes in [
            b"\0\x01a\0\x01\x1b".as_slice(),
            b"\0\x01a\0\x01\xff",
            b"\0\x01a\xff\xff",
            b"\0\0\0\0\0",
        ] {
            viewer.accept(Frame {
                before: 2,
                bytes,
                ..old
            });
            assert!(viewer.get(1).is_none());
        }
        let page = Frame {
            before: 2,
            bytes: b"\0\x01b\0\x01a",
            ..old
        };
        viewer.accept(page);
        viewer.accept(info(1, 1, 3));
        assert!(viewer.get(0).is_none());
        assert_eq!(viewer.get(1).unwrap().text, "b");
        viewer.accept(info(2, 0, 0));
        viewer.accept(page);
        viewer.accept(old);
        assert_eq!(viewer.generation(), 2);
        assert_eq!(viewer.available(), 0..0);
        assert!(viewer.get(1).is_none());
    }
}
