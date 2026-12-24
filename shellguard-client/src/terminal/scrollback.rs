//! Receive a bounded stream without treating missing bytes as a line break.

use alloc::string::String;
use core::time::Duration;
use shellguard_protocol::{MAX_INPUT, MAX_SCROLL_ROW, ScrollChunk};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Reader {
    pub(super) offset: u64,
    pub(super) generation: u64,
    pub(super) current: bool,
    pub(super) next: Duration,
    partial: Zeroizing<String>,
}

impl Reader {
    pub(super) fn accept(
        &mut self,
        now: Duration,
        part: ScrollChunk<'_>,
        rows: impl FnOnce(bool, &str),
    ) {
        let gap = part.base > self.offset;
        let Some(next) = part.offset.checked_add(part.text.len() as u64) else {
            return;
        };
        if part.offset != self.offset.max(part.base)
            || part.text.len() > MAX_INPUT
            || part.text.chars().any(|c| c.is_control() && c != '\n')
            || (part.text.is_empty() && (part.more || gap || !self.partial.is_empty()))
            || (!part.more && !part.text.is_empty() && !part.text.ends_with('\n'))
        {
            return;
        }
        let split = part.text.rfind('\n').map_or(0, |i| i + 1);
        let (complete, tail) = part.text.split_at(split);
        let prefix = if gap { "" } else { self.partial.as_str() };
        if prefix.len() + part.text.split('\n').next().unwrap_or_default().len() >= MAX_SCROLL_ROW {
            return;
        }
        if !complete.is_empty() || gap {
            let mut batch = Zeroizing::new(String::with_capacity(prefix.len() + complete.len()));
            batch.push_str(prefix);
            batch.push_str(complete);
            rows(gap, &batch);
            self.partial = Zeroizing::new(String::new());
        }
        self.partial.push_str(tail);
        self.offset = next;
        self.current = !part.more;
        self.next = now.saturating_add(Duration::from_millis(if part.more { 10 } else { 75 }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal::{Record, Terminal};
    use shellguard_protocol::{Delivery, Msg, Scope, handover::Point};

    #[test]
    fn reordering_and_rekey_preserve_contiguous_rows_but_a_gap_discards_partial_text() {
        let scope = Scope {
            id: [1; 16],
            epoch: 0,
        };
        let a = [2; 32];
        let b = [3; 32];
        let now = Duration::ZERO;
        let mut shell = Terminal::new(scope.id, a, now);
        let first = ScrollChunk {
            base: 0,
            offset: 0,
            more: true,
            text: "first\npar",
        };
        shell
            .accept_with_scrollback(
                now,
                a,
                Some(a),
                Msg::Scroll(scope, 0, first),
                |_, _| panic!(),
            )
            .unwrap();
        shell.enable_scrollback();
        shell.queue(Record::Resize(50, 10)).unwrap();
        let mut seen = String::new();
        let mut accept = |gap, text: &str| {
            if gap {
                seen.push('!');
            }
            seen.push_str(text);
        };
        for part in [
            ScrollChunk { offset: 3, ..first },
            ScrollChunk {
                text: "a\n\x1b[H",
                ..first
            },
            first,
            first,
        ] {
            shell
                .accept_with_scrollback(now, a, Some(a), Msg::Scroll(scope, 0, part), &mut accept)
                .unwrap();
        }
        shell.moved(
            Point {
                epoch: 1,
                binding: b,
            },
            now,
        );
        let current = Scope { epoch: 1, ..scope };
        let mut pulled = false;
        shell
            .transmit(now, |binding, msg| {
                if let Msg::ScrollPull(s, 0, offset) = msg {
                    assert_eq!((s, offset, binding), (current, 9, b));
                    pulled = true;
                }
                Ok(Delivery::Sent(binding))
            })
            .unwrap();
        assert!(pulled);
        for (s, path, local) in [
            (scope, a, a),
            (current, a, a),
            (current, b, a),
            (scope, b, b),
            (current, b, b),
        ] {
            let valid = s == current && path == b && local == b;
            let part = ScrollChunk {
                offset: 9,
                text: if valid { "t\nlost" } else { "leak\n" },
                ..first
            };
            shell
                .accept_with_scrollback(
                    now,
                    path,
                    Some(local),
                    Msg::Scroll(s, 0, part),
                    &mut accept,
                )
                .unwrap();
        }
        let gap = ScrollChunk {
            base: 19,
            offset: 19,
            more: false,
            text: "界\n\n",
        };
        shell
            .accept_with_scrollback(now, b, Some(b), Msg::Scroll(current, 0, gap), &mut accept)
            .unwrap();
        assert_eq!(seen, "first\npart\n!界\n\n");
        assert!(shell.pending());
        assert!(shell.scrollback_current());
        shell.sync_scrollback().unwrap();
        let last = ScrollChunk {
            offset: 24,
            text: "",
            ..gap
        };
        shell
            .accept(now, b, Some(b), Msg::Scroll(current, 0, last))
            .unwrap();
        assert!(!shell.scrollback_current());
        shell
            .accept(now, b, Some(b), Msg::Scroll(current, 1, last))
            .unwrap();
        assert!(shell.scrollback_current());
    }
}
