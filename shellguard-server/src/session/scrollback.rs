//! A bounded window of complete primary-screen rows for one authorized viewer.

use alloc::collections::VecDeque;
use shellguard_protocol::{MAX_INPUT, MAX_SCROLL_ROW, ScrollChunk};
use zeroize::{Zeroize, Zeroizing};

const CAPACITY: usize = 256 * 1024;
const ROWS: usize = 4096;

/// Allocate only after an authorized scroll pull. Keep across a confirmed
/// handover and drop on attachment retirement, even when the job survives.
pub struct Scrollback {
    bytes: VecDeque<u8>,
    base: u64,
    rows: usize,
}

impl Default for Scrollback {
    fn default() -> Self {
        Self {
            bytes: VecDeque::with_capacity(CAPACITY),
            base: 0,
            rows: 0,
        }
    }
}

impl Drop for Scrollback {
    fn drop(&mut self) {
        let (a, b) = self.bytes.as_mut_slices();
        a.zeroize();
        b.zeroize();
    }
}

impl Scrollback {
    /// Record one row. Keep the line boundary visible even if an emulator
    /// produces an unsupported row. Never split or silently join two rows.
    pub fn push(&mut self, row: &str) {
        let row = if row.len() >= MAX_SCROLL_ROW || row.chars().any(char::is_control) {
            "[row omitted]"
        } else {
            row
        };
        if self
            .base
            .checked_add((self.bytes.len() + row.len() + 1) as u64)
            .is_none()
        {
            return;
        }
        while self.rows >= ROWS || self.bytes.len() + row.len() + 1 > CAPACITY {
            while let Some(first) = self.bytes.front_mut() {
                let newline = *first == b'\n';
                first.zeroize();
                self.bytes.pop_front();
                self.base += 1;
                if newline {
                    break;
                }
            }
            self.rows -= 1;
        }
        self.bytes.extend(row.as_bytes());
        self.bytes.push_back(b'\n');
        self.rows += 1;
    }

    /// Exclusive byte offset of the last complete row.
    pub fn end(&self) -> u64 {
        self.base + self.bytes.len() as u64
    }

    /// Reply to a pull with at most eight datagrams. The host must recheck
    /// authorization and the actual outgoing binding for every invocation.
    pub fn reply<E>(
        &self,
        requested: u64,
        mut send: impl FnMut(ScrollChunk<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut pos = requested.saturating_sub(self.base);
        let end = self.bytes.len() as u64;
        if pos > end {
            return Ok(());
        }
        let mut buf = Zeroizing::new([0u8; MAX_INPUT]);
        for _ in 0..8 {
            let n = (end - pos).min(MAX_INPUT as u64) as usize;
            for (dst, src) in buf[..n].iter_mut().zip(self.bytes.range(pos as usize..)) {
                *dst = *src;
            }
            let text = match core::str::from_utf8(&buf[..n]) {
                Ok(text) => text,
                Err(e) if e.error_len().is_none() => {
                    core::str::from_utf8(&buf[..e.valid_up_to()]).expect("valid prefix")
                }
                // A request pointed into the middle of a Unicode scalar.
                Err(_) => return Ok(()),
            };
            let next = pos + text.len() as u64;
            send(ScrollChunk {
                base: self.base,
                offset: self.base + pos,
                more: next != end,
                text,
            })?;
            if next == end {
                break;
            }
            pos = next;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::String};

    #[test]
    fn rows_survive_fragmentation_repetition_and_eviction() {
        let mut ring = Scrollback::default();
        let wide = "界".repeat(700);
        ring.push("a");
        ring.push(&wide);
        ring.push("");
        ring.push("a");
        ring.push("bad\x1b[31m");
        for start in [0, 2, 0] {
            let mut result = String::new();
            ring.reply(start, |c| {
                assert_eq!(c.offset, start + result.len() as u64);
                assert!(c.text.len() <= MAX_INPUT);
                result.push_str(c.text);
                Ok::<_, ()>(())
            })
            .unwrap();
            assert_eq!(
                result,
                format!("a\n{wide}\n\na\n[row omitted]\n")[start as usize..]
            );
        }
        for bad in [3, u64::MAX] {
            ring.reply(bad, |_| -> Result<(), ()> { panic!("invalid offset") })
                .unwrap();
        }
        for _ in 0..ROWS {
            ring.push("x");
        }
        assert_eq!(ring.bytes.len(), 2 * ROWS);
        let mut packets = 0;
        ring.reply(0, |c| {
            assert!(c.base > 0 && c.offset >= c.base);
            assert!(c.more);
            packets += 1;
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(packets, 8);
        for _ in 0..200 {
            ring.push(&wide);
        }
        assert!(ring.bytes.len() <= CAPACITY);
        assert_eq!(ring.bytes.len() % (wide.len() + 1), 0);
    }
}
