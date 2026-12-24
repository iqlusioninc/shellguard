//! A physical row keeps its number as earlier rows leave the window.
//! Row numbers are meaningful only within one attachment and generation.
//! A clear or resize can reuse numbers, so it starts a new generation.

use serde::{Deserialize, Serialize};

/// Maximum retained rows per shell. A host can impose a lower limit.
pub const MAX_LINES: u16 = 4096;
/// Bound the work for a page even if all the rows are blank.
pub const MAX_PAGE: u8 = 32;
/// The parser stores up to 22 UTF-8 bytes per cell in a 200-column row.
pub const MAX_TEXT: usize = 22 * crate::MAX_COLS as usize;
/// The high bit of the big-endian row length marks a soft wrap.
pub const WRAPPED: u16 = 0x8000;

/// The half-open interval of physical rows available to this viewer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Window {
    /// Positive on the server. Zero means the viewer has no baseline.
    pub generation: u64,
    /// Oldest retrievable row, including the viewer's own limit.
    pub first: u64,
    /// One past the newest row, excluding the live screen.
    pub end: u64,
}

impl Window {
    /// Check both endpoints before using their difference as a size.
    pub fn valid(self, lines: u16) -> bool {
        self.generation != 0
            && self.first <= self.end
            && self.end - self.first <= u64::from(lines.min(MAX_LINES))
    }
}

/// One idempotent read. A zero cursor asks only for updated bounds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Pull {
    /// Fixed viewer limit for this attachment.
    pub lines: u16,
    /// Last bounds received, also acknowledging a change.
    pub known: Window,
    /// Start at row `before - 1` and read towards older rows.
    pub before: u64,
    /// Bytes already received in that row, including the length prefix.
    pub offset: u16,
    /// Maximum rows to touch, including a partial first or last row.
    pub count: u8,
}

impl Pull {
    /// A subscription carries no row selection or offset.
    pub fn valid(self) -> bool {
        (1..=MAX_LINES).contains(&self.lines)
            && if self.before == 0 {
                self.count == 0
                    && self.offset == 0
                    && (self.known == Window::default() || self.known.valid(self.lines))
            } else {
                self.known.valid(self.lines)
                    && self.before <= self.known.end
                    && (1..=MAX_PAGE).contains(&self.count)
                    && self.before.saturating_sub(self.known.first) >= u64::from(self.count)
                    && usize::from(self.offset) < MAX_TEXT + 2
            }
    }
}

/// A page borrows the packet, never an owned list decoded from the network.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Frame<'a> {
    /// Authoritative bounds at the time of this read.
    pub window: Window,
    /// Echo of the requested cursor, or zero for metadata alone.
    pub before: u64,
    /// Byte offset within the newest row of this page.
    pub offset: u16,
    /// Newest first. Each row has a two-byte length followed by UTF-8.
    /// A datagram can end between any two bytes, including in the length.
    pub bytes: &'a [u8],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_INPUT, MAX_PAYLOAD, Msg, Scope, parse};

    #[test]
    fn history_vectors() {
        let mut packet = [0; MAX_PAYLOAD];
        let scope = Scope {
            id: [7; 16],
            epoch: 3,
        };
        let window = Window {
            generation: 1,
            first: 2,
            end: 4,
        };
        let pull = Pull {
            lines: 8,
            known: window,
            before: 4,
            offset: 0,
            count: 2,
        };
        let wire = Msg::HistoryPull(scope, pull).encode(&mut packet).unwrap();
        assert_eq!(&wire[..4], b"SG\x05\x1e");
        assert_eq!(&wire[20..], &[3, 8, 1, 2, 4, 4, 0, 2]);
        assert!(matches!(parse(wire), Some(Msg::HistoryPull(s, p)) if s == scope && p == pull));

        let frame = Frame {
            window,
            before: 4,
            offset: 0,
            bytes: b"\x80\x01a\0\0",
        };
        let wire = Msg::HistoryFrame(scope, frame).encode(&mut packet).unwrap();
        assert_eq!(&wire[..4], b"SG\x05\x1f");
        assert_eq!(&wire[20..], &[3, 1, 2, 4, 4, 0, 5, 128, 1, 97, 0, 0]);
        assert!(matches!(parse(wire), Some(Msg::HistoryFrame(s, f)) if s == scope && f == frame));

        let wide = Frame {
            window: Window {
                generation: u64::MAX,
                first: u64::MAX - 1,
                end: u64::MAX,
            },
            before: u64::MAX,
            offset: u16::MAX,
            bytes: &[0; MAX_INPUT],
        };
        let scope = Scope {
            epoch: u64::MAX,
            ..scope
        };
        assert!(Msg::HistoryFrame(scope, wide).encode(&mut packet).is_ok());
    }
}
