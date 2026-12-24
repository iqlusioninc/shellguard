//! Serve a bounded page from the terminal owner's borrowed history.
//! No snapshot is pinned across packets. The generation and row number
//! identify an immutable row even as earlier rows leave the buffer.

use alloc::string::String;
use shellguard_protocol::{
    MAX_INPUT,
    history::{Frame, MAX_TEXT, Pull, WRAPPED, Window},
};

/// Answer one authorized read, or stay silent on an up-to-date subscription.
/// The caller supplies a lookup by absolute row number and must recheck
/// authority before sending. A stale cursor returns only current bounds.
pub fn page(
    window: Window,
    pull: Pull,
    out: &mut [u8; MAX_INPUT],
    mut read: impl FnMut(u64) -> Option<(String, bool)>,
) -> Option<Frame<'_>> {
    if !pull.valid() || !window.valid(pull.lines) {
        return None;
    }
    let info = Frame {
        window,
        ..Frame::default()
    };
    if pull.before == 0 {
        return (pull.known != window).then_some(info);
    }

    // Do not substitute a different row when a resize, clear, or eviction
    // overtakes a request. The viewer must discard the missing interval.
    if pull.known.generation != window.generation
        || pull.before > window.end
        || pull.before.saturating_sub(window.first) < u64::from(pull.count)
    {
        return Some(info);
    }

    // The offset counts the two header bytes too. This lets a single
    // counter describe cuts within a header, a character, or a long row.
    let mut skip = usize::from(pull.offset);
    let mut used = 0;
    for n in 1..=pull.count {
        let (text, wrapped) = read(pull.before - u64::from(n))?;
        if text.len() > MAX_TEXT || skip >= text.len() + 2 || text.chars().any(char::is_control) {
            return None;
        }
        let length = u16::try_from(text.len()).ok()? | if wrapped { WRAPPED } else { 0 };
        let header = length.to_be_bytes();
        for part in [header.as_slice(), text.as_bytes()] {
            let start = skip.min(part.len());
            skip -= start;
            let len = (part.len() - start).min(out.len() - used);
            out[used..used + len].copy_from_slice(&part[start..start + len]);
            used += len;
        }
        if used == out.len() {
            break;
        }
    }
    Some(Frame {
        window,
        before: pull.before,
        offset: pull.offset,
        bytes: &out[..used],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_across_a_split_header_and_a_multi_packet_row() {
        let mut buf = [0; MAX_INPUT];
        let window = Window {
            generation: 1,
            first: 0,
            end: 2,
        };
        let mut pull = Pull {
            lines: 2,
            known: window,
            before: 2,
            count: 2,
            offset: 0,
        };
        let read = |id| {
            let n = if id == 1 { MAX_INPUT - 3 } else { MAX_TEXT };
            Some(("x".repeat(n), id == 0))
        };
        let page1 = page(window, pull, &mut buf, read).unwrap();
        assert_eq!(page1.bytes.len(), MAX_INPUT);
        assert_eq!(page1.bytes[MAX_INPUT - 1], 0x91);
        pull.before = 1;
        pull.count = 1;
        pull.offset = 1;
        let mut data = alloc::vec![0x91];
        while data.len() < MAX_TEXT + 2 {
            let next = page(window, pull, &mut buf, read).unwrap();
            assert!(!next.bytes.is_empty());
            data.extend_from_slice(next.bytes);
            pull.offset = u16::try_from(data.len()).unwrap();
        }
        assert_eq!(&data[..2], &[0x91, 0x30]);
        assert_eq!(&data[2..], &[b'x'; MAX_TEXT]);
    }

    #[test]
    fn stale_or_evicted_reads_cannot_select_replacements() {
        let mut buf = [0; MAX_INPUT];
        let known = Window {
            generation: 1,
            first: 0,
            end: 2,
        };
        let pull = Pull {
            lines: 2,
            known,
            before: 2,
            count: 2,
            offset: 0,
        };
        for newer in [
            Window {
                first: 1,
                end: 3,
                ..known
            },
            Window {
                generation: 2,
                ..known
            },
        ] {
            let frame = page(newer, pull, &mut buf, |_| panic!("stale read")).unwrap();
            assert!(frame.bytes.is_empty());
            assert_eq!(frame.window, newer);
        }
        let frame = page(known, pull, &mut buf, |row| {
            Some((if row == 1 { "a" } else { "" }.into(), row == 1))
        })
        .unwrap();
        assert_eq!(frame.bytes, b"\x80\x01a\0\0");
    }
}
