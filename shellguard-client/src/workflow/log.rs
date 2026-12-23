//! Keep a bounded suffix of one attempt's stdout or stderr. Absolute byte
//! positions survive recovery, so a retry cannot duplicate a line in history.

use alloc::vec::Vec;
use anyhow::{Context, Result, ensure};
use zeroize::{Zeroize, Zeroizing};

/// The retained interval is `start()..end()`. A nonzero start means the
/// prefix is missing, either at the first recovery or through eviction.
/// Reading the interval has no effect on the stream's delivery cursor.
pub struct Log {
    limit: usize,
    end: Option<u64>,
    bytes: Zeroizing<Vec<u8>>,
}

impl Log {
    /// Reserve at most `limit` bytes on the first nonempty write.
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            end: None,
            bytes: Zeroizing::default(),
        }
    }

    /// Absolute offset of the first retained byte, or the end if empty.
    pub fn start(&self) -> u64 {
        self.end() - self.bytes.len() as u64
    }

    /// Exclusive end of committed output observed so far, in bytes.
    pub fn end(&self) -> u64 {
        self.end.unwrap_or(0)
    }

    /// Untrusted raw output. Escape control characters before display.
    /// Eviction may cut a line or a UTF-8 character in the middle.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Accept a contiguous write or a replay. Compare only the intersection
    /// with retained bytes, since an evicted prefix can no longer be checked.
    pub(super) fn append(&mut self, offset: u64, bytes: &[u8]) -> Result<()> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .context("log offset overflow")?;
        let previous = self.end.unwrap_or(offset);
        ensure!(offset <= previous, "gap in log stream");

        // The intersection starts at the later start and ends at the earlier
        // end. Each relative offset fits in the corresponding slice.
        let start = self.start();
        let left = start.max(offset);
        let right = previous.min(end);
        if left < right {
            ensure!(
                self.bytes[(left - start) as usize..(right - start) as usize]
                    == bytes[(left - offset) as usize..(right - offset) as usize],
                "conflicting log replay"
            );
        }
        if end < previous {
            return Ok(());
        }

        // Only end - previous bytes are new. Give their suffix priority,
        // then fill any remaining space with the newest old bytes.
        let take = ((end - previous) as usize).min(self.limit);
        let len = self.bytes.len();
        let keep = len.min(self.limit - take);
        if take > 0 && self.bytes.capacity() == 0 {
            // Allocate once, on first use, so growing a log never leaves
            // a copy of its contents in an abandoned allocation.
            self.bytes
                .try_reserve_exact(self.limit)
                .map_err(|_| anyhow::anyhow!("log allocation failed"))?;
        }
        if keep < len {
            self.bytes.copy_within(len - keep.., 0);
            self.bytes[keep..].zeroize();
            self.bytes.truncate(keep);
        }
        self.bytes.extend_from_slice(&bytes[bytes.len() - take..]);
        self.end = Some(end);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_and_replay_preserve_absolute_positions() -> Result<()> {
        let mut log = Log::new(4);
        log.append(7, b"abcd")?;
        log.append(8, b"bcde")?;
        log.append(6, b"xxb")?;
        log.append(8, b"bcde")?;
        assert!(log.append(11, b"xf").is_err());
        assert!(log.append(13, b"gap").is_err());
        assert!(log.append(u64::MAX, b"x").is_err());
        assert_eq!(log.start()..log.end(), 8..12);
        assert_eq!(log.bytes(), b"bcde");
        log.append(12, b"fghijkl")?;
        assert_eq!(log.start()..log.end(), 15..19);
        assert_eq!(log.bytes(), b"ijkl");
        Ok(())
    }

    #[test]
    fn zero_retention_still_tracks_the_cursor() -> Result<()> {
        let mut log = Log::new(0);
        log.append(7, b"")?;
        assert!(log.append(8, b"gap").is_err());
        log.append(7, b"abc")?;
        assert_eq!(log.start()..log.end(), 10..10);
        assert!(log.bytes().is_empty());
        Ok(())
    }
}
