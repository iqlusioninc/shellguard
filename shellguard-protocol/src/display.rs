//! Replicate the current terminal image, independent of the PTY byte stream.
//!
//! As in Winstein and Balakrishnan, Mosh (USENIX ATC 2012, section 2.3), the
//! sender can skip every intermediate image. A pull names an acknowledged
//! image and optionally a transfer in progress. Only these two images survive.
//! A fresh pull after a stall samples the PTY again, discarding obsolete work.

use crate::protocol::{Chunk, Request};
use alloc::vec::Vec;
use anyhow::{Result, ensure};
use core::time::Duration;
#[cfg(feature = "std")]
use std::time::Instant;

// Leave room in the 1100-byte message for the session token and frame metadata.
// Limit one reply to eight packets so a busy display cannot starve keyboard ACKs.
const PIECE: usize = 960;
const BURST: usize = 8;
const MAX_SCREEN: usize = 2 * 1024 * 1024;

#[derive(Default)]
struct Image {
    id: u64,
    bytes: Vec<u8>,
}

#[derive(Default)]
pub struct Screens {
    base: Image,
    latest: Image,
    serial: u64,
}

impl Screens {
    /// Returns true once the receiver already has the current screen.
    pub fn reply(
        &mut self,
        req: Request,
        capture: impl FnOnce() -> Result<Vec<u8>>,
        mut emit: impl FnMut(Chunk<'_>) -> Result<()>,
    ) -> Result<bool> {
        // A late pull must never roll the acknowledged base backwards.
        if req.seen < self.base.id || req.seen > self.serial {
            return Ok(false);
        }
        if req.seen != 0 && req.seen == self.latest.id {
            self.base = core::mem::take(&mut self.latest);
        }

        // Two first pulls can be in flight when the RTT exceeds the retry
        // interval. A continuation for the older transfer must not take a
        // third snapshot. That would invalidate the newer transfer too, and
        // on a busy screen the receiver might never finish a single image.
        let resume = req.partial != 0 && req.partial == self.latest.id;
        if req.partial == 0 || self.latest.id == 0 {
            let bytes = capture()?;
            ensure!(bytes.len() <= MAX_SCREEN, "screen too large");
            if self.base.id != 0 && req.seen == self.base.id && self.base.bytes == bytes {
                self.latest = Image::default();
                return Ok(true);
            }
            self.serial += 1;
            self.latest = Image {
                id: self.serial,
                bytes,
            };
        }

        // Copy the unchanged ends of an acknowledged image. The middle is an
        // opaque byte slice, so a split inside UTF-8 or an escape is harmless.
        // A missing base or no common ends naturally gives a full snapshot.
        let new = &self.latest.bytes;
        let old = &self.base.bytes;
        let (prefix, suffix) = if req.seen == self.base.id {
            common_ends(old, new)
        } else {
            (0, 0)
        };
        let base = if prefix + suffix == 0 {
            0
        } else {
            self.base.id
        };
        let delta = &new[prefix..new.len() - suffix];
        let mut offset = if resume { req.offset as usize } else { 0 };
        if offset > delta.len() {
            return Ok(false);
        }
        for _ in 0..BURST {
            let end = (offset + PIECE).min(delta.len());
            emit(Chunk {
                id: self.latest.id,
                base,
                prefix: prefix as u32,
                suffix: suffix as u32,
                length: delta.len() as u32,
                offset: offset as u32,
                bytes: &delta[offset..end],
            })?;
            offset = end;
            if offset == delta.len() {
                break;
            }
        }
        Ok(false)
    }
}

fn common_ends(old: &[u8], new: &[u8]) -> (usize, usize) {
    let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    // Exclude the prefix first. Otherwise repeated characters could cause
    // the prefix and suffix to overlap after an insertion or deletion.
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    (prefix, suffix)
}

struct Partial {
    image: Image,
    base: u64,
    prefix: u32,
    suffix: u32,
    length: u32,
    progress: Duration,
}

#[derive(Default)]
pub struct Viewer {
    #[cfg(feature = "std")]
    origin: Option<Instant>,
    shown: Image,
    partial: Option<Partial>,
    abandoned: u64,
}

impl Viewer {
    /// Use the same clock interface for the lifetime of the viewer.
    #[cfg(feature = "std")]
    pub fn request(&mut self, now: Instant) -> Request {
        let elapsed = now.saturating_duration_since(*self.origin.get_or_insert(now));
        self.request_at(elapsed)
    }

    #[cfg(feature = "std")]
    pub fn accept(&mut self, part: Chunk<'_>, now: Instant) -> Option<&[u8]> {
        let elapsed = now.saturating_duration_since(*self.origin.get_or_insert(now));
        self.accept_at(part, elapsed)
    }

    /// Request the next image or fragment using a monotonic time since a
    /// common origin shared with `accept_at`.
    pub fn request_at(&mut self, now: Duration) -> Request {
        let mut req = Request {
            seen: self.shown.id,
            ..Request::default()
        };
        if let Some(p) = &self.partial {
            if now.saturating_sub(p.progress) > Duration::from_millis(800) {
                self.abandoned = p.image.id;
                self.partial = None;
            } else {
                req.partial = p.image.id;
                req.offset = p.image.bytes.len() as u32 - p.prefix;
            }
        }
        req
    }

    /// Return only a completely assembled image. Reordered chunks can be
    /// recovered by pulling from the first missing byte on the next turn.
    pub fn accept_at(&mut self, part: Chunk<'_>, now: Duration) -> Option<&[u8]> {
        if part.id <= self.shown.id.max(self.abandoned)
            || (part.base != 0 && part.base != self.shown.id)
            || (part.base == 0 && (part.prefix != 0 || part.suffix != 0))
            || part.bytes.len() > PIECE
            || part.prefix.checked_add(part.suffix)? as usize > self.shown.bytes.len()
            || part
                .prefix
                .checked_add(part.suffix)?
                .checked_add(part.length)? as usize
                > MAX_SCREEN
            || part.offset.checked_add(part.bytes.len() as u32)? > part.length
        {
            return None;
        }
        if part.offset == 0 && self.partial.as_ref().is_none_or(|p| p.image.id < part.id) {
            self.partial = Some(Partial {
                image: Image {
                    id: part.id,
                    bytes: self.shown.bytes[..part.prefix as usize].to_vec(),
                },
                base: part.base,
                prefix: part.prefix,
                suffix: part.suffix,
                length: part.length,
                progress: now,
            });
        }
        let p = self.partial.as_mut()?;
        if p.image.id != part.id
            || p.length != part.length
            || p.base != part.base
            || p.prefix != part.prefix
            || p.suffix != part.suffix
            || p.image.bytes.len() != (part.prefix + part.offset) as usize
        {
            return None;
        }
        p.image.bytes.extend_from_slice(part.bytes);
        p.progress = now;
        if p.image.bytes.len() != (p.prefix + p.length) as usize {
            return None;
        }
        let mut ready = self.partial.take()?.image;
        let start = self.shown.bytes.len() - part.suffix as usize;
        ready.bytes.extend_from_slice(&self.shown.bytes[start..]);
        self.shown = ready;
        Some(&self.shown.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_chunk_resumes_and_small_edits_use_the_acknowledged_base() -> Result<()> {
        let now = Duration::ZERO;
        let mut server = Screens::default();
        let mut view = Viewer::default();
        let mut image = vec![b'x'; 3 * PIECE];
        server.reply(
            view.request_at(now),
            || Ok(image.clone()),
            |part| {
                if part.offset as usize != PIECE {
                    assert!(view.accept_at(part, now).is_none());
                }
                Ok(())
            },
        )?;
        assert_eq!(view.request_at(now).offset as usize, PIECE);
        server.reply(
            view.request_at(now),
            || panic!("already captured"),
            |part| {
                view.accept_at(part, now);
                Ok(())
            },
        )?;
        assert_eq!(view.shown.bytes, image);
        image[54] = b'y';
        server.reply(
            view.request_at(now),
            || Ok(image.clone()),
            |part| {
                assert_eq!(part.bytes, b"y");
                assert_eq!(view.accept_at(part, now), Some(image.as_slice()));
                Ok(())
            },
        )?;
        assert!(server.reply(view.request_at(now), || Ok(image), |_| panic!("unchanged"))?);
        Ok(())
    }

    #[test]
    fn delayed_continuation_converges_on_the_newer_transfer() -> Result<()> {
        let now = Duration::ZERO;
        let mut server = Screens::default();
        let mut view = Viewer::default();
        let first_pull = view.request_at(now);
        let current = vec![2; PIECE * (BURST + 1)];
        server.reply(
            first_pull,
            || Ok(vec![1; current.len()]),
            |part| {
                assert!(view.accept_at(part, now).is_none());
                Ok(())
            },
        )?;
        let delayed = view.request_at(now);
        // The retry captured a newer image but none of its chunks arrived.
        server.reply(first_pull, || Ok(current.clone()), |_| Ok(()))?;
        server.reply(
            delayed,
            || panic!("should restart the newer transfer at offset zero"),
            |part| {
                assert!(view.accept_at(part, now).is_none());
                Ok(())
            },
        )?;
        server.reply(
            view.request_at(now),
            || panic!("should finish the same image"),
            |part| {
                assert_eq!(view.accept_at(part, now), Some(current.as_slice()));
                Ok(())
            },
        )?;
        Ok(())
    }

    #[test]
    fn evicted_base_falls_back_to_a_full_image() -> Result<()> {
        let now = Duration::ZERO;
        let mut server = Screens::default();
        let mut view = Viewer::default();
        let first = view.request_at(now);
        server.reply(
            first,
            || Ok(b"similar A".to_vec()),
            |part| {
                view.accept_at(part, now);
                Ok(())
            },
        )?;
        server.reply(first, || Ok(b"similar B".to_vec()), |_| Ok(()))?;
        server.reply(
            view.request_at(now),
            || Ok(b"similar C".to_vec()),
            |part| {
                assert_eq!(part.base, 0);
                assert_eq!(part.bytes, b"similar C");
                assert_eq!(view.accept_at(part, now), Some(part.bytes));
                Ok(())
            },
        )?;
        Ok(())
    }

    #[test]
    fn a_stalled_transfer_is_replaced_by_only_the_latest_screen() -> Result<()> {
        let mut server = Screens::default();
        let mut view = Viewer::default();
        let mut now = Duration::ZERO;
        server.reply(
            view.request_at(now),
            || Ok(vec![1; 50000]),
            |part| {
                assert!(view.accept_at(part, now).is_none());
                Ok(())
            },
        )?;
        now += Duration::from_secs(60);
        server.reply(
            view.request_at(now),
            || Ok(b"current".to_vec()),
            |part| {
                assert_eq!(view.accept_at(part, now), Some(&b"current"[..]));
                Ok(())
            },
        )?;
        Ok(())
    }
}
