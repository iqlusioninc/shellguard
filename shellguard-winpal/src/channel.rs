//! Private two-way channels that keep record boundaries.
//!
//! One process creates both ends and hands each to another process. The pipe
//! has a random name, a single instance and an access list for its creator
//! only, and both ends exist from the start. So only a process that was
//! given an end can use it. The records themselves carry no identity.

use crate::{
    check,
    fs::{Private, wide},
    pipe::{Reader, anonymous},
    wait::{self, Event, Waitable},
};
use std::{
    ffi::OsStr,
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
            SetNamedPipeHandleState,
        },
    },
};

/// The largest record. The kernel buffer holds two, so a send never waits
/// for a peer that keeps up.
pub const MAX_RECORD: usize = 40 * 1024;
const SEND_LIMIT: Duration = Duration::from_secs(1);

/// Create both ends. `token` must be unpredictable and unused.
pub fn pair(token: &str) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let path = format!(r"\\.\pipe\shellguard-{token}");
    let name = wide(OsStr::new(&path))?;
    let private = Private::new("")?;
    let attributes = private.attributes();
    let buffer = 2 * MAX_RECORD as u32;
    // SAFETY: the name is NUL-terminated. The attributes and the descriptor
    // they point to outlive the call.
    let first = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            buffer,
            buffer,
            0,
            &attributes,
        )
    };
    if first == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call returned a new handle that we alone own.
    let first = unsafe { OwnedHandle::from_raw_handle(first) };
    // If someone else connected first, this fails instead of sharing.
    let second = anonymous()
        .access_mode(GENERIC_READ | GENERIC_WRITE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .open(&path)?;
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: the handle is open for writing and `mode` is readable.
    check(unsafe {
        SetNamedPipeHandleState(second.as_raw_handle(), &mode, ptr::null(), ptr::null())
    })?;
    Ok((first, second.into()))
}

/// One end of a channel. Dropping it closes the channel for the peer, which
/// can still read records sent before.
pub struct Channel {
    pipe: OwnedHandle,
    reader: Reader,
}

impl Channel {
    pub fn new(pipe: OwnedHandle) -> io::Result<Self> {
        let reader = Reader::records(pipe.try_clone()?, MAX_RECORD)?;
        Ok(Self { pipe, reader })
    }

    /// Send one whole record. An error leaves it unknown whether the peer
    /// received it, so never send it again.
    pub fn send(&self, record: &[u8]) -> io::Result<()> {
        if record.is_empty() || record.len() > MAX_RECORD {
            return Err(crate::fs::invalid("invalid record length"));
        }
        let event = Event::new()?;
        let mut overlapped = OVERLAPPED {
            hEvent: event.waitable().raw(),
            ..OVERLAPPED::default()
        };
        // SAFETY: the record and the block outlive the operation, because
        // this function returns only after it has completed.
        let started = check(unsafe {
            WriteFile(
                self.pipe.as_raw_handle(),
                record.as_ptr(),
                record.len() as u32,
                ptr::null_mut(),
                &mut overlapped,
            )
        });
        if let Err(e) = started {
            if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(e);
            }
            if !matches!(
                wait::any(&[event.waitable()], Some(SEND_LIMIT)),
                Ok(Some(_))
            ) {
                // SAFETY: the operation was started on this handle.
                unsafe { CancelIoEx(self.pipe.as_raw_handle(), &overlapped) };
            }
        }
        let mut n = 0;
        // SAFETY: as above. This waits for the completed or cancelled write.
        check(unsafe { GetOverlappedResult(self.pipe.as_raw_handle(), &overlapped, &mut n, 1) })?;
        if n as usize != record.len() {
            return Err(io::Error::other("short record"));
        }
        Ok(())
    }

    /// Return a handle signaled when [`Self::recv`] would make progress, or
    /// `None` if it already would. A closed channel is always ready.
    pub fn readiness(&mut self) -> io::Result<Option<Waitable>> {
        self.reader.readiness()
    }

    /// Wait until a record or the end of the channel is ready.
    pub fn readable(&mut self, timeout: Option<Duration>) -> io::Result<bool> {
        let end = timeout.and_then(|t| Instant::now().checked_add(t));
        while let Some(ready) = self.readiness()? {
            let left = end.map(|end| end.saturating_duration_since(Instant::now()));
            if wait::any(&[&ready], left)?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Take one record without waiting. A record that does not fit, or the
    /// end of the channel, is an error.
    pub fn recv(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.reader.record(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channels(name: &str) -> io::Result<(Channel, Channel)> {
        let (a, b) = pair(&format!("test-{}-{name}", std::process::id()))?;
        Ok((Channel::new(a)?, Channel::new(b)?))
    }

    #[test]
    fn records_keep_their_boundaries_in_both_directions() -> io::Result<()> {
        let (mut a, mut b) = channels("records")?;
        let mut out = vec![0; MAX_RECORD];
        assert!(!a.readable(Some(Duration::ZERO))?);
        b.send(b"one")?;
        b.send(b"second")?;
        a.send(&vec![7; MAX_RECORD])?;
        assert!(a.readable(Some(Duration::from_secs(5)))?);
        assert_eq!(a.recv(&mut out)?, 3);
        assert_eq!(&out[..3], b"one");
        assert!(a.readable(Some(Duration::from_secs(5)))?);
        assert_eq!(a.recv(&mut out)?, 6);
        assert!(b.readable(Some(Duration::from_secs(5)))?);
        assert_eq!(b.recv(&mut out)?, MAX_RECORD);
        assert!(out.iter().all(|b| *b == 7));
        assert!(a.send(&[]).is_err() && a.send(&vec![0; MAX_RECORD + 1]).is_err());
        Ok(())
    }

    #[test]
    fn a_final_record_survives_the_sender_and_then_the_channel_ends() -> io::Result<()> {
        let (mut a, b) = channels("final")?;
        b.send(b"last")?;
        drop(b);
        let mut out = [0; 8];
        assert!(a.readable(Some(Duration::from_secs(5)))?);
        assert_eq!(a.recv(&mut out)?, 4);
        assert!(a.readable(Some(Duration::from_secs(5)))?);
        assert!(a.recv(&mut out).is_err());
        assert!(a.send(b"x").is_err());
        Ok(())
    }

    #[test]
    fn a_record_that_does_not_fit_is_an_error() -> io::Result<()> {
        let (mut a, b) = channels("large")?;
        b.send(b"too long")?;
        assert!(a.readable(Some(Duration::from_secs(5)))?);
        assert!(a.recv(&mut [0; 4]).is_err());
        assert!(a.recv(&mut [0; 16]).is_err());
        Ok(())
    }

    #[test]
    fn a_silent_peer_cannot_block_a_send_forever() -> io::Result<()> {
        let (a, _b) = channels("full")?;
        let record = vec![0; MAX_RECORD];
        let start = Instant::now();
        assert!((0..16).any(|_| a.send(&record).is_err()));
        assert!(start.elapsed() < Duration::from_secs(20));
        Ok(())
    }
}
