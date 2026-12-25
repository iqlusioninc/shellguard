//! One-way pipes whose service end never blocks.
//!
//! The other end is an ordinary synchronous handle for a child process or a
//! pseudoconsole. Each pipe has a random name, a single instance, no remote
//! access and an access list for this account only. We connect the other end
//! at once, so nobody can join later.

use crate::{
    check,
    fs::{Private, wide},
    wait::{Event, Waitable},
};
use std::{
    ffi::OsStr,
    fs::OpenOptions,
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NO_DATA,
        ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
        FILE_WRITE_ATTRIBUTES, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile,
        SECURITY_ANONYMOUS, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{CreateNamedPipeW, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PIPE_WAIT},
    },
};

const KERNEL_BUFFER: u32 = 64 * 1024;
const READ: usize = 4096;

/// Options for our end of a pipe. If the other process holds the server end
/// it may ask to act as the account that connected. Tell it nothing.
pub(crate) fn anonymous() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.security_qos_flags(SECURITY_ANONYMOUS);
    options
}

/// Create both ends of a program's output, to hand to other processes. The
/// first goes to [`Reader::new`], the second to the program.
pub fn output(token: &str) -> io::Result<(OwnedHandle, OwnedHandle)> {
    pair(token, true)
}

/// Create both ends of a program's input, as for [`output`]. The first goes
/// to [`Writer::new`].
pub fn input(token: &str) -> io::Result<(OwnedHandle, OwnedHandle)> {
    pair(token, false)
}

/// `token` must be unpredictable and unused.
fn pair(token: &str, inbound: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let path = format!(r"\\.\pipe\shellguard-{token}");
    let name = wide(OsStr::new(&path))?;
    let private = Private::new("")?;
    let attributes = private.attributes();
    let (open, mode, access) = if inbound {
        (
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
            PIPE_WAIT,
            GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        )
    } else {
        (
            PIPE_ACCESS_OUTBOUND,
            PIPE_NOWAIT,
            GENERIC_READ | FILE_WRITE_ATTRIBUTES,
        )
    };
    // SAFETY: the name is NUL-terminated. The attributes and the descriptor
    // they point to outlive the call.
    let service = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open | FILE_FLAG_FIRST_PIPE_INSTANCE,
            mode | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            KERNEL_BUFFER,
            KERNEL_BUFFER,
            0,
            &attributes,
        )
    };
    if service == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call returned a new handle that we alone own.
    let service = unsafe { OwnedHandle::from_raw_handle(service) };
    // If someone else connected first, this fails instead of sharing.
    let other = anonymous().access_mode(access).share_mode(0).open(&path)?;
    Ok((service, other.into()))
}

fn closed(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|e| e as u32),
        Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA)
    )
}

/// The kernel writes to this block until an operation completes.
struct Operation {
    overlapped: OVERLAPPED,
    buffer: Vec<u8>,
}

enum State {
    Idle,
    Pending,
    Ready(usize, usize),
    Closed,
}

/// The service end of a child's output. At most one read is outstanding.
/// It holds one block of output beyond what the owner asked for.
pub struct Reader {
    pipe: OwnedHandle,
    event: Event,
    operation: *mut Operation,
    state: State,
}

// SAFETY: this value owns the operation and the kernel does not care which
// thread collects it. Every use requires exclusive access.
unsafe impl Send for Reader {}

impl Reader {
    pub fn pair(token: &str) -> io::Result<(Self, OwnedHandle)> {
        let (pipe, other) = pair(token, true)?;
        Ok((Self::new(pipe)?, other))
    }

    /// Adopt an end made by [`output`].
    pub fn new(pipe: OwnedHandle) -> io::Result<Self> {
        Self::records(pipe, READ)
    }

    /// Hold up to `size` bytes, or one record of a message pipe.
    pub(crate) fn records(pipe: OwnedHandle, size: usize) -> io::Result<Self> {
        let event = Event::new()?;
        let overlapped = OVERLAPPED {
            hEvent: event.waitable().raw(),
            ..OVERLAPPED::default()
        };
        let operation = Box::into_raw(Box::new(Operation {
            overlapped,
            buffer: vec![0; size],
        }));
        Ok(Self {
            pipe,
            event,
            operation,
            state: State::Idle,
        })
    }

    /// Take exactly one record. Fail if it does not fit or none can follow.
    pub(crate) fn record(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = io::Read::read(self, out)?;
        if n == 0 || matches!(self.state, State::Ready(..)) {
            self.state = State::Closed;
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(n)
    }

    /// Start a read or collect a finished one, without waiting.
    fn advance(&mut self) -> io::Result<()> {
        if matches!(self.state, State::Idle) {
            // SAFETY: no operation is outstanding, so the block is ours. It
            // stays allocated until the operation completes. See Drop.
            let result = check(unsafe {
                let buffer = &mut (*self.operation).buffer;
                ReadFile(
                    self.pipe.as_raw_handle(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    ptr::null_mut(),
                    &raw mut (*self.operation).overlapped,
                )
            });
            match result {
                Err(e) if closed(&e) => {
                    self.state = State::Closed;
                    return Ok(());
                }
                Err(e) if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) => {
                    // An oversized record would continue in the next read.
                    self.state = State::Closed;
                    return Err(e);
                }
                _ => self.state = State::Pending,
            }
        }
        if matches!(self.state, State::Pending) {
            let mut n = 0;
            // SAFETY: the operation was started on this handle above.
            let result = check(unsafe {
                GetOverlappedResult(
                    self.pipe.as_raw_handle(),
                    &raw const (*self.operation).overlapped,
                    &mut n,
                    0,
                )
            });
            self.state = match result {
                // A writer can send an empty record. It does not end the stream.
                Ok(()) if n == 0 => State::Idle,
                Ok(()) => State::Ready(0, n as usize),
                Err(e) if e.raw_os_error() == Some(ERROR_IO_INCOMPLETE as i32) => State::Pending,
                Err(e) => {
                    // The operation has completed, whatever the reason.
                    self.state = State::Closed;
                    if closed(&e) {
                        return Ok(());
                    }
                    return Err(e);
                }
            };
        }
        Ok(())
    }

    /// Return a handle signaled when a read would make progress, or `None`
    /// if it already would.
    pub fn readiness(&mut self) -> io::Result<Option<Waitable>> {
        self.advance()?;
        Ok(matches!(self.state, State::Pending).then(|| self.event.waitable().clone()))
    }
}

impl io::Read for Reader {
    /// Return `WouldBlock` while the pipe is empty and zero once closed.
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.advance()?;
        match self.state {
            State::Closed => Ok(0),
            State::Ready(start, end) => {
                let n = out.len().min(end - start);
                // SAFETY: the operation completed, so the kernel no longer
                // writes here. It filled the buffer up to `end`.
                let buffer = unsafe { &(*self.operation).buffer };
                out[..n].copy_from_slice(&buffer[start..start + n]);
                self.state = if start + n == end {
                    State::Idle
                } else {
                    State::Ready(start + n, end)
                };
                Ok(n)
            }
            State::Idle | State::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if matches!(self.state, State::Pending) {
            let mut n = 0;
            // SAFETY: the operation belongs to this handle. Cancellation of
            // a pipe read is prompt. Wait for it to release the block.
            unsafe {
                let overlapped = &raw const (*self.operation).overlapped;
                CancelIoEx(self.pipe.as_raw_handle(), overlapped);
                GetOverlappedResult(self.pipe.as_raw_handle(), overlapped, &mut n, 1);
            }
        }
        // SAFETY: we allocated this block and no operation is outstanding.
        drop(unsafe { Box::from_raw(self.operation) });
    }
}

/// The service end of a child's input.
///
/// This uses the pipe's nonblocking mode, not an overlapped write. A write
/// that is still pending could type into a shell after its viewer lost
/// access, and cancelling it would not say how much was read.
pub struct Writer(OwnedHandle);

impl Writer {
    pub fn pair(token: &str) -> io::Result<(Self, OwnedHandle)> {
        let (pipe, other) = pair(token, false)?;
        Ok((Self(pipe), other))
    }

    /// Adopt an end made by [`input`].
    pub fn new(pipe: OwnedHandle) -> Self {
        Self(pipe)
    }
}

impl io::Write for Writer {
    /// Write what fits, exactly as reported. Return `WouldBlock` if the
    /// pipe is full. Windows cannot signal when space becomes available.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut len = bytes.len().min(READ);
        while len > 0 {
            let mut n = 0;
            // SAFETY: `bytes` is readable for `len` bytes. The handle is
            // synchronous and in nonblocking mode.
            let result = check(unsafe {
                WriteFile(
                    self.0.as_raw_handle(),
                    bytes.as_ptr(),
                    len as u32,
                    &mut n,
                    ptr::null_mut(),
                )
            });
            match result {
                Err(e) if closed(&e) => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(e) => return Err(e),
                Ok(()) if n > 0 => return Ok(n as usize),
                // Some versions refuse a write that does not fit completely.
                Ok(()) => len /= 2,
            }
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        Err(io::ErrorKind::WouldBlock.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait;
    use std::{
        fs::File,
        io::{ErrorKind, Read, Write},
        time::Duration,
    };

    fn token(name: &str) -> String {
        format!("test-{}-{name}", std::process::id())
    }

    #[test]
    fn output_wakes_the_reader_and_keeps_every_byte() -> io::Result<()> {
        let (mut reader, writer) = Reader::pair(&token("read"))?;
        let mut writer = File::from(writer);
        let mut byte = [0; 2];
        assert_eq!(
            reader.read(&mut byte).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        let ready = reader.readiness()?.expect("empty pipe");
        assert!(!ready.is_signaled()?);
        writer.write_all(b"abc")?;
        assert_eq!(wait::any(&[&ready], Some(Duration::from_secs(5)))?, Some(0));
        assert_eq!((reader.read(&mut byte)?, byte), (2, *b"ab"));
        assert!(reader.readiness()?.is_none());
        assert_eq!((reader.read(&mut byte)?, byte[0]), (1, b'c'));

        writer.write_all(b"last")?;
        drop(writer);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest)?;
        assert_eq!(rest, b"last");
        assert_eq!(reader.read(&mut byte)?, 0);
        Ok(())
    }

    #[test]
    fn dropping_a_pending_read_closes_the_pipe() -> io::Result<()> {
        let (mut reader, writer) = Reader::pair(&token("drop"))?;
        assert!(reader.readiness()?.is_some());
        drop(reader);
        assert!(File::from(writer).write_all(b"x").is_err());
        Ok(())
    }

    #[test]
    fn a_full_pipe_accepts_a_prefix_and_never_blocks() -> io::Result<()> {
        let (mut writer, reader) = Writer::pair(&token("write"))?;
        let mut reader = File::from(reader);
        let block: Vec<u8> = (0..=250).cycle().take(3000).collect();
        let mut sent = Vec::new();
        loop {
            match writer.write(&block) {
                Ok(n) => sent.extend_from_slice(&block[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
            assert!(sent.len() < 16 * KERNEL_BUFFER as usize, "pipe never fills");
        }
        let mut first = [0; 1];
        reader.read_exact(&mut first)?;
        sent.extend_from_slice(&block[..writer.write(&block)?]);
        drop(writer);
        let mut received = first.to_vec();
        reader.read_to_end(&mut received)?;
        assert!(received == sent);
        Ok(())
    }

    #[test]
    fn a_name_is_never_shared() -> io::Result<()> {
        let token = token("shared");
        let _pipe = Reader::pair(&token)?;
        assert!(Reader::pair(&token).is_err());
        let path = format!(r"\\.\pipe\shellguard-{token}");
        assert!(OpenOptions::new().write(true).open(path).is_err());
        Ok(())
    }
}
