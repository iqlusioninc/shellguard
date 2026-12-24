//! Wait on standard input and replace standard handles.

use crate::{check, console, fs};
use std::{
    fs::File,
    io,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle},
    ptr,
    thread::JoinHandle,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
        HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    },
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, ReadFile},
    System::{
        Console::{
            GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            SetStdHandle,
        },
        IO::CancelSynchronousIo,
        Pipes::PeekNamedPipe,
        Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects},
    },
};

/// How to find out whether a read would block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Wait on the handle, then drain its events with [`console::Keys`].
    Console,
    /// Block in a zero-byte read, which consumes nothing.
    Pipe,
    /// Files and the null device never block.
    Ready,
}

pub fn kind(input: impl AsHandle) -> Kind {
    if console::is_console(&input) {
        return Kind::Console;
    }
    // SAFETY: the handle is borrowed for the call.
    match unsafe { GetFileType(input.as_handle().as_raw_handle()) } {
        FILE_TYPE_PIPE => Kind::Pipe,
        _ => Kind::Ready,
    }
}

fn read_file(input: impl AsHandle, out: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    // SAFETY: the handle is borrowed, `out` is writable for its length and
    // a missing OVERLAPPED makes the call synchronous.
    let result = check(unsafe {
        ReadFile(
            input.as_handle().as_raw_handle(),
            out.as_mut_ptr(),
            out.len().min(u32::MAX as usize) as u32,
            &mut n,
            ptr::null_mut(),
        )
    });
    match result {
        Ok(()) => Ok(n as usize),
        Err(e) if ended(&e) => Ok(0),
        Err(e) => Err(e),
    }
}

fn ended(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|e| e as u32),
        Some(ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF | ERROR_NO_DATA)
    )
}

/// Read a pipe or file if that cannot block. Zero means end of input. Do
/// not call this for a pipe while a [`Waiter`] is blocked on it. Windows
/// serializes operations on one synchronous handle.
pub fn try_read(input: impl AsHandle, out: &mut [u8]) -> io::Result<Option<usize>> {
    let input = input.as_handle();
    if kind(input) == Kind::Pipe {
        let mut available = 0;
        // SAFETY: the handle is borrowed. All unused outputs are null.
        let result = check(unsafe {
            PeekNamedPipe(
                input.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut available,
                ptr::null_mut(),
            )
        });
        match result {
            Err(e) if ended(&e) => return Ok(Some(0)),
            Err(e) => return Err(e),
            Ok(()) if available == 0 => return Ok(None),
            Ok(()) => {}
        }
    }
    read_file(input, out).map(Some)
}

/// Blocks one helper thread until input may be available.
pub struct Waiter {
    input: OwnedHandle,
    kind: Kind,
    stop: OwnedHandle,
}

/// Ends the matching [`Waiter`].
pub struct Stop(OwnedHandle);

impl Waiter {
    pub fn new(input: impl AsHandle) -> io::Result<(Self, Stop)> {
        // Manual reset: once stopped, every later wait returns at once.
        // SAFETY: null attributes and a null name are valid.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful call returned a new handle that we alone own.
        let stop = unsafe { OwnedHandle::from_raw_handle(event) };
        let waiter = Self {
            kind: kind(&input),
            input: input.as_handle().try_clone_to_owned()?,
            stop: stop.try_clone()?,
        };
        Ok((waiter, Stop(stop)))
    }

    /// Return false once stopped. True is only a hint that a read may
    /// succeed or report the end of input.
    pub fn wait(&self) -> io::Result<bool> {
        // For a pipe, check only the stop event before blocking in the read.
        let handles = [self.stop.as_raw_handle(), self.input.as_raw_handle()];
        let (count, timeout) = match self.kind {
            Kind::Console => (2, INFINITE),
            Kind::Pipe | Kind::Ready => (1, 0),
        };
        // SAFETY: both handles stay open for the call and `count` is in range.
        let result = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout) };
        if result == WAIT_OBJECT_0 {
            return Ok(false);
        }
        match self.kind {
            Kind::Console if result != WAIT_OBJECT_0 + 1 => Err(io::Error::last_os_error()),
            Kind::Pipe => match read_file(&self.input, &mut []) {
                Err(e) if e.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => Ok(false),
                result => result.map(|_| true),
            },
            _ => Ok(true),
        }
    }
}

impl Stop {
    /// Interrupt the thread that runs the waiter and join it. A pipe read
    /// may begin just after one cancellation, so repeat until it exits.
    pub fn join<T>(self, thread: JoinHandle<T>) {
        // SAFETY: we own the event.
        unsafe { SetEvent(self.0.as_raw_handle()) };
        while !thread.is_finished() {
            // SAFETY: the join handle keeps the thread handle open. Failure
            // only means that no read was in progress.
            unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let _ = thread.join();
    }
}

/// One of the three standard handles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stream {
    Input,
    Output,
    Error,
}

impl Stream {
    const ALL: [Self; 3] = [Self::Input, Self::Output, Self::Error];

    fn id(self) -> STD_HANDLE {
        match self {
            Self::Input => STD_INPUT_HANDLE,
            Self::Output => STD_OUTPUT_HANDLE,
            Self::Error => STD_ERROR_HANDLE,
        }
    }

    fn get(self) -> HANDLE {
        // SAFETY: this only reads a value from the process parameters.
        unsafe { GetStdHandle(self.id()) }
    }
}

/// Replace a standard handle and close the old one, like `dup2` on Unix.
///
/// Closing lets the other end of a pipe see the end of the stream. Call
/// this from the thread that owns standard I/O, with no borrowed standard
/// handle in use elsewhere. Work on duplicates in helper threads.
pub fn replace(stream: Stream, file: File) -> io::Result<()> {
    let old = stream.get();
    let shared = Stream::ALL
        .iter()
        .any(|other| *other != stream && other.get() == old);
    let new = file.into_raw_handle();
    // SAFETY: we transfer ownership of the new handle to the process.
    if let Err(e) = check(unsafe { SetStdHandle(stream.id(), new) }) {
        // SAFETY: the transfer failed, so we still own the handle.
        drop(unsafe { OwnedHandle::from_raw_handle(new) });
        return Err(e);
    }
    // One handle can serve as both stdout and stderr. Keep it for the other.
    if !old.is_null() && old != INVALID_HANDLE_VALUE && !shared {
        // SAFETY: the process owned this handle through the slot we replaced.
        // No other standard slot refers to it.
        unsafe { CloseHandle(old) };
    }
    Ok(())
}

/// Replace a standard handle with the null device.
pub fn release(stream: Stream) -> io::Result<()> {
    let null = File::options().read(true).write(true).open("NUL")?;
    debug_assert!(!fs::is_disk(&null));
    replace(stream, null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, sync::mpsc, thread, time::Duration};

    #[test]
    fn pipe_waits_consume_nothing_and_can_be_cancelled() -> io::Result<()> {
        let (reader, mut writer) = io::pipe()?;
        assert_eq!(kind(&reader), Kind::Pipe);
        assert_eq!(try_read(&reader, &mut [0; 4])?, None);

        let (waiter, stop) = Waiter::new(&reader)?;
        let (tx, rx) = mpsc::channel();
        let (go, next) = mpsc::channel::<()>();
        let thread = thread::spawn(move || {
            while next.recv().is_ok() {
                let _ = tx.send(waiter.wait());
            }
        });
        go.send(()).unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        writer.write_all(b"xy")?;
        assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap()?);
        let mut buf = [0; 4];
        assert_eq!(try_read(&reader, &mut buf)?, Some(2));
        assert_eq!(&buf[..2], b"xy");

        // Nothing more arrives. Stopping must interrupt the blocked read.
        go.send(()).unwrap();
        thread::sleep(Duration::from_millis(20));
        drop(go);
        stop.join(thread);
        assert!(!rx.recv().unwrap()?);

        writer.write_all(b"z")?;
        drop(writer);
        assert_eq!(try_read(&reader, &mut buf)?, Some(1));
        assert_eq!(try_read(&reader, &mut buf)?, Some(0));
        Ok(())
    }

    #[test]
    fn closing_the_writer_wakes_a_waiter() -> io::Result<()> {
        let (reader, writer) = io::pipe()?;
        let (waiter, _stop) = Waiter::new(&reader)?;
        let thread = thread::spawn(move || waiter.wait());
        drop(writer);
        assert!(thread.join().unwrap()?);
        assert_eq!(try_read(&reader, &mut [0; 1])?, Some(0));
        Ok(())
    }
}
