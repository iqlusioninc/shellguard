//! Own the local console for one session.

use crate::check;
use std::{
    collections::VecDeque,
    io,
    os::windows::io::{AsHandle, AsRawHandle, OwnedHandle},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use windows_sys::Win32::System::Console::{
    CONSOLE_SCREEN_BUFFER_INFO, CTRL_BREAK_EVENT, CTRL_C_EVENT, DISABLE_NEWLINE_AUTO_RETURN,
    ENABLE_ECHO_INPUT, ENABLE_EXTENDED_FLAGS, ENABLE_LINE_INPUT, ENABLE_PROCESSED_OUTPUT,
    ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, ENABLE_WRAP_AT_EOL_OUTPUT,
    FlushConsoleInputBuffer, GetConsoleMode, GetConsoleScreenBufferInfo,
    GetNumberOfConsoleInputEvents, INPUT_RECORD, KEY_EVENT, ReadConsoleInputW,
    SetConsoleCtrlHandler, SetConsoleMode,
};
use zeroize::{Zeroize, Zeroizing};

fn mode(handle: impl AsHandle) -> io::Result<u32> {
    let mut mode = 0;
    // SAFETY: the handle is borrowed for the call and `mode` is writable.
    check(unsafe { GetConsoleMode(handle.as_handle().as_raw_handle(), &mut mode) })?;
    Ok(mode)
}

fn set_mode(handle: impl AsHandle, mode: u32) -> io::Result<()> {
    // SAFETY: the handle is borrowed for the call.
    check(unsafe { SetConsoleMode(handle.as_handle().as_raw_handle(), mode) })
}

/// True only for a real console. Some terminal emulators for Unix shells
/// present a pipe, which has no input modes and no size.
pub fn is_console(handle: impl AsHandle) -> bool {
    mode(handle).is_ok()
}

/// Columns and rows of the visible window, not of the scrollback buffer.
pub fn size(output: impl AsHandle) -> io::Result<(u16, u16)> {
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: the handle is borrowed for the call and `info` is writable.
    check(unsafe { GetConsoleScreenBufferInfo(output.as_handle().as_raw_handle(), &mut info) })?;
    let w = info.srWindow;
    let span = |a: i16, b: i16| u16::try_from(i32::from(b) - i32::from(a) + 1).unwrap_or(1);
    Ok((span(w.Left, w.Right), span(w.Top, w.Bottom)))
}

/// Restores both console modes on drop and discards unread input with them.
pub struct Modes {
    input: OwnedHandle,
    original: u32,
    output: Option<(OwnedHandle, u32)>,
}

impl Modes {
    /// Suppress echo while a login is pending. Keep line input and Ctrl-C
    /// processing. `output` may be redirected, unlike `input`.
    pub fn enter(input: impl AsHandle, output: impl AsHandle) -> io::Result<Self> {
        let original = mode(&input)?;
        let output = match mode(&output) {
            Ok(mode) => Some((output.as_handle().try_clone_to_owned()?, mode)),
            Err(_) => None,
        };
        let modes = Self {
            input: input.as_handle().try_clone_to_owned()?,
            original,
            output,
        };
        set_mode(&modes.input, original & !ENABLE_ECHO_INPUT)?;
        Ok(modes)
    }

    /// Deliver every key as terminal bytes, including Ctrl-C, and let the
    /// console interpret the sequences in a remote repaint.
    pub fn raw(&self) -> io::Result<()> {
        if let Some((output, original)) = &self.output {
            set_mode(
                output,
                original
                    | ENABLE_PROCESSED_OUTPUT
                    | ENABLE_WRAP_AT_EOL_OUTPUT
                    | ENABLE_VIRTUAL_TERMINAL_PROCESSING
                    | DISABLE_NEWLINE_AUTO_RETURN,
            )?;
        }
        // Extended flags without quick edit. Otherwise a mouse click could
        // pause all output until the next key.
        set_mode(
            &self.input,
            ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_EXTENDED_FLAGS,
        )
    }
}

impl Drop for Modes {
    fn drop(&mut self) {
        // The invoking shell must not read the rest of an unfinished paste.
        // SAFETY: we own this handle.
        unsafe { FlushConsoleInputBuffer(self.input.as_raw_handle()) };
        let _ = set_mode(&self.input, self.original);
        if let Some((output, original)) = &self.output {
            let _ = set_mode(output, *original);
        }
    }
}

/// Turn UTF-16 key events into the bytes a Unix program would read.
#[derive(Default)]
struct Decoder {
    high: Option<u16>,
    line: Zeroizing<Vec<u8>>,
    ready: VecDeque<u8>,
    eof: bool,
}

impl Drop for Decoder {
    fn drop(&mut self) {
        self.ready.make_contiguous().zeroize();
    }
}

impl Decoder {
    fn push(&mut self, unit: u16, cooked: bool) {
        // One character can arrive as two events.
        let decoded = match self.high.take() {
            Some(high) => char::decode_utf16([high, unit]).next(),
            None if (0xd800..0xdc00).contains(&unit) => {
                self.high = Some(unit);
                return;
            }
            None => char::decode_utf16([unit]).next(),
        };
        let c = decoded
            .and_then(Result::ok)
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        let mut utf8 = [0; 4];
        let bytes = c.encode_utf8(&mut utf8).as_bytes();
        if !cooked {
            self.ready.extend(bytes);
            return;
        }
        // The console's own line editor would block. Handle just enough for
        // a program that reads lines. As in cmd.exe, Ctrl-Z ends the input.
        match c {
            '\r' if self.line.as_slice() == [0x1a] => self.eof = true,
            '\r' => {
                self.line.push(b'\n');
                self.ready.extend(self.line.iter());
                self.line.zeroize();
            }
            '\u{8}' => while self.line.pop().is_some_and(|b| b & 0xc0 == 0x80) {},
            _ => self.line.extend_from_slice(bytes),
        }
    }

    fn take(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.ready.is_empty() {
            return self.eof.then_some(0);
        }
        let n = out.len().min(self.ready.len());
        for (slot, byte) in out.iter_mut().zip(self.ready.drain(..n)) {
            *slot = byte;
        }
        Some(n)
    }
}

/// Reads keys without blocking. Holds at most one batch of decoded bytes.
#[derive(Default)]
pub struct Keys(Decoder);

impl Keys {
    /// True if bytes remain that no console event will announce again.
    pub fn buffered(&self) -> bool {
        !self.0.ready.is_empty() || self.0.eof
    }

    /// Return `None` if no key is waiting. A result of zero means the end of
    /// input, which only a line-mode Ctrl-Z can produce.
    pub fn read(&mut self, input: impl AsHandle, out: &mut [u8]) -> io::Result<Option<usize>> {
        let handle = input.as_handle();
        if !self.buffered() {
            let cooked = mode(handle)? & ENABLE_LINE_INPUT != 0;
            let mut waiting = 0;
            // SAFETY: the handle is borrowed and `waiting` is writable.
            check(unsafe { GetNumberOfConsoleInputEvents(handle.as_raw_handle(), &mut waiting) })?;
            if waiting == 0 {
                return Ok(None);
            }
            // Only this session's owner reads the console, so this many
            // events are still there and the call cannot block.
            let mut events = [INPUT_RECORD::default(); 64];
            let mut n = 0;
            // SAFETY: `events` is writable for the given number of records.
            check(unsafe {
                ReadConsoleInputW(
                    handle.as_raw_handle(),
                    events.as_mut_ptr(),
                    waiting.min(events.len() as u32),
                    &mut n,
                )
            })?;
            for event in &events[..n as usize] {
                if u32::from(event.EventType) != KEY_EVENT {
                    continue;
                }
                // SAFETY: the type tag selects this union field. Every
                // value of the nested character union is a valid u16.
                let (key, unit) = unsafe {
                    let key = event.Event.KeyEvent;
                    (key, key.uChar.UnicodeChar)
                };
                // Releasing Alt delivers a character typed on the numpad.
                const ALT: u16 = 0x12;
                if unit == 0 && !(key.bKeyDown != 0 && nul_key(&key))
                    || key.bKeyDown == 0 && key.wVirtualKeyCode != ALT
                {
                    continue;
                }
                for _ in 0..key.wRepeatCount.clamp(1, 64) {
                    self.0.push(unit, cooked);
                }
            }
        }
        Ok(self.0.take(out))
    }
}

/// Ctrl-Space and Ctrl-2 produce a genuine NUL character. Modifier keys
/// alone also report zero but must not reach the remote program.
fn nul_key(key: &windows_sys::Win32::System::Console::KEY_EVENT_RECORD) -> bool {
    use windows_sys::Win32::System::Console::{LEFT_CTRL_PRESSED, RIGHT_CTRL_PRESSED};
    key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED) != 0
        && matches!(key.wVirtualKeyCode, 0x20 | 0x32)
}

type Callback = Box<dyn Fn() + Send>;
static CALLBACK: Mutex<Option<Callback>> = Mutex::new(None);
static FINISHED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn handler(event: u32) -> i32 {
    // Windows calls this on its own thread, so locking is safe here.
    {
        let callback = CALLBACK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(callback) = callback.as_ref() else {
            return 0;
        };
        callback();
    }
    if !matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        // For close, logoff and shutdown the process ends when this returns.
        // Give the owner time to restore the console and report the result.
        for _ in 0..200 {
            if FINISHED.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    1
}

/// Run a callback on Ctrl-C, Ctrl-Break, a closed window, logoff or shutdown.
/// Dropping this restores the default behavior.
pub struct Interrupts(());

impl Interrupts {
    /// Fails if another guard is active in this process.
    pub fn listen(callback: impl Fn() + Send + 'static) -> io::Result<Self> {
        let mut slot = CALLBACK.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return Err(io::Error::other("already listening for interrupts"));
        }
        FINISHED.store(false, Ordering::SeqCst);
        // SAFETY: `handler` has the required signature and lives forever.
        check(unsafe { SetConsoleCtrlHandler(Some(handler), 1) })?;
        *slot = Some(Box::new(callback));
        Ok(Self(()))
    }
}

impl Drop for Interrupts {
    fn drop(&mut self) {
        // SAFETY: this removes the handler installed by `listen`.
        unsafe { SetConsoleCtrlHandler(Some(handler), 0) };
        *CALLBACK.lock().unwrap_or_else(|e| e.into_inner()) = None;
        FINISHED.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(text: &str, cooked: bool) -> Decoder {
        let mut decoder = Decoder::default();
        for unit in text.encode_utf16() {
            decoder.push(unit, cooked);
        }
        decoder
    }

    fn drain(decoder: &mut Decoder) -> Option<Vec<u8>> {
        let mut out = [0; 64];
        decoder.take(&mut out).map(|n| out[..n].to_vec())
    }

    #[test]
    fn raw_keys_keep_controls_and_surrogate_pairs() {
        let text = "a\u{3}\u{1d}\x1b[Aé😀\r";
        assert_eq!(drain(&mut feed(text, false)).unwrap(), text.as_bytes());
        let mut lone = Decoder::default();
        lone.push(0xdc00, false);
        assert_eq!(drain(&mut lone).unwrap(), "\u{fffd}".as_bytes());
    }

    #[test]
    fn small_reads_keep_the_remainder() {
        let mut decoder = feed("abc", false);
        assert_eq!(decoder.take(&mut [0; 2]), Some(2));
        assert_eq!(drain(&mut decoder).unwrap(), b"c");
        assert_eq!(drain(&mut decoder), None);
    }

    #[test]
    fn line_mode_waits_for_enter_and_ends_at_ctrl_z() {
        let mut decoder = feed("xé\u{8}y", true);
        assert_eq!(drain(&mut decoder), None);
        decoder.push(13, true);
        assert_eq!(drain(&mut decoder).unwrap(), b"xy\n");
        assert_eq!(drain(&mut decoder), None);
        let mut end = feed("\u{1a}\r", true);
        assert_eq!(drain(&mut end).unwrap(), b"");
    }

    #[test]
    fn one_interrupt_guard_at_a_time() -> io::Result<()> {
        let first = Interrupts::listen(|| {})?;
        assert!(Interrupts::listen(|| {}).is_err());
        drop(first);
        drop(Interrupts::listen(|| {})?);
        Ok(())
    }
}
