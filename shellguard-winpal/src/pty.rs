//! Pseudoconsoles, the Windows counterpart of a pseudoterminal.

use std::{
    io,
    os::windows::io::{AsRawHandle, OwnedHandle},
};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
    SetConsoleCtrlHandler,
};

/// Translates between console programs and a stream of terminal bytes. A
/// separate `conhost.exe` process does the work.
pub struct PseudoConsole(HPCON);

fn coordinates(cols: u16, rows: u16) -> io::Result<COORD> {
    let convert = |n: u16| i16::try_from(n).map_err(io::Error::other);
    Ok(COORD {
        X: convert(cols)?,
        Y: convert(rows)?,
    })
}

fn result(code: i32) -> io::Result<()> {
    // Only these codes wrap an ordinary Win32 error in their low half.
    const WIN32: u32 = 0x8007_0000;
    let bits = code as u32;
    match bits & 0xffff_0000 {
        _ if code >= 0 => Ok(()),
        WIN32 => Err(io::Error::from_raw_os_error((bits & 0xffff) as i32)),
        _ => Err(io::Error::other(format!("console error {bits:#x}"))),
    }
}

impl PseudoConsole {
    /// Both handles must be synchronous. The console keeps duplicates and
    /// we close these. Otherwise the reader could never see the stream end.
    pub fn new(cols: u16, rows: u16, input: OwnedHandle, output: OwnedHandle) -> io::Result<Self> {
        // A process can start with Ctrl-C ignored, for example if a service
        // or a script launched it. Every program on this console would
        // inherit that and could not be interrupted.
        // SAFETY: a null handler only clears this process-wide flag.
        crate::check(unsafe { SetConsoleCtrlHandler(None, 0) })?;
        let mut console = 0;
        // SAFETY: both handles are open for the call and the output is writable.
        result(unsafe {
            CreatePseudoConsole(
                coordinates(cols, rows)?,
                input.as_raw_handle(),
                output.as_raw_handle(),
                0,
                &mut console,
            )
        })?;
        Ok(Self(console))
    }

    pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        // SAFETY: the pseudoconsole stays open until drop.
        result(unsafe { ResizePseudoConsole(self.0, coordinates(cols, rows)?) })
    }

    pub(crate) fn raw(&self) -> HPCON {
        self.0
    }
}

/// Ends every program still attached to the console, then waits for the last
/// output. That wait can be long on older versions of Windows. Drop this on
/// a thread that may block, and keep reading the output or close its reader.
impl Drop for PseudoConsole {
    fn drop(&mut self) {
        // SAFETY: we own the pseudoconsole and close it once.
        unsafe { ClosePseudoConsole(self.0) }
    }
}
