//! Safe wrappers for the few Win32 calls ShellGuard needs.
//!
//! Callers never pass raw handles or pointers. Each function either borrows
//! a live handle or owns the one it creates. Policy stays in the callers,
//! except for the fixed file access rules in `security`.
#![cfg(windows)]

pub mod channel;
pub mod console;
pub mod dir;
pub mod fs;
pub mod identity;
pub mod logon;
pub mod net;
pub mod pipe;
pub mod process;
pub mod pty;
pub mod security;
pub mod stdio;
pub mod wait;

use std::io;

/// Convert a Win32 BOOL whose failure sets the thread's last error.
fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
