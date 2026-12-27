//! Windows console modes, control events and standard handles.

use anyhow::{Context, Result, ensure};
use shellguard::tokio::Cancellation;
use shellguard_protocol::pipe::Output;
use shellguard_winpal::{
    console::{self, Interrupts, Modes},
    fs, stdio,
};
pub(crate) use std::os::windows::io::AsHandle as Stream;
use std::{fs::File, io, marker::PhantomData, path::Path};

pub(crate) fn size() -> Result<(u16, u16)> {
    Ok(console::size(io::stdout())?)
}

/// Let a helper thread write without borrowing a standard handle.
pub(crate) fn duplicate(handle: impl Stream) -> io::Result<File> {
    Ok(File::from(handle.as_handle().try_clone_to_owned()?))
}

/// Close our last writer on one standard output, so that a downstream
/// reader sees EOF.
pub(crate) fn release_output(stream: Output) -> Result<()> {
    Ok(stdio::release(match stream {
        Output::Stdout => stdio::Stream::Output,
        Output::Stderr => stdio::Stream::Error,
    })?)
}

pub(crate) fn release_input() -> Result<()> {
    Ok(stdio::release(stdio::Stream::Input)?)
}

/// Windows consoles have no background process groups.
pub(crate) fn in_background(_: &io::Stdin) -> bool {
    false
}

/// Send local diagnostics to a file. Return the original stderr.
pub(crate) fn redirect_stderr(path: &Path) -> Result<File> {
    let log = fs::append_private(path).context("open diagnostic log")?;
    let stderr = duplicate(io::stderr())?;
    stdio::replace(stdio::Stream::Error, log)?;
    Ok(stderr)
}

/// Cancel the session on Ctrl-C, Ctrl-Break, a closed window, logoff or
/// shutdown. Raw input turns Ctrl-C into an ordinary key for the shell.
pub(crate) struct Shutdown {
    _interrupts: Interrupts,
    pub(crate) stop: Cancellation,
}

impl Shutdown {
    pub(crate) fn listen() -> Result<Self> {
        let stop = Cancellation::default();
        let interrupt = stop.clone();
        Ok(Self {
            _interrupts: Interrupts::listen(move || interrupt.cancel())?,
            stop,
        })
    }

    pub(crate) fn check(&self) -> Result<()> {
        ensure!(!self.stop.is_cancelled(), "terminal session interrupted");
        Ok(())
    }
}

/// Borrow the console for one attempt. Suppress echo while waiting for
/// admission, then switch to raw input. Dropping this discards unread
/// input and restores the modes of both console handles.
pub(crate) struct Tty<'a> {
    modes: Modes,
    _input: PhantomData<&'a io::Stdin>,
}

impl<'a> Tty<'a> {
    pub(crate) fn stdin(input: &'a io::Stdin) -> Result<Self> {
        let modes = Modes::enter(input, io::stdout())
            .context("sg requires a Windows console (try Windows Terminal)")?;
        Ok(Self {
            modes,
            _input: PhantomData,
        })
    }

    pub(crate) fn raw(&self) -> Result<()> {
        Ok(self.modes.raw()?)
    }
}
