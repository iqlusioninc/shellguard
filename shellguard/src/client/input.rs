//! Wake the CLI for stdin without reading ahead or changing the file
//! status flags it shares with the invoking shell. The session owner
//! alone decides whether a read is still allowed after a wake.

use anyhow::{Context, Result};
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    unistd::read,
};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsFd, AsRawFd},
        unix::net::UnixStream,
    },
    thread,
};
use tokio::sync::mpsc;

#[derive(Default)]
pub(crate) struct Input(Option<Watcher>);

impl Input {
    /// A wake can be stale if the network won the previous race.
    /// An actual zero-byte read is EOF. Leave queued bytes ahead of a
    /// hangup readable until the owner has drained them all.
    pub(crate) fn read(&mut self, bytes: &mut [u8]) -> Result<Option<usize>> {
        let stdin = io::stdin();
        let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::ZERO) {
            Ok(0) | Err(Errno::EINTR) => return Ok(None),
            Err(e) => return Err(e.into()),
            _ => {}
        }
        match read(stdin.as_raw_fd(), bytes) {
            Ok(n) => Ok(Some(n)),
            Err(Errno::EINTR | Errno::EAGAIN) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) async fn ready(&mut self) -> Result<()> {
        let watcher = match &mut self.0 {
            Some(watcher) => watcher,
            slot => slot.insert(Watcher::new(io::stdin())?),
        };
        watcher.ready().await
    }
}

// Some inputs (including regular files) cannot register with epoll.
// Use one lazy poll waiter with a single outstanding request. It borrows
// fd 0, so it cannot hold a pipe open after the host releases stdin.
struct Watcher {
    control: UnixStream,
    worker: Option<thread::JoinHandle<()>>,
    notices: mpsc::Receiver<nix::Result<()>>,
    armed: bool,
}

impl Watcher {
    fn new(input: impl AsFd + Send + 'static) -> Result<Self> {
        let (control, mut rx) = UnixStream::pair()?;
        let (tx, notices) = mpsc::channel(1);
        let worker = thread::Builder::new()
            .name("sg-stdin".into())
            .spawn(move || {
                while rx.read_exact(&mut [0]).is_ok() {
                    let mut fds = [
                        PollFd::new(rx.as_fd(), PollFlags::POLLIN),
                        PollFd::new(input.as_fd(), PollFlags::POLLIN),
                    ];
                    let result = loop {
                        match poll(&mut fds, PollTimeout::NONE) {
                            Err(Errno::EINTR) => continue,
                            Ok(_) if fds[0].any() != Some(false) => return,
                            result => break result.map(|_| ()),
                        }
                    };
                    if tx.try_send(result).is_err() || result.is_err() {
                        return;
                    }
                }
            })?;
        Ok(Self {
            control,
            worker: Some(worker),
            notices,
            armed: false,
        })
    }

    async fn ready(&mut self) -> Result<()> {
        // Keep the request armed across cancellation. recv() consumes
        // a notification only when this wait wins.
        if !self.armed {
            self.control.write_all(&[1])?;
            self.armed = true;
        }
        let status = self.notices.recv().await.context("stdin waiter stopped")?;
        self.armed = false;
        Ok(status?)
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        // Interrupt both read_exact and poll before restoring or replacing stdin.
        let _ = self.control.shutdown(Shutdown::Both);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};

    #[tokio::test]
    async fn cancelled_wait_never_consumes_input() -> Result<()> {
        let (reader, mut writer) = UnixStream::pair()?;
        let reader = Arc::new(reader);
        let mut watcher = Watcher::new(reader.clone())?;
        for _ in 0..2 {
            tokio::select! {
                biased;
                _ = watcher.ready() => panic!("idle socket woke"),
                () = std::future::ready(()) => {}
            }
            writer.write_all(b"x")?;
            tokio::time::timeout(Duration::from_secs(2), watcher.ready()).await??;
            let mut byte = [0];
            reader.set_nonblocking(true)?;
            assert_eq!(read(reader.as_raw_fd(), &mut byte)?, 1);
            assert_eq!(&byte, b"x");
        }
        tokio::select! {
            biased;
            _ = watcher.ready() => panic!("idle socket woke"),
            () = std::future::ready(()) => {}
        }
        drop(watcher);
        assert_eq!(Arc::strong_count(&reader), 1);
        Ok(())
    }
}
