//! Sleep until a local descriptor, signal, verifier, transport or timer
//! needs attention. Only the listener performs I/O on job descriptors.
//!
//! Tokio's safe socket adapters cannot register a PTY or a sequenced
//! packet socket. Use one cancellable, level-triggered poll for the whole
//! bounded set. No raw descriptor numbers survive a borrow. The helper
//! never reads a byte, decides a grant, signals a child or consumes status.

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use signal_hook::{SigId, low_level};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::UnixStream,
    },
    sync::Arc,
};

/// Only nonblocking job descriptors belong on the listener thread.
pub(crate) struct Descriptor(Arc<File>);

impl Descriptor {
    pub fn new(file: File) -> io::Result<Self> {
        if !rustix::fs::fcntl_getfl(&file)?.contains(rustix::fs::OFlags::NONBLOCK) {
            return Err(io::Error::other("blocking job descriptor"));
        }
        Ok(Self(Arc::new(file)))
    }
}

impl AsFd for Descriptor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Read for Descriptor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for Descriptor {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Return even an interrupted attempt to the grant holder.
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Interests {
    entries: Vec<(Arc<File>, PollFlags)>,
    immediate: bool,
}

impl Interests {
    pub fn readable(&mut self, fd: &Descriptor) -> io::Result<()> {
        self.entries.push((fd.0.clone(), PollFlags::POLLIN));
        Ok(())
    }

    pub fn writable(&mut self, fd: &Descriptor) -> io::Result<()> {
        self.entries.push((fd.0.clone(), PollFlags::POLLOUT));
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn worker_timer(&mut self, at: std::time::Duration) -> anyhow::Result<()> {
        let timer = File::from(crate::pipe_worker::timer(at)?);
        self.entries.push((Arc::new(timer), PollFlags::POLLIN));
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn slot(&mut self, slot: &crate::slot::Slot) -> io::Result<()> {
        if slot.awaiting_exit() {
            // A CLOEXEC duplicate holds this exact channel for one wait.
            let fd = File::from(slot.as_fd().try_clone_to_owned()?);
            self.entries.push((Arc::new(fd), PollFlags::POLLIN));
        }
        Ok(())
    }

    /// A bounded parser or write turn yielded with work already buffered.
    pub fn again(&mut self) {
        self.immediate = true;
    }

    fn listen(self, cancel: UnixStream) -> io::Result<()> {
        let mut fds = Vec::with_capacity(self.entries.len() + 1);
        fds.push(PollFd::new(cancel.as_fd(), PollFlags::POLLIN));
        for (file, interest) in &self.entries {
            fds.push(PollFd::new(file.as_fd(), *interest));
        }
        loop {
            match poll(&mut fds, PollTimeout::NONE) {
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(e.into()),
                Ok(_) => break,
            }
        }
        if fds.iter().any(|fd| {
            fd.revents()
                .is_some_and(|r| r.contains(PollFlags::POLLNVAL))
        }) {
            return Err(io::Error::other("invalid job descriptor"));
        }
        Ok(())
    }

    /// A fresh cancellation endpoint makes even a late wake specific to
    /// this wait. Drop it on cancellation or shutdown. Join before the
    /// next turn so a saved handle cannot keep stdin or a worker alive.
    pub async fn wait(self, other: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        if self.immediate {
            tokio::task::yield_now().await;
            return Ok(());
        }
        if self.entries.is_empty() {
            return other.await;
        }
        let (cancel, control) = UnixStream::pair()?;
        let mut local = tokio::task::spawn_blocking(move || self.listen(control));
        tokio::select! {
            result = &mut local => result?,
            result = other => {
                drop(cancel);
                local.await??;
                result
            }
        }
    }
}

/// Wake the owner on child exit and, when configured, reader revocation.
/// Signal flags and wait status remain authoritative even when wakes coalesce.
pub(crate) struct Signals {
    read: tokio::net::UnixStream,
    registrations: Vec<SigId>,
}

impl Signals {
    pub fn new(revocable: bool) -> io::Result<Self> {
        let (read, write) = UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        let mut signals = Self {
            read: tokio::net::UnixStream::from_std(read)?,
            registrations: Vec::new(),
        };
        if revocable {
            signals.registrations.push(low_level::pipe::register(
                nix::libc::SIGUSR1,
                write.try_clone()?,
            )?);
        }
        signals
            .registrations
            .push(low_level::pipe::register(nix::libc::SIGCHLD, write)?);
        Ok(signals)
    }

    pub async fn wait(&self) -> io::Result<()> {
        self.read.readable().await?;
        match self.read.try_read(&mut [0; 256]) {
            Ok(0) => Err(io::Error::other("signal channel closed")),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for id in self.registrations.drain(..) {
            low_level::unregister(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::pending, os::fd::OwnedFd, time::Duration};
    use tokio::time::timeout;

    #[tokio::test]
    async fn cancelling_a_wait_releases_the_job_and_leaves_bytes_for_the_owner()
    -> anyhow::Result<()> {
        let (read, mut write) = UnixStream::pair()?;
        read.set_nonblocking(true)?;
        let mut reader = Descriptor::new(File::from(OwnedFd::from(read)))?;
        let mut wait = Interests::default();
        wait.readable(&reader)?;
        let limit = Duration::from_secs(5);
        timeout(limit, wait.wait(async { Ok(()) })).await??;
        assert_eq!(Arc::strong_count(&reader.0), 1);

        // An abandoned select must also interrupt a poll which has not
        // started yet. The following wait still needs its own notification.
        let mut wait = Interests::default();
        wait.readable(&reader)?;
        tokio::select! {
            biased;
            _ = wait.wait(pending()) => panic!("empty job unexpectedly ready"),
            () = std::future::ready(()) => {}
        }
        let mut wait = Interests::default();
        wait.readable(&reader)?;
        write.write_all(b"z")?;
        timeout(limit, wait.wait(pending())).await??;
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        assert_eq!(&byte, b"z");
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn absolute_worker_expiry_wakes_without_udp_or_pipe_traffic() -> anyhow::Result<()> {
        let end = crate::pipe_worker::now()? + Duration::from_millis(25);
        timeout(Duration::from_secs(5), async {
            loop {
                let mut wait = Interests::default();
                wait.worker_timer(end)?;
                wait.wait(pending()).await?;
                if crate::pipe_worker::now()? >= end {
                    return Ok::<_, anyhow::Error>(());
                }
            }
        })
        .await??;
        Ok(())
    }
}
