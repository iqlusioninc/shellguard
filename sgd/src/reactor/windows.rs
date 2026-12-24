//! Sleep until a pipe, process, verifier, transport or timer needs attention.
//!
//! As on Unix, one cancellable wait covers the whole bounded set and the
//! helper thread never acts on what it finds. Windows cannot signal that a
//! full pipe has room again. Retry a blocked write after a short delay, and
//! only while one is blocked.

use shellguard_winpal::{
    pipe::{Reader, Writer},
    wait::{self, Event, Waitable},
};
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

const WRITE_RETRY: Duration = Duration::from_millis(10);

/// The listener's nonblocking ends of a terminal or of one command stream.
#[derive(Default)]
pub(crate) struct Descriptor {
    // Asking for readiness starts a read. No byte reaches the owner until
    // it calls read.
    reader: Option<RefCell<Reader>>,
    writer: Option<Writer>,
}

impl Descriptor {
    pub fn new(reader: Option<Reader>, writer: Option<Writer>) -> Self {
        Self {
            reader: reader.map(RefCell::new),
            writer,
        }
    }

    /// Combine an input and an output pipe into one terminal.
    pub fn join(self, output: Self) -> Self {
        Self {
            reader: output.reader,
            writer: self.writer,
        }
    }
}

impl Read for Descriptor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.reader {
            Some(reader) => reader.get_mut().read(buf),
            None => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

impl Write for Descriptor {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.writer {
            Some(writer) => writer.write(buf),
            None => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Interests {
    entries: Vec<Waitable>,
    timeout: Option<Duration>,
    immediate: bool,
}

/// Interrupt the wait even if its future is dropped.
struct Cancel(Event);

impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.set();
    }
}

impl Interests {
    pub fn readable(&mut self, pipe: &Descriptor) -> io::Result<()> {
        if let Some(reader) = &pipe.reader {
            match reader.borrow_mut().readiness()? {
                Some(event) => self.entries.push(event),
                None => self.again(),
            }
        }
        Ok(())
    }

    pub fn writable(&mut self, _: &Descriptor) -> io::Result<()> {
        self.within(WRITE_RETRY);
        Ok(())
    }

    /// Watch a process or event only until its first signal is handled. It
    /// stays signaled and would otherwise keep the listener awake.
    pub fn signaled(&mut self, handle: &Waitable) {
        self.entries.push(handle.clone());
    }

    /// Wake for the next record of a split worker.
    pub fn slot(&mut self, slot: &crate::slot::Slot) -> io::Result<()> {
        if slot.awaiting_exit() {
            match slot.readiness()? {
                Some(event) => self.entries.push(event),
                None => self.again(),
            }
        }
        Ok(())
    }

    pub fn within(&mut self, limit: Duration) {
        self.timeout = Some(self.timeout.map_or(limit, |old| old.min(limit)));
    }

    pub fn worker_timer(&mut self, at: Duration) -> anyhow::Result<()> {
        let left = at.saturating_sub(wait::now());
        self.entries.push(wait::alarm(left)?);
        self.within(left);
        Ok(())
    }

    /// A bounded parser or write turn yielded with work already buffered.
    pub fn again(&mut self) {
        self.immediate = true;
    }

    /// Join the helper before the next turn, so that it never holds a
    /// handle of a job that has ended.
    pub async fn wait(self, other: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        if self.immediate {
            tokio::task::yield_now().await;
            return Ok(());
        }
        if self.entries.is_empty() && self.timeout.is_none() {
            return other.await;
        }
        let stop = Event::new()?;
        let cancel = Cancel(stop.clone());
        let mut local = tokio::task::spawn_blocking(move || {
            let mut handles = vec![stop.waitable()];
            handles.extend(&self.entries);
            wait::any(&handles, self.timeout).map(|_| ())
        });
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

fn revocations() -> &'static Notify {
    static REVOKED: OnceLock<Notify> = OnceLock::new();
    REVOKED.get_or_init(Notify::new)
}

fn revocation_name(pid: u32) -> String {
    format!("shellguard-revoke-{pid}")
}

/// Set `revoked` when `sgd revoke` names this process. This is the
/// counterpart of SIGUSR1. Only this account and SYSTEM can open the event.
pub(crate) fn listen_for_revocation(revoked: Arc<AtomicBool>) -> io::Result<()> {
    let event = Event::named(&revocation_name(std::process::id()))?;
    std::thread::Builder::new()
        .name("sgd-revoke".into())
        .spawn(move || {
            // Fail closed. An error must not leave readers enrolled.
            let _ = wait::any(&[event.waitable()], None);
            revoked.store(true, Ordering::SeqCst);
            revocations().notify_one();
        })?;
    Ok(())
}

pub(crate) fn revoke(pid: u32) -> io::Result<()> {
    Event::set_named(&revocation_name(pid))
}

/// Wake the owner on reader revocation. Process exits wake it directly.
pub(crate) struct Signals;

impl Signals {
    pub fn new(_revocable: bool) -> io::Result<Self> {
        Ok(Self)
    }

    pub async fn wait(&self) -> io::Result<()> {
        revocations().notified().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::File, future::pending};
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn cancelling_a_wait_leaves_bytes_for_the_owner() -> anyhow::Result<()> {
        let token = format!("reactor-{}", std::process::id());
        let (reader, writer) = Reader::pair(&token)?;
        let (mut pipe, mut writer) = (Descriptor::new(Some(reader), None), File::from(writer));
        let mut wait = Interests::default();
        wait.readable(&pipe)?;
        timeout(LIMIT, wait.wait(async { Ok(()) })).await??;

        let mut wait = Interests::default();
        wait.readable(&pipe)?;
        tokio::select! {
            biased;
            _ = wait.wait(pending()) => panic!("empty pipe unexpectedly ready"),
            () = std::future::ready(()) => {}
        }
        let mut wait = Interests::default();
        wait.readable(&pipe)?;
        writer.write_all(b"z")?;
        timeout(LIMIT, wait.wait(pending())).await??;
        let mut byte = [0];
        pipe.read_exact(&mut byte)?;
        assert_eq!(&byte, b"z");
        Ok(())
    }

    #[tokio::test]
    async fn absolute_worker_expiry_wakes_without_udp_or_pipe_traffic() -> anyhow::Result<()> {
        let end = wait::now() + Duration::from_millis(25);
        timeout(LIMIT, async {
            while wait::now() < end {
                let mut wait = Interests::default();
                wait.worker_timer(end)?;
                wait.wait(pending()).await?;
            }
            anyhow::Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn revocation_sets_the_flag_before_the_wake() -> anyhow::Result<()> {
        let revoked = Arc::new(AtomicBool::new(false));
        listen_for_revocation(revoked.clone())?;
        assert!(!revoked.load(Ordering::SeqCst));
        revoke(std::process::id())?;
        timeout(LIMIT, Signals::new(true)?.wait()).await??;
        assert!(revoked.load(Ordering::SeqCst));
        Ok(())
    }
}
