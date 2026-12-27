//! Wake the CLI for stdin without reading ahead. The session owner alone
//! decides whether a read is still allowed after a wake.
//!
//! One helper thread waits on console events or in a zero-byte pipe read.
//! Neither consumes input. Windows serializes calls on a synchronous pipe
//! handle, so the owner must not touch a pipe while the helper waits on it.

use anyhow::{Context, Result};
use shellguard_winpal::{
    console::Keys,
    stdio::{self, Kind, Stop, Waiter},
};
use std::{
    io,
    os::windows::io::AsHandle,
    sync::mpsc::{SyncSender, sync_channel},
    thread,
};
use tokio::sync::mpsc;

#[derive(Default)]
pub(crate) struct Input {
    watcher: Option<Watcher>,
    keys: Keys,
}

impl Input {
    /// A result of zero is EOF. A wake can be stale if the network won the
    /// previous race.
    pub(crate) fn read(&mut self, bytes: &mut [u8]) -> Result<Option<usize>> {
        let stdin = io::stdin();
        let kind = stdio::kind(&stdin);
        if kind == Kind::Console {
            return Ok(self.keys.read(&stdin, bytes)?);
        }
        if kind == Kind::Pipe
            && let Some(watcher) = &mut self.watcher
            && !watcher.idle()?
        {
            return Ok(None);
        }
        Ok(stdio::try_read(&stdin, bytes)?)
    }

    pub(crate) async fn ready(&mut self) -> Result<()> {
        if self.keys.buffered() {
            return Ok(());
        }
        let watcher = match &mut self.watcher {
            Some(watcher) => watcher,
            slot => slot.insert(Watcher::new(io::stdin())?),
        };
        watcher.ready().await
    }
}

struct Watcher {
    requests: Option<SyncSender<()>>,
    stop: Option<(Stop, thread::JoinHandle<()>)>,
    notices: mpsc::Receiver<io::Result<bool>>,
    armed: bool,
    /// The helper finished a wait that no [`Self::ready`] has reported yet.
    woke: bool,
}

impl Watcher {
    fn new(input: impl AsHandle) -> Result<Self> {
        let (waiter, stop) = Waiter::new(input)?;
        let (requests, next) = sync_channel(1);
        let (tx, notices) = mpsc::channel(1);
        let worker = thread::Builder::new()
            .name("sg-stdin".into())
            .spawn(move || {
                while next.recv().is_ok() {
                    let result = waiter.wait();
                    let last = !matches!(result, Ok(true));
                    if tx.try_send(result).is_err() || last {
                        return;
                    }
                }
            })?;
        Ok(Self {
            requests: Some(requests),
            stop: Some((stop, worker)),
            notices,
            armed: false,
            woke: false,
        })
    }

    fn finish(&mut self, notice: Option<io::Result<bool>>) -> Result<()> {
        self.armed = false;
        notice.context("stdin waiter stopped")??;
        Ok(())
    }

    /// True if the helper is not blocked on the handle.
    fn idle(&mut self) -> Result<bool> {
        if self.armed {
            match self.notices.try_recv() {
                Err(mpsc::error::TryRecvError::Empty) => return Ok(false),
                notice => self.finish(notice.ok())?,
            }
            self.woke = true;
        }
        Ok(true)
    }

    async fn ready(&mut self) -> Result<()> {
        // The owner may have read only part of the input after that wake.
        if std::mem::take(&mut self.woke) {
            return Ok(());
        }
        // Keep the request armed across cancellation. recv() consumes
        // a notification only when this wait wins.
        if !self.armed {
            let requests = self.requests.as_ref().context("stdin waiter stopped")?;
            requests.send(()).context("stdin waiter stopped")?;
            self.armed = true;
        }
        let notice = self.notices.recv().await;
        self.finish(notice)
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        // Join before the caller restores or replaces stdin.
        self.requests = None;
        if let Some((stop, worker)) = self.stop.take() {
            stop.join(worker);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, time::Duration};

    #[tokio::test]
    async fn cancelled_wait_never_consumes_input() -> Result<()> {
        let (reader, mut writer) = io::pipe()?;
        let mut watcher = Watcher::new(&reader)?;
        for _ in 0..2 {
            assert!(watcher.idle()?);
            watcher.woke = false;
            tokio::select! {
                biased;
                _ = watcher.ready() => panic!("idle pipe woke"),
                () = std::future::ready(()) => {}
            }
            assert!(!watcher.idle()?);
            writer.write_all(b"x")?;
            tokio::time::timeout(Duration::from_secs(5), watcher.ready()).await??;
            let mut byte = [0; 2];
            assert_eq!(stdio::try_read(&reader, &mut byte)?, Some(1));
            assert_eq!(byte[0], b'x');
        }
        tokio::select! {
            biased;
            _ = watcher.ready() => panic!("idle pipe woke"),
            () = std::future::ready(()) => {}
        }
        drop(watcher);
        assert_eq!(stdio::try_read(&reader, &mut [0; 1])?, None);
        Ok(())
    }
}
