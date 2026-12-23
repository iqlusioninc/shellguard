//! Keep one file operation pinned across readiness wakes and handover.
//! Only the readiness wait may be discarded to service another wake.
use super::{Body, Run};
use anyhow::{Context as _, Result};
use std::sync::Arc;
use tokio::{runtime::Handle, task::AbortHandle};

// Expose only a bounded blocking call to the file layer. This handle
// carries neither a connection nor a way to revoke or renew its grant.
pub(super) struct Pool {
    handle: Handle,
    check: Arc<dyn Fn() -> Result<()> + Send + Sync>,
}

// Dropping a JoinHandle alone detaches even queued work. Abort can
// prevent a queued call from starting. It cannot recall a running one.
struct CancelQueued(AbortHandle);

impl Drop for CancelQueued {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Pool {
    pub fn new(run: &Run) -> Self {
        Self {
            handle: Handle::current(),
            check: Arc::new(run.clock.check_on_start()),
        }
    }

    pub async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let check = self.check.clone();
        let task = self.handle.spawn_blocking(move || {
            check()?;
            work()
        });
        let _cancel = CancelQueued(task.abort_handle());
        task.await.context("file worker stopped")?
    }

    #[cfg(test)]
    pub fn pause(
        &self,
        entered: tokio::sync::oneshot::Sender<()>,
        gate: std::sync::mpsc::Receiver<()>,
        timeout: std::time::Duration,
    ) -> Self {
        let check = self.check.clone();
        let entered = std::sync::Mutex::new(Some(entered));
        let gate = std::sync::Mutex::new(gate);
        Self {
            handle: self.handle.clone(),
            check: Arc::new(move || {
                check()?;
                entered.lock().unwrap().take().unwrap().send(()).unwrap();
                gate.lock().unwrap().recv_timeout(timeout)?;
                Ok(())
            }),
        }
    }

    #[cfg(test)]
    pub fn fixture() -> Self {
        Self {
            handle: Handle::current(),
            check: Arc::new(|| Ok(())),
        }
    }
}

pub(super) async fn drive<T>(
    run: &mut Run,
    body: Body,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    run.step().await?;
    body.check(run)?;
    tokio::pin!(work);
    loop {
        let completed = tokio::select! {
            biased;
            result = &mut work => Some(result),
            ready = run.wait(None) => { ready?; None }
        };
        // A packet, rekey or revocation can race even a ready result.
        // Never put step() inside select! and cancel a half-finished move.
        run.step().await?;
        body.check(run)?;
        if let Some(result) = completed {
            return result;
        }
    }
}
