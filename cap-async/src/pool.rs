use anyhow::{Context as _, Result};
use std::sync::Arc;
use tokio::{runtime::Handle, task::AbortHandle};

/// The runtime and start check bound to each file selected with this pool.
///
/// Supply a check that can run on any thread, such as a deadline and
/// revocation check. A file keeps the original check for its whole lifetime.
/// The caller controls the blocking thread limit on the Tokio runtime.
#[derive(Clone)]
pub struct Pool {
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
    /// Bind work to the current Tokio runtime.
    pub fn new(check: impl Fn() -> Result<()> + Send + Sync + 'static) -> Result<Self> {
        Ok(Self {
            handle: Handle::try_current()?,
            check: Arc::new(check),
        })
    }

    pub(crate) fn check(&self) -> Result<()> {
        (self.check)()
    }

    /// Run one caller-supplied operation, such as selecting a parent
    /// directory. The check runs on the worker immediately before the
    /// operation. Dropping the future requests cancellation of queued work.
    /// A running operation may still finish, so keep final publication and
    /// other effects that need a fresh decision with the caller.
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
}
