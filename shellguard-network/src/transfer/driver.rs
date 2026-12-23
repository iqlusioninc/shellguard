//! Keep one file operation pinned across readiness wakes and handover.
//! Only the readiness wait may be discarded to service another wake.
use super::{Body, Run};
use anyhow::Result;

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
