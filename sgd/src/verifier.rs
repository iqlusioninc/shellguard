//! Keep the pending exchanges for each pinned device independent without
//! multiplying the listener's worker count or verification rate.

use crate::reply::ReplyPath;
use shellguard_server::VERIFY_INTERVAL;
use std::{thread::JoinHandle, time::Duration};

pub struct Verifier<T> {
    running: Option<(ReplyPath, JoinHandle<Option<T>>)>,
    next_check: Duration,
}

impl<T> Default for Verifier<T> {
    fn default() -> Self {
        Self {
            running: None,
            next_check: Duration::ZERO,
        }
    }
}

impl<T> Verifier<T> {
    pub fn available(&self, now: Duration) -> bool {
        self.running.is_none() && now >= self.next_check
    }

    /// Charge even a failed thread launch. The caller must release the
    /// corresponding peer's pending verification on that path.
    pub fn start(
        &mut self,
        now: Duration,
        path: ReplyPath,
        task: std::io::Result<JoinHandle<Option<T>>>,
    ) -> std::io::Result<()> {
        debug_assert!(self.available(now));
        self.next_check = now.saturating_add(VERIFY_INTERVAL);
        self.running = Some((path, task?));
        Ok(())
    }

    /// Return the original path even if the worker failed.
    pub fn poll(&mut self) -> Option<(ReplyPath, Option<T>)> {
        if !self.running.as_ref()?.1.is_finished() {
            return None;
        }
        let (path, task) = self.running.take()?;
        Some((path, task.join().ok().flatten()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_limit_survives_failure_and_worker_completion() {
        let mut verifier = Verifier::default();
        let path = ReplyPath::fixture(1);
        let start = Duration::ZERO;
        assert!(verifier.available(start));
        assert!(
            verifier
                .start(start, path, Err(std::io::ErrorKind::WouldBlock.into()))
                .is_err()
        );
        assert!(!verifier.available(VERIFY_INTERVAL - Duration::from_nanos(1)));
        assert!(verifier.available(VERIFY_INTERVAL));
        let task = std::thread::spawn(|| Some(42));
        verifier.start(VERIFY_INTERVAL, path, Ok(task)).unwrap();
        // A finished worker still owns the slot until polled.
        assert!(!verifier.available(2 * VERIFY_INTERVAL));
        loop {
            if let Some(result) = verifier.poll() {
                assert_eq!(result, (path, Some(42)));
                break;
            }
            std::thread::yield_now();
        }
        assert!(!verifier.available(VERIFY_INTERVAL));
        assert!(verifier.available(2 * VERIFY_INTERVAL));
    }
}
