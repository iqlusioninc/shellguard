//! Bridge one off-thread check to the listener. A readiness wait can lose
//! a race to UDP or a timer. Keep the result here until the owner runs its
//! normal expiry and binding checks, even if a wait has already seen it.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    thread,
};
use tokio::sync::oneshot::{self, error::TryRecvError};

/// Each verifier has its own slot. A failed check and an unwinding worker
/// both complete with no evidence and release the slot on the next turn.
pub(crate) struct Pending<T>(State<T>);

enum State<T> {
    Idle,
    Checking(oneshot::Receiver<Option<T>>),
    Complete(Option<T>),
}

impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self(State::Idle)
    }
}

impl<T> Pending<T> {
    pub fn start(
        &mut self,
        name: &str,
        check: impl FnOnce() -> Option<T> + Send + 'static,
    ) -> io::Result<()>
    where
        T: Send + 'static,
    {
        if !matches!(self.0, State::Idle) {
            return Err(io::Error::other("verification already pending"));
        }
        let (send, receive) = oneshot::channel();
        thread::Builder::new().name(name.into()).spawn(move || {
            // Dropping the sender on panic also wakes the listener.
            let _ = send.send(check());
        })?;
        self.0 = State::Checking(receive);
        Ok(())
    }

    /// Only wake the owner. Never apply an authorization decision here.
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match &mut self.0 {
            State::Idle => return Poll::Pending,
            State::Complete(_) => {}
            State::Checking(rx) => {
                let result = ready!(Pin::new(rx).poll(cx));
                self.0 = State::Complete(result.unwrap_or(None));
            }
        }
        Poll::Ready(())
    }

    /// Another event may have woken us first. Check the channel directly
    /// in that case. Only a completed check consumes the verifier slot.
    /// `None` means no completion yet. `Some(None)` releases a failed
    /// check, so the owner must finish the pending protocol exchange.
    pub fn take(&mut self) -> Option<Option<T>> {
        let result = match &mut self.0 {
            State::Idle => return None,
            State::Checking(rx) => match rx.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Closed) => None,
                Err(TryRecvError::Empty) => return None,
            },
            State::Complete(result) => result.take(),
        };
        self.0 = State::Idle;
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, sync::mpsc, time::Duration};
    use tokio::time::timeout;

    #[test]
    fn completion_before_the_first_wait_is_consumed_once() {
        let (tx, rx) = oneshot::channel();
        tx.send(Some(42)).unwrap();
        let mut task = Pending(State::Checking(rx));
        assert_eq!(task.take(), Some(Some(42)));
        assert_eq!(task.take(), None);
    }

    #[tokio::test]
    async fn losing_a_readiness_race_preserves_the_same_verdict() -> anyhow::Result<()> {
        let (release, gate) = mpsc::channel();
        let mut task = Pending::default();
        task.start("verify-test", move || gate.recv().ok())?;
        tokio::select! {
            biased;
            () = poll_fn(|cx| task.poll_ready(cx)) => panic!("worker should be blocked"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(task.take(), None);
        assert!(task.start("duplicate", || Some(7)).is_err());
        release.send(42)?;
        for _ in 0..2 {
            timeout(Duration::from_secs(5), poll_fn(|cx| task.poll_ready(cx))).await?;
        }
        assert!(task.start("duplicate", || Some(7)).is_err());
        assert_eq!(task.take(), Some(Some(42)));
        assert_eq!(task.take(), None);
        Ok(())
    }

    #[tokio::test]
    async fn a_panicking_verifier_wakes_the_listener_without_evidence() -> anyhow::Result<()> {
        let mut task = Pending::default();
        task.start("panic-test", || panic!("simulated verifier failure"))?;
        timeout(Duration::from_secs(5), poll_fn(|cx| task.poll_ready(cx))).await?;
        assert_eq!(task.take(), Some(None));
        task.start("retry-test", || Some(1))?;
        timeout(Duration::from_secs(5), poll_fn(|cx| task.poll_ready(cx))).await?;
        assert_eq!(task.take(), Some(Some(1)));
        Ok(())
    }
}
