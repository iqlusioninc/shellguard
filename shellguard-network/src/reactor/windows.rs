//! Cancel on Ctrl-C, Ctrl-Break, a closed console, logoff or shutdown.
use shellguard_winpal::console::Interrupts;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::Notify;

#[derive(Default)]
struct Shared {
    flag: AtomicBool,
    wake: Notify,
}

impl Shared {
    // Set the flag first. The notification stays pending until the owner
    // waits, so a stop between its last check and the wait is not lost.
    fn stop(&self) {
        self.flag.store(true, Ordering::Release);
        self.wake.notify_one();
    }
}

pub(in crate::service) struct Stop {
    shared: Arc<Shared>,
    _handler: Option<Interrupts>,
}

impl Stop {
    #[cfg(test)]
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            shared: Arc::default(),
            _handler: None,
        })
    }

    pub fn signals() -> io::Result<Self> {
        let shared = Arc::<Shared>::default();
        let handler = shared.clone();
        Ok(Self {
            shared,
            _handler: Some(Interrupts::listen(move || handler.stop())?),
        })
    }

    pub async fn revoked(&self) -> io::Result<()> {
        while !self.cancelled() {
            self.shared.wake.notified().await;
        }
        Ok(())
    }

    pub fn cancelled(&self) -> bool {
        self.shared.flag.load(Ordering::Acquire)
    }

    // A disk worker may observe a stop, but cannot reset or issue one.
    pub fn observer(&self) -> impl Fn() -> bool + use<> {
        let shared = self.shared.clone();
        move || shared.flag.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn trigger(&self) -> io::Result<impl FnOnce() + use<>> {
        let shared = self.shared.clone();
        Ok(move || shared.stop())
    }
}
