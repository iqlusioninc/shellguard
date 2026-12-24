//! Bound the cleanup of finished terminals.
//!
//! Windows needs no helper process for either kind of job. The kernel kills
//! a whole process tree when its job object closes, even if the listener
//! crashes. Closing a pseudoconsole is the one slow step. It can block while
//! `conhost.exe` finishes drawing, so it never runs on the listener thread.

use crate::slot::Slot;
use anyhow::{Context, Result, ensure};
use shellguard_winpal::pty::PseudoConsole;
use std::{
    cell::RefCell,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

#[path = "launch.rs"]
mod launch;
use launch::Launch;

// As on Unix, allow a second set of terminals that are still closing.
const SLOTS: usize = shellguard_protocol::MAX_SHELLS + 1;

/// Shared by all local jobs on the listener thread.
#[derive(Clone, Default)]
pub struct Reaper {
    /// Each closing thread holds one clone.
    closing: Arc<()>,
    owners: Rc<()>,
    launch: Rc<RefCell<Launch<Slot>>>,
}

impl Reaper {
    pub fn with_slot(slot: Slot) -> Self {
        let reaper = Self::default();
        *reaper.launch.borrow_mut() = Launch::Ready(slot);
        reaper
    }

    pub fn split(&self) -> bool {
        self.launch.borrow().split()
    }

    pub fn spent(&self) -> bool {
        self.launch.borrow().spent()
    }

    pub fn allows_deadline(&self, end: Duration) -> bool {
        self.launch
            .borrow()
            .allows_deadline(|slot| slot.covers(end))
    }

    /// Move the preassigned worker to its only caller. Every later check
    /// sees a spent slot even if no success record ever comes back.
    pub fn take_slot(&self) -> Result<Slot> {
        self.launch
            .borrow_mut()
            .take_slot()
            .context("no worker slot")
    }

    /// Check this before starting any process in the listener's account.
    pub fn local(&self) -> Result<()> {
        ensure!(!self.split(), "local launch forbidden for privsep listener");
        Ok(())
    }

    pub fn next_escalation(&self) -> Option<Instant> {
        None
    }

    pub fn poll(&self) {}

    /// Check this before starting a terminal that will need cleanup.
    pub fn admit(&self) -> Result<()> {
        self.local()?;
        ensure!(
            Arc::strong_count(&self.closing) - Rc::strong_count(&self.owners) < SLOTS,
            "terminal cleanup backlog"
        );
        Ok(())
    }

    /// The caller must drain or close the console's output, or this holds
    /// its slot. If no thread can start, close the console here instead.
    pub fn close(&self, console: PseudoConsole) {
        let slot = self.closing.clone();
        let _ = std::thread::Builder::new()
            .name("sgd-close".into())
            .spawn(move || {
                drop(console);
                drop(slot);
            });
    }
}
