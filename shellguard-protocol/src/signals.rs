//! Untrusted display and resume hints from PTY output.
//! Never use them to identify a program, invoke commands or grant access.
//! The terminal feature extracts hints from these sequences.
//!
//! - `BEL` (`\x07`) outside OSC sequences
//! - `OSC 9` (plain notifications and ConEmu/Ghostty `9;4` progress)
//! - `OSC 99` (Kitty notifications with optional base64 / multi-part payloads)
//! - `OSC 777;notify;<title>;<body>` (urxvt / WezTerm notifications)
//! - `OSC 133;A` (shell integration prompt return clearing transient states)
//! - `OSC 7501` (Rex Program Status Protocol)
//! - `OSC 7577` (opt-in ShellGuard resume profile reports)

use alloc::string::String;
use serde::{Deserialize, Serialize};

#[cfg(feature = "terminal")]
mod parser;
#[cfg(feature = "terminal")]
pub use parser::{MAX_OSC_BYTES, SignalParser};
#[cfg(feature = "terminal")]
mod resume;
#[cfg(feature = "terminal")]
pub use resume::{ResumeContext, osc7577_mac_hex};

pub const MAX_TEXT: usize = 160;
pub const MAX_APP: usize = 48;
pub const MAX_ID: usize = 64;
pub const MAX_ENCODED_SIGNALS: usize = 960;

/// Program lifecycle state reported via `OSC 7501` or `OSC 9;4`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProgramState {
    #[default]
    Idle,
    Working,
    Blocked,
    Done,
    Error,
}

/// Optional reason category when [`ProgramState::Blocked`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BlockedKind {
    Permission,
    Question,
    Auth,
}

/// Structured program status extracted from `OSC 7501` (or `OSC 9;4`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProgramStatus {
    pub state: ProgramState,
    pub kind: Option<BlockedKind>,
    pub app: Option<String>,
    pub title: Option<String>,
    pub msg: Option<String>,
    pub id: Option<String>,
    pub progress: Option<u8>,
}

impl ProgramStatus {
    /// True when the program requires user attention (`blocked` or `error`).
    pub fn needs_attention(&self) -> bool {
        matches!(self.state, ProgramState::Blocked | ProgramState::Error)
    }

    pub fn valid(&self) -> bool {
        if self.kind.is_some() && self.state != ProgramState::Blocked {
            return false;
        }
        if self.progress.is_some_and(|p| p > 100) {
            return false;
        }
        if !valid_opt_str(&self.app, MAX_APP)
            || !valid_opt_str(&self.id, MAX_ID)
            || !valid_opt_str(&self.title, MAX_TEXT)
            || !valid_opt_str(&self.msg, MAX_TEXT)
        {
            return false;
        }
        true
    }
}

/// Origin protocol for a [`Notification`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NotificationSource {
    Bell,
    Osc9,
    Osc99,
    Osc777,
    Osc7501,
}

/// Latest bounded attention notification emitted by the PTY.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    pub seq: u64,
    pub source: NotificationSource,
    pub title: Option<String>,
    pub body: Option<String>,
}

impl Notification {
    pub fn valid(&self) -> bool {
        valid_opt_str(&self.title, MAX_TEXT) && valid_opt_str(&self.body, MAX_TEXT)
    }
}

/// A local profile selector. Never use this value as an executable,
/// argument, path, process identity or authorization to start a program.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResumeDescriptor {
    /// An opaque ID to look up under the consumer's independent policy.
    pub program: String,
    /// Unix seconds on the host that supplied the report.
    pub time: u64,
    /// Strictly increasing across sets and clears on this PTY.
    pub seq: u64,
}

/// Profile IDs are case-sensitive ASCII. No paths, options or shell syntax.
pub fn valid_program_id(id: &str) -> bool {
    (1..=MAX_ID).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl ResumeDescriptor {
    /// Validate the wire form. Local policy still decides whether this ID is usable.
    pub fn valid(&self) -> bool {
        self.time != 0 && self.seq != 0 && valid_program_id(&self.program)
    }
}

/// Coalesced latest terminal signals carried alongside ShellGuard screen frames.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TerminalSignals {
    pub rev: u64,
    pub status: Option<ProgramStatus>,
    pub notification: Option<Notification>,
    /// None also clears an earlier hint. Repeated snapshots are state, never commands.
    pub resume: Option<ResumeDescriptor>,
}

impl TerminalSignals {
    /// Validate every length, control-character, range, and wire-size bound.
    pub fn valid(&self) -> bool {
        if self.rev == 0 || self.status.as_ref().is_some_and(|s| !s.valid()) {
            return false;
        }
        if self
            .notification
            .as_ref()
            .is_some_and(|n| n.seq == 0 || n.seq > self.rev || !n.valid())
        {
            return false;
        }
        if self.resume.as_ref().is_some_and(|r| !r.valid()) {
            return false;
        }
        let mut buf = [0u8; MAX_ENCODED_SIGNALS];
        postcard::to_slice(self, &mut buf).is_ok()
    }
}

fn valid_opt_str(opt: &Option<String>, max_bytes: usize) -> bool {
    opt.as_ref()
        .is_none_or(|s| s.len() <= max_bytes && !s.chars().any(char::is_control))
}
