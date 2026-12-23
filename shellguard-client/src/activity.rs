//! Display a shell, an owner inspection, or a restricted job summary in
//! the same list. Each source keeps its own meaning of "finished".
//!
//! In particular, a shell can report Done and continue accepting input.
//! A reader can observe final lengths even if collection failed. Only the
//! owner sees both the command result and how collection ended.

use shellguard_protocol::{
    jobs::{State, Summary, Termination},
    pipe::Exit,
    signals::{BlockedKind, ProgramState, TerminalSignals},
};

/// A display snapshot. It contains no remote strings, credentials, job
/// selectors, output offsets, or handles for operating on the source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity {
    /// Opening an interactive attachment.
    Connecting,
    /// Waiting for a detach receipt.
    Detaching,
    /// An untrusted PTY hint with an optional reason and percent complete.
    Interactive(ProgramState, Option<BlockedKind>, Option<u8>),
    /// Exactly the lifecycle state available to a restricted reader.
    Reader(Summary),
    /// An inspected shell and whether it has a viewer.
    Shell(bool),
    /// A partial terminal write prevents another attachment.
    InputBlocked,
    /// Reserved or uploading.
    Pending,
    /// Staged, awaiting a separate start decision.
    Ready,
    /// Dispatch is possible or the reported stream positions are inconsistent.
    Uncertain,
    /// The owner has no exit report yet.
    InProgress,
    /// The worker has exited but collection is unfinished.
    Draining(Exit),
    /// Both output lengths are final, or launch failed before pipes existed.
    Finished(Exit),
    /// Collection ended early, even if an exit was observed.
    Interrupted(Termination),
    /// The command was cancelled before dispatch.
    Cancelled,
    /// No result is available from the server.
    Retired,
}

impl Activity {
    /// A live terminal without a program status.
    pub fn interactive() -> Self {
        Self::Interactive(ProgramState::Idle, None, None)
    }

    /// Replace the previous hint on every accepted Signals event, including
    /// a clear. Drop this value when the attachment ends. The terminal
    /// driver owns revision ordering and acknowledgments across handover.
    pub fn terminal(signals: &TerminalSignals) -> Self {
        match &signals.status {
            Some(s) if s.valid() => Self::Interactive(s.state, s.kind, s.progress),
            _ => Self::interactive(),
        }
    }

    /// Preserve the restricted view even when the last byte count is known.
    pub fn reader(summary: Summary) -> Self {
        Self::Reader(summary)
    }

    /// Project a fresh owner inspection. Worker exit can precede either
    /// EOF. An independent stop or timeout takes precedence over that exit.
    pub fn owner(state: State) -> Self {
        match state {
            State::Shell(_, attached) => Self::Shell(attached),
            State::InputBlocked => Self::InputBlocked,
            State::Reserved(..) => Self::Pending,
            State::Ready(..) => Self::Ready,
            State::DispatchPossible => Self::Uncertain,
            State::Cancelled => Self::Cancelled,
            State::Retired => Self::Retired,
            State::Command(status, sent, ends, termination) => {
                // A possibly malicious server can send a decodable but
                // contradictory inspection. Never turn it into success.
                for i in 0..2 {
                    if status.base[i] > sent[i]
                        || sent[i] > ends[i]
                        || status.eof[i].is_some_and(|eof| eof != ends[i])
                    {
                        return Self::Uncertain;
                    }
                }
                match (termination, status.exit, status.eof) {
                    (Some(reason), _, _) => Self::Interrupted(reason),
                    // A definite launch refusal has no process or pipe EOFs.
                    // A process that really exited with 127 can still drain.
                    (None, Some(Exit::LaunchFailed), _) => Self::Finished(Exit::LaunchFailed),
                    (None, Some(exit), [Some(_), Some(_)]) => Self::Finished(exit),
                    (None, Some(exit), _) => Self::Draining(exit),
                    (None, None, _) => Self::InProgress,
                }
            }
        }
    }

    /// Highlight interruptions, failures, and requests for human input.
    /// An attention indicator has no effect on a workflow.
    pub fn needs_attention(self) -> bool {
        match self {
            Self::Interactive(state, ..) => {
                matches!(state, ProgramState::Blocked | ProgramState::Error)
            }
            Self::Finished(exit) | Self::Draining(exit) => exit != Exit::Code(0),
            Self::InputBlocked
            | Self::Interrupted(_)
            | Self::Uncertain
            | Self::Reader(Summary::DispatchPossible) => true,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_protocol::{pipe::Status, signals::ProgramStatus};

    #[test]
    fn hint_replaces_rather_than_merges() {
        let mut hints = TerminalSignals {
            rev: 1,
            status: Some(ProgramStatus {
                state: ProgramState::Blocked,
                kind: Some(BlockedKind::Permission),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(Activity::terminal(&hints).needs_attention());
        hints.status = None;
        assert_eq!(Activity::terminal(&hints), Activity::interactive());
    }

    #[test]
    fn collection_and_exit_are_independent() {
        let ok = Exit::Code(0);
        let inspect = |eof, abort| {
            let s = Status {
                eof,
                exit: Some(ok),
                ..Status::default()
            };
            Activity::owner(State::Command(s, [0; 2], [0; 2], abort))
        };
        assert_eq!(inspect([None, Some(0)], None), Activity::Draining(ok));
        assert_eq!(inspect([Some(0); 2], None), Activity::Finished(ok));
        assert!(inspect([Some(0); 2], Some(Termination::TimedOut)).needs_attention());
        assert_ne!(Activity::reader(Summary::Complete), Activity::Finished(ok));
    }
}
