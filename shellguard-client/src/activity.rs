//! Display a shell, an owner inspection, or a restricted job summary in
//! the same list. Each source keeps its own meaning of "finished".
//!
//! In particular, a shell can report Done and continue accepting input.
//! A reader can observe final lengths even if collection failed. Only the
//! owner sees both the command result and how collection ended.

use shellguard_protocol::{
    MAX_INPUT,
    jobs::{State, Summary, Termination},
    pipe::{Exit, MAX_ARGS, WINDOW},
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
    /// Dispatch is possible or the inspection is inconsistent.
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
                // A staged job never accepts stdin. Only a refusal before
                // argv validation can leave its input cursor at zero.
                let refused = status.exit == Some(Exit::LaunchFailed);
                if !status.input_closed
                    || !((2..=MAX_ARGS as u64).contains(&status.input)
                        || refused && status.input == 0)
                    || (refused
                        && (termination.is_some() || ends != [0; 2] || status.eof != [None; 2]))
                {
                    return Self::Uncertain;
                }
                for i in 0..2 {
                    if status.base[i] > sent[i]
                        || sent[i] > ends[i]
                        || ends[i] - status.base[i] > (WINDOW * MAX_INPUT) as u64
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
                input: 2,
                input_closed: true,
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

    #[test]
    fn only_plausible_staged_inspections_can_finish() {
        use crate::workflow::Completion;
        let capacity = (WINDOW * shellguard_protocol::MAX_INPUT) as u64;
        let ok = Status {
            input: 2,
            input_closed: true,
            eof: [Some(0); 2],
            exit: Some(Exit::Code(0)),
            ..Status::default()
        };
        let reject = |status, ends, reason| {
            let state = State::Command(status, [0; 2], ends, reason);
            assert_eq!(Activity::owner(state), Activity::Uncertain);
            assert!(Completion::from_owner(state).is_none());
        };
        reject(
            Status {
                input_closed: false,
                ..ok
            },
            [0; 2],
            None,
        );
        for input in [0, 1, MAX_ARGS as u64 + 1, u64::MAX] {
            reject(Status { input, ..ok }, [0; 2], None);
        }
        for i in 0..2 {
            let mut status = ok;
            status.eof[i] = Some(capacity + 1);
            let mut ends = [0; 2];
            ends[i] = capacity + 1;
            reject(status, ends, None);
        }
        let full = Status {
            input: MAX_ARGS as u64,
            eof: [Some(capacity); 2],
            ..ok
        };
        assert_eq!(
            Activity::owner(State::Command(full, [0; 2], [capacity; 2], None)),
            Activity::Finished(Exit::Code(0))
        );
    }

    #[test]
    fn refusal_has_no_pipes_or_termination() {
        use crate::workflow::Completion;
        for input in [0, 2] {
            let refused = Status {
                input,
                input_closed: true,
                exit: Some(Exit::LaunchFailed),
                ..Status::default()
            };
            let state = State::Command(refused, [0; 2], [0; 2], None);
            assert_eq!(
                Activity::owner(state),
                Activity::Finished(Exit::LaunchFailed)
            );
            assert!(Completion::from_owner(state).is_some());
            for (eof, ends, reason) in [
                ([None; 2], [1, 0], None),
                ([None; 2], [0, 1], None),
                ([Some(0), None], [0; 2], None),
                ([None, Some(0)], [0; 2], None),
                ([None; 2], [0; 2], Some(Termination::TimedOut)),
            ] {
                let state = State::Command(Status { eof, ..refused }, [0; 2], ends, reason);
                assert_eq!(Activity::owner(state), Activity::Uncertain);
                assert!(Completion::from_owner(state).is_none());
            }
        }
    }
}
