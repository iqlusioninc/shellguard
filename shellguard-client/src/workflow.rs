//! A read model for one sequential workflow, independent of any attachment.
//!
//! The host supplies an approved list of labels and observations for this
//! run. It owns authentication, persistence, and execution. Keep a separate
//! instance per run. Neither a PTY signal nor a restricted job summary can
//! serve as a step result. No method launches or acknowledges remote work.

mod log;
pub use log::Log;

#[cfg(any(kani, test))]
mod proofs;

use crate::activity::Activity;

use alloc::{string::String, vec::Vec};
use anyhow::{Context, Result, ensure};
use shellguard_protocol::{
    jobs::{State, Termination},
    pipe::{Exit, Output},
    workflow::{MAX_STEPS, check_label},
};

/// One step as seen by a monitor. Pending steps after a failure stay skipped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// A preceding step has not finished.
    Pending,
    /// The last observation placed the run at this step.
    Running,
    /// The executor reported a final result.
    Finished(Exit),
    /// The collector stopped. Preserve any earlier process exit.
    Interrupted(Option<Exit>, Termination),
    /// An earlier command failed.
    Skipped,
}

/// Labels and outcomes are independent of log access. The host can give
/// the overview only this iterator item and reserve logs for a detail view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Step<'a> {
    /// One-based position in the plan.
    pub number: usize,
    /// Display label, never an executable.
    pub name: &'a str,
    /// Last reported state.
    pub phase: Phase,
}

/// A final step observation, including the two immutable output ends.
/// The caller authenticates the source and associates it with this run
/// and step. There is no conversion from a terminal hint or a reader summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    phase: Phase,
    ends: [u64; 2],
}

impl Completion {
    /// A trusted local executor has finished collecting stdout and stderr.
    /// For a remote job use [Self::from_owner] on the whole inspection.
    pub fn collected(exit: Exit, ends: [u64; 2]) -> Self {
        Self {
            phase: Phase::Finished(exit),
            ends,
        }
    }

    /// Accept only a final command inspection. Both final lengths may
    /// be known before any bytes are recovered. An interrupted collection
    /// freezes the partial lengths and cannot advance the workflow.
    pub fn from_owner(state: State) -> Option<Self> {
        let State::Command(status, _, ends, _) = state else {
            return None;
        };
        match Activity::owner(state) {
            Activity::Finished(exit) => Some(Self::collected(exit, ends)),
            Activity::Interrupted(reason) => Some(Self {
                phase: Phase::Interrupted(status.exit, reason),
                ends,
            }),
            _ => None,
        }
    }

    fn succeeded(self) -> bool {
        self.phase == Phase::Finished(Exit::Code(0))
    }
}

struct Entry {
    name: String,
    completion: Option<Completion>,
    logs: [Log; 2],
}

/// A bounded, in-memory history. Dropping it releases the local log tails.
pub struct Run {
    name: String,
    steps: Vec<Entry>,
    current: usize,
}

impl Run {
    /// Begin at step one. Pass zero to retain no log bytes. Cap each of
    /// the two streams at 4096 bytes per step, at most 128 KiB across 16 steps.
    pub fn start(name: &str, steps: &[&str], keep: usize) -> Result<Self> {
        check_label(name)?;
        ensure!((1..=MAX_STEPS).contains(&steps.len()), "invalid step count");
        ensure!(keep <= 4096, "log limit exceeded");
        let mut entries = Vec::with_capacity(steps.len());
        for (i, label) in steps.iter().enumerate() {
            check_label(label)?;
            ensure!(!steps[..i].contains(label), "duplicate step name");
            entries.push(Entry {
                name: String::from(*label),
                completion: None,
                logs: core::array::from_fn(|_| Log::new(keep)),
            });
        }
        Ok(Self {
            name: name.into(),
            steps: entries,
            current: 0,
        })
    }

    /// Display label for the whole run.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The running, failed, or last successful step. The final counter
    /// stays at N / N, and a failure stays at the step that failed.
    pub fn current(&self) -> Step<'_> {
        self.step(self.current)
    }

    /// Visit the entire plan in order, including any skipped suffix.
    pub fn steps(&self) -> impl ExactSizeIterator<Item = Step<'_>> {
        (0..self.steps.len()).map(|index| self.step(index))
    }

    fn step(&self, index: usize) -> Step<'_> {
        let entry = &self.steps[index];
        // All positions before current succeeded. A finished current step
        // can have a successor only when a failure stopped the run.
        let phase = match entry.completion {
            Some(result) => result.phase,
            None if index == self.current => Phase::Running,
            None if self.steps[self.current].completion.is_some() => Phase::Skipped,
            None => Phase::Pending,
        };
        Step {
            number: index + 1,
            name: &entry.name,
            phase,
        }
    }

    /// Record a final executor result after collection. A retry of the
    /// same result is harmless. Reject a conflicting history or a gap.
    pub fn finish(&mut self, number: usize, result: Completion) -> Result<()> {
        let index = self.index(number)?;
        let entry = &mut self.steps[index];
        if let Some(previous) = entry.completion {
            ensure!(previous == result, "conflicting step result");
            return Ok(());
        }
        ensure!(index == self.current, "unexpected step");
        for (log, end) in entry.logs.iter().zip(result.ends) {
            ensure!(log.end() <= end, "log exceeds final length");
        }
        entry.completion = Some(result);
        if result.succeeded() && index + 1 < self.steps.len() {
            self.current += 1;
        }
        Ok(())
    }

    /// Append committed bytes at their original per-step stream offset.
    /// Historical bytes can arrive after their result. Never infer an exit
    /// from the end of a log or accept bytes for a skipped or future step.
    pub fn append(
        &mut self,
        number: usize,
        stream: Output,
        offset: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let index = self.index(number)?;
        ensure!(index <= self.current, "step has not started");
        let entry = &mut self.steps[index];
        let stream = stream_index(stream);
        if let Some(result) = entry.completion {
            ensure!(
                offset
                    .checked_add(bytes.len() as u64)
                    .is_some_and(|end| end <= result.ends[stream]),
                "log exceeds final length"
            );
        }
        entry.logs[stream].append(offset, bytes)
    }

    /// Borrow one retained tail without moving a remote recovery cursor.
    pub fn log(&self, number: usize, stream: Output) -> Result<&Log> {
        Ok(&self.steps[self.index(number)?].logs[stream_index(stream)])
    }

    fn index(&self, number: usize) -> Result<usize> {
        number
            .checked_sub(1)
            .filter(|&i| i < self.steps.len())
            .context("invalid step number")
    }
}

fn stream_index(stream: Output) -> usize {
    match stream {
        Output::Stdout => 0,
        Output::Stderr => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Output::*;

    #[test]
    fn halt_and_keep_history() -> Result<()> {
        let mut run = Run::start("CI", &["fmt", "clippy", "test"], 8)?;
        assert!(
            run.finish(2, Completion::collected(Exit::Code(0), [0; 2]))
                .is_err()
        );
        run.finish(1, Completion::collected(Exit::Code(0), [2, 0]))?;
        run.finish(1, Completion::collected(Exit::Code(0), [2, 0]))?;
        assert_eq!(run.current().number, 2);
        run.append(1, Stdout, 0, b"ok")?;
        run.append(2, Stderr, 0, b"lint")?;
        run.finish(2, Completion::collected(Exit::Code(1), [0, 4]))?;
        assert!(
            run.finish(2, Completion::collected(Exit::Code(0), [0; 2]))
                .is_err()
        );
        assert!(
            run.finish(3, Completion::collected(Exit::Code(0), [0; 2]))
                .is_err()
        );
        assert!(run.append(3, Stdout, 0, b"x").is_err());
        assert_eq!(run.steps().last().unwrap().phase, Phase::Skipped);
        assert_eq!(run.log(1, Stdout)?.bytes(), b"ok");
        assert_eq!(run.log(2, Stderr)?.bytes(), b"lint");
        assert!(run.log(2, Stdout)?.bytes().is_empty());
        Ok(())
    }

    #[test]
    fn final_lengths_fence_recovery_even_with_no_retention() -> Result<()> {
        for keep in [0, 1, 4096] {
            let mut run = Run::start("CI", &["build", "test"], keep)?;
            run.append(1, Stdout, 0, b"ab")?;
            run.append(1, Stderr, 7, b"x")?;
            for bad in [[1, 8], [2, 7]] {
                assert!(
                    run.finish(1, Completion::collected(Exit::Code(0), bad))
                        .is_err()
                );
                assert_eq!(run.current().phase, Phase::Running);
            }
            let done = Completion::collected(Exit::Code(0), [3, 8]);
            run.finish(1, done)?;
            assert!(
                run.finish(1, Completion::collected(Exit::Code(0), [4, 8]))
                    .is_err()
            );
            assert!(run.append(1, Stdout, 1, b"bcd").is_err());
            assert!(run.append(1, Stderr, 8, b"c").is_err());
            assert!(run.append(1, Stderr, u64::MAX, b"!").is_err());
            assert_eq!(run.log(1, Stdout)?.end(), 2);
            assert_eq!(run.log(1, Stderr)?.end(), 8);
            run.append(1, Stdout, 1, b"bc")?;
            run.append(1, Stderr, 7, b"x")?;
            run.finish(1, done)?;
            assert_eq!(run.log(1, Stdout)?.end(), 3);
            assert_eq!(run.current().number, 2);
        }
        Ok(())
    }

    #[test]
    fn non_commands_are_not_completions() {
        for state in [
            State::Shell(1, false),
            State::InputBlocked,
            State::Reserved(0, 0),
            State::Ready([0; 16], 10),
            State::DispatchPossible,
            State::Cancelled,
            State::Retired,
        ] {
            assert!(Completion::from_owner(state).is_none());
        }
    }

    #[test]
    fn final_step_stays_selected() -> Result<()> {
        assert!(Run::start("CI", &[], 0).is_err());
        assert!(Run::start("CI", &["test"; MAX_STEPS + 1], 0).is_err());
        let mut run = Run::start("CI", &["test"], 0)?;
        assert!(
            run.finish(0, Completion::collected(Exit::Code(0), [0; 2]))
                .is_err()
        );
        run.finish(1, Completion::collected(Exit::Code(0), [0; 2]))?;
        assert_eq!(run.current().phase, Phase::Finished(Exit::Code(0)));
        assert_eq!(run.current().number, 1);
        Ok(())
    }
}
