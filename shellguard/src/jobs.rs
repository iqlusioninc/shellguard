//! Keep an operation identifiable even if the first reply gets lost.
//!
//! With a dedicated `sgd --jobs` listener, `sg jobs host prepare` asks
//! for the current submission window and appends a client nonce. Save
//! the resulting [operation ID](OperationId) **before** submitting work.
//! If submission times out, use `lookup` with that ID. A delayed request
//! may still arrive. The CLI never substitutes a new ID on your behalf.
//!
//! # Follow a command through the experiment
//!
//! | Action | What to keep | What it establishes |
//! | --- | --- | --- |
//! | `reserve` | [Job reference](JobRef) | The server recorded the job name, argv digest and length, and time budget. |
//! | `stage` | The same reference | The server accepted the argument bytes for the reservation. |
//! | `inspect` | Ready token, when available | A ready token identifies a frozen plan awaiting a signed decision. |
//! | `start` | The same reference | The server recorded a dispatch decision. Launch and exit still need separate evidence. |
//! | `recover` | Output and exit status | The [pipe client](crate::exec) collects both streams, then releases the result. |
//!
//! [`submit`](Control::submit) combines reservation and staging. Only
//! `start` requests execution of that command. An interactive `shell`
//! request launches immediately and leaves its PTY detached for `attach`.
//! See the [jobs guide][guide] for listener policy and retention limits.
//!
//! [guide]: https://github.com/iqlusioninc/shellguard/blob/main/docs/JOBS.md

use crate::{
    Destination,
    client::{self, Admission, TURN},
};
use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use shellguard_client::jobs::Upload;
use shellguard_protocol::{
    Hash, Id, LoginReply, SessionName, SessionRequest,
    auth::Identity,
    jobs::{JobRef, OperationId, Reply, Request, State, Summary, Termination, parse_id},
    keys, parse_jobs, pipe,
};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    thread,
    time::Instant,
};
use zeroize::Zeroizing;

#[derive(Args)]
pub(crate) struct Jobs {
    #[command(flatten)]
    destination: Destination,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Print a fresh operation ID. Save it before submitting any work.
    Prepare,
    /// Start a detached 80x24 shell and print its immutable job reference.
    Shell {
        op: OperationId,
        name: Option<SessionName>,
    },
    /// Reserve a command and upload its exact arguments. Does not start it.
    Submit(Submission),
    /// Reserve only. Save the returned reference before staging.
    Reserve(Submission),
    /// Find a reservation by operation ID without starting or attaching.
    Lookup {
        op: OperationId,
        #[arg(long)]
        json: bool,
    },
    /// Read status without acknowledging output or closing stdin.
    Inspect {
        job: JobRef,
        #[arg(long)]
        json: bool,
    },
    /// Read coarse lifecycle status with a dedicated reader certificate.
    Status {
        job: JobRef,
        #[arg(long)]
        json: bool,
    },
    /// Upload the reserved arguments at the generation shown by inspect.
    Stage {
        job: JobRef,
        generation: u32,
        #[arg(last = true, required = true, num_args = 1.., value_name = "PROGRAM")]
        argv: Vec<OsString>,
    },
    /// Start the frozen command with closed stdin. Omit READY to inspect first.
    Start {
        job: JobRef,
        #[arg(value_parser = parse_id)]
        ready: Option<Id>,
    },
    /// Attach to the exact shell without creating one.
    Attach { job: JobRef },
    /// Collect retained command output and exit status. Closes stdin.
    Recover {
        job: JobRef,
        #[arg(long)]
        stdout_offset: Option<u64>,
        #[arg(long)]
        stderr_offset: Option<u64>,
        /// Append client diagnostics to FILE, leaving stderr for remote bytes.
        #[arg(long, value_name = "FILE")]
        log_file: Option<PathBuf>,
    },
    /// Stream command output read-only with a dedicated observer certificate.
    Observe {
        job: JobRef,
        #[arg(long)]
        stdout_offset: Option<u64>,
        #[arg(long)]
        stderr_offset: Option<u64>,
        /// Append client diagnostics to FILE, leaving stderr for remote bytes.
        #[arg(long, value_name = "FILE")]
        log_file: Option<PathBuf>,
    },
    /// Prevent dispatch or request termination. Retain command output.
    Stop { job: JobRef },
    /// Release an inactive command's retained result without collecting it.
    Discard { job: JobRef },
}

#[derive(Args)]
struct Submission {
    op: OperationId,
    #[arg(long, value_name = "NAME")]
    job: SessionName,
    /// Seconds including staging time.
    #[arg(long, default_value_t = pipe::MAX_SECONDS, value_parser = clap::value_parser!(u32).range(1..=86400))]
    timeout: u32,
    #[arg(last = true, required = true, num_args = 1.., value_name = "PROGRAM")]
    argv: Vec<OsString>,
}

/// The link and signing identity can serve several control requests in one
/// invocation. Each request still needs its own challenge and signature.
struct Control {
    link: crate::transport::ClientLink,
    user: String,
    identity: Identity,
}

impl Jobs {
    pub(crate) fn run(self, dir: &Path) -> Result<()> {
        // Attach and recover open live sessions. Give the terminal or pipe
        // driver the exact job reference and let it own the entire exchange,
        // including any later handover. Control replies need no such loop.
        let action = match self.action {
            Action::Attach { job } => {
                return self
                    .destination
                    .run(dir, SessionRequest::Jobs(Request::Attach(job)));
            }
            Action::Recover {
                job,
                stdout_offset,
                stderr_offset,
                log_file,
            } => {
                let request =
                    SessionRequest::Jobs(Request::Recover(job, [stdout_offset, stderr_offset]));
                return self.destination.run_pipe(
                    dir,
                    request,
                    Vec::new(),
                    log_file,
                    "recovery failed",
                );
            }
            Action::Observe {
                job,
                stdout_offset,
                stderr_offset,
                log_file,
            } => {
                return self.destination.run_observe(
                    dir,
                    job,
                    [stdout_offset, stderr_offset],
                    log_file,
                );
            }
            action => action,
        };

        let (link, user, identity) = self.destination.open_client(dir)?;
        let mut control = Control {
            link,
            user,
            identity,
        };

        // Restrict machine-readable output to queries. Owner inspection
        // includes offsets and possibly a ready token. A separately
        // authorized status reader gets only a lifecycle summary.
        let as_json = matches!(
            action,
            Action::Lookup { json: true, .. }
                | Action::Inspect { json: true, .. }
                | Action::Status { json: true, .. }
        );

        let request = match action {
            Action::Prepare => Request::Window,
            Action::Shell { op, name } => Request::Shell(op, name, 80, 24),
            Action::Reserve(submission) => return control.submit(submission, false),
            Action::Submit(submission) => return control.submit(submission, true),
            Action::Lookup { op, .. } => Request::Lookup(op),
            Action::Inspect { job, .. } => Request::Inspect(job),
            Action::Status { job, .. } => Request::Status(job),
            Action::Stage {
                job,
                generation,
                argv,
            } => {
                control.stage(job, generation, Zeroizing::new(pipe::Command::argv(&argv)?))?;
                println!("staged");
                return Ok(());
            }
            Action::Start { job, ready } => {
                // A bare start first asks which frozen plan is ready.
                // An explicit token lets a caller repeat that exact decision
                // after losing the reply. Never synthesize a new challenge.
                let token = match ready {
                    Some(token) => token,
                    None => match control.inspect(job)? {
                        State::Ready(token, _) => token,
                        State::Command(..) => {
                            bail!("start already decided, use recover {job} to collect the result")
                        }
                        State::Reserved(generation, _) => {
                            bail!("command needs staging at generation {generation}")
                        }
                        State::Cancelled => bail!("command was cancelled before dispatch"),
                        State::Retired => bail!("job retired, results unavailable"),
                        _ => bail!("job is not a ready command"),
                    },
                };
                Request::Start(job, token)
            }
            Action::Stop { job } => Request::Stop(job),
            Action::Discard { job } => Request::Discard(job),
            Action::Attach { .. } | Action::Recover { .. } | Action::Observe { .. } => {
                unreachable!()
            }
        };

        let (_, reply) = control.request(request)?;
        if as_json {
            println!("{}", query_json(request, reply)?);
            return Ok(());
        }

        match (request, reply) {
            (Request::Status(job), Reply::Summary(actual, state)) if job == actual => {
                println!("{}", summary_name(state));
            }
            (Request::Window, Reply::Window(window)) => {
                // The listener supplies a short-lived window. The client
                // supplies the nonce to distinguish operations in it.
                let op = OperationId {
                    window,
                    nonce: keys::random()?,
                };
                println!("{op}");
            }
            (Request::Shell(..) | Request::Lookup(_), Reply::Known(job)) => println!("{job}"),
            (Request::Start(job, _), Reply::Known(actual)) if job == actual => println!("{job}"),
            (
                Request::Inspect(job) | Request::Stop(job) | Request::Discard(job),
                Reply::Status(actual, state),
            ) if job == actual => print_state(state),
            (_, reply) => return unexpected(reply),
        }
        Ok(())
    }
}

/// Preserve uncertainty. A listener with no record of an operation
/// cannot tell us that an earlier listener never executed it.
fn unexpected<T>(reply: Reply) -> Result<T> {
    match reply {
        Reply::Unknown => bail!("unknown operation or job, execution cannot be ruled out"),
        Reply::Unseen => bail!("unseen operation, a delayed submission can still arrive"),
        Reply::Conflict => bail!("operation conflict, submitted intent differs"),
        _ => bail!("unexpected job reply"),
    }
}

impl Control {
    /// A staging upload must keep the binding that authorized it. Return
    /// that binding alongside the reply even when a query needs only the reply.
    fn request(&mut self, request: Request) -> Result<(Hash, Reply)> {
        match client::authenticate(
            &mut self.link,
            &self.user,
            &self.identity,
            (0, 0),
            SessionRequest::Jobs(request),
            None,
        )? {
            Admission::Jobs { binding, reply } => Ok((binding, reply)),
            Admission::Reply(LoginReply::Denied) => bail!("job request denied"),
            Admission::Reply(LoginReply::Busy) => bail!("listener busy"),
            Admission::Reply(LoginReply::Unavailable) => {
                bail!("job or requested action unavailable")
            }
            Admission::Reply(LoginReply::Full) => bail!("listener full"),
            _ => bail!("unexpected job response"),
        }
    }

    fn inspect(&mut self, job: JobRef) -> Result<State> {
        match self.request(Request::Inspect(job))?.1 {
            Reply::Status(actual, state) if actual == job => Ok(state),
            reply => unexpected(reply),
        }
    }

    /// Reserve the exact plan. With `upload`, also drive it to Ready.
    /// Both paths print the same job reference for the same reservation.
    fn submit(mut self, submission: Submission, upload: bool) -> Result<()> {
        let Submission {
            op,
            job: name,
            timeout,
            argv,
        } = submission;

        // Produce the signed description and upload from one encoding so
        // empty arguments, separators, and non-UTF-8 bytes agree exactly.
        let (spec, bytes) = pipe::Command::encode(name, &argv, timeout)?;
        let bytes = Zeroizing::new(bytes);
        let job = match self.request(Request::Reserve(op, spec))?.1 {
            Reply::Known(job) => job,
            Reply::DeadlineRefused => bail!(
                "command reservation unavailable, try a shorter --timeout (requested {}s)",
                spec.seconds
            ),
            reply => return unexpected(reply),
        };

        if upload {
            // Reserve compares the entire intent even on a retry. Inspect
            // recovers a lost final ACK or the current upload generation.
            match self.inspect(job)? {
                State::Reserved(generation, _) => self.stage(job, generation, bytes)?,
                State::Ready(..) => (),
                _ => bail!("job already decided, inspect {job}"),
            }
        }
        println!("{job}");
        Ok(())
    }

    /// Send the argument vector on the binding that admitted this upload.
    /// After a rekey, inspect the reservation for a new generation or a
    /// completed plan. An upload has no attachment key for a handover.
    fn stage(mut self, job: JobRef, generation: u32, bytes: Zeroizing<Vec<u8>>) -> Result<()> {
        let request = Request::Stage(
            job,
            generation,
            bytes.len() as u32,
            pipe::Command::digest(&bytes),
        );
        let (binding, reply) = self.request(request)?;
        drop(self.identity);

        // An accepted Stage consumes generation g and returns g + 1.
        // Pin the transfer to its own upload ID so delayed acknowledgments
        // from an abandoned upload cannot count toward this one.
        let id = match reply {
            Reply::Upload(actual, id, next)
                if actual == job && generation.checked_add(1) == Some(next) =>
            {
                id
            }
            reply => return unexpected(reply),
        };

        let mut upload = Upload::new(job, id, binding, bytes)?;
        let link = &mut self.link;
        let start = Instant::now();
        loop {
            link.tick()?;
            upload.transmit(start.elapsed(), |binding, message| {
                link.send_on(&message, binding)
            })?;
            if let Some((received, packet)) = link.recv()?
                && let Some(msg) = parse_jobs(&packet)
                && upload.accept(start.elapsed(), received, link.sending_binding(), msg)?
            {
                return Ok(());
            }
            thread::sleep(TURN);
        }
    }
}

/// Version the CLI schema independently from postcard and Rust's debug output.
/// A successful query can still report an unknown or unseen operation.
fn query_json(request: Request, reply: Reply) -> Result<Value> {
    let mut value = match (request, reply) {
        (Request::Lookup(op), Reply::Known(job)) => {
            json!({"operation": op.to_string(), "result": "known", "job": job.to_string()})
        }
        (Request::Lookup(op), Reply::Unseen) => {
            json!({"operation": op.to_string(), "result": "unseen"})
        }
        (Request::Lookup(op), Reply::Unknown) => {
            json!({"operation": op.to_string(), "result": "unknown"})
        }
        (Request::Status(job), Reply::Summary(actual, state)) if job == actual => {
            json!({"job": job.to_string(), "result": "summary", "state": summary_name(state)})
        }
        (Request::Inspect(job), Reply::Unknown) => {
            json!({"job": job.to_string(), "result": "unknown"})
        }
        (Request::Inspect(job), Reply::Status(actual, state)) if job == actual => {
            let mut status = state_json(state);
            status["job"] = json!(job.to_string());
            status["result"] = json!("status");
            status
        }
        _ => return unexpected(reply),
    };
    value["version"] = json!(1);
    Ok(value)
}

fn summary_name(state: Summary) -> &'static str {
    match state {
        Summary::Pending => "pending",
        Summary::DispatchPossible => "dispatch-possible",
        Summary::Complete => "complete",
        Summary::Cancelled => "cancelled",
        Summary::Retired => "retired",
    }
}

fn state_json(state: State) -> Value {
    use pipe::Exit;
    match state {
        State::Shell(slot, attached) => {
            json!({"state": "shell", "slot": slot, "attached": attached})
        }
        State::Reserved(generation, ms) => {
            json!({"state": "reserved", "generation": generation, "remaining_ms": ms})
        }
        State::Ready(id, ms) => {
            let ready = format!("{:032x}", u128::from_be_bytes(id));
            json!({"state": "ready", "ready": ready, "remaining_ms": ms})
        }
        State::DispatchPossible => json!({"state": "dispatch-possible"}),
        State::Cancelled => json!({"state": "cancelled"}),
        State::Retired => json!({"state": "retired"}),
        State::InputBlocked => json!({"state": "input-blocked"}),
        State::Command(s, sent, end, termination) => {
            // Each stream retains [base, end). The caller can resume at
            // any offset from base through sent inclusive. [sent, end)
            // remains buffered on the server awaiting its first send.
            let stream = |i: usize| json!({"base": s.base[i], "sent": sent[i], "end": end[i], "eof": s.eof[i]});

            // A worker can exit successfully before the listener finishes
            // reading its pipes. Report a later stop or I/O error separately
            // so a caller can tell whether the result might be truncated.
            let exit = s.exit.map(|exit| match exit {
                Exit::Code(n) => json!({"kind": "code", "value": n}),
                Exit::Signal(n) => json!({"kind": "signal", "value": n}),
                Exit::LaunchFailed => json!({"kind": "launch-failed"}),
                Exit::TimedOut => json!({"kind": "timed-out"}),
                Exit::IoError => json!({"kind": "io-error"}),
            });
            let termination = termination.map(|why| match why {
                Termination::TimedOut => "timed-out",
                Termination::IoError => "io-error",
                Termination::Stopped => "stopped",
            });
            json!({
                "state": "command",
                "input": s.input,
                "input_closed": s.input_closed,
                "stdout": stream(0),
                "stderr": stream(1),
                "exit": exit,
                "termination": termination,
            })
        }
    }
}

fn print_state(state: State) {
    match state {
        State::Shell(slot, attached) => println!("shell {slot} {attached}"),
        State::Reserved(generation, remaining) => println!("reserved {generation} {remaining}"),
        State::Ready(id, remaining) => {
            println!("ready {:032x} {remaining}", u128::from_be_bytes(id))
        }
        State::DispatchPossible => println!("dispatch-possible"),
        State::Command(s, sent, end, termination) => println!(
            "command input={} closed={} base={:?} sent={sent:?} end={end:?} eof={:?} exit={:?} termination={termination:?}",
            s.input, s.input_closed, s.base, s.eof, s.exit
        ),
        State::Cancelled => println!("cancelled"),
        State::Retired => println!("retired"),
        State::InputBlocked => println!("input-blocked"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Command};
    use clap::Parser;

    #[test]
    fn jobs_require_the_right_ids_and_explicit_argv_boundary() {
        let op = "ab".repeat(32);
        let job = "cd".repeat(16);
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["sg", "jobs", "host"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        assert!(parse(&["prepare"]).is_ok());
        assert!(parse(&["reserve", &op, "--job", "demo", "--", "true"]).is_ok());
        assert!(parse(&["reserve", &op, "--job", "demo", "true"]).is_err());
        assert!(parse(&["submit", &op, "--job", "demo", "--", "true"]).is_ok());
        assert!(parse(&["submit", &op, "--job", "demo", "true"]).is_err());
        assert!(parse(&["lookup", &op, "--json"]).is_ok());
        assert!(parse(&["inspect", &job, "--json"]).is_ok());
        assert!(parse(&["status", &job, "--json"]).is_ok());
        assert!(parse(&["status", &op]).is_err());
        assert!(parse(&["start", &job]).is_ok());
        assert!(parse(&["discard", &job]).is_ok());
        assert!(parse(&["discard", &op]).is_err());
        assert!(
            parse(&[
                "reserve",
                &op,
                "--job",
                "demo",
                "--timeout",
                "0",
                "--",
                "true"
            ])
            .is_err()
        );
        let cli = parse(&["stage", &job, "7", "--", "echo", "-n", "", "--"]).unwrap();
        let Some(Command::Jobs(Jobs {
            action:
                Action::Stage {
                    generation: 7,
                    argv,
                    ..
                },
            ..
        })) = cli.command
        else {
            panic!("expected stage");
        };
        assert_eq!(argv, ["echo", "-n", "", "--"].map(OsString::from));
        assert!(parse(&["start", &job, &job]).is_ok());
        assert!(parse(&["start", &job, "invalid"]).is_err());
        assert!(parse(&["lookup", &job]).is_err());
        assert!(parse(&["inspect", &op]).is_err());
        assert!(parse(&["attach", "demo"]).is_err());
        assert!(parse(&["recover", &job, "--stdout-offset", "12"]).is_ok());
    }
}
