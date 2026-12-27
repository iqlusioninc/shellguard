//! Run one command through the listener's state machine, for tests.
use crate::{exec::Job, handshake::Validity, worker::Reaper};
use anyhow::{Result, ensure};
use shellguard_protocol::{
    auth::Owner,
    pipe::{self, Exit, Message},
};
use std::{
    thread,
    time::{Duration, Instant},
};

pub(super) fn command_status(reaper: &Reaper, args: &[&str]) -> Result<Exit> {
    let args = args.iter().map(Into::into).collect::<Vec<_>>();
    let (spec, argv) = pipe::Command::encode("test".parse().unwrap(), &args, 10)?;
    let mut job = Job::new(Owner::Sha256([1; 32]), spec, reaper.clone())?;
    job.receive(Message::Input(0, &argv));
    let start = Instant::now();
    loop {
        job.poll(Some(&Validity(0..u64::MAX)));
        let mut exit = None;
        job.send(|msg| {
            if let Message::Status(status) = msg {
                exit = status.exit;
            }
            Ok(true)
        })?;
        if let Some(exit) = exit {
            return Ok(exit);
        }
        ensure!(
            start.elapsed() < 2 * super::STARTUP,
            "missing command result"
        );
        thread::sleep(Duration::from_millis(5));
    }
}
