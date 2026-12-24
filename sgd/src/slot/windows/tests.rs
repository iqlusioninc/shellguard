//! Exercise the slot under one account. The supervisor's separate accounts
//! need a machine of their own. See `sgd/tests/privsep-windows.md`.
use super::*;
use crate::{
    supervisor::{Role, Wiring, helpers},
    worker::Reaper,
};
use shellguard_winpal::logon::Token;
use status::command_status;
use std::{
    io::{ErrorKind, Read},
    path::PathBuf,
    thread::{self, JoinHandle},
    time::Instant,
};

const LIMIT: Duration = Duration::from_secs(20);

/// The ordinary program, as built by the test runner.
fn program() -> PathBuf {
    std::env::var_os("SHELLGUARD_TEST_SGD").map_or_else(
        || {
            let harness = std::env::current_exe().expect("test executable");
            harness.ancestors().nth(2).unwrap().join("sgd.exe")
        },
        PathBuf::from,
    )
}

fn register(listener: Vec<OwnedHandle>) -> Result<Slot> {
    let Ok([worker, monitor, stdin, stdout, stderr]) = <[OwnedHandle; 5]>::try_from(listener)
    else {
        anyhow::bail!("wrong wiring");
    };
    Slot::register(worker, monitor, [stdin, stdout, stderr], &account()?)
}

/// Start the real monitor and worker processes. This test is the listener.
fn processes(seconds: u32) -> Result<(Slot, [Role; 2], Reader)> {
    let (wiring, token) = (Wiring::new()?, Token::current()?);
    let (roles, heartbeat) = helpers(
        &program(),
        [&token, &token],
        seconds,
        wiring.monitor,
        wiring.worker,
    )?;
    Ok((register(wiring.listener)?, roles, heartbeat))
}

/// Play both helpers on a thread. `worker` runs after the exact deadline is
/// armed and before anything has read the launch record.
fn played(
    worker: impl FnOnce(Slot, [OwnedHandle; 3], Duration) -> Result<()> + Send + 'static,
) -> Result<(Slot, JoinHandle<Result<()>>)> {
    let wiring = Wiring::new()?;
    let (clock, mut ends) = (wiring.monitor, wiring.worker.into_iter());
    let control = ends.next().context("control")?;
    let pipes = <[OwnedHandle; 3]>::try_from(ends.collect::<Vec<_>>());
    let Ok(pipes) = pipes else {
        anyhow::bail!("wrong wiring");
    };
    let thread = thread::spawn(move || {
        let ceiling = now()? + LIMIT;
        let clock = Channel::new(clock)?;
        clock.send(
            postcard::to_slice(&((VERSION, 7u8, [7u8; 16]), ceiling), &mut [0; 64])?,
            &[],
        )?;
        let control = Channel::new(control)?;
        ensure!(readable(&control, Some(LIMIT))?);
        let mut buf = [0; 512];
        let _ = control.recv(&mut buf, None)?;
        let peer = Slot::new(control, [7; 16]);
        peer.send(&peer.header(READY))?;

        ensure!(readable(&clock, Some(LIMIT))?);
        let (n, ()) = clock.recv(&mut buf, None)?;
        let ((h, end), _) = postcard::take_from_bytes::<(Header, Duration)>(&buf[..n])?;
        ensure!(h == (VERSION, 8, [7; 16]), "expected an arm request");
        // The launch record must wait for our reply.
        ensure!(!readable(&peer.channel, Some(Duration::from_millis(50)))?);
        clock.send(
            postcard::to_slice(&((VERSION, 9u8, [7u8; 16]), end), &mut [0; 64])?,
            &[],
        )?;
        ensure!(readable(&peer.channel, Some(LIMIT))?, "no launch");
        worker(peer, pipes, end)
    });
    Ok((register(wiring.listener)?, thread))
}

#[test]
fn separate_processes_run_one_command_and_report_its_result() -> Result<()> {
    for (args, expected) in [
        (&["no-such-program"][..], Exit::LaunchFailed),
        (&["cmd", "/d", "/c", "exit 7"], Exit::Code(7)),
    ] {
        let (slot, _roles, _heartbeat) = processes(60)?;
        let reaper = Reaper::with_slot(slot);
        assert_eq!(command_status(&reaper, args)?, expected);
        // Nothing can run a second time, or in this account instead.
        assert!(reaper.spent() && reaper.take_slot().is_err());
        assert!(reaper.local().is_err() && reaper.admit().is_err());
        assert_eq!(command_status(&reaper, args)?, Exit::IoError);
    }
    Ok(())
}

#[test]
fn a_ceiling_below_the_request_starts_nothing() -> Result<()> {
    // command_status asks for ten seconds. Do not silently shorten it.
    let (slot, _roles, _heartbeat) = processes(5)?;
    assert!(!slot.covers(now()? + Duration::from_secs(10)));
    let reaper = Reaper::with_slot(slot);
    assert_eq!(
        command_status(&reaper, &["cmd", "/d", "/c", "exit 0"])?,
        Exit::IoError
    );
    assert!(reaper.spent());
    Ok(())
}

#[test]
fn an_uncertain_startup_spends_the_slot_without_a_launch_failure() -> Result<()> {
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        Lost,
        WrongId,
        ExtraByte,
        AfterStartup,
    }
    use Fault::*;
    for fault in [Lost, WrongId, ExtraByte, AfterStartup] {
        let (slot, thread) = played(move |peer, _pipes, armed| {
            let mut buf = [0; 512];
            let (n, ()) = peer.channel.recv(&mut buf, None)?;
            let (h, _, launch_by, _, command, _): Request<'_> = postcard::from_bytes(&buf[..n])?;
            ensure!(h == peer.header(LAUNCH) && command.unwrap().1 == armed);
            ensure!(launch_by < armed);
            let mut fail = peer.header(LAUNCH_FAILED);
            match fault {
                Lost => Ok(()),
                WrongId => {
                    fail.2[0] ^= 1;
                    peer.send(&fail)
                }
                ExtraByte => peer.send(&(fail, 0u8)),
                AfterStartup => {
                    peer.started()?;
                    peer.finished(Exit::LaunchFailed)
                }
            }
        })?;
        let reaper = Reaper::with_slot(slot);
        assert_eq!(
            command_status(&reaper, &["cmd"])?,
            Exit::IoError,
            "{fault:?}"
        );
        assert!(reaper.spent());
        thread.join().unwrap()?;
    }
    Ok(())
}

#[test]
fn closing_the_slot_or_the_deadline_ends_a_running_command() -> Result<()> {
    let run = |seconds: u64| {
        let (slot, thread) = played(|peer, pipes, _| run_job(peer, pipes))?;
        let args = ["ping", "-n", "60", "127.0.0.1"].map(Into::into);
        let (spec, argv) = pipe::Command::encode("test".parse().unwrap(), &args, 10)?;
        let grant = Validity(0..u64::MAX);
        let end = now()? + Duration::from_secs(seconds);
        let Startup::Started((slot, data)) = slot.command(spec, &argv, &grant, end)? else {
            anyhow::bail!("launch failed");
        };
        Ok((slot, data, thread))
    };
    let (slot, [_, mut stdout, _], thread) = run(15)?;
    let start = Instant::now();
    drop(slot);
    thread.join().unwrap()?;
    // The only writers were in the command's tree.
    loop {
        ensure!(start.elapsed() < Duration::from_secs(10), "still running");
        match stdout.read(&mut [0; 256]) {
            Ok(0) => break,
            Err(e) if e.kind() != ErrorKind::WouldBlock => return Err(e.into()),
            _ => thread::sleep(Duration::from_millis(5)),
        }
    }

    let (mut slot, _data, thread) = run(3)?;
    let start = Instant::now();
    while slot.try_wait()?.is_none() {
        ensure!(start.elapsed() < Duration::from_secs(10), "no deadline");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(slot.try_wait()?, Some(Exit::TimedOut));
    thread.join().unwrap()
}

#[test]
fn a_shell_in_the_worker_resizes_reports_idle_and_exits() -> Result<()> {
    let (slot, mut roles, _heartbeat) = processes(60)?;
    let (mut slot, mut pipes) = slot.shell((80, 24), &Validity(0..u64::MAX))?;
    let mut screen = Vec::new();
    let mut until = |pipes: &mut Descriptor, what: &str| -> Result<()> {
        let end = Instant::now() + LIMIT;
        loop {
            let mut buf = [0; 512];
            match pipes.read(&mut buf) {
                Ok(n) => screen.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            let text = String::from_utf8_lossy(&screen);
            if text.contains(what) {
                screen.clear();
                return Ok(());
            }
            ensure!(Instant::now() < end, "no {what:?} in {text:?}");
            thread::sleep(Duration::from_millis(5));
        }
    };
    let type_ = |pipes: &mut Descriptor, text: &str| io::Write::write_all(pipes, text.as_bytes());
    until(&mut pipes, ">")?;
    slot.resize(97, 30)?;
    type_(&mut pipes, "mode con & set /a 1200+34\r")?;
    until(&mut pipes, "97")?;
    until(&mut pipes, "1234")?;

    let end = Instant::now() + LIMIT;
    while slot.alone() != Some(true) {
        ensure!(Instant::now() < end, "the shell never reported idle");
        thread::sleep(Duration::from_millis(50));
        assert_eq!(slot.try_wait()?, None);
    }
    type_(&mut pipes, "exit 3\r")?;
    while slot.try_wait()?.is_none() {
        ensure!(Instant::now() < end, "the shell did not exit");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(slot.try_wait()?, Some(Exit::Code(3)));
    drop((slot, pipes));
    let end = Instant::now() + LIMIT;
    while !roles[1].exited()? {
        ensure!(Instant::now() < end, "the worker outlived its slot");
        thread::sleep(Duration::from_millis(5));
    }
    roles[1].stop();
    Ok(())
}
