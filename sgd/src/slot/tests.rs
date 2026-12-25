//! Launch through both kinds of worker with the platform's real channel.
use super::*;
use crate::{slot, slot::status::command_status, worker::Reaper};
use nix::unistd::Uid;

fn split_status(
    args: &[&str],
    run: impl FnOnce(slot::Slot, std::time::Duration) -> Result<()> + Send + 'static,
) -> Result<Exit> {
    let (provisioned, receiver) = slot::monitor::tests::monitored_pair(run)?;
    let reaper = Reaper::with_slot(provisioned);
    let exit = command_status(&reaper, args)?;
    receiver.join().unwrap()?;
    assert!(reaper.spent());
    assert!(reaper.take_slot().is_err());
    assert!(reaper.start(std::process::Command::new("true")).is_err());
    Ok(exit)
}

#[test]
fn both_workers_distinguish_exec_failure_from_exit_127() -> Result<()> {
    if Uid::current().is_root() {
        return Ok(());
    }
    crate::worker::executable()?;
    for (args, expected) in [
        (&["/dev/null/missing"][..], Exit::LaunchFailed),
        (&["/bin/sh", "-c", "exit 127"], Exit::Code(127)),
    ] {
        assert_eq!(command_status(&Reaper::default(), args)?, expected);
        // Same UID for CI. Exercise the real slot request, pipe FDs
        // and exec helper after the manager's registration step.
        let user = slot::local_user()?;
        let exit = split_status(args, move |slot, _| slot::run_job(slot, user))?;
        assert_eq!(exit, expected);
    }
    Ok(())
}

#[test]
fn uncertain_startup_spends_the_slot_without_reporting_launch_failure() -> Result<()> {
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        Lost,
        WrongId,
        ExtraByte,
        ExtraFd,
        AfterStartup,
    }
    use Fault::*;
    for fault in [Lost, WrongId, ExtraByte, ExtraFd, AfterStartup] {
        let exit = split_status(&["true"], move |peer, armed_end| {
            let mut buf = [0; 512];
            let (n, fds) = peer.channel.recv(&mut buf, Some(3))?;
            let (h, _, launch_by, command, _): slot::Request<'_> = postcard::from_bytes(&buf[..n])?;
            assert_eq!(h, peer.header(slot::LAUNCH));
            assert_eq!(command.unwrap().1, armed_end);
            assert!(launch_by < armed_end);
            let mut fail = peer.header(slot::LAUNCH_FAILED);
            match fault {
                Lost => Ok(()),
                WrongId => {
                    fail.2[0] ^= 1;
                    peer.channel.send(postcard::to_slice(&fail, &mut buf)?, &[])
                }
                ExtraByte => peer
                    .channel
                    .send(postcard::to_slice(&(fail, 0u8), &mut buf)?, &[]),
                ExtraFd => peer
                    .channel
                    .send(postcard::to_slice(&fail, &mut buf)?, &[fds[0].as_fd()]),
                AfterStartup => {
                    peer.started(1)?;
                    peer.finished(Exit::LaunchFailed)
                }
            }
        })?;
        assert_eq!(exit, Exit::IoError, "{fault:?}");
    }
    Ok(())
}
