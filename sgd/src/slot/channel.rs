//! Dedicated Linux socket pairs for the worker and monitor. SO_PEERCRED
//! identifies the creator. Check the writer of each record here.
//! The manager enables SO_PASSCRED on both ends before starting either side.
//!
//! Each Unix `SOCK_SEQPACKET` message preserves a record boundary.
//! [`Channel::recv`] reads the bytes and two kinds of ancillary data
//! together. `SCM_CREDENTIALS` supplies the sender's identity for this
//! record. `SCM_RIGHTS` transfers open file descriptions into the
//! receiver's descriptor table. A descriptor number in the sender alone
//! would have no meaning to the receiver.

use anyhow::{Result, ensure};
use rustix::{
    io::{FdFlags, fcntl_setfd},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketType, getpeername, recvmsg,
        sendmsg,
        sockopt::{socket_domain, socket_passcred, socket_type},
    },
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

const MAX_FDS: usize = 3;

/// A manager-provided socket and the expected peer's UID and primary GID.
pub(super) struct Channel {
    socket: OwnedFd,
    peer_uid: u32,
    peer_gid: u32,
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl Channel {
    pub(super) fn new(fd: OwnedFd, peer_uid: u32, peer_gid: u32) -> Result<Self> {
        fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
        ensure!(
            socket_domain(&fd)? == AddressFamily::UNIX
                && socket_type(&fd)? == SocketType::SEQPACKET
                && getpeername(&fd)?.is_some(),
            "expected connected Unix sequenced-packet socket"
        );
        // Setting this only now would leave already queued data unauthenticated.
        ensure!(socket_passcred(&fd)?, "missing SO_PASSCRED on slot socket");
        Ok(Self {
            socket: fd,
            peer_uid,
            peer_gid,
        })
    }

    pub(super) fn peer_uid(&self) -> u32 {
        self.peer_uid
    }

    pub(super) fn peer_gid(&self) -> u32 {
        self.peer_gid
    }

    pub(super) fn send(&self, data: &[u8], fds: &[BorrowedFd<'_>]) -> Result<()> {
        ensure!(
            !data.is_empty() && fds.len() <= MAX_FDS,
            "invalid slot record"
        );
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() {
            ensure!(
                control.push(SendAncillaryMessage::ScmRights(fds)),
                "slot control buffer full"
            );
        }
        // Even a short successful send must never be retried as a new launch.
        let sent = sendmsg(
            self,
            &[IoSlice::new(data)],
            &mut control,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )?;
        ensure!(sent == data.len(), "short slot send");
        Ok(())
    }

    /// Require the expected descriptor count. When the request type is
    /// encoded in the payload, pass `None` and check the exact launch
    /// variant after decoding. Registration and replies use `Some(0)`.
    pub(super) fn recv(
        &self,
        buf: &mut [u8],
        expected_fds: Option<usize>,
    ) -> Result<(usize, Vec<OwnedFd>)> {
        let mut space =
            [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1), ScmRights(MAX_FDS))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let msg = recvmsg(
            self,
            &mut [IoSliceMut::new(buf)],
            &mut control,
            RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
        )?;

        // MSG_CTRUNC can accompany a prefix of live descriptors. Drain all
        // messages into owned handles before rejecting any part of the record.
        let mut writer = None;
        let mut fds = Vec::new();
        let mut unexpected = false;
        for item in control.drain() {
            match item {
                RecvAncillaryMessage::ScmCredentials(c) if writer.is_none() => {
                    writer = Some((c.uid.as_raw(), c.gid.as_raw()));
                }
                RecvAncillaryMessage::ScmRights(rights) => {
                    unexpected |= !fds.is_empty();
                    fds.extend(rights);
                }
                _ => unexpected = true,
            }
        }

        ensure!(msg.bytes != 0, "empty record or closed slot socket");
        ensure!(
            !msg.flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
            "truncated slot record"
        );
        ensure!(
            writer == Some((self.peer_uid, self.peer_gid)),
            "unexpected slot credentials"
        );

        // A worker can receive either a PTY or a set of child pipe ends.
        // The caller must match the exact count to the decoded launch kind.
        let count_ok = match expected_fds {
            Some(count) => count <= MAX_FDS && fds.len() == count,
            None => matches!(fds.len(), 1 | 3),
        };
        ensure!(!unexpected && count_ok, "unexpected slot control data");
        Ok((msg.bytes, fds))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{slot, worker::Reaper};
    use rustix::{
        fs::{OFlags, fcntl_setfl},
        io::fcntl_getfd,
        net::{SocketFlags, socketpair, sockopt::set_socket_passcred},
        process::{getgid, getuid},
    };
    use shellguard_protocol::pipe::Exit;
    use std::io::{self, Read};
    use std::thread;

    pub(in crate::slot) fn pair() -> Result<(Channel, Channel)> {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let channel = |fd| {
            set_socket_passcred(&fd, true)?;
            Channel::new(fd, getuid().as_raw(), getgid().as_raw())
        };
        Ok((channel(a)?, channel(b)?))
    }

    #[test]
    fn rejects_unprovisioned_channels() -> Result<()> {
        for kind in [SocketType::STREAM, SocketType::SEQPACKET] {
            let (a, _b) = socketpair(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None)?;
            set_socket_passcred(&a, kind == SocketType::STREAM)?;
            assert!(Channel::new(a, getuid().as_raw(), getgid().as_raw()).is_err());
        }
        Ok(())
    }

    #[test]
    fn credentials_and_descriptors_are_per_record() -> Result<()> {
        let (tx, mut rx) = pair()?;
        let (_read, write) = io::pipe()?;
        let mut data = [0; 4];
        tx.send(b"one", &[write.as_fd()])?;
        tx.send(b"two", &[])?;
        let (len, fds) = rx.recv(&mut data, None)?;
        assert_eq!(&data[..len], b"one");
        assert!(fcntl_getfd(&fds[0])?.contains(FdFlags::CLOEXEC));
        let (len, fds) = rx.recv(&mut data, Some(0))?;
        assert_eq!(&data[..len], b"two");
        assert!(fds.is_empty());
        tx.send(b"fds", &[write.as_fd(); 3])?;
        let (_, fds) = rx.recv(&mut data, None)?;
        assert_eq!(fds.len(), 3);
        for fd in fds {
            assert!(fcntl_getfd(fd)?.contains(FdFlags::CLOEXEC));
        }
        tx.send(b"x", &[])?;
        assert!(rx.recv(&mut data, None).is_err());

        tx.send(b"x", &[])?;
        rx.peer_gid ^= 1;
        assert!(rx.recv(&mut data, Some(0)).is_err());
        tx.send(b"x", &[])?;
        rx.peer_gid ^= 1;
        rx.peer_uid ^= 1;
        assert!(rx.recv(&mut data, Some(0)).is_err());
        drop(tx);
        assert!(rx.recv(&mut data, Some(0)).is_err());
        Ok(())
    }

    pub(in crate::slot) fn command_status(reaper: &Reaper, args: &[&str]) -> Result<Exit> {
        use crate::{exec::Job, handshake::Validity};
        use shellguard_protocol::{
            auth::Owner,
            pipe::{self, Message},
        };
        use std::time::Instant;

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
                start.elapsed() < 2 * slot::STARTUP,
                "missing command result"
            );
            thread::sleep(std::time::Duration::from_millis(5));
        }
    }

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
        if getuid().is_root() {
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
                let (h, _, launch_by, command, _): slot::Request<'_> =
                    postcard::from_bytes(&buf[..n])?;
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

    #[test]
    fn rejection_closes_every_received_writer() -> Result<()> {
        let (tx, rx) = pair()?;
        for (payload, count, expected) in [
            (&b"x"[..], 1, Some(0)), // unexpected FD
            (b"x", 2, None),
            (b"x", 1, Some(3)), // missing FDs
            (b"xx", 1, None),   // MSG_TRUNC
            (b"x", 24, None),   // MSG_CTRUNC
        ] {
            let (mut read, write) = io::pipe()?;
            fcntl_setfl(&read, OFlags::NONBLOCK)?;
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(24))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let fds = [write.as_fd(); 24];
            assert!(control.push(SendAncillaryMessage::ScmRights(&fds[..count])));
            sendmsg(
                &tx,
                &[IoSlice::new(payload)],
                &mut control,
                SendFlags::DONTWAIT,
            )?;
            drop(write);
            assert!(rx.recv(&mut [0], expected).is_err());
            // Parallel tests can fork with a temporary copy of the writer.
            // Allow CLOEXEC to run, then require EOF on this exact pipe.
            ensure!(
                crate::slot::readable(&read, Some(std::time::Duration::from_secs(2)))?,
                "writer still open after rejecting {count} descriptors"
            );
            assert_eq!(read.read(&mut [0])?, 0);
        }
        Ok(())
    }
}
