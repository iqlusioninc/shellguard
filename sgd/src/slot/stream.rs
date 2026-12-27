//! Dedicated stream sockets for macOS, which has no local sequenced-packet
//! sockets and attaches no credentials to a record. The supervisor creates
//! each pair and hands one end to each role before either starts.
//!
//! A record is a fixed header and a body in one `sendmsg` call:
//!
//! ```text
//! body length: u32 BE | descriptor count: u8 | body
//! ```
//!
//! Descriptors travel with the header. [`Channel::recv`] takes exactly one
//! record and fails closed on a short, oversized or late one. It checks the
//! peer process against its audit token before trusting the first record,
//! and [`Channel::send`] does so again before releasing any descriptor.

use anyhow::{Result, ensure};
use rustix::{
    io::{Errno, FdFlags, fcntl_setfd},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketType, getsockname, recvmsg,
        sendmsg,
        sockopt::{set_socket_recv_buffer_size, set_socket_send_buffer_size, socket_type},
    },
};
use std::{
    cell::Cell,
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    time::{Duration, Instant},
};

const MAX_FDS: usize = 3;
// A single control message can never carry more than this on macOS. Accept
// all of them, or the kernel would leave the excess open in this process.
const KERNEL_FDS: usize = 512;
const HEADER: usize = 5;
// One sender writes a whole record at once. Waiting longer means a fault.
const RECORD_TIMEOUT: Duration = Duration::from_secs(1);
// Leave room for the largest record, so that a send never blocks.
const BUFFER: usize = 2 * super::MAX_RECORD;

/// Effective and real UID and GID of the process that last used the peer
/// socket. The layout matches `audit_token_to_euid` and its siblings.
#[cfg(target_os = "macos")]
fn peer_ids(fd: BorrowedFd<'_>) -> Result<([u32; 2], [u32; 2])> {
    use anyhow::Context;
    use nix_token::sys::socket::{getsockopt, sockopt::LocalPeerToken};
    let token = getsockopt(&fd, LocalPeerToken).context("identify the slot peer")?;
    let [_, euid, egid, ruid, rgid, ..] = token.val;
    Ok(([euid, ruid], [egid, rgid]))
}

/// Linux only runs the framing tests. This names the creator of the pair.
#[cfg(target_os = "linux")]
fn peer_ids(fd: BorrowedFd<'_>) -> Result<([u32; 2], [u32; 2])> {
    let peer = rustix::net::sockopt::socket_peercred(fd)?;
    Ok(([peer.uid.as_raw(); 2], [peer.gid.as_raw(); 2]))
}

/// A supervisor-provided socket and the expected peer's UID and primary GID.
pub(super) struct Channel {
    socket: OwnedFd,
    peer_uid: u32,
    peer_gid: u32,
    verified: Cell<bool>,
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
            getsockname(&fd)?.address_family() == AddressFamily::UNIX
                && socket_type(&fd)? == SocketType::STREAM,
            "expected connected Unix stream socket"
        );
        set_socket_recv_buffer_size(&fd, BUFFER)?;
        set_socket_send_buffer_size(&fd, BUFFER)?;
        Ok(Self {
            socket: fd,
            peer_uid,
            peer_gid,
            verified: Cell::new(false),
        })
    }

    pub(super) fn peer_uid(&self) -> u32 {
        self.peer_uid
    }

    pub(super) fn peer_gid(&self) -> u32 {
        self.peer_gid
    }

    fn check_peer(&self) -> Result<()> {
        let (uids, gids) = peer_ids(self.as_fd())?;
        ensure!(
            uids == [self.peer_uid; 2] && gids == [self.peer_gid; 2],
            "unexpected slot credentials"
        );
        self.verified.set(true);
        Ok(())
    }

    pub(super) fn send(&self, data: &[u8], fds: &[BorrowedFd<'_>]) -> Result<()> {
        ensure!(
            !data.is_empty() && data.len() <= super::MAX_RECORD && fds.len() <= MAX_FDS,
            "invalid slot record"
        );
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() {
            // Reads and writes on this socket never change who holds the
            // other end. Still require a live peer in the expected role.
            self.check_peer()?;
            ensure!(
                control.push(SendAncillaryMessage::ScmRights(fds)),
                "slot control buffer full"
            );
        }
        let mut header = [0; HEADER];
        header[..4].copy_from_slice(&(data.len() as u32).to_be_bytes());
        header[4] = fds.len() as u8;
        // Even a short successful send must never be retried as a new launch.
        let sent = sendmsg(
            self,
            &[IoSlice::new(&header), IoSlice::new(data)],
            &mut control,
            SendFlags::DONTWAIT,
        )?;
        ensure!(sent == HEADER + data.len(), "short slot send");
        Ok(())
    }

    /// Fill `buf`, collecting every descriptor that arrives on the way.
    fn fill(&self, buf: &mut [u8], fds: &mut Vec<OwnedFd>, end: Instant) -> Result<()> {
        let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(KERNEL_FDS))];
        let mut done = 0;
        while done < buf.len() {
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let msg = match recvmsg(
                self,
                &mut [IoSliceMut::new(&mut buf[done..])],
                &mut control,
                RecvFlags::DONTWAIT,
            ) {
                Ok(msg) => msg,
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => {
                    let left = end.saturating_duration_since(Instant::now());
                    ensure!(
                        super::readable(self, Some(left))? && !left.is_zero(),
                        "incomplete slot record"
                    );
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let mut unexpected = false;
            for item in control.drain() {
                match item {
                    RecvAncillaryMessage::ScmRights(rights) => fds.extend(rights),
                    _ => unexpected = true,
                }
            }
            // This process never spawns while a slot is open, so nothing can
            // inherit a descriptor before this.
            for fd in &*fds {
                fcntl_setfd(fd, FdFlags::CLOEXEC)?;
            }
            ensure!(
                !unexpected && !msg.flags.contains(ReturnFlags::CTRUNC),
                "unexpected slot control data"
            );
            ensure!(msg.bytes != 0, "empty record or closed slot socket");
            done += msg.bytes;
        }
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
        let end = Instant::now() + RECORD_TIMEOUT;
        let mut fds = Vec::new();
        let mut header = [0; HEADER];
        self.fill(&mut header, &mut fds, end)?;
        // The peer waits for a reply to its first record, so it still runs.
        // A later exit report can outlive the process that sent it.
        if !self.verified.get() {
            self.check_peer()?;
        }
        let [a, b, c, d, count] = header;
        let len = u32::from_be_bytes([a, b, c, d]) as usize;
        ensure!(len != 0, "empty slot record");
        ensure!(len <= buf.len(), "truncated slot record");
        let attached = fds.len();
        self.fill(&mut buf[..len], &mut fds, end)?;
        // A worker can receive either a PTY or a set of child pipe ends.
        // The caller must match the exact count to the decoded launch kind.
        let count_ok = match expected_fds {
            Some(expected) => attached == expected,
            None => matches!(attached, 1 | 3),
        };
        ensure!(
            count_ok && attached == usize::from(count) && fds.len() == attached,
            "unexpected slot control data"
        );
        Ok((len, fds))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use rustix::{
        io::fcntl_getfd,
        net::{SocketFlags, send, socketpair},
        process::{getgid, getuid},
    };
    use std::io::{self, Read};

    fn raw(kind: SocketType) -> Result<(OwnedFd, OwnedFd)> {
        let (a, b) = socketpair(AddressFamily::UNIX, kind, SocketFlags::empty(), None)?;
        fcntl_setfd(&a, FdFlags::CLOEXEC)?;
        fcntl_setfd(&b, FdFlags::CLOEXEC)?;
        Ok((a, b))
    }

    pub(in crate::slot) fn pair() -> Result<(Channel, Channel)> {
        let (a, b) = raw(SocketType::STREAM)?;
        let channel = |fd| Channel::new(fd, getuid().as_raw(), getgid().as_raw());
        Ok((channel(a)?, channel(b)?))
    }

    #[test]
    fn rejects_unprovisioned_channels() -> Result<()> {
        let (a, _b) = raw(SocketType::DGRAM)?;
        assert!(Channel::new(a, 1, 1).is_err());
        let udp = std::net::UdpSocket::bind("127.0.0.1:0")?;
        assert!(Channel::new(udp.into(), 1, 1).is_err());
        Ok(())
    }

    #[test]
    fn records_keep_their_boundaries_and_descriptors() -> Result<()> {
        let (tx, rx) = pair()?;
        let (_read, write) = io::pipe()?;
        let mut data = [0; 4];
        tx.send(b"one", &[write.as_fd()])?;
        tx.send(b"two", &[])?;
        tx.send(b"fds", &[write.as_fd(); 3])?;
        for (text, expected, count) in [(b"one", None, 1), (b"two", Some(0), 0), (b"fds", None, 3)]
        {
            let (len, fds) = rx.recv(&mut data, expected)?;
            assert_eq!((&data[..len], fds.len()), (&text[..], count));
            for fd in fds {
                assert!(fcntl_getfd(fd)?.contains(FdFlags::CLOEXEC));
            }
        }
        // The largest record fits without a reader on the other side.
        let large = vec![7; super::super::MAX_RECORD];
        tx.send(&large, &[write.as_fd(); 3])?;
        let mut received = vec![0; large.len()];
        assert_eq!(rx.recv(&mut received, None)?.0, large.len());
        assert_eq!(received, large);
        assert!(tx.send(&[0; super::super::MAX_RECORD + 1], &[]).is_err());
        drop(tx);
        assert!(rx.recv(&mut data, Some(0)).is_err());
        Ok(())
    }

    #[test]
    fn the_wrong_role_gets_neither_records_nor_descriptors() -> Result<()> {
        let (_read, write) = io::pipe()?;
        for (uid, gid) in [(1, 0), (0, 1)] {
            let (mut tx, mut rx) = pair()?;
            tx.peer_uid ^= uid;
            tx.peer_gid ^= gid;
            assert!(tx.send(b"x", &[write.as_fd()]).is_err());
            tx.send(b"x", &[])?;
            rx.peer_uid ^= uid;
            rx.peer_gid ^= gid;
            assert!(rx.recv(&mut [0; 4], Some(0)).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejection_closes_every_received_writer() -> Result<()> {
        // The body length, the claimed and the actual number of descriptors.
        for (len, claimed, count, expected) in [
            (1u32, 1u8, 1, Some(0)), // unexpected FD
            (1, 2, 2, None),
            (1, 1, 1, Some(3)), // missing FDs
            (1, 3, 1, None),    // wrong claim
            (9, 1, 1, None),    // longer than the buffer
            (0, 1, 1, None),
            (2, 1, 1, None), // body never completes
            (1, 24, 24, None),
        ] {
            let (tx, rx) = pair()?;
            let (mut read, write) = io::pipe()?;
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(24))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let fds = [write.as_fd(); 24];
            assert!(control.push(SendAncillaryMessage::ScmRights(&fds[..count])));
            let mut record = len.to_be_bytes().to_vec();
            record.extend([claimed, b'x']);
            sendmsg(
                &tx,
                &[IoSlice::new(&record)],
                &mut control,
                SendFlags::DONTWAIT,
            )?;
            drop(write);
            assert!(rx.recv(&mut [0; 4], expected).is_err());
            // Parallel tests can fork with a temporary copy of the writer.
            ensure!(
                crate::slot::readable(&read, Some(Duration::from_secs(2)))?,
                "writer still open after rejecting {count} descriptors"
            );
            assert_eq!(read.read(&mut [0])?, 0);
        }
        Ok(())
    }

    #[test]
    fn descriptors_attached_to_the_body_are_rejected() -> Result<()> {
        let (tx, rx) = pair()?;
        let (_read, write) = io::pipe()?;
        send(&tx, &[0, 0, 0, 1, 0], SendFlags::DONTWAIT)?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = [write.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        sendmsg(
            &tx,
            &[IoSlice::new(b"x")],
            &mut control,
            SendFlags::DONTWAIT,
        )?;
        assert!(rx.recv(&mut [0; 4], Some(0)).is_err());
        Ok(())
    }
}
