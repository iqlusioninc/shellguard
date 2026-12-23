//! Wait for readiness only. Keep all effects behind the live owner.
use super::{Clock, Peer, Timestamp, UdpSocket};
use anyhow::Result;
use signal_hook::{SigId, consts, flag, low_level};
use std::{
    io::{self, ErrorKind},
    os::unix::net::UnixStream,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

// A flag alone cannot interrupt a blocking poll. Install the flag first so
// a signal between the last authority check and poll also leaves a readable
// byte. The service ends on its first cancellation, so no reset is needed.
pub(super) struct Stop {
    flag: Arc<AtomicBool>,
    reader: tokio::net::UnixStream,
    writer: UnixStream,
    handlers: Vec<SigId>,
}

impl Stop {
    pub fn new() -> io::Result<Self> {
        let (reader, writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        Ok(Self {
            flag: Arc::default(),
            reader: tokio::net::UnixStream::from_std(reader)?,
            writer,
            handlers: Vec::new(),
        })
    }

    pub fn signals() -> io::Result<Self> {
        let mut stop = Self::new()?;
        for signal in [consts::SIGINT, consts::SIGTERM] {
            stop.handlers
                .push(flag::register(signal, stop.flag.clone())?);
            stop.handlers
                .push(low_level::pipe::register(signal, stop.writer.try_clone()?)?);
        }
        Ok(stop)
    }

    pub async fn revoked(&self) -> io::Result<()> {
        while !self.cancelled() {
            self.reader.readable().await?;
            match self.reader.try_read(&mut [0]) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    // A disk worker may observe a stop, but cannot reset or issue one.
    pub fn observer(&self) -> impl Fn() -> bool + use<> {
        let flag = self.flag.clone();
        move || flag.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn trigger(&self) -> io::Result<impl FnOnce() + use<>> {
        use std::io::Write;
        let flag = self.flag.clone();
        let mut writer = self.writer.try_clone()?;
        Ok(move || {
            flag.store(true, Ordering::Release);
            let _ = writer.write(&[1]);
        })
    }
}

impl Drop for Stop {
    fn drop(&mut self) {
        for id in self.handlers.drain(..) {
            low_level::unregister(id);
        }
    }
}

pub(super) async fn wait(
    clock: &Clock,
    peer: &Peer,
    udp: &UdpSocket,
    until: Option<Instant>,
) -> Result<()> {
    clock.check()?;
    let left = clock
        .lease
        .saturating_sub(clock.start.elapsed().max(clock.wall.elapsed()?));
    let expiry = Instant::now() + left;
    let until = until.map_or(expiry, |at| at.min(expiry));
    tokio::select! {
        result = crate::udp::wait(udp, peer.deadline(), Timestamp::now(), until) => result?,
        wake = clock.stop.revoked() => wake?,
    }
    clock.check()
}
