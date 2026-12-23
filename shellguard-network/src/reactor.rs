//! One readiness loop for a private TCP service. The adapter owns every
//! descriptor. A wakeup only means that an operation may now make progress.
//! The caller still checks the grant and the selected transport binding.
use super::{Clock, Peer, Timestamp, stack::LIMIT};
use anyhow::Result;
use mio::{
    Events, Interest, Poll, Token,
    event::Source,
    net::{TcpListener, TcpStream, UdpSocket},
};
use signal_hook::{SigId, consts, flag, low_level};
use std::{
    io::{self, ErrorKind},
    os::unix::net::UnixStream,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

// A flag alone cannot interrupt a blocking poll. Install the flag first so
// a signal between the last authority check and poll also leaves a readable
// byte. The service ends on its first cancellation, so no reset is needed.
pub(super) struct Stop {
    flag: Arc<AtomicBool>,
    reader: mio::net::UnixStream,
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
            reader: mio::net::UnixStream::from_std(reader),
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

    pub fn cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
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

const UDP: Token = Token(0);
const STOP: Token = Token(1);
const LISTEN: Token = Token(2);
const FIRST_HOST: usize = 3;

// Each host gets a permanent slot, like its private TCP tuple. Keep
// readiness until WouldBlock, including across a full private window or
// a handover pause. Otherwise an edge can be consumed before we can use it.
#[derive(Clone, Copy, Default)]
pub(super) struct Ready {
    pub read: bool,
    pub write: bool,
}

pub(super) struct Reactor {
    poll: Poll,
    events: Events,
    pub accept: bool,
    pub hosts: [Ready; LIMIT as usize],
}

impl Reactor {
    pub fn new(udp: &mut UdpSocket, stop: &mut Stop) -> io::Result<Self> {
        let poll = Poll::new()?;
        poll.registry().register(udp, UDP, Interest::READABLE)?;
        poll.registry()
            .register(&mut stop.reader, STOP, Interest::READABLE)?;
        Ok(Self {
            poll,
            events: Events::with_capacity(32),
            accept: false,
            hosts: [Ready::default(); LIMIT as usize],
        })
    }

    pub fn listen(&self, listener: &mut TcpListener) -> io::Result<()> {
        self.poll
            .registry()
            .register(listener, LISTEN, Interest::READABLE)
    }

    pub fn host(&self, slot: usize, stream: &mut TcpStream) -> io::Result<()> {
        self.poll.registry().register(
            stream,
            Token(FIRST_HOST + slot),
            Interest::READABLE | Interest::WRITABLE,
        )
    }

    pub fn remove(&self, source: &mut impl Source) -> io::Result<()> {
        // The poll backend can remove a descriptor when it reports HUP
        // or ERR. Retiring that relay must leave sibling connections live.
        match self.poll.registry().deregister(source) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    // Combine absolute deadlines as late as possible. Every service has a
    // finite lease even when the peer is silent and no handshake is pending.
    // A zero timeout collects new host events fairly during a busy burst.
    pub fn wait(&mut self, clock: &Clock, peer: &Peer, until: Option<Instant>) -> Result<()> {
        clock.check()?;
        let mut timeout = clock
            .lease
            .saturating_sub(clock.start.elapsed().max(clock.wall.elapsed()?));
        if let Some(at) = peer.deadline() {
            timeout = timeout
                .min(Duration::try_from(at.duration_since(Timestamp::now())).unwrap_or_default());
        }
        if let Some(at) = until {
            timeout = timeout.min(at.saturating_duration_since(Instant::now()));
        }
        match self.poll.poll(&mut self.events, Some(timeout)) {
            Ok(()) => {}
            // Return to the owner to recheck cancellation and recompute
            // the remaining time. Restarting the same timeout extends it.
            Err(e) if e.kind() == ErrorKind::Interrupted => return clock.check(),
            Err(e) => return Err(e.into()),
        }
        for event in &self.events {
            match event.token() {
                // The owner drains UDP on every turn and checks the flag
                // below. A spurious wake alone cannot grant or revoke access.
                UDP | STOP => {}
                LISTEN => self.accept = true,
                Token(token) => {
                    let ready = &mut self.hosts[token - FIRST_HOST];
                    ready.read |= event.is_readable() || event.is_read_closed() || event.is_error();
                    ready.write |=
                        event.is_writable() || event.is_write_closed() || event.is_error();
                }
            }
        }
        clock.check()
    }
}
