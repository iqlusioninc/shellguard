//! Target-UID worker that owns all TCP sockets for one port-forwarding tunnel.
//!
//! The listener never calls `connect()` or `bind()` directly. It spawns a
//! fresh copy of `sgd tunnel-worker` with a private Unix socket on fd 0.
//! Closing the control socket or expiring the certificate tears down every
//! socket in the worker.

use crate::{handshake::Validity, worker};
use anyhow::{Result, anyhow, ensure};
use nix::poll::{PollFd, PollFlags, poll};
use serde::{Deserialize, Serialize};
use shellguard_protocol::tunnel::{
    DEFAULT_STREAM_WINDOW, ForwardKind, ForwardRequest, MAX_STREAMS, MAX_TUNNEL_DATA, OpenError,
};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    ops::Range,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::UnixStream,
    },
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const MAX_FRAME: usize = 64 * 1024;
const READY: u8 = 1;
const FAILED: u8 = 2;

#[derive(Serialize, Deserialize)]
struct WorkerInit {
    request: ForwardRequest,
    validity: Range<u64>,
}

/// Listener-to-worker commands for one tunnel.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ToWorker {
    Open(u32),
    Data(u32, Vec<u8>),
    Credit(u32, u32),
    Fin(u32),
    Reset(u32),
}

/// Worker-to-listener events for one tunnel.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum FromWorker {
    Opened(u32),
    OpenFailed(u32, OpenError),
    Accepted(u32),
    Data(u32, Vec<u8>),
    Written(u32, u32),
    Fin(u32),
    Reset(u32),
}

fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; 4 + MAX_FRAME];
    let len = postcard::to_slice(value, &mut buf[4..])
        .map_err(|e| anyhow!("encode tunnel worker frame: {e}"))?
        .len();
    buf[..4].copy_from_slice(&(len as u32).to_be_bytes());
    buf.truncate(4 + len);
    Ok(buf)
}

struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn read_from(&mut self, stream: &mut UnixStream) -> Result<bool> {
        let mut tmp = [0u8; 8192];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => return Ok(true),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn next_frame<T: for<'de> Deserialize<'de>>(&mut self) -> Result<Option<T>> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        ensure!(
            (1..=MAX_FRAME).contains(&len),
            "invalid worker frame length"
        );
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let payload = &self.buf[4..4 + len];
        let (msg, trailing) = postcard::take_from_bytes::<T>(payload)
            .map_err(|e| anyhow!("decode tunnel worker frame: {e}"))?;
        ensure!(trailing.is_empty(), "trailing bytes in worker frame");
        self.buf.drain(..4 + len);
        Ok(Some(msg))
    }
}

struct FrameWriter {
    queue: VecDeque<Vec<u8>>,
    offset: usize,
}

impl FrameWriter {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            offset: 0,
        }
    }

    fn push<T: Serialize>(&mut self, msg: &T) -> Result<()> {
        self.queue.push_back(encode_frame(msg)?);
        Ok(())
    }

    fn has_pending(&self) -> bool {
        !self.queue.is_empty()
    }

    fn flush(&mut self, stream: &mut UnixStream) -> Result<()> {
        while let Some(front) = self.queue.front() {
            match stream.write(&front[self.offset..]) {
                Ok(0) => anyhow::bail!("worker control channel closed"),
                Ok(n) => {
                    self.offset += n;
                    if self.offset >= front.len() {
                        self.queue.pop_front();
                        self.offset = 0;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

/// Listener-side handle to one running tunnel worker process.
pub(crate) struct TunnelWorkerHandle {
    worker: worker::Process,
    reader: FrameReader,
    writer: FrameWriter,
}

impl TunnelWorkerHandle {
    pub fn start(
        reaper: &worker::Reaper,
        request: ForwardRequest,
        grant: &Validity,
    ) -> Result<Option<Self>> {
        let mut cmd = worker::reexec("tunnel-worker")?;
        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        crate::terminal::configure(&mut cmd)?;

        let init = encode_frame(&WorkerInit {
            request,
            validity: grant.0.clone(),
        })?;
        let mut proc = reaper.start(cmd)?;
        proc.control.set_nonblocking(false)?;
        proc.control
            .set_read_timeout(Some(Duration::from_secs(2)))?;
        proc.control
            .set_write_timeout(Some(Duration::from_secs(2)))?;
        proc.control.write_all(&init)?;

        let mut status = [0u8; 1];
        match proc.control.read_exact(&mut status) {
            Ok(()) if status == [READY] => {}
            Ok(()) if status == [FAILED] => return Ok(None),
            _ => return Ok(None),
        }
        proc.control.set_read_timeout(None)?;
        proc.control.set_write_timeout(None)?;
        proc.control.set_nonblocking(true)?;
        Ok(Some(Self {
            worker: proc,
            reader: FrameReader::new(),
            writer: FrameWriter::new(),
        }))
    }

    pub fn control_fd(&self) -> BorrowedFd<'_> {
        self.worker.control.as_fd()
    }

    pub fn send(&mut self, msg: &ToWorker) -> Result<()> {
        self.writer.push(msg)?;
        self.flush()
    }

    pub fn flush(&mut self) -> Result<()> {
        self.writer.flush(&mut self.worker.control)
    }

    pub fn recv_all(&mut self) -> Result<Option<Vec<FromWorker>>> {
        let eof = self.reader.read_from(&mut self.worker.control)?;
        let mut out = Vec::new();
        while let Some(msg) = self.reader.next_frame::<FromWorker>()? {
            out.push(msg);
        }
        if eof && out.is_empty() {
            return Ok(None);
        }
        Ok(Some(out))
    }
}

struct WorkerStream {
    tcp: TcpStream,
    write_buf: VecDeque<u8>,
    read_fin_sent: bool,
    write_fin_pending: bool,
    write_shut: bool,
    remote_credit: u32,
}

impl WorkerStream {
    fn new(tcp: TcpStream) -> Result<Self> {
        tcp.set_nonblocking(true)?;
        let _ = tcp.set_nodelay(true);
        Ok(Self {
            tcp,
            write_buf: VecDeque::new(),
            read_fin_sent: false,
            write_fin_pending: false,
            write_shut: false,
            remote_credit: DEFAULT_STREAM_WINDOW,
        })
    }
}

/// Entry point for `sgd tunnel-worker`. Reads `WorkerInit` from fd 0 and
/// proxies TCP connections until control EOF or certificate expiry.
pub fn run() -> Result<()> {
    let mut control = UnixStream::from(worker::control()?.as_fd().try_clone_to_owned()?);
    worker::close_on_exec()?;

    let mut len_buf = [0u8; 4];
    control.read_exact(&mut len_buf)?;
    let init_len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        (1..=MAX_FRAME).contains(&init_len),
        "invalid tunnel init length"
    );
    let mut init_buf = vec![0u8; init_len];
    control.read_exact(&mut init_buf)?;
    let (init, trailing) = postcard::take_from_bytes::<WorkerInit>(&init_buf)
        .map_err(|e| anyhow!("decode tunnel init: {e}"))?;
    ensure!(
        trailing.is_empty() && init.request.valid(),
        "invalid tunnel init"
    );

    let validity = Validity(init.validity);
    if !validity.live() {
        let _ = control.write_all(&[FAILED]);
        return Ok(());
    }

    let listener = match init.request.kind {
        ForwardKind::Remote { bind } => match TcpListener::bind(SocketAddr::from(bind)) {
            Ok(l) => {
                if l.set_nonblocking(true).is_err() {
                    let _ = control.write_all(&[FAILED]);
                    return Ok(());
                }
                Some(l)
            }
            Err(_) => {
                let _ = control.write_all(&[FAILED]);
                return Ok(());
            }
        },
        ForwardKind::Local { .. } => None,
    };

    control.write_all(&[READY])?;
    control.set_nonblocking(true)?;

    let max_streams = usize::from(init.request.max_streams).clamp(1, MAX_STREAMS);
    let mut reader = FrameReader::new();
    let mut writer = FrameWriter::new();
    let mut streams: BTreeMap<u32, WorkerStream> = BTreeMap::new();
    let mut next_remote_id = 1u32;
    let (dial_tx, dial_rx) = mpsc::channel::<(u32, io::Result<TcpStream>)>();
    let mut dialing = 0usize;

    loop {
        if !validity.live() {
            break;
        }

        // Complete any finished outbound TCP dials (for -L).
        while let Ok((id, res)) = dial_rx.try_recv() {
            dialing = dialing.saturating_sub(1);
            match res {
                Ok(tcp) => match WorkerStream::new(tcp) {
                    Ok(ws) => {
                        streams.insert(id, ws);
                        writer.push(&FromWorker::Opened(id))?;
                    }
                    Err(_) => {
                        writer.push(&FromWorker::OpenFailed(id, OpenError::IoError))?;
                    }
                },
                Err(e) => {
                    let reason = if e.kind() == ErrorKind::ConnectionRefused {
                        OpenError::Refused
                    } else {
                        OpenError::IoError
                    };
                    writer.push(&FromWorker::OpenFailed(id, reason))?;
                }
            }
        }

        // Accept new connections on remote listener (for -R).
        if let Some(ref l) = listener {
            while streams.len() < max_streams {
                match l.accept() {
                    Ok((tcp, _)) => {
                        let id = next_remote_id;
                        next_remote_id = next_remote_id.checked_add(1).unwrap_or(1);
                        if let Ok(ws) = WorkerStream::new(tcp) {
                            streams.insert(id, ws);
                            writer.push(&FromWorker::Accepted(id))?;
                        }
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        break;
                    }
                    Err(_) => break,
                }
            }
        }

        // Read commands from listener.
        let eof = reader.read_from(&mut control)?;
        while let Some(cmd) = reader.next_frame::<ToWorker>()? {
            match cmd {
                ToWorker::Open(id) => {
                    let ForwardKind::Local { target } = init.request.kind else {
                        writer.push(&FromWorker::OpenFailed(id, OpenError::PolicyDenied))?;
                        continue;
                    };
                    if streams.len() + dialing >= max_streams {
                        writer.push(&FromWorker::OpenFailed(id, OpenError::LimitReached))?;
                        continue;
                    }
                    let tx = dial_tx.clone();
                    let addr = SocketAddr::from(target);
                    dialing += 1;
                    let _ = thread::Builder::new().spawn(move || {
                        let res = TcpStream::connect_timeout(&addr, Duration::from_secs(5));
                        let _ = tx.send((id, res));
                    });
                }
                ToWorker::Data(id, data) => {
                    if let Some(ws) = streams.get_mut(&id) {
                        ws.write_buf.extend(data);
                    }
                }
                ToWorker::Credit(id, add) => {
                    if let Some(ws) = streams.get_mut(&id) {
                        ws.remote_credit = ws
                            .remote_credit
                            .saturating_add(add)
                            .min(DEFAULT_STREAM_WINDOW);
                    }
                }
                ToWorker::Fin(id) => {
                    if let Some(ws) = streams.get_mut(&id) {
                        ws.write_fin_pending = true;
                    }
                }
                ToWorker::Reset(id) => {
                    streams.remove(&id);
                }
            }
        }
        if eof {
            break;
        }

        // Pump active TCP streams without blocking on any single slow peer.
        let mut to_remove = Vec::new();
        let mut read_buf = [0u8; MAX_TUNNEL_DATA];
        for (&id, ws) in &mut streams {
            // Write pending bytes to TCP.
            let mut written_this_turn = 0u32;
            while !ws.write_buf.is_empty() {
                let (head, _) = ws.write_buf.as_slices();
                match ws.tcp.write(head) {
                    Ok(0) => {
                        writer.push(&FromWorker::Reset(id))?;
                        to_remove.push(id);
                        break;
                    }
                    Ok(n) => {
                        ws.write_buf.drain(..n);
                        written_this_turn = written_this_turn.saturating_add(n as u32);
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        break;
                    }
                    Err(_) => {
                        writer.push(&FromWorker::Reset(id))?;
                        to_remove.push(id);
                        break;
                    }
                }
            }
            if to_remove.last() == Some(&id) {
                continue;
            }
            if written_this_turn > 0 {
                writer.push(&FromWorker::Written(id, written_this_turn))?;
            }
            if ws.write_fin_pending && ws.write_buf.is_empty() && !ws.write_shut {
                let _ = ws.tcp.shutdown(std::net::Shutdown::Write);
                ws.write_shut = true;
            }

            // Read from TCP when listener has room/credit.
            if !ws.read_fin_sent && ws.remote_credit > 0 {
                for _ in 0..4 {
                    match ws.tcp.read(&mut read_buf) {
                        Ok(0) => {
                            ws.read_fin_sent = true;
                            writer.push(&FromWorker::Fin(id))?;
                            break;
                        }
                        Ok(n) => {
                            ws.remote_credit = ws.remote_credit.saturating_sub(n as u32);
                            writer.push(&FromWorker::Data(id, read_buf[..n].to_vec()))?;
                            if ws.remote_credit == 0 {
                                break;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::WouldBlock | ErrorKind::Interrupted
                            ) =>
                        {
                            break;
                        }
                        Err(_) => {
                            writer.push(&FromWorker::Reset(id))?;
                            to_remove.push(id);
                            break;
                        }
                    }
                }
            }

            if ws.read_fin_sent && ws.write_shut {
                to_remove.push(id);
            }
        }
        for id in to_remove {
            streams.remove(&id);
        }

        if writer.has_pending() {
            writer.flush(&mut control)?;
        }

        // Wait briefly for socket or control readiness.
        let mut fds = Vec::with_capacity(2 + streams.len());
        let mut ctrl_flags = PollFlags::POLLIN;
        if writer.has_pending() {
            ctrl_flags |= PollFlags::POLLOUT;
        }
        fds.push(PollFd::new(control.as_fd(), ctrl_flags));
        if let Some(ref l) = listener {
            fds.push(PollFd::new(l.as_fd(), PollFlags::POLLIN));
        }
        for ws in streams.values() {
            let mut flags = PollFlags::empty();
            if !ws.read_fin_sent && ws.remote_credit > 0 {
                flags |= PollFlags::POLLIN;
            }
            if !ws.write_buf.is_empty() {
                flags |= PollFlags::POLLOUT;
            }
            if !flags.is_empty() {
                fds.push(PollFd::new(ws.tcp.as_fd(), flags));
            }
        }
        let _ = Instant::now();
        let _ = poll(&mut fds, 5u16);
    }
    Ok(())
}
