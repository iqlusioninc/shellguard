//! Local per-host WireGuard transport multiplexer (`sg mux`).
//!
//! One `sg mux` process owns the single UDP [`Link`] for a paired peer and
//! exposes a `0600` `AF_UNIX` socket verified with `SO_PEERCRED` (same UID
//! only). Separate `sg`, `sg cp`, and `sg forward` invocations still perform
//! their own SSH-signed logins and own independent `Scope` + `HandoverKey`
//! state over the shared WireGuard transport.

use crate::client::Shutdown;
use anyhow::{Context, Result, anyhow, bail, ensure};
use nix::{
    poll::{PollFd, PollFlags, poll},
    unistd::Uid,
};
use rustix::{
    fs::{Mode, OFlags, chmod, mkdirat, openat},
    net::sockopt::socket_peercred,
};
use serde::{Deserialize, Serialize};
use shellguard_protocol::{Delivery, Hash, Id, Link, MAX_PAYLOAD, Msg, parse_all};
use std::{
    collections::{BTreeMap, VecDeque},
    env, fs,
    io::{ErrorKind, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::{UnixListener, UnixStream},
    },
    path::{Component, Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

const MAX_MUX_FRAME: usize = MAX_PAYLOAD + 256;
const MAX_CLIENTS: usize = 32;
const MAX_ROUTES: usize = 512;

/// Derive a stable, private socket path for one config directory and host.
pub(crate) fn default_socket_path(dir: &Path, target: &str) -> PathBuf {
    use std::hash::{Hash as _, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    dir.hash(&mut hasher);
    target.hash(&mut hasher);
    let tag = hasher.finish();
    let base = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .map(|p| p.join("shellguard"))
        .unwrap_or_else(|| dir.to_owned());
    base.join(format!("mux-{tag:016x}.sock"))
}

#[derive(Serialize, Deserialize)]
enum MuxDelivery {
    Sent(Hash),
    Retry,
    BindingChanged,
}

/// Metadata for one registered port-forwarding tunnel on `sg mux`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ForwardInfo {
    pub id: u64,
    pub description: String,
}

/// Snapshot returned by `sg mux status`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct StatusInfo {
    pub pid: u32,
    pub connected: bool,
    pub clients: usize,
    pub forwards: usize,
}

#[derive(Serialize, Deserialize)]
enum MuxReq {
    Send {
        expected: Option<Hash>,
        bytes: Vec<u8>,
    },
    QueryBinding,
    RegisterForward {
        scope_id: Id,
        description: String,
    },
    UnregisterForward {
        scope_id: Id,
    },
    ListForwards,
    CloseForward {
        id: Option<u64>,
    },
    Status,
    Stop,
}

#[derive(Serialize, Deserialize)]
enum MuxResp {
    Delivered(MuxDelivery),
    Packet(Hash, Vec<u8>),
    Binding(Option<Hash>),
    Forwards(Vec<ForwardInfo>),
    ClosedCount(usize),
    CloseForward(Id),
    Status(StatusInfo),
    Ack,
    Stopped,
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; 4 + MAX_MUX_FRAME];
    let len = postcard::to_slice(value, &mut buf[4..])
        .map_err(|e| anyhow!("encode mux frame: {e}"))?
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
        let mut tmp = [0u8; 4096];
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
        ensure!((1..=MAX_MUX_FRAME).contains(&len), "invalid mux frame size");
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let (msg, trailing) = postcard::take_from_bytes::<T>(&self.buf[4..4 + len])
            .map_err(|e| anyhow!("decode mux frame: {e}"))?;
        ensure!(trailing.is_empty(), "trailing bytes in mux frame");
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
        self.queue.push_back(encode(msg)?);
        Ok(())
    }

    fn flush(&mut self, stream: &mut UnixStream) -> Result<()> {
        while let Some(front) = self.queue.front() {
            match stream.write(&front[self.offset..]) {
                Ok(0) => bail!("mux socket closed"),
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

fn ensure_private_parent(socket_path: &Path) -> Result<()> {
    let parent = socket_path
        .parent()
        .context("mux socket path missing parent directory")?;
    if !parent.as_os_str().is_empty() && !parent.exists() {
        fs::create_dir_all(parent)?;
        chmod(parent, Mode::from_raw_mode(0o700))?;
    }
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let anchor = if parent.is_absolute() { "/" } else { "." };
    let mut cur = openat(rustix::fs::CWD, anchor, dir_flags, Mode::empty())?;
    for comp in parent.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => cur = openat(&cur, "..", dir_flags, Mode::empty())?,
            Component::Normal(seg) => {
                match mkdirat(&cur, seg, Mode::from_raw_mode(0o700)) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                cur = openat(&cur, seg, dir_flags | OFlags::NOFOLLOW, Mode::empty())?;
            }
            _ => bail!("unsupported mux directory component"),
        }
    }
    let st = rustix::fs::fstat(&cur)?;
    let me = Uid::effective().as_raw();
    ensure!(
        st.st_uid == me && (st.st_mode & 0o077 == 0),
        "mux directory {} must be owned by current user with 0700 permissions",
        parent.display()
    );
    Ok(())
}

fn remove_stale_socket(socket_path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(meta) = fs::symlink_metadata(socket_path) else {
        return Ok(());
    };
    ensure!(
        meta.file_type().is_socket() && meta.uid() == Uid::effective().as_raw(),
        "refusing to replace non-socket or foreign file at {}",
        socket_path.display()
    );
    match UnixStream::connect(socket_path) {
        Ok(_) => bail!("mux socket {} is already active", socket_path.display()),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            fs::remove_file(socket_path)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

struct SocketUnlinkGuard<'a>(&'a Path);

impl Drop for SocketUnlinkGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

struct ClientConn {
    stream: UnixStream,
    reader: FrameReader,
    writer: FrameWriter,
}

#[derive(Default)]
struct Routes {
    pings: BTreeMap<Id, u64>,
    attempts: BTreeMap<Id, u64>,
    uploads: BTreeMap<Id, u64>,
    attachments: BTreeMap<Id, u64>,
}

impl Routes {
    fn register_outbound(&mut self, client_id: u64, msg: &Msg<'_>) {
        match msg {
            Msg::Ping(id) => {
                if self.pings.len() >= MAX_ROUTES {
                    self.pings.clear();
                }
                self.pings.insert(*id, client_id);
            }
            Msg::Hello(attempt, ..) | Msg::MoveHello(attempt) => {
                if self.attempts.len() >= MAX_ROUTES {
                    self.attempts.clear();
                }
                self.attempts.insert(*attempt, client_id);
            }
            Msg::JobPart(_, upload, ..) => {
                if self.uploads.len() >= MAX_ROUTES {
                    self.uploads.clear();
                }
                self.uploads.insert(*upload, client_id);
            }
            _ => {}
        }
    }

    fn route_inbound(&mut self, msg: &Msg<'_>) -> Option<u64> {
        match msg {
            Msg::Pong(id) => self.pings.remove(id),
            Msg::Challenge(attempt, _)
            | Msg::ProofAck(attempt, _)
            | Msg::Login(attempt, _)
            | Msg::MoveChallenge(attempt, _)
            | Msg::Moved(attempt, ..) => self.attempts.get(attempt).copied(),
            Msg::Welcome(attempt, attachment_id, ..) => {
                let owner = self.attempts.get(attempt).copied()?;
                self.attachments.insert(*attachment_id, owner);
                Some(owner)
            }
            Msg::JobAck(_, upload, ..) => self.uploads.get(upload).copied(),
            Msg::Input(scope, ..)
            | Msg::Resize(scope, ..)
            | Msg::Ack(scope, _)
            | Msg::Pull(scope, _)
            | Msg::Frame(scope, _)
            | Msg::Current(scope)
            | Msg::Close(scope)
            | Msg::Closed(scope, _)
            | Msg::Detach(scope)
            | Msg::Detached(scope)
            | Msg::Unavailable(scope)
            | Msg::Pipe(scope, _)
            | Msg::Observe(scope, _)
            | Msg::Signals(scope, _)
            | Msg::SignalsAck(scope, _)
            | Msg::Tunnel(scope, _)
            | Msg::Control(scope, _) => self.attachments.get(&scope.id).copied(),
            _ => None,
        }
    }

    fn remove_client(&mut self, client_id: u64) {
        self.pings.retain(|_, v| *v != client_id);
        self.attempts.retain(|_, v| *v != client_id);
        self.uploads.retain(|_, v| *v != client_id);
        self.attachments.retain(|_, v| *v != client_id);
    }
}

/// Run the local transport multiplexer loop until stopped or signaled.
pub fn serve(mut link: Link, socket_path: &Path) -> Result<()> {
    let shutdown = Shutdown::listen()?;
    ensure_private_parent(socket_path)?;
    remove_stale_socket(socket_path)?;
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("bind mux socket {}", socket_path.display()))?;
    chmod(socket_path, Mode::from_raw_mode(0o600))?;
    let _unlink = SocketUnlinkGuard(socket_path);
    listener.set_nonblocking(true)?;

    let me = Uid::effective().as_raw();
    let mut clients: BTreeMap<u64, ClientConn> = BTreeMap::new();
    let mut next_id = 1u64;
    let mut next_fwd_id = 1u64;
    let mut forwards: BTreeMap<u64, (u64, Id, String)> = BTreeMap::new();
    let mut routes = Routes::default();
    let mut last_binding: Option<Hash> = link.sending_binding();

    loop {
        if shutdown.check().is_err() {
            return Ok(());
        }
        link.tick()?;

        let cur_binding = link.sending_binding();
        if cur_binding != last_binding {
            last_binding = cur_binding;
            for conn in clients.values_mut() {
                let _ = conn.writer.push(&MuxResp::Binding(cur_binding));
                let _ = conn.writer.flush(&mut conn.stream);
            }
        }

        // Accept new local clients (same UID only).
        while clients.len() < MAX_CLIENTS {
            match listener.accept() {
                Ok((stream, _)) => {
                    let cred = match socket_peercred(&stream) {
                        Ok(c) => c,
                        Err(_) => continue,
                    };
                    if cred.uid.as_raw() != me {
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err() {
                        continue;
                    }
                    let id = next_id;
                    next_id += 1;
                    let mut conn = ClientConn {
                        stream,
                        reader: FrameReader::new(),
                        writer: FrameWriter::new(),
                    };
                    let _ = conn.writer.push(&MuxResp::Binding(cur_binding));
                    let _ = conn.writer.flush(&mut conn.stream);
                    clients.insert(id, conn);
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    break;
                }
                Err(_) => break,
            }
        }

        // Route inbound WireGuard packets to their owning local client.
        for _ in 0..64 {
            let Some((binding, packet)) = link.recv()? else {
                break;
            };
            let Some(msg) = parse_all(&packet) else {
                continue;
            };
            if let Some(target_id) = routes.route_inbound(&msg)
                && let Some(conn) = clients.get_mut(&target_id)
            {
                let _ = conn.writer.push(&MuxResp::Packet(binding, packet.to_vec()));
                let _ = conn.writer.flush(&mut conn.stream);
            }
        }

        // Service local client requests.
        let mut dead = Vec::new();
        let mut pending_closes: Vec<(u64, Id)> = Vec::new();
        let mut stop_now = false;
        let ids: Vec<u64> = clients.keys().copied().collect();
        let client_count = clients.len();
        for cid in ids {
            let Some(conn) = clients.get_mut(&cid) else {
                continue;
            };
            let eof = match conn.reader.read_from(&mut conn.stream) {
                Ok(eof) => eof,
                Err(_) => {
                    dead.push(cid);
                    continue;
                }
            };
            loop {
                let req = match conn.reader.next_frame::<MuxReq>() {
                    Ok(Some(r)) => r,
                    Ok(None) => break,
                    Err(_) => {
                        dead.push(cid);
                        break;
                    }
                };
                match req {
                    MuxReq::Send { expected, bytes } => {
                        let res = match parse_all(&bytes) {
                            Some(msg) => {
                                routes.register_outbound(cid, &msg);
                                match expected {
                                    Some(b) => msg.send_on(&mut link, b),
                                    None => Ok(msg
                                        .send(&mut link)?
                                        .map_or(Delivery::Retry, Delivery::Sent)),
                                }
                            }
                            None => Ok(Delivery::Retry),
                        };
                        let d = match res {
                            Ok(Delivery::Sent(h)) => MuxDelivery::Sent(h),
                            Ok(Delivery::Retry) => MuxDelivery::Retry,
                            Ok(Delivery::BindingChanged) => MuxDelivery::BindingChanged,
                            Err(_) => MuxDelivery::Retry,
                        };
                        let _ = conn.writer.push(&MuxResp::Delivered(d));
                    }
                    MuxReq::QueryBinding => {
                        let _ = conn.writer.push(&MuxResp::Binding(link.sending_binding()));
                    }
                    MuxReq::RegisterForward {
                        scope_id,
                        description,
                    } => {
                        let fid = next_fwd_id;
                        next_fwd_id += 1;
                        forwards.insert(fid, (cid, scope_id, description));
                        let _ = conn.writer.push(&MuxResp::Ack);
                    }
                    MuxReq::UnregisterForward { scope_id } => {
                        forwards.retain(|_, (_, s, _)| *s != scope_id);
                        let _ = conn.writer.push(&MuxResp::Ack);
                    }
                    MuxReq::ListForwards => {
                        let list = forwards
                            .iter()
                            .map(|(&id, (_, _, description))| ForwardInfo {
                                id,
                                description: description.clone(),
                            })
                            .collect();
                        let _ = conn.writer.push(&MuxResp::Forwards(list));
                    }
                    MuxReq::CloseForward { id } => {
                        let mut targets = Vec::new();
                        forwards.retain(|&fid, &mut (owner, scope_id, _)| {
                            if id.is_none_or(|want| want == fid) {
                                targets.push((owner, scope_id));
                                false
                            } else {
                                true
                            }
                        });
                        let count = targets.len();
                        let _ = conn.writer.push(&MuxResp::ClosedCount(count));
                        let _ = conn.writer.flush(&mut conn.stream);
                        for (owner, scope_id) in targets {
                            if owner != cid {
                                pending_closes.push((owner, scope_id));
                            }
                        }
                        continue;
                    }
                    MuxReq::Status => {
                        let info = StatusInfo {
                            pid: std::process::id(),
                            connected: link.sending_binding().is_some(),
                            clients: client_count,
                            forwards: forwards.len(),
                        };
                        let _ = conn.writer.push(&MuxResp::Status(info));
                    }
                    MuxReq::Stop => {
                        let _ = conn.writer.push(&MuxResp::Stopped);
                        let _ = conn.writer.flush(&mut conn.stream);
                        stop_now = true;
                        break;
                    }
                }
            }
            if conn.writer.flush(&mut conn.stream).is_err() || eof {
                dead.push(cid);
            }
            if stop_now {
                break;
            }
        }
        for (owner, scope_id) in pending_closes {
            if let Some(target_conn) = clients.get_mut(&owner) {
                let _ = target_conn.writer.push(&MuxResp::CloseForward(scope_id));
                let _ = target_conn.writer.flush(&mut target_conn.stream);
            }
        }
        for cid in dead {
            clients.remove(&cid);
            routes.remove_client(cid);
            forwards.retain(|_, (owner, _, _)| *owner != cid);
        }
        if stop_now {
            return Ok(());
        }

        // Event-driven wait on UDP link, Unix listener, and all clients.
        let mut fds = Vec::with_capacity(2 + clients.len());
        fds.push(PollFd::new(link.socket_fd(), PollFlags::POLLIN));
        fds.push(PollFd::new(listener.as_fd(), PollFlags::POLLIN));
        for conn in clients.values() {
            fds.push(PollFd::new(conn.stream.as_fd(), PollFlags::POLLIN));
        }
        let _ = poll(&mut fds, 3u16);
    }
}

/// Client handle connected to a local `sg mux` daemon.
pub(crate) struct MuxClient {
    stream: UnixStream,
    reader: FrameReader,
    packets: VecDeque<(Hash, Zeroizing<Vec<u8>>)>,
    close_requests: VecDeque<Id>,
    binding: Option<Hash>,
}

impl MuxClient {
    pub(crate) fn connect(socket_path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(socket_path)
            .with_context(|| format!("connect mux socket {}", socket_path.display()))?;
        let cred = socket_peercred(&stream)?;
        ensure!(
            cred.uid.as_raw() == Uid::effective().as_raw(),
            "mux socket {} belongs to a different user",
            socket_path.display()
        );
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            reader: FrameReader::new(),
            packets: VecDeque::new(),
            close_requests: VecDeque::new(),
            binding: None,
        })
    }

    pub(crate) fn take_close_request(&mut self) -> Option<Id> {
        let _ = self.pump_incoming();
        self.close_requests.pop_front()
    }

    pub(crate) fn register_forward(&mut self, scope_id: Id, description: String) {
        if let Ok(frame) = encode(&MuxReq::RegisterForward {
            scope_id,
            description,
        }) {
            let _ = self.round_trip(&frame);
        }
    }

    pub(crate) fn unregister_forward(&mut self, scope_id: Id) {
        if let Ok(frame) = encode(&MuxReq::UnregisterForward { scope_id }) {
            let _ = self.round_trip(&frame);
        }
    }

    fn round_trip(&mut self, frame: &[u8]) -> Result<MuxResp> {
        self.stream.set_nonblocking(false)?;
        self.stream
            .set_write_timeout(Some(Duration::from_secs(5)))?;
        let write_res = self.stream.write_all(frame);
        let _ = self.stream.set_write_timeout(None);
        let _ = self.stream.set_nonblocking(true);
        write_res?;

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let eof = self.reader.read_from(&mut self.stream)?;
            while let Some(resp) = self.reader.next_frame::<MuxResp>()? {
                match resp {
                    MuxResp::Packet(h, bytes) => {
                        self.packets.push_back((h, Zeroizing::new(bytes)));
                    }
                    MuxResp::Binding(b) => self.binding = b,
                    MuxResp::CloseForward(id) => self.close_requests.push_back(id),
                    other => return Ok(other),
                }
            }
            ensure!(!eof, "mux daemon closed connection");
            ensure!(
                std::time::Instant::now() < deadline,
                "timed out waiting for mux daemon reply"
            );
            let mut fds = [PollFd::new(self.stream.as_fd(), PollFlags::POLLIN)];
            let _ = poll(&mut fds, 5u16);
        }
    }

    pub(crate) fn poll_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }

    pub(crate) fn has_buffered(&self) -> bool {
        !self.packets.is_empty()
    }

    pub(crate) fn tick(&mut self) -> Result<()> {
        self.pump_incoming()
    }

    fn pump_incoming(&mut self) -> Result<()> {
        let eof = self.reader.read_from(&mut self.stream)?;
        while let Some(resp) = self.reader.next_frame::<MuxResp>()? {
            match resp {
                MuxResp::Packet(h, bytes) => {
                    self.packets.push_back((h, Zeroizing::new(bytes)));
                }
                MuxResp::Binding(b) => self.binding = b,
                MuxResp::CloseForward(id) => self.close_requests.push_back(id),
                MuxResp::Delivered(_)
                | MuxResp::Stopped
                | MuxResp::Forwards(_)
                | MuxResp::ClosedCount(_)
                | MuxResp::Status(_)
                | MuxResp::Ack => {}
            }
        }
        ensure!(!eof, "mux daemon closed connection");
        Ok(())
    }

    pub(crate) fn recv(&mut self) -> Result<Option<(Hash, Zeroizing<Vec<u8>>)>> {
        self.pump_incoming()?;
        Ok(self.packets.pop_front())
    }

    pub(crate) fn sending_binding(&mut self) -> Option<Hash> {
        let _ = self.pump_incoming();
        self.binding
    }

    pub(crate) fn send(&mut self, msg: &Msg<'_>, expected: Option<Hash>) -> Result<Delivery> {
        let mut wire = Zeroizing::new([0u8; MAX_PAYLOAD]);
        let encoded = msg.encode(&mut wire[..])?;
        let frame = encode(&MuxReq::Send {
            expected,
            bytes: encoded.to_vec(),
        })?;
        self.stream.set_nonblocking(false)?;
        self.stream
            .set_write_timeout(Some(Duration::from_secs(5)))?;
        let write_res = self.stream.write_all(&frame);
        let _ = self.stream.set_write_timeout(None);
        let _ = self.stream.set_nonblocking(true);
        write_res?;

        // Wait synchronously for Delivered while buffering any interleaved Packet/Binding.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let eof = self.reader.read_from(&mut self.stream)?;
            while let Some(resp) = self.reader.next_frame::<MuxResp>()? {
                match resp {
                    MuxResp::Delivered(MuxDelivery::Sent(h)) => {
                        self.binding = Some(h);
                        return Ok(Delivery::Sent(h));
                    }
                    MuxResp::Delivered(MuxDelivery::Retry) => return Ok(Delivery::Retry),
                    MuxResp::Delivered(MuxDelivery::BindingChanged) => {
                        return Ok(Delivery::BindingChanged);
                    }
                    MuxResp::Packet(h, bytes) => {
                        self.packets.push_back((h, Zeroizing::new(bytes)));
                    }
                    MuxResp::Binding(b) => self.binding = b,
                    MuxResp::CloseForward(id) => self.close_requests.push_back(id),
                    MuxResp::Stopped => bail!("mux daemon stopped"),
                    _ => {}
                }
            }
            ensure!(!eof, "mux daemon closed connection");
            ensure!(
                std::time::Instant::now() < deadline,
                "timed out waiting for mux daemon reply"
            );
            let mut fds = [PollFd::new(self.stream.as_fd(), PollFlags::POLLIN)];
            let _ = poll(&mut fds, 5u16);
        }
    }
}

/// Query a running mux daemon for its status.
pub(crate) fn status(socket_path: &Path) -> Result<StatusInfo> {
    let mut client = MuxClient::connect(socket_path)?;
    match client.round_trip(&encode(&MuxReq::Status)?)? {
        MuxResp::Status(info) => Ok(info),
        _ => bail!("unexpected response from mux daemon"),
    }
}

/// List all registered forwards on a running mux daemon.
pub(crate) fn list_forwards(socket_path: &Path) -> Result<Vec<ForwardInfo>> {
    let mut client = MuxClient::connect(socket_path)?;
    match client.round_trip(&encode(&MuxReq::ListForwards)?)? {
        MuxResp::Forwards(list) => Ok(list),
        _ => bail!("unexpected response from mux daemon"),
    }
}

/// Request closing one registered forward (`Some(id)`) or all (`None`).
pub(crate) fn close_forward(socket_path: &Path, id: Option<u64>) -> Result<usize> {
    let mut client = MuxClient::connect(socket_path)?;
    match client.round_trip(&encode(&MuxReq::CloseForward { id })?)? {
        MuxResp::ClosedCount(n) => Ok(n),
        _ => bail!("unexpected response from mux daemon"),
    }
}

/// Ask a running mux daemon to exit cleanly.
pub fn stop(socket_path: &Path) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("connect mux socket {}", socket_path.display()))?;
    let cred = socket_peercred(&stream)?;
    ensure!(
        cred.uid.as_raw() == Uid::effective().as_raw(),
        "mux socket {} belongs to a different user",
        socket_path.display()
    );
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&encode(&MuxReq::Stop)?)?;
    let mut reader = FrameReader::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if reader.read_from(&mut stream)? {
            return Ok(());
        }
        if let Some(MuxResp::Stopped) = reader.next_frame::<MuxResp>()? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}
