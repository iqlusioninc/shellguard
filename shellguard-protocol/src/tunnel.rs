//! Multiplexed bidirectional TCP port forwarding over a single ShellGuard
//! attachment (`SGT` envelope).
//!
//! Each forward session carries one signed [`ForwardRequest`] committing to
//! the direction ([`ForwardKind::Local`] for `-L`, [`ForwardKind::Remote`] for
//! `-R`), the target or bind [`Endpoint`], and the maximum concurrent streams.
//! Every sub-stream has its own byte offset space, receive window, and flow
//! control credit so a stalled connection cannot head-of-line-block siblings.
//!
//! This module is `no_std + alloc` and owns no sockets or OS clocks.

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};
use anyhow::{Result, ensure};
use core::time::Duration;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// First welcome slot reserved for tunnel attachments (disjoint from PTY
/// slots `1..=4`, command slot `0`, and observer slot `255`).
pub const TUNNEL_SLOT_BASE: u8 = 128;
/// Maximum concurrent tunnel attachments per ordinary listener (`128..=131`).
pub const MAX_TUNNELS: usize = 4;
/// Maximum concurrent TCP sub-streams per tunnel attachment.
pub const MAX_STREAMS: usize = 32;
/// Largest payload carried in a single [`Message::Data`] frame.
/// Leaves room for `SGT`, `Msg::Tunnel`, `Scope`, stream ID, and varints
/// inside [`MAX_PAYLOAD`](crate::MAX_PAYLOAD) (1,100 bytes).
pub const MAX_TUNNEL_DATA: usize = 928;
/// Default per-stream receive window advertised to the peer (128 KiB).
pub const DEFAULT_STREAM_WINDOW: u32 = 128 * 1024;
/// Maximum accepted per-stream receive window (256 KiB).
pub const MAX_STREAM_WINDOW: u32 = 256 * 1024;
/// Maximum total buffered bytes across all streams in one [`Mux`].
pub const MAX_TUNNEL_BUFFERED: usize = 1024 * 1024;

const INITIAL_RTO: Duration = Duration::from_millis(150);
const MIN_RTO: Duration = Duration::from_millis(30);
const MAX_RTO: Duration = Duration::from_millis(1000);
const MIN_CWND: usize = 4;
const INITIAL_CWND: usize = 16;
const INITIAL_SSTHRESH: usize = 64;
const MAX_CWND: usize = 128;
const MAX_TOMBSTONES: usize = 256;
const WINDOW_HEARTBEAT: Duration = Duration::from_millis(180);

/// IP address encoded without `std`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Addr {
    /// IPv4 address octets in network byte order.
    V4([u8; 4]),
    /// IPv6 address octets in network byte order.
    V6([u8; 16]),
}

impl Addr {
    /// True for `127.0.0.0/8` or `::1`.
    pub fn is_loopback(self) -> bool {
        match self {
            Self::V4(o) => o[0] == 127,
            Self::V6(o) => o == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        }
    }

    /// True for `0.0.0.0` or `::`.
    pub fn is_unspecified(self) -> bool {
        match self {
            Self::V4(o) => o == [0; 4],
            Self::V6(o) => o == [0; 16],
        }
    }

    /// True for IPv4 `224.0.0.0/4` or IPv6 `ff00::/8`.
    pub fn is_multicast(self) -> bool {
        match self {
            Self::V4(o) => (224..=239).contains(&o[0]),
            Self::V6(o) => o[0] == 0xff,
        }
    }
}

/// IP address and TCP port pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Target or bind IP address.
    pub ip: Addr,
    /// Nonzero TCP port.
    pub port: u16,
}

impl Endpoint {
    /// True when the IP address is loopback (`127.0.0.0/8` or `::1`).
    pub fn is_loopback(self) -> bool {
        self.ip.is_loopback()
    }
}

impl From<core::net::SocketAddr> for Endpoint {
    fn from(addr: core::net::SocketAddr) -> Self {
        let ip = match addr.ip() {
            core::net::IpAddr::V4(v4) => Addr::V4(v4.octets()),
            core::net::IpAddr::V6(v6) => Addr::V6(v6.octets()),
        };
        Self {
            ip,
            port: addr.port(),
        }
    }
}

impl From<Endpoint> for core::net::SocketAddr {
    fn from(ep: Endpoint) -> Self {
        let ip = match ep.ip {
            Addr::V4(o) => core::net::IpAddr::V4(core::net::Ipv4Addr::from(o)),
            Addr::V6(o) => core::net::IpAddr::V6(core::net::Ipv6Addr::from(o)),
        };
        Self::new(ip, ep.port)
    }
}

/// Maximum byte length for a Unix domain socket path carried in `SGT`.
pub const MAX_UNIX_PATH: usize = 96;

/// Validated absolute Unix domain socket path encoded without `std`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketPath {
    bytes: [u8; MAX_UNIX_PATH],
    len: u8,
}

impl SocketPath {
    /// Borrow the validated UTF-8 socket path.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).expect("validated UTF-8")
    }
}

impl core::str::FromStr for SocketPath {
    type Err = &'static str;

    fn from_str(s: &str) -> core::result::Result<Self, Self::Err> {
        if s.is_empty()
            || s.len() > MAX_UNIX_PATH
            || !s.starts_with('/')
            || s.ends_with('/')
            || s.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err("Unix socket path must be absolute, 1-96 bytes, with no trailing slash");
        }
        for seg in s[1..].split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err("Unix socket path must not contain empty, '.', or '..' segments");
            }
        }
        let mut bytes = [0u8; MAX_UNIX_PATH];
        bytes[..s.len()].copy_from_slice(s.as_bytes());
        Ok(Self {
            bytes,
            len: s.len() as u8,
        })
    }
}

impl core::fmt::Display for SocketPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for SocketPath {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SocketPath {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        <&str>::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Direction and destination/bind endpoint signed at login.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ForwardKind {
    /// Client listens locally and asks server to dial `target` (`-L`).
    Local {
        /// Server-side TCP destination.
        target: Endpoint,
    },
    /// Server listens on `bind` and asks client to dial local target (`-R`).
    Remote {
        /// Server-side TCP bind address.
        bind: Endpoint,
    },
    /// Client listens locally and asks server to dial Unix socket `path` (tag 2).
    LocalUnix {
        /// Server-side Unix socket destination.
        path: SocketPath,
    },
    /// Server binds Unix socket `path` and asks client to dial local target (tag 3).
    RemoteUnix {
        /// Server-side Unix socket bind path.
        path: SocketPath,
    },
    /// Server binds its operator-configured agent socket and asks client to
    /// dial its local `$SSH_AUTH_SOCK` (tag 4). Requires `shellguard-agent:<user>`
    /// or `permit-agent-forwarding`.
    Agent,
}

/// Signed forwarding request carried in `SessionRequest::Forward`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForwardRequest {
    /// Local (`-L`) or remote (`-R`) forwarding direction and address.
    pub kind: ForwardKind,
    /// Maximum concurrent streams allowed (`1..=MAX_STREAMS`).
    pub max_streams: u16,
}

impl ForwardRequest {
    /// Basic structural validation independent of local server policy.
    pub fn valid(self) -> bool {
        if !(1..=MAX_STREAMS as u16).contains(&self.max_streams) {
            return false;
        }
        match self.kind {
            ForwardKind::Local { target } => {
                target.port != 0 && !target.ip.is_unspecified() && !target.ip.is_multicast()
            }
            ForwardKind::Remote { bind } => bind.port != 0 && !bind.ip.is_multicast(),
            ForwardKind::LocalUnix { .. } | ForwardKind::RemoteUnix { .. } | ForwardKind::Agent => {
                true
            }
        }
    }
}

/// Reason a peer rejected a sub-stream open request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OpenError {
    /// Target refused the connection.
    Refused,
    /// Stream concurrency limit reached.
    LimitReached,
    /// Local policy rejected the connection.
    PolicyDenied,
    /// Other I/O failure while opening the stream.
    IoError,
}

/// One [`Msg::Tunnel`](crate::Msg::Tunnel) payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Message<'a> {
    /// Request a new bidirectional stream with the sender's receive window.
    Open {
        /// Stream identifier chosen by the opener.
        id: u32,
        /// Initial receive window in bytes.
        window: u32,
    },
    /// Confirm a stream open with the responder's receive window.
    OpenOk {
        /// Stream identifier.
        id: u32,
        /// Initial receive window in bytes.
        window: u32,
    },
    /// Reject a stream open.
    OpenErr {
        /// Stream identifier.
        id: u32,
        /// Rejection reason.
        reason: OpenError,
    },
    /// Contiguous byte slice on stream `id` starting at `offset`.
    Data {
        /// Stream identifier.
        id: u32,
        /// Zero-based byte offset within this stream direction.
        offset: u64,
        /// Raw payload bytes (`1..=MAX_TUNNEL_DATA`).
        data: &'a [u8],
    },
    /// Cumulative receive acknowledgment and advertised credit.
    Window {
        /// Stream identifier.
        id: u32,
        /// All bytes in `[0, ack)` have been delivered locally.
        ack: u64,
        /// Additional bytes beyond `ack` the sender is permitted to transmit.
        credit: u32,
    },
    /// Half-close the sender's direction at exclusive offset `end`.
    Fin {
        /// Stream identifier.
        id: u32,
        /// Total byte count sent in this direction.
        end: u64,
    },
    /// Abruptly abort both directions of stream `id`.
    Reset {
        /// Stream identifier.
        id: u32,
    },
    /// Keepalive ping within an active tunnel scope.
    Ping,
    /// Orderly teardown of the entire tunnel attachment.
    Close,
}

/// Events surfaced by [`Mux::receive`] for the host socket adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// The peer requested a new stream; call [`Mux::accept_open`].
    OpenRequested {
        /// Newly requested stream identifier.
        id: u32,
    },
    /// The peer accepted our open request.
    Opened {
        /// Accepted stream identifier.
        id: u32,
    },
    /// The peer rejected our open request.
    OpenFailed {
        /// Rejected stream identifier.
        id: u32,
        /// Peer-supplied reason.
        reason: OpenError,
    },
    /// Stream has contiguous unread data ready for [`Mux::drain_recv`].
    Readable {
        /// Stream identifier.
        id: u32,
    },
    /// Peer sent `Fin` and all preceding bytes have been received.
    RemoteFin {
        /// Stream identifier.
        id: u32,
    },
    /// Peer abruptly reset the stream.
    Reset {
        /// Stream identifier.
        id: u32,
    },
    /// Peer requested orderly closure of the entire tunnel.
    CloseRequested,
}

/// Jacobson/Karels RTT estimator paired with AIMD congestion control.
pub struct Congestion {
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    cwnd: usize,
    ssthresh: usize,
    acked_since_grow: usize,
}

impl Default for Congestion {
    fn default() -> Self {
        Self {
            srtt: None,
            rttvar: Duration::from_millis(75),
            rto: INITIAL_RTO,
            cwnd: INITIAL_CWND,
            ssthresh: INITIAL_SSTHRESH,
            acked_since_grow: 0,
        }
    }
}

impl Congestion {
    /// Current retransmission timeout, clamped to `[30ms, 1000ms]`.
    pub fn rto(&self) -> Duration {
        self.rto
    }

    /// Current congestion window in frames.
    pub fn cwnd(&self) -> usize {
        self.cwnd
    }

    /// Record a non-retransmitted RTT sample (Karn's rule).
    pub fn sample_rtt(&mut self, sample: Duration) {
        let sample = sample.max(Duration::from_millis(1));
        match self.srtt {
            None => {
                self.srtt = Some(sample);
                self.rttvar = sample / 2;
            }
            Some(srtt) => {
                let err = srtt.abs_diff(sample);
                self.rttvar = self.rttvar.mul_f32(0.75) + err.mul_f32(0.25);
                self.srtt = Some(srtt.mul_f32(0.875) + sample.mul_f32(0.125));
            }
        }
        let rto = self.srtt.unwrap_or(INITIAL_RTO) + self.rttvar * 4;
        self.rto = rto.clamp(MIN_RTO, MAX_RTO);
    }

    /// Advance congestion window on newly acknowledged frames.
    pub fn on_ack(&mut self, newly_acked: usize) {
        if newly_acked == 0 {
            return;
        }
        if self.cwnd < self.ssthresh {
            self.cwnd = (self.cwnd + newly_acked).min(MAX_CWND);
        } else {
            self.acked_since_grow += newly_acked;
            if self.acked_since_grow >= self.cwnd {
                self.acked_since_grow = 0;
                self.cwnd = (self.cwnd + 1).min(MAX_CWND);
            }
        }
    }

    /// Multiplicative decrease on timeout retransmission.
    pub fn on_timeout(&mut self) {
        self.ssthresh = (self.cwnd / 2).max(MIN_CWND);
        self.cwnd = self.ssthresh;
        self.acked_since_grow = 0;
        self.rto = (self.rto * 2).min(MAX_RTO);
    }
}

struct TxFrame {
    offset: u64,
    bytes: Zeroizing<Vec<u8>>,
    first_sent: Option<Duration>,
    last_sent: Option<Duration>,
    retransmitted: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum OpenState {
    /// We sent `Open` and await `OpenOk`/`OpenErr`.
    Opening { sent_at: Option<Duration> },
    /// Peer sent `Open` and we are waiting for host `accept_open`.
    PendingAccept,
    /// Host accepted `Open` and we are sending/retrying `OpenOk`.
    Accepted { sent_at: Option<Duration> },
    /// Stream is established in both directions.
    Open,
}

struct StreamState {
    open_state: OpenState,
    // Outbound (local -> remote)
    tx_queue: VecDeque<TxFrame>,
    tx_end: u64,
    tx_sent: u64,
    tx_peer_ack: u64,
    tx_peer_credit: u32,
    tx_fin: Option<u64>,
    tx_fin_sent: Option<Duration>,
    // Inbound (remote -> local)
    rx_next: u64,
    rx_committed: u64,
    rx_pending: BTreeMap<u64, Zeroizing<Vec<u8>>>,
    rx_window: u32,
    rx_fin: Option<u64>,
    rx_last_ack: u64,
    rx_last_credit: u32,
    rx_last_win_at: Option<Duration>,
    rx_fin_emitted: bool,
}

impl StreamState {
    fn new(open_state: OpenState, peer_credit: u32) -> Self {
        Self {
            open_state,
            tx_queue: VecDeque::new(),
            tx_end: 0,
            tx_sent: 0,
            tx_peer_ack: 0,
            tx_peer_credit: peer_credit.min(MAX_STREAM_WINDOW),
            tx_fin: None,
            tx_fin_sent: None,
            rx_next: 0,
            rx_committed: 0,
            rx_pending: BTreeMap::new(),
            rx_window: DEFAULT_STREAM_WINDOW,
            rx_fin: None,
            rx_last_ack: 0,
            rx_last_credit: 0,
            rx_last_win_at: None,
            rx_fin_emitted: false,
        }
    }

    fn tx_buffered(&self) -> usize {
        self.tx_queue.iter().map(|f| f.bytes.len()).sum()
    }

    fn rx_buffered(&self) -> usize {
        self.rx_pending.values().map(|v| v.len()).sum()
    }

    fn advertised_credit(&self) -> u32 {
        let queued = self.rx_next.saturating_sub(self.rx_committed);
        (u64::from(self.rx_window)).saturating_sub(queued) as u32
    }

    fn done(&self) -> bool {
        let tx_done = self
            .tx_fin
            .is_some_and(|end| self.tx_peer_ack >= end && self.tx_fin_sent.is_some());
        let rx_done = self
            .rx_fin
            .is_some_and(|end| self.rx_committed >= end && self.rx_last_ack >= end);
        tx_done && rx_done
    }

    fn tx_allowed_end(&self) -> u64 {
        self.tx_peer_ack
            .saturating_add(u64::from(self.tx_peer_credit))
    }

    fn can_push(&self) -> bool {
        matches!(
            self.open_state,
            OpenState::Open | OpenState::Accepted { .. }
        ) && self.tx_fin.is_none()
            && self.tx_end < self.tx_allowed_end()
            && self.tx_buffered() < DEFAULT_STREAM_WINDOW as usize
    }
}

/// Symmetric multiplexed stream engine shared by `shellguard-client` and
/// `shellguard-server`.
pub struct Mux {
    is_opener: bool,
    max_streams: usize,
    next_id: u32,
    streams: BTreeMap<u32, StreamState>,
    pending_open_errs: VecDeque<(u32, OpenError)>,
    pending_resets: VecDeque<u32>,
    tombstones: BTreeSet<u32>,
    tombstone_order: VecDeque<u32>,
    total_buffered: usize,
    close_pending: bool,
    congestion: Congestion,
}

impl Mux {
    /// Construct one endpoint of a tunnel.
    ///
    /// For `-L`, the client is the opener (`true`) and the server is the
    /// responder (`false`). For `-R`, the roles are reversed.
    pub fn new(is_opener: bool, max_streams: usize) -> Self {
        Self {
            is_opener,
            max_streams: max_streams.clamp(1, MAX_STREAMS),
            next_id: 1,
            streams: BTreeMap::new(),
            pending_open_errs: VecDeque::new(),
            pending_resets: VecDeque::new(),
            tombstones: BTreeSet::new(),
            tombstone_order: VecDeque::new(),
            total_buffered: 0,
            close_pending: false,
            congestion: Congestion::default(),
        }
    }

    /// Number of currently open or opening streams.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    /// True if no streams are currently active.
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Active stream identifiers in ascending order.
    pub fn stream_ids(&self) -> Vec<u32> {
        self.streams.keys().copied().collect()
    }

    /// Allocate a new outbound stream ID (opener role only).
    pub fn open_stream(&mut self, _now: Duration) -> Result<u32> {
        ensure!(self.is_opener, "only the opener role may open streams");
        ensure!(
            self.streams.len() < self.max_streams,
            "tunnel stream limit reached"
        );
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        self.streams.insert(
            id,
            StreamState::new(OpenState::Opening { sent_at: None }, DEFAULT_STREAM_WINDOW),
        );
        Ok(id)
    }

    /// Allocate a specific outbound stream ID (opener role only).
    /// Used on `-R` so the server's stream ID matches the worker's socket ID.
    pub fn open_stream_with_id(&mut self, id: u32) -> Result<()> {
        ensure!(self.is_opener, "only the opener role may open streams");
        ensure!(id != 0, "stream ID must be nonzero");
        ensure!(
            self.streams.len() < self.max_streams,
            "tunnel stream limit reached"
        );
        ensure!(
            !self.streams.contains_key(&id) && !self.tombstones.contains(&id),
            "stream {id} already exists or was closed"
        );
        self.next_id = self.next_id.max(id.wrapping_add(1)).max(1);
        self.streams.insert(
            id,
            StreamState::new(OpenState::Opening { sent_at: None }, DEFAULT_STREAM_WINDOW),
        );
        Ok(())
    }

    /// Remaining outbound buffer headroom for stream `id`, bounded by both
    /// the per-stream window and the global mux buffer cap.
    pub fn tx_send_available(&self, id: u32) -> u32 {
        let Some(st) = self.streams.get(&id) else {
            return 0;
        };
        let per_stream = (DEFAULT_STREAM_WINDOW as usize).saturating_sub(st.tx_buffered());
        let global = MAX_TUNNEL_BUFFERED.saturating_sub(self.total_buffered);
        per_stream.min(global).min(u32::MAX as usize) as u32
    }

    /// Respond to a peer's [`Event::OpenRequested`].
    pub fn accept_open(&mut self, id: u32, result: core::result::Result<(), OpenError>) {
        match result {
            Ok(()) => {
                if let Some(st) = self.streams.get_mut(&id)
                    && st.open_state == OpenState::PendingAccept
                {
                    st.open_state = OpenState::Accepted { sent_at: None };
                }
            }
            Err(reason) => {
                self.remove_stream(id);
                self.pending_open_errs.push_back((id, reason));
            }
        }
    }

    /// True when the stream can accept more outbound bytes right now.
    pub fn can_send(&self, id: u32) -> bool {
        self.total_buffered < MAX_TUNNEL_BUFFERED
            && self.streams.get(&id).is_some_and(StreamState::can_push)
    }

    /// Queue outbound bytes for `id`, splitting into frames of at most
    /// [`MAX_TUNNEL_DATA`] bytes.
    pub fn push_send(&mut self, id: u32, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let available = MAX_TUNNEL_BUFFERED.saturating_sub(self.total_buffered);
        ensure!(bytes.len() <= available, "tunnel buffer limit reached");
        let st = self.streams.get_mut(&id).ok_or_else(|| anyhow_stream(id))?;
        ensure!(st.tx_fin.is_none(), "stream {id} already half-closed");
        for chunk in bytes.chunks(MAX_TUNNEL_DATA) {
            st.tx_queue.push_back(TxFrame {
                offset: st.tx_end,
                bytes: Zeroizing::new(chunk.to_vec()),
                first_sent: None,
                last_sent: None,
                retransmitted: false,
            });
            st.tx_end = st
                .tx_end
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| anyhow_stream(id))?;
            self.total_buffered += chunk.len();
        }
        Ok(())
    }

    /// Half-close the outbound direction of `id`.
    pub fn close_send(&mut self, id: u32) {
        if let Some(st) = self.streams.get_mut(&id)
            && st.tx_fin.is_none()
        {
            st.tx_fin = Some(st.tx_end);
            st.tx_fin_sent = None;
        }
    }

    /// Abruptly reset `id` and notify the peer.
    pub fn reset_stream(&mut self, id: u32) {
        if self.remove_stream(id) {
            self.pending_resets.push_back(id);
        }
    }

    /// Queue an orderly tunnel close frame.
    pub fn request_close(&mut self) {
        self.close_pending = true;
    }

    /// Mark all unacknowledged frames and control messages for immediate
    /// retransmission (called after a WireGuard handover).
    pub fn resend(&mut self) {
        for st in self.streams.values_mut() {
            match &mut st.open_state {
                OpenState::Opening { sent_at } | OpenState::Accepted { sent_at } => {
                    *sent_at = None;
                }
                OpenState::PendingAccept | OpenState::Open => {}
            }
            for f in &mut st.tx_queue {
                f.last_sent = None;
            }
            if st.tx_fin.is_some() {
                st.tx_fin_sent = None;
            }
            st.rx_last_win_at = None;
        }
    }

    fn record_tombstone(&mut self, id: u32) {
        if self.tombstones.insert(id) {
            self.tombstone_order.push_back(id);
            while self.tombstone_order.len() > MAX_TOMBSTONES {
                if let Some(old) = self.tombstone_order.pop_front() {
                    self.tombstones.remove(&old);
                }
            }
        }
    }

    fn remove_stream(&mut self, id: u32) -> bool {
        let Some(st) = self.streams.remove(&id) else {
            return false;
        };
        let freed = st.tx_buffered() + st.rx_buffered();
        self.total_buffered = self.total_buffered.saturating_sub(freed);
        self.record_tombstone(id);
        true
    }

    fn acknowledge_tx(&mut self, st_id: u32, ack: u64, credit: u32, now: Duration) {
        let Some(st) = self.streams.get_mut(&st_id) else {
            return;
        };
        if matches!(st.open_state, OpenState::Accepted { .. }) {
            st.open_state = OpenState::Open;
        }
        st.tx_peer_credit = credit.min(MAX_STREAM_WINDOW);
        if ack <= st.tx_peer_ack || ack > st.tx_sent {
            return;
        }
        st.tx_peer_ack = ack;
        let mut newly_acked = 0usize;
        let mut rtt_sample = None;
        let mut freed = 0usize;
        while let Some(f) = st.tx_queue.front_mut() {
            let n = ack.saturating_sub(f.offset);
            if n < f.bytes.len() as u64 {
                if n != 0 {
                    f.bytes.drain(..n as usize);
                    f.offset = ack;
                    freed += n as usize;
                }
                break;
            }
            let done = st.tx_queue.pop_front().unwrap();
            freed += done.bytes.len();
            newly_acked += 1;
            if !done.retransmitted
                && let Some(first) = done.first_sent
            {
                rtt_sample = Some(now.saturating_sub(first));
            }
        }
        self.total_buffered = self.total_buffered.saturating_sub(freed);
        if let Some(sample) = rtt_sample {
            self.congestion.sample_rtt(sample);
        }
        self.congestion.on_ack(newly_acked);
        if st.done() {
            self.remove_stream(st_id);
        }
    }

    /// Process one authenticated inbound tunnel message.
    pub fn receive(&mut self, now: Duration, msg: Message<'_>) -> Vec<Event> {
        let mut events = Vec::new();
        match msg {
            Message::Open { id, window } => {
                if self.is_opener || self.tombstones.contains(&id) {
                    return events;
                }
                if let Some(st) = self.streams.get_mut(&id) {
                    st.tx_peer_credit = window.min(MAX_STREAM_WINDOW);
                    if let OpenState::Accepted { sent_at } = &mut st.open_state {
                        *sent_at = None;
                    }
                    return events;
                }
                if self.streams.len() >= self.max_streams {
                    self.pending_open_errs
                        .push_back((id, OpenError::LimitReached));
                    return events;
                }
                self.streams.insert(
                    id,
                    StreamState::new(OpenState::PendingAccept, window.min(MAX_STREAM_WINDOW)),
                );
                events.push(Event::OpenRequested { id });
            }
            Message::OpenOk { id, window } => {
                if !self.is_opener {
                    return events;
                }
                if let Some(st) = self.streams.get_mut(&id) {
                    st.tx_peer_credit = window.min(MAX_STREAM_WINDOW);
                    if matches!(st.open_state, OpenState::Opening { .. }) {
                        st.open_state = OpenState::Open;
                        events.push(Event::Opened { id });
                    }
                }
            }
            Message::OpenErr { id, reason } => {
                if !self.is_opener {
                    return events;
                }
                if self.remove_stream(id) {
                    events.push(Event::OpenFailed { id, reason });
                }
            }
            Message::Data { id, offset, data } => {
                if data.is_empty() || data.len() > MAX_TUNNEL_DATA {
                    return events;
                }
                let available = MAX_TUNNEL_BUFFERED.saturating_sub(self.total_buffered);
                if data.len() > available {
                    return events;
                }
                let Some(st) = self.streams.get_mut(&id) else {
                    return events;
                };
                if matches!(st.open_state, OpenState::Accepted { .. }) {
                    st.open_state = OpenState::Open;
                }
                let Some(end) = offset.checked_add(data.len() as u64) else {
                    return events;
                };
                let max_end = st.rx_committed.saturating_add(u64::from(st.rx_window));
                if offset < st.rx_next || end > max_end {
                    return events;
                }
                if st.rx_fin.is_some_and(|fin| end > fin) {
                    return events;
                }
                if let Some((&start, prev)) = st.rx_pending.range(..end).next_back()
                    && start + prev.len() as u64 > offset
                {
                    return events;
                }
                st.rx_pending.insert(offset, Zeroizing::new(data.to_vec()));
                self.total_buffered += data.len();
                let was_ready = st.rx_pending.contains_key(&st.rx_next);
                if was_ready {
                    events.push(Event::Readable { id });
                }
                if st.rx_fin == Some(st.rx_next) && !st.rx_fin_emitted {
                    st.rx_fin_emitted = true;
                    events.push(Event::RemoteFin { id });
                }
            }
            Message::Window { id, ack, credit } => {
                self.acknowledge_tx(id, ack, credit, now);
            }
            Message::Fin { id, end } => {
                let Some(st) = self.streams.get_mut(&id) else {
                    return events;
                };
                if end < st.rx_next {
                    return events;
                }
                if st.rx_fin.is_none() {
                    st.rx_fin = Some(end);
                }
                if st.rx_fin == Some(st.rx_next) && !st.rx_fin_emitted {
                    st.rx_fin_emitted = true;
                    events.push(Event::RemoteFin { id });
                }
                if st.done() {
                    self.remove_stream(id);
                }
            }
            Message::Reset { id } => {
                if self.remove_stream(id) {
                    events.push(Event::Reset { id });
                }
            }
            Message::Ping => {}
            Message::Close => {
                events.push(Event::CloseRequested);
            }
        }
        events
    }

    /// Offer contiguous inbound bytes for stream `id` to the host writer.
    /// Call [`Self::written_recv`] with the byte count actually written.
    pub fn drain_recv(
        &mut self,
        id: u32,
        mut write: impl FnMut(&[u8]) -> Result<bool>,
    ) -> Result<()> {
        let Some(st) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        while let Some(frame) = st.rx_pending.get(&st.rx_next) {
            if !write(frame)? {
                break;
            }
            let frame = st.rx_pending.remove(&st.rx_next).unwrap();
            let n = frame.len();
            st.rx_next += n as u64;
            self.total_buffered = self.total_buffered.saturating_sub(n);
        }
        Ok(())
    }

    /// Advance the confirmed receive offset (and peer flow-control credit)
    /// once local writes complete.
    pub fn written_recv(&mut self, id: u32, count: usize) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        let queued = st.rx_next.saturating_sub(st.rx_committed);
        let delta = (count as u64).min(queued);
        st.rx_committed += delta;
        if st.done() {
            self.remove_stream(id);
        }
    }

    /// True if stream `id` has received remote `Fin` and all bytes up to it
    /// have been passed to [`Self::drain_recv`].
    pub fn remote_fin_drained(&self, id: u32) -> bool {
        self.streams
            .get(&id)
            .is_some_and(|st| st.rx_fin.is_some_and(|end| st.rx_next >= end))
    }

    /// Emit eligible control and data frames fairly across all streams.
    pub fn pump(
        &mut self,
        now: Duration,
        mut send: impl FnMut(Message<'_>) -> Result<bool>,
    ) -> Result<()> {
        if self.close_pending && send(Message::Close)? {
            self.close_pending = false;
        }
        while let Some((id, reason)) = self.pending_open_errs.front().copied() {
            if !send(Message::OpenErr { id, reason })? {
                return Ok(());
            }
            self.pending_open_errs.pop_front();
        }
        while let Some(id) = self.pending_resets.front().copied() {
            if !send(Message::Reset { id })? {
                return Ok(());
            }
            self.pending_resets.pop_front();
        }

        let rto = self.congestion.rto();
        let mut budget = self.congestion.cwnd().min(24);
        let mut timed_out = false;
        let ids: Vec<u32> = self.streams.keys().copied().collect();

        for id in ids {
            if budget == 0 {
                break;
            }
            let Some(st) = self.streams.get_mut(&id) else {
                continue;
            };
            // Open / OpenOk handshake retries.
            match &mut st.open_state {
                OpenState::PendingAccept => continue,
                OpenState::Opening { sent_at } => {
                    if sent_at.is_none_or(|t| now.saturating_sub(t) >= rto) {
                        if !send(Message::Open {
                            id,
                            window: st.rx_window,
                        })? {
                            return Ok(());
                        }
                        *sent_at = Some(now);
                        budget -= 1;
                    }
                    continue;
                }
                OpenState::Accepted { sent_at } => {
                    if sent_at.is_none_or(|t| now.saturating_sub(t) >= rto) {
                        if !send(Message::OpenOk {
                            id,
                            window: st.rx_window,
                        })? {
                            return Ok(());
                        }
                        *sent_at = Some(now);
                        budget -= 1;
                    }
                }
                OpenState::Open => {}
            }

            // Flow control / cumulative ACK updates.
            let credit = st.advertised_credit();
            let ack = st.rx_committed;
            let need_win = st.rx_last_win_at.is_none_or(|t| {
                ack != st.rx_last_ack
                    || credit >= st.rx_last_credit.saturating_add(DEFAULT_STREAM_WINDOW / 4)
                    || now.saturating_sub(t) >= WINDOW_HEARTBEAT
            });
            if need_win && budget > 0 {
                if !send(Message::Window { id, ack, credit })? {
                    return Ok(());
                }
                st.rx_last_ack = ack;
                st.rx_last_credit = credit;
                st.rx_last_win_at = Some(now);
                budget -= 1;
            }

            // Outbound data frames gated by peer credit and congestion window.
            let allowed_end = st.tx_allowed_end();
            for frame in &mut st.tx_queue {
                if budget == 0 {
                    break;
                }
                let frame_end = frame.offset + frame.bytes.len() as u64;
                if frame_end > allowed_end {
                    break;
                }
                let due = match frame.last_sent {
                    None => true,
                    Some(at) => now.saturating_sub(at) >= rto,
                };
                if !due {
                    continue;
                }
                if !send(Message::Data {
                    id,
                    offset: frame.offset,
                    data: &frame.bytes,
                })? {
                    return Ok(());
                }
                if frame.first_sent.is_none() {
                    frame.first_sent = Some(now);
                } else {
                    frame.retransmitted = true;
                    timed_out = true;
                }
                frame.last_sent = Some(now);
                st.tx_sent = st.tx_sent.max(frame_end);
                budget -= 1;
            }

            // Half-close FIN once all preceding bytes have been queued.
            if let Some(end) = st.tx_fin
                && budget > 0
                && st.tx_fin_sent.is_none_or(|t| now.saturating_sub(t) >= rto)
            {
                if !send(Message::Fin { id, end })? {
                    return Ok(());
                }
                st.tx_fin_sent = Some(now);
                budget -= 1;
            }
            if st.done() {
                self.remove_stream(id);
            }
        }

        if timed_out {
            self.congestion.on_timeout();
        }
        Ok(())
    }
}

fn anyhow_stream(id: u32) -> anyhow::Error {
    anyhow::anyhow!("unknown tunnel stream {id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_PAYLOAD, Msg, Scope, parse_tunnel};

    #[test]
    fn maximum_tunnel_frame_fits_one_datagram() {
        let scope = Scope {
            id: [0xff; 16],
            epoch: u64::MAX,
        };
        let data = [0xab; MAX_TUNNEL_DATA];
        let mut buf = [0u8; MAX_PAYLOAD];
        let msg = Msg::Tunnel(
            scope,
            Message::Data {
                id: u32::MAX,
                offset: u64::MAX,
                data: &data,
            },
        );
        let wire = msg.encode(&mut buf).unwrap();
        assert_eq!(&wire[..3], b"SGT");
        assert!(matches!(parse_tunnel(wire), Some(Msg::Tunnel(s, _)) if s == scope));
    }

    #[test]
    fn wire_vectors_and_request_validation() {
        let local = ForwardRequest {
            kind: ForwardKind::Local {
                target: core::net::SocketAddr::from(([127, 0, 0, 1], 3000)).into(),
            },
            max_streams: 16,
        };
        assert!(local.valid());
        assert!(
            !ForwardRequest {
                max_streams: 0,
                ..local
            }
            .valid()
        );
        assert!(
            !ForwardRequest {
                kind: ForwardKind::Local {
                    target: core::net::SocketAddr::from(([0, 0, 0, 0], 3000)).into(),
                },
                max_streams: 4,
            }
            .valid()
        );
        assert!(
            !ForwardRequest {
                kind: ForwardKind::Local {
                    target: core::net::SocketAddr::from(([127, 0, 0, 1], 0)).into(),
                },
                max_streams: 4,
            }
            .valid()
        );
        let remote = ForwardRequest {
            kind: ForwardKind::Remote {
                bind: core::net::SocketAddr::from(([127, 0, 0, 1], 8080)).into(),
            },
            max_streams: 4,
        };
        assert!(remote.valid());

        // Executable wire vectors for docs/PROTOCOL.md (SGT / BE32(84)).
        let attempt = [0x11; 16];
        let scope = Scope {
            id: [0x44; 16],
            epoch: 0,
        };
        let mut buf = [0u8; MAX_PAYLOAD];

        let req = crate::SessionRequest::Forward(local);
        let hello = Msg::Hello(attempt, 0, 0, req).encode(&mut buf).unwrap();
        let expected_hello: &[u8] = &[
            0x53, 0x47, 0x54, 0x02, // SGT, Msg::Hello
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, // attempt A
            0x00, 0x00, // cols=0, rows=0
            0x06, // SessionRequest::Forward
            0x00, // ForwardKind::Local
            0x00, 0x7f, 0x00, 0x00, 0x01, 0xb8, 0x17, // V4(127.0.0.1), port 3000 varint
            0x10, // max_streams=16
        ];
        assert_eq!(hello, expected_hello);
        assert!(parse_tunnel(hello).is_some());
        assert!(crate::parse(hello).is_none());
        assert!(crate::parse_jobs(hello).is_none());

        let transcript =
            crate::proof::message(&[0x04; 32], &[0x05; 32], "alice", b"cert", req).unwrap();
        assert_eq!(&transcript[..4], b"\x00\x00\x00\x54"); // BE32('T' == 84)

        let open = Msg::Tunnel(
            scope,
            Message::Open {
                id: 1,
                window: DEFAULT_STREAM_WINDOW,
            },
        )
        .encode(&mut buf)
        .unwrap();
        let expected_open: &[u8] = &[
            0x53, 0x47, 0x54, 0x1e, // SGT, Msg::Tunnel
            0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
            0x44, 0x44, // scope id I
            0x00, // epoch 0
            0x00, // Message::Open
            0x01, // stream id 1
            0x80, 0x80, 0x08, // window 131072 (varint)
        ];
        assert_eq!(open, expected_open);
        assert!(parse_tunnel(open).is_some());
        assert!(crate::parse(open).is_none());
        assert!(crate::parse_jobs(open).is_none());

        let data = Msg::Tunnel(
            scope,
            Message::Data {
                id: 1,
                offset: 0,
                data: b"ok",
            },
        )
        .encode(&mut buf)
        .unwrap();
        let expected_data: &[u8] = &[
            0x53, 0x47, 0x54, 0x1e, // SGT, Msg::Tunnel
            0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
            0x44, 0x44, // scope id I
            0x00, // epoch 0
            0x03, // Message::Data
            0x01, // stream id 1
            0x00, // offset 0
            0x02, 0x6f, 0x6b, // len=2, "ok"
        ];
        assert_eq!(data, expected_data);
        assert!(parse_tunnel(data).is_some());
        assert!(crate::parse(data).is_none());
        assert!(crate::parse_jobs(data).is_none());

        // SocketPath validation and LocalUnix / Agent encoding.
        assert!("/run/user/1000/app.sock".parse::<SocketPath>().is_ok());
        for bad in [
            "",
            "relative.sock",
            "/dir/",
            "/a/../b.sock",
            "/a/./b.sock",
            "/a//b.sock",
            "/bad\0.sock",
        ] {
            assert!(bad.parse::<SocketPath>().is_err(), "{bad:?}");
        }
        let local_unix = ForwardRequest {
            kind: ForwardKind::LocalUnix {
                path: "/tmp/s.sock".parse().unwrap(),
            },
            max_streams: 4,
        };
        assert!(local_unix.valid());
        let w = Msg::Hello(attempt, 0, 0, crate::SessionRequest::Forward(local_unix))
            .encode(&mut buf)
            .unwrap();
        assert!(parse_tunnel(w).is_some());
        let agent = ForwardRequest {
            kind: ForwardKind::Agent,
            max_streams: 4,
        };
        assert!(agent.valid());
        let w = Msg::Hello(attempt, 0, 0, crate::SessionRequest::Forward(agent))
            .encode(&mut buf)
            .unwrap();
        assert!(parse_tunnel(w).is_some());
    }

    #[test]
    fn no_head_of_line_blocking_across_streams() -> Result<()> {
        let mut client = Mux::new(true, 4);
        let mut server = Mux::new(false, 4);
        let mut now = Duration::ZERO;

        let s1 = client.open_stream(now)?;
        let s2 = client.open_stream(now)?;
        let mut to_server = Vec::new();
        client.pump(now, |m| {
            to_server.push(owned(m));
            Ok(true)
        })?;
        for m in to_server.drain(..) {
            let evs = server.receive(now, borrow(&m));
            for ev in evs {
                if let Event::OpenRequested { id } = ev {
                    server.accept_open(id, Ok(()));
                }
            }
        }
        let mut to_client = Vec::new();
        server.pump(now, |m| {
            to_client.push(owned(m));
            Ok(true)
        })?;
        for m in to_client.drain(..) {
            client.receive(now, borrow(&m));
        }

        // Fill s1 to stall it with zero credit from server (never call written_recv(s1)).
        client.push_send(s1, &vec![1u8; DEFAULT_STREAM_WINDOW as usize / 2])?;
        client.push_send(s2, b"fast-stream")?;
        client.close_send(s2);

        let mut s2_out = Vec::new();
        for _ in 0..8 {
            now += Duration::from_millis(20);
            client.pump(now, |m| {
                to_server.push(owned(m));
                Ok(true)
            })?;
            for m in to_server.drain(..) {
                server.receive(now, borrow(&m));
            }
            server.drain_recv(s2, |bytes| {
                s2_out.extend_from_slice(bytes);
                Ok(true)
            })?;
            server.written_recv(s2, s2_out.len());
            server.pump(now, |m| {
                to_client.push(owned(m));
                Ok(true)
            })?;
            for m in to_client.drain(..) {
                client.receive(now, borrow(&m));
            }
        }
        assert_eq!(s2_out, b"fast-stream");
        assert!(server.remote_fin_drained(s2));
        Ok(())
    }

    #[test]
    fn loss_handover_resend_and_reset() -> Result<()> {
        let mut a = Mux::new(true, 4);
        let mut b = Mux::new(false, 4);
        let now = Duration::ZERO;
        let id = a.open_stream(now)?;
        let mut pkts = Vec::new();
        a.pump(now, |m| {
            pkts.push(owned(m));
            Ok(true)
        })?;
        for m in pkts.drain(..) {
            for ev in b.receive(now, borrow(&m)) {
                if let Event::OpenRequested { id } = ev {
                    b.accept_open(id, Ok(()));
                }
            }
        }
        b.pump(now, |m| {
            pkts.push(owned(m));
            Ok(true)
        })?;
        for m in pkts.drain(..) {
            a.receive(now, borrow(&m));
        }

        a.push_send(id, b"hello")?;
        // Drop first send, simulate handover via resend().
        a.pump(now, |_| Ok(true))?;
        a.resend();
        a.pump(now, |m| {
            pkts.push(owned(m));
            Ok(true)
        })?;
        let mut got = Vec::new();
        for m in pkts.drain(..) {
            b.receive(now, borrow(&m));
        }
        b.drain_recv(id, |bytes| {
            got.extend_from_slice(bytes);
            Ok(true)
        })?;
        assert_eq!(got, b"hello");

        // Reset tears down both sides.
        a.reset_stream(id);
        a.pump(now, |m| {
            pkts.push(owned(m));
            Ok(true)
        })?;
        let mut saw_reset = false;
        for m in pkts.drain(..) {
            if b.receive(now, borrow(&m)).contains(&Event::Reset { id }) {
                saw_reset = true;
            }
        }
        assert!(saw_reset && b.is_empty() && a.is_empty());
        Ok(())
    }

    enum Owned {
        Open { id: u32, window: u32 },
        OpenOk { id: u32, window: u32 },
        OpenErr { id: u32, reason: OpenError },
        Data { id: u32, offset: u64, data: Vec<u8> },
        Window { id: u32, ack: u64, credit: u32 },
        Fin { id: u32, end: u64 },
        Reset { id: u32 },
        Ping,
        Close,
    }

    fn owned(m: Message<'_>) -> Owned {
        match m {
            Message::Open { id, window } => Owned::Open { id, window },
            Message::OpenOk { id, window } => Owned::OpenOk { id, window },
            Message::OpenErr { id, reason } => Owned::OpenErr { id, reason },
            Message::Data { id, offset, data } => Owned::Data {
                id,
                offset,
                data: data.to_vec(),
            },
            Message::Window { id, ack, credit } => Owned::Window { id, ack, credit },
            Message::Fin { id, end } => Owned::Fin { id, end },
            Message::Reset { id } => Owned::Reset { id },
            Message::Ping => Owned::Ping,
            Message::Close => Owned::Close,
        }
    }

    fn borrow(m: &Owned) -> Message<'_> {
        match m {
            Owned::Open { id, window } => Message::Open {
                id: *id,
                window: *window,
            },
            Owned::OpenOk { id, window } => Message::OpenOk {
                id: *id,
                window: *window,
            },
            Owned::OpenErr { id, reason } => Message::OpenErr {
                id: *id,
                reason: *reason,
            },
            Owned::Data { id, offset, data } => Message::Data {
                id: *id,
                offset: *offset,
                data,
            },
            Owned::Window { id, ack, credit } => Message::Window {
                id: *id,
                ack: *ack,
                credit: *credit,
            },
            Owned::Fin { id, end } => Message::Fin { id: *id, end: *end },
            Owned::Reset { id } => Message::Reset { id: *id },
            Owned::Ping => Message::Ping,
            Owned::Close => Message::Close,
        }
    }
}
