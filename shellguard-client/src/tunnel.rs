//! Client-side state machine for one multiplexed TCP port-forwarding tunnel.
//!
//! Wrap [`Mux`] with the signed [`ForwardRequest`] and keepalive timer.
//! The host owns the local listener (for `-L`) or local target dialing
//! (for `-R`), plus the WireGuard transport and handover loop.

use alloc::vec::Vec;
use anyhow::Result;
use core::time::Duration;
use shellguard_protocol::tunnel::{Event, ForwardKind, ForwardRequest, Message, Mux, OpenError};

const PING_INTERVAL: Duration = Duration::from_secs(10);
const CONFIRM_RETRY: Duration = Duration::from_millis(250);

/// One authenticated port-forwarding tunnel on the client side.
pub struct ClientTunnel {
    request: ForwardRequest,
    mux: Mux,
    next_ping: Duration,
    confirmed: bool,
    close_requested: bool,
}

impl ClientTunnel {
    /// Create a tunnel matching the signed `request`.
    /// For `-L`, the client opens streams; for `-R`, the server opens them.
    pub fn new(request: ForwardRequest) -> Self {
        let is_opener = matches!(
            request.kind,
            ForwardKind::Local { .. } | ForwardKind::LocalUnix { .. }
        );
        Self {
            request,
            mux: Mux::new(is_opener, usize::from(request.max_streams)),
            next_ping: Duration::ZERO,
            confirmed: false,
            close_requested: false,
        }
    }

    /// The signed forwarding specification for this tunnel.
    pub fn request(&self) -> ForwardRequest {
        self.request
    }

    /// True once the peer has sent `Message::Close`.
    pub fn close_requested(&self) -> bool {
        self.close_requested
    }

    /// True when the tunnel should send a keepalive ping.
    pub fn ping_due(&mut self, now: Duration) -> bool {
        if now < self.next_ping {
            return false;
        }
        self.next_ping = now.saturating_add(if self.confirmed {
            PING_INTERVAL
        } else {
            CONFIRM_RETRY
        });
        true
    }

    /// Open a new outbound stream (for `-L`).
    pub fn open_stream(&mut self, now: Duration) -> Result<u32> {
        self.mux.open_stream(now)
    }

    /// Respond to a peer's open request (for `-R`).
    pub fn accept_open(&mut self, id: u32, result: core::result::Result<(), OpenError>) {
        self.mux.accept_open(id, result);
    }

    /// Remaining outbound buffer headroom for stream `id`.
    pub fn tx_send_available(&self, id: u32) -> u32 {
        self.mux.tx_send_available(id)
    }

    /// True if stream `id` can accept more outbound bytes.
    pub fn can_send(&self, id: u32) -> bool {
        self.mux.can_send(id)
    }

    /// Queue outbound bytes for stream `id`.
    pub fn push_send(&mut self, id: u32, bytes: &[u8]) -> Result<()> {
        self.mux.push_send(id, bytes)
    }

    /// Half-close the outbound direction of stream `id`.
    pub fn close_send(&mut self, id: u32) {
        self.mux.close_send(id);
    }

    /// Abruptly reset stream `id`.
    pub fn reset_stream(&mut self, id: u32) {
        self.mux.reset_stream(id);
    }

    /// Queue an orderly tunnel close.
    pub fn request_close(&mut self) {
        self.mux.request_close();
    }

    /// Active stream IDs.
    pub fn stream_ids(&self) -> Vec<u32> {
        self.mux.stream_ids()
    }

    /// Process an authenticated inbound `Msg::Tunnel` payload.
    pub fn receive(&mut self, now: Duration, msg: Message<'_>) -> Vec<Event> {
        self.confirmed = true;
        self.next_ping = now.saturating_add(PING_INTERVAL);
        let events = self.mux.receive(now, msg);
        if events.contains(&Event::CloseRequested) {
            self.close_requested = true;
        }
        events
    }

    /// Drain contiguous inbound bytes for stream `id`.
    pub fn drain_recv(&mut self, id: u32, write: impl FnMut(&[u8]) -> Result<bool>) -> Result<()> {
        self.mux.drain_recv(id, write)
    }

    /// Advance confirmed local writes for stream `id`.
    pub fn written_recv(&mut self, id: u32, count: usize) {
        self.mux.written_recv(id, count);
    }

    /// True once remote `Fin` arrived and all preceding bytes were drained.
    pub fn remote_fin_drained(&self, id: u32) -> bool {
        self.mux.remote_fin_drained(id)
    }

    /// Mark pending frames for immediate retransmission after handover.
    pub fn resend(&mut self) {
        self.mux.resend();
        self.next_ping = Duration::ZERO;
    }

    /// Emit eligible control and data frames.
    pub fn pump(
        &mut self,
        now: Duration,
        send: impl FnMut(Message<'_>) -> Result<bool>,
    ) -> Result<()> {
        self.mux.pump(now, send)
    }
}
