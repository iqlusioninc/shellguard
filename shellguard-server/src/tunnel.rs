//! Server-side state machine for one multiplexed TCP port-forwarding tunnel.
//!
//! Symmetric partner to `shellguard_client::tunnel::ClientTunnel`. The host
//! owns the target-UID socket worker and enforces the live certificate lease,
//! scope, and `ReplyPath` on every outbound frame.

use alloc::vec::Vec;
use anyhow::Result;
use core::time::Duration;
use shellguard_protocol::tunnel::{Event, ForwardKind, ForwardRequest, Message, Mux, OpenError};

/// One authenticated port-forwarding tunnel on the server side.
pub struct ServerTunnel {
    request: ForwardRequest,
    mux: Mux,
    close_requested: bool,
}

impl ServerTunnel {
    /// Create a tunnel matching the authorized `request`.
    /// For `-R`, the server opens streams; for `-L`, the client opens them.
    pub fn new(request: ForwardRequest) -> Self {
        let is_opener = matches!(
            request.kind,
            ForwardKind::Remote { .. } | ForwardKind::RemoteUnix { .. } | ForwardKind::Agent
        );
        Self {
            request,
            mux: Mux::new(is_opener, usize::from(request.max_streams)),
            close_requested: false,
        }
    }

    /// The authorized forwarding specification for this tunnel.
    pub fn request(&self) -> ForwardRequest {
        self.request
    }

    /// True once the client sent `Message::Close`.
    pub fn close_requested(&self) -> bool {
        self.close_requested
    }

    /// Open a new outbound stream (for `-R`).
    pub fn open_stream(&mut self, now: Duration) -> Result<u32> {
        self.mux.open_stream(now)
    }

    /// Open a new outbound stream with an explicit ID (for `-R`).
    pub fn open_stream_with_id(&mut self, id: u32) -> Result<()> {
        self.mux.open_stream_with_id(id)
    }

    /// Remaining outbound buffer headroom for stream `id`.
    pub fn tx_send_available(&self, id: u32) -> u32 {
        self.mux.tx_send_available(id)
    }

    /// Respond to a client's open request (for `-L`).
    pub fn accept_open(&mut self, id: u32, result: core::result::Result<(), OpenError>) {
        self.mux.accept_open(id, result);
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

    /// Active stream IDs.
    pub fn stream_ids(&self) -> Vec<u32> {
        self.mux.stream_ids()
    }

    /// Process an authenticated inbound `Msg::Tunnel` payload.
    pub fn receive(&mut self, now: Duration, msg: Message<'_>) -> Vec<Event> {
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
