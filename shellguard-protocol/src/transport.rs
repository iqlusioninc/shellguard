//! Paired WireGuard peers and a private IPv6 path for shell messages.
//!
//! A UDP address tells us where to send a packet. A pinned public key tells
//! us which device we paired. The [Noise handshake hash][noise] tells us
//! which exchange supplied the keys for a particular packet. Keep these
//! facts separate. A laptop can change ports without changing keys, and a
//! delayed packet can arrive after a new handshake at the same address.
//!
//! Start with [`Peer`] for an in-memory round trip. The Unix adapter adds a
//! socket, a source of entropy, and a clock. Authentication of a user and
//! the choice to move an attachment live above both adapters.
//!
//! [noise]: https://noiseprotocol.org/noise.html#channel-binding

#[cfg(feature = "ml-kem")]
mod fragment;

use alloc::vec::Vec;
use core::{
    net::{Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
};
#[cfg(feature = "std")]
use std::{
    io::{self, ErrorKind},
    net::UdpSocket,
    os::fd::{AsFd, BorrowedFd},
    time::Instant,
};

use anyhow::{Context, Result, ensure};
#[cfg(feature = "std")]
use rand::{TryRng, rngs::SysRng};
use sanstun::{
    Committed, Event, Interface, PublicKey, Received, ReceivedMessage, Tunnel, TunnelConfig,
};
pub use sanstun::{HandshakeProtocol, Timestamp};
use zeroize::Zeroizing;

use crate::{Delivery, MAX_PAYLOAD, Msg};

// This is the fixed inner IPv6 header. The host's network stack adds the
// outer IP and UDP headers only after we hand it a WireGuard datagram.
const HEADER: usize = 40;

/// The largest encrypted data packet, measured at the UDP payload boundary.
///
/// [WireGuard section 5.4.6][data] pads the inner IP packet, then adds a
/// 16-byte transport header and a 16-byte tag. A maximum message occupies
/// `40 + 1100 = 1140` inner bytes. Rounding up gives 1152, so the caller
/// needs `1152 + 32 = 1184` bytes before the outer headers.
///
/// [data]: https://www.wireguard.com/papers/wireguard.pdf#page=12
const MAX_DATA: usize = (HEADER + MAX_PAYLOAD).next_multiple_of(16) + 32;

/// Size a receive buffer for the largest supported UDP payload.
///
/// Standard WireGuard needs at most 1,184 bytes. With `ml-kem` the
/// largest datagram is the 1,196-byte response. The 1,348-byte
/// initiation exists only inside the transport. Allow one extra byte
/// when the socket API silently truncates oversized datagrams.
pub const MAX_DATAGRAM: usize = {
    #[cfg(feature = "ml-kem")]
    {
        HandshakeProtocol::TailscaleHybrid.response_size()
    }
    #[cfg(not(feature = "ml-kem"))]
    {
        MAX_DATA
    }
};

/// Authenticated plaintext owned by the receiver.
///
/// Borrow these bytes through [`crate::parse`] or, on the dedicated jobs
/// listener, [`crate::parse_jobs`]. The resulting message can borrow fields
/// from this packet. Carry the accompanying binding through deferred work.
///
/// A welcome can contain an attachment key. This type omits `Debug` and
/// wipes its buffer on drop. A copy you make has its own lifetime.
pub struct Packet {
    payload: Zeroizing<Vec<u8>>,
    peer_slot: usize,
}

impl Packet {
    /// Zero-based index of the pinned device that authenticated this packet.
    /// Slots follow the order of distinct pins and are stable for the lifetime
    /// of this transport, including roaming and rekey. Use them to partition
    /// pending work. A slot does not authorize a user or identify a handshake.
    pub fn peer_slot(&self) -> usize {
        self.peer_slot
    }
}

impl core::ops::Deref for Packet {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.payload
    }
}

type Message = ([u8; 32], Packet);

/// Loopback integration harness only. No CLI, configuration or remote
/// input enables this filter. A test must install a callback explicitly.
#[cfg(feature = "test-driver")]
#[derive(Clone, Copy, Default)]
pub enum TestAction {
    /// Pass the message to the next layer.
    #[default]
    Pass,
    /// Simulate loss after local transmission or before local delivery.
    Drop,
    /// Pass this message, then initiate another handshake on the next tick.
    Rekey,
    /// Lose this message and request the next handshake together.
    DropAndRekey,
    /// Use another loopback source port on the next tick, keeping the keys.
    Roam,
}

#[cfg(feature = "test-driver")]
type Filter = dyn FnMut(bool, [u8; 32], &crate::Msg<'_>) -> TestAction + Send;

/// Maximum authorized peer device keys per server listener.
pub const MAX_PEERS: usize = 16;

struct PeerSlot {
    peer: PublicKey,
    tunnel: Tunnel,
    endpoint: Option<SocketAddr>,
    // Routing hints only. Cover the eight overlapping sessions kept by
    // iq-sanstun 0.2.1. A delayed packet must not displace the newest hash.
    bindings: [Option<[u8; 32]>; 8],
}

impl PeerSlot {
    fn remember(&mut self, binding: [u8; 32]) {
        let index = self
            .bindings
            .iter()
            .position(|&b| b == Some(binding))
            .unwrap_or(self.bindings.len() - 1);
        self.bindings[..=index].rotate_right(1);
        self.bindings[0] = Some(binding);
    }
}

/// A paired WireGuard transport with caller-supplied datagrams and time.
///
/// Use this when your runtime owns the socket or has no operating system.
/// With `std`, `Link` supplies the nonblocking Unix socket adapter.
///
/// 1. Construct one peer per end. Call [`connect`](Self::connect) on the client.
/// 2. Call [`tick`](Self::tick) before traffic and on [`deadline`](Self::deadline)
///    even if the line goes quiet. Keep the application's timers separately.
/// 3. Pass entire datagrams to [`receive`](Self::receive). A handshake can
///    produce an outgoing datagram without delivering any plaintext.
/// 4. Carry the returned binding through processing. Supply it to
///    [`transmit`](Self::transmit) when replying, including on every retry.
///
/// Each `emit` callback borrows a UDP payload for the duration of the call.
/// Copy it if the device queues sends. Return `Ok(true)` when the local
/// queue accepted the whole datagram. Only the application can tell when
/// the other side has acknowledged an operation.
///
/// # A WireGuard round trip without a socket
///
/// Two vectors stand in for the network. This fixture uses the workspace's
/// `sanstun` dependency (package `iq-sanstun`) to derive the public keys.
/// Its inputs are public test values. For a real connection provision
/// independent device keys, use fresh unpredictable seeds, and supply a
/// clock that advances.
///
/// ```
/// use core::net::SocketAddr;
/// use sanstun::{PublicKey, StaticSecret};
/// use shellguard_protocol::{Delivery, Msg, PORT, Peer, Timestamp, parse};
/// use zeroize::Zeroizing;
///
/// let now = Timestamp::from_second(1_800_000_000)?;
/// let laptop = SocketAddr::from(([192, 0, 2, 1], 30000));
/// let host = SocketAddr::from(([192, 0, 2, 2], PORT));
/// let fixture = |byte| Zeroizing::new([byte; 32]);
/// let public = |byte| PublicKey::from(&StaticSecret::from(fixture(byte))).to_bytes();
/// let mut client = Peer::new(Some(host), fixture(1), public(2), fixture(3), now)?;
/// let mut server = Peer::new(None, fixture(2), public(1), fixture(4), now)?;
///
/// // Each callback below models a successful local send. The server
/// // learns the return address from the authenticated initiation.
/// let mut outbound = Vec::new();
/// let mut inbound = Vec::new();
/// client.connect(|bytes, dst| {
///     assert_eq!(dst, host);
///     outbound.extend_from_slice(bytes);
///     Ok(true)
/// })?;
/// let message = server.receive(laptop, &outbound, |bytes, dst| {
///     assert_eq!(dst, laptop);
///     inbound.extend_from_slice(bytes);
///     Ok(true)
/// })?;
/// assert!(message.is_none());
/// assert_eq!((outbound.len(), inbound.len()), (148, 92));
/// client.receive(host, &inbound, |_, _| Ok(true))?;
/// client.tick(now, |_, _| Ok(true))?;
///
/// // A 20-byte ping becomes 60 bytes with the inner IPv6 header.
/// // Padding takes it to 64. WireGuard adds 32 more bytes.
/// outbound.clear();
/// let id = [7; 16];
/// let sent = client.transmit(&Msg::Ping(id), None, |bytes, _| {
///     outbound.extend_from_slice(bytes);
///     Ok(true)
/// })?;
/// assert_eq!(outbound.len(), 96);
/// let (binding, packet) = server.receive(laptop, &outbound, |_, _| Ok(true))?.unwrap();
/// assert_eq!(sent, Delivery::Sent(binding));
/// assert!(matches!(parse(&packet), Some(Msg::Ping(n)) if n == id));
///
/// // Constrain the return trip to the handshake that carried the ping.
/// inbound.clear();
/// let reply = server.transmit(&Msg::Pong(id), Some(binding), |bytes, _| {
///     inbound.extend_from_slice(bytes);
///     Ok(true)
/// })?;
/// assert_eq!(reply, sent);
/// let (channel, packet) = client.receive(host, &inbound, |_, _| Ok(true))?.unwrap();
/// assert_eq!(channel, binding);
/// assert!(matches!(parse(&packet), Some(Msg::Pong(n)) if n == id));
/// # Ok::<(), anyhow::Error>(())
/// ```
///
/// Both sides agree about the channel. Opening a shell also takes a
/// [signed login](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#login).
pub struct Peer {
    #[cfg(feature = "test-driver")]
    driver: Option<(Box<Filter>, TestAction)>,
    client: bool,
    protocol: HandshakeProtocol,
    interface: Interface,
    slots: Vec<PeerSlot>,
    #[cfg(feature = "ml-kem")]
    fragments: Option<fragment::Fragments>,
    now: Timestamp,
}

impl Peer {
    /// A client supplies the server's endpoint. A server learns the client's
    /// endpoint only after sanstun authenticates its configured peer.
    /// Supply a fresh, unpredictable seed independent of the static key.
    pub fn new(
        remote: Option<SocketAddr>,
        secret: Zeroizing<[u8; 32]>,
        peer: [u8; 32],
        seed: Zeroizing<[u8; 32]>,
        now: Timestamp,
    ) -> Result<Self> {
        Self::new_with_protocol(
            remote,
            secret,
            peer,
            seed,
            now,
            HandshakeProtocol::WireGuard,
        )
    }

    /// Like [`Peer::new`], but require this handshake on every connection
    /// and rekey. Both peers must agree before connecting. With the
    /// hybrid handshake each initiation calls `emit` twice. Deliver
    /// the two fragments as separate UDP datagrams.
    pub fn new_with_protocol(
        remote: Option<SocketAddr>,
        secret: Zeroizing<[u8; 32]>,
        peer: [u8; 32],
        seed: Zeroizing<[u8; 32]>,
        now: Timestamp,
        protocol: HandshakeProtocol,
    ) -> Result<Self> {
        Self::build(remote, secret, &[peer], seed, now, protocol)
    }

    /// Construct a server-side transport serving multiple distinct pinned
    /// peers on one `sanstun::Interface` and UDP socket.
    ///
    /// Duplicate peer keys are deduplicated. Rejects empty lists, lists
    /// exceeding [`MAX_PEERS`], or any key equal to this host's static key.
    pub fn new_server_with_peers(
        secret: Zeroizing<[u8; 32]>,
        peers: &[[u8; 32]],
        seed: Zeroizing<[u8; 32]>,
        now: Timestamp,
        protocol: HandshakeProtocol,
    ) -> Result<Self> {
        Self::build(None, secret, peers, seed, now, protocol)
    }

    fn build(
        remote: Option<SocketAddr>,
        secret: Zeroizing<[u8; 32]>,
        peers: &[[u8; 32]],
        seed: Zeroizing<[u8; 32]>,
        now: Timestamp,
        protocol: HandshakeProtocol,
    ) -> Result<Self> {
        // Another dependency may enable extra sanstun features. Select
        // only protocols whose UDP framing this build implements.
        match protocol {
            HandshakeProtocol::WireGuard => {}
            #[cfg(feature = "ml-kem")]
            HandshakeProtocol::TailscaleHybrid => {}
            _ => anyhow::bail!("unsupported handshake in this build"),
        }

        ensure!(!peers.is_empty(), "at least one peer key is required");
        if remote.is_some() {
            ensure!(peers.len() == 1, "client transport accepts one peer key");
        }

        // Keep the device identity and source rate limiter on the
        // interface. A tunnel below can expire and be recreated while
        // the interface keeps its handshake replay state.
        let mut interface = Interface::new(seed, now)
            .with_static_private(secret.into())
            .with_rate_limit_sources(64);
        let own = interface.static_public();

        let mut slots = Vec::with_capacity(peers.len().min(MAX_PEERS));
        for &raw in peers {
            let peer = PublicKey::from(raw);
            ensure!(peer != own, "peer key is our own key");
            if slots.iter().any(|slot: &PeerSlot| slot.peer == peer) {
                continue;
            }
            ensure!(slots.len() < MAX_PEERS, "too many peers (max {MAX_PEERS})");
            let config = TunnelConfig::default().with_handshake_protocol(protocol);
            let tunnel = interface.new_tunnel(peer, config, now)?;
            slots.push(PeerSlot {
                peer,
                tunnel,
                endpoint: remote,
                bindings: Default::default(),
            });
        }
        Ok(Self {
            #[cfg(feature = "test-driver")]
            driver: None,
            client: remote.is_some(),
            protocol,
            interface,
            slots,
            #[cfg(feature = "ml-kem")]
            fragments: (protocol == HandshakeProtocol::TailscaleHybrid)
                .then(fragment::Fragments::new),
            now,
        })
    }

    /// Start a handshake on the client. A listener waits to learn the
    /// client's address. The transport may defer a repeated initiation.
    /// Use [`Self::tick`] to drive handshake retries.
    pub fn connect(
        &mut self,
        mut emit: impl FnMut(&[u8], SocketAddr) -> Result<bool>,
    ) -> Result<()> {
        if self.client
            && let Some(slot) = self.slots.first_mut()
            && let Some(endpoint) = slot.endpoint
            && let Some(init) = slot.tunnel.initiate_handshake(self.now)
        {
            #[cfg(feature = "ml-kem")]
            if self.fragments.is_some() {
                return fragment::send(&init, endpoint, &mut emit);
            }
            emit(&init, endpoint)?;
        }
        Ok(())
    }

    #[cfg(feature = "test-driver")]
    fn discard(&mut self, outbound: bool, hash: [u8; 32], bytes: &[u8]) -> bool {
        let Some((filter, pending)) = self.driver.as_mut() else {
            return false;
        };
        let Some(mut message) = crate::parse_all(bytes) else {
            return false;
        };
        // Loss injection needs only the public envelope of a Welcome.
        if let crate::Msg::Welcome(_, _, _, key) = &mut message {
            *key = &[];
        }
        let action = filter(outbound, hash, &message);
        use TestAction::*;
        if matches!(action, Rekey | DropAndRekey | Roam) {
            *pending = action;
        }
        matches!(action, Drop | DropAndRekey)
    }

    /// Earliest transport timeout. Wake the event loop by this instant,
    /// or earlier if a login, pending input, or screen pull is due.
    pub fn deadline(&self) -> Option<Timestamp> {
        let tunnel = self
            .slots
            .iter()
            .filter_map(|slot| slot.tunnel.poll_timeout())
            .min();
        #[cfg(feature = "ml-kem")]
        if let Some(expiry) = self
            .fragments
            .as_ref()
            .and_then(fragment::Fragments::deadline)
        {
            return Some(tunnel.map_or(expiry, |t| t.min(expiry)));
        }
        tunnel
    }

    /// Advance the transport clock before processing incoming or outgoing
    /// datagrams. Supply nondecreasing UTC time, including elapsed suspend time.
    pub fn tick(
        &mut self,
        now: Timestamp,
        mut emit: impl FnMut(&[u8], SocketAddr) -> Result<bool>,
    ) -> Result<()> {
        // A clock correction cannot undo a timeout. First let each tunnel
        // advance its internal state, then drain every event now ready.
        self.now = self.now.max(now);
        #[cfg(feature = "ml-kem")]
        if let Some(fragments) = &mut self.fragments {
            fragments.expire(self.now);
        }
        #[cfg(feature = "ml-kem")]
        let multi = self.slots.len() > 1;
        let protocol = self.protocol;
        let client = self.client;
        let now = self.now;
        for slot in &mut self.slots {
            slot.tunnel.handle_timeout(now);

            while let Some(event) = slot.tunnel.poll_event() {
                match event {
                    Event::SendHandshakeInitiation(packet) => {
                        if let Some(endpoint) = slot.endpoint {
                            #[cfg(feature = "ml-kem")]
                            if self.fragments.is_some() {
                                fragment::send(&packet, endpoint, &mut emit)?;
                                continue;
                            }
                            emit(&packet, endpoint)?;
                        }
                    }
                    Event::SendKeepalive(packet) => {
                        if let Some(endpoint) = slot.endpoint {
                            emit(&packet, endpoint)?;
                        }
                    }
                    Event::Established { .. } => {}
                    Event::ConnectionExpired => {
                        #[cfg(feature = "ml-kem")]
                        if !multi && let Some(fragments) = &mut self.fragments {
                            fragments.clear();
                        }
                        // Keep the interface's handshake replay state across outages.
                        let config = TunnelConfig::default().with_handshake_protocol(protocol);
                        slot.tunnel = self.interface.new_tunnel(slot.peer, config, now)?;
                        slot.bindings = Default::default();
                        if !client {
                            slot.endpoint = None;
                        } else if let Some(endpoint) = slot.endpoint
                            && let Some(init) = slot.tunnel.initiate_handshake(now)
                        {
                            #[cfg(feature = "ml-kem")]
                            if self.fragments.is_some() {
                                fragment::send(&init, endpoint, &mut emit)?;
                                continue;
                            }
                            emit(&init, endpoint)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    // Looking up a route must not start batches on unrelated tunnels.
    // A single peer can also originate traffic before receiving any data.
    fn reply_slot(&self, binding: [u8; 32]) -> Option<usize> {
        if self.slots.len() == 1 {
            return Some(0);
        }
        self.slots
            .iter()
            .position(|slot| slot.bindings.contains(&Some(binding)))
    }

    /// Check a delayed authorization decision before allocating a PTY.
    /// Only the selected tunnel's send timers can change. No counters are
    /// reserved. The actual response checks its own batch before sending.
    pub fn can_reply_on(&mut self, binding: [u8; 32]) -> bool {
        let Some(index) = self.reply_slot(binding) else {
            return false;
        };
        self.slots[index]
            .tunnel
            .begin_encapsulate(self.now)
            .ok()
            .is_some_and(|batch| batch.handshake_hash() == binding)
    }

    /// Inspect the current local channel. Every send must still check its own batch.
    /// `iq-sanstun` updates send timers here even when it reserves no counter.
    /// Returns `None` when more than one peer shares this transport.
    pub fn sending_binding(&mut self) -> Option<[u8; 32]> {
        if self.slots.len() != 1 {
            return None;
        }
        self.slots[0]
            .tunnel
            .begin_encapsulate(self.now)
            .ok()
            .map(|batch| batch.handshake_hash())
    }

    /// Encode and send one application message.
    ///
    /// Use `None` to originate an unconstrained exchange such as a ping.
    /// For a reply pass the binding returned by [`Self::receive`]. For
    /// ongoing traffic use the attachment's approved binding. On
    /// [`Delivery::BindingChanged`], pause the operation and follow the
    /// login or handover rules. Removing the constraint would allow a
    /// different channel to receive this message.
    pub fn transmit(
        &mut self,
        message: &Msg<'_>,
        expected: Option<[u8; 32]>,
        emit: impl FnMut(&[u8], SocketAddr) -> Result<bool>,
    ) -> Result<Delivery> {
        let mut wire = Zeroizing::new([0; MAX_PAYLOAD]);
        self.send_for(message.encode(&mut wire[..])?, expected, emit)
    }

    fn send_for(
        &mut self,
        bytes: &[u8],
        expected: Option<[u8; 32]>,
        mut emit: impl FnMut(&[u8], SocketAddr) -> Result<bool>,
    ) -> Result<Delivery> {
        ensure!(
            (1..=MAX_PAYLOAD).contains(&bytes.len()),
            "invalid shell packet size"
        );

        // A known return address and usable traffic keys are separate
        // prerequisites. Starting a handshake cannot deliver this message.
        let single = self.slots.len() == 1;
        let index = match expected {
            Some(binding) => match self.reply_slot(binding) {
                Some(index) => index,
                None => return Ok(Delivery::BindingChanged),
            },
            None if single => 0,
            None => return Ok(Delivery::Retry),
        };
        let slot = &mut self.slots[index];
        let Some(endpoint) = slot.endpoint else {
            return Ok(Delivery::Retry);
        };
        let batch = match slot.tunnel.begin_encapsulate(self.now) {
            Ok(batch) => batch,
            Err(sanstun::Error::NoCurrentSession) if single => {
                self.connect(&mut emit)?;
                return Ok(Delivery::Retry);
            }
            Err(sanstun::Error::NoCurrentSession) => return Ok(Delivery::BindingChanged),
            Err(error) => return Err(error.into()),
        };

        let hash = batch.handshake_hash();
        if expected.is_some_and(|binding| binding != hash) {
            return Ok(Delivery::BindingChanged);
        }

        // The length in this header counts the encoded message only.
        // sanstun adds transport padding outside that length. MAX_PAYLOAD
        // keeps this length within the IPv6 16-bit field.
        let mut inner = Zeroizing::new([0u8; HEADER + MAX_PAYLOAD]);
        let ip = &mut inner[..HEADER + bytes.len()];
        ip[..HEADER].copy_from_slice(&header(self.client, bytes.len() as u16));
        ip[HEADER..].copy_from_slice(bytes);

        // Reserve one counter for this one packet. Retrying the operation
        // will encrypt the application bytes again with a fresh counter.
        let mut buf = [0; MAX_DATA];
        let packet = batch
            .finish(NonZeroUsize::MIN)?
            .encrypt([(&*ip, buf.as_mut_slice())])
            .next()
            .context("missing transport packet")??;

        #[cfg(feature = "test-driver")]
        if self.discard(true, hash, bytes) {
            return Ok(Delivery::Sent(hash));
        }
        Ok(if emit(&packet, endpoint)? {
            Delivery::Sent(hash)
        } else {
            Delivery::Retry
        })
    }

    /// Handle one complete UDP datagram and any immediate handshake reply.
    /// Return the binding of the actual receive batch with its plaintext.
    ///
    /// `Ok(None)` is normal for handshakes, keepalives, and rejected
    /// datagrams. Process the next datagram even when no message emerged.
    /// A packet can still need application-level parsing and authorization
    /// after the transport accepts it.
    pub fn receive(
        &mut self,
        src: SocketAddr,
        packet: &[u8],
        mut emit: impl FnMut(&[u8], SocketAddr) -> Result<bool>,
    ) -> Result<Option<Message>> {
        // Source port zero supplies no return address. Drop it before
        // requesting a cookie reply or learning a new peer endpoint.
        if src.port() == 0 || packet.len() > MAX_DATAGRAM {
            return Ok(None);
        }

        #[cfg(feature = "ml-kem")]
        let packet = if let Some(fragments) = &mut self.fragments {
            let Some(complete) = fragments.receive(src, packet, self.now) else {
                return Ok(None);
            };
            complete
        } else {
            packet
        };

        // This peer has one fixed handshake. Reject other formats before
        // sanstun can count them against the handshake budget or send a
        // cookie. Data (including keepalives) and cookies are 16-byte aligned.
        let protocol = self.protocol;
        let len = packet.len();
        if !(len <= MAX_DATA && len.is_multiple_of(16))
            && len != protocol.initiation_size()
            && len != protocol.response_size()
        {
            return Ok(None);
        }

        // The interface handles the outer packet type and cookie exchange.
        // A cookie reply can be sent before learning a paired endpoint.
        let incoming = match self.interface.receive(src, packet, self.now) {
            Ok(Received::SendCookieReply(reply)) => {
                emit(&reply, src)?;
                return Ok(None);
            }
            Ok(Received::Message(message)) => message,
            Err(_) => return Ok(None),
        };

        let (slot_idx, reply) = match incoming {
            ReceivedMessage::HandshakeInitiation(init) => {
                let sender = init.peer_static_public();
                let Some(idx) = self.slots.iter().position(|slot| slot.peer == sender) else {
                    return Ok(None);
                };
                (
                    idx,
                    self.slots[idx]
                        .tunnel
                        .handle_handshake_initiation(init, self.now),
                )
            }
            ReceivedMessage::HandshakeResponse(response) => {
                let tid = response.tunnel_id();
                let Some(idx) = self.slots.iter().position(|slot| slot.tunnel.id() == tid) else {
                    return Ok(None);
                };
                (
                    idx,
                    self.slots[idx]
                        .tunnel
                        .handle_handshake_response(response, self.now),
                )
            }
            ReceivedMessage::CookieReply(cookie) => {
                let tid = cookie.tunnel_id();
                if let Some(slot) = self.slots.iter_mut().find(|slot| slot.tunnel.id() == tid) {
                    let _ = slot.tunnel.handle_cookie_reply(cookie, self.now);
                }
                return Ok(None);
            }
            ReceivedMessage::TransportData(data) => {
                if packet.len() > MAX_DATA {
                    return Ok(None);
                }
                let tid = data.tunnel_id();
                let multi = self.slots.len() > 1;
                let Some(peer_slot) = self.slots.iter().position(|slot| slot.tunnel.id() == tid)
                else {
                    return Ok(None);
                };
                let slot = &mut self.slots[peer_slot];

                // Select keys from the received packet. During a rekey
                // they can belong to an earlier handshake than the one
                // selected for the next outbound packet.
                let Ok(batch) = slot.tunnel.begin_decapsulate(data, self.now) else {
                    return Ok(None);
                };

                // Decryption checks the authentication tag. Commit also
                // applies replay checks before the peer can learn a route
                // or release plaintext. Keep the accepted batch's hash.
                let mut plain = Zeroizing::new([0; MAX_DATA]);
                let decrypted = batch.finish().decrypt([(packet, plain.as_mut_slice())]);
                let Ok(mut accepted) = slot.tunnel.commit_decapsulate(decrypted, self.now) else {
                    return Ok(None);
                };
                let Some(hash) = accepted.handshake_hash() else {
                    return Ok(None);
                };

                // Even a keepalive can establish the new return address.
                // Only data with our exact inner header reaches the codec.
                slot.endpoint = Some(src);
                if multi {
                    slot.remember(hash);
                }
                if let Some(Ok(Committed::Data { buffer, len })) = accepted.next()
                    && let Some(payload) = unpack(!self.client, &buffer[..len])
                {
                    #[cfg(feature = "test-driver")]
                    if self.discard(false, hash, payload) {
                        return Ok(None);
                    }
                    let packet = Packet {
                        payload: Zeroizing::new(payload.to_vec()),
                        peer_slot,
                    };
                    return Ok(Some((hash, packet)));
                }
                return Ok(None);
            }
        };

        // A successful handshake can update the route without delivering
        // an application message. Send its immediate response to the source.
        if let Ok(reply) = reply {
            self.slots[slot_idx].endpoint = Some(src);
            emit(&reply, src)?;
        }
        Ok(None)
    }
}

/// Drive a [`Peer`] from a nonblocking UDP socket on Unix.
///
/// Call [`tick`](Self::tick) on every pass through the event loop, then
/// [`recv`](Self::recv). Keep servicing local I/O and timers even when no
/// message is ready. For a reply, pass the returned binding to
/// [`Msg::send_on`]. The client and server own their application retries.
#[cfg(feature = "std")]
pub struct Link {
    socket: UdpSocket,
    clock: Instant,
    peer: Peer,
}

#[cfg(feature = "std")]
impl Link {
    /// A client supplies the server's endpoint. A server learns the client's
    /// endpoint only after sanstun authenticates its configured peer.
    pub fn new(
        socket: UdpSocket,
        remote: Option<SocketAddr>,
        secret: Zeroizing<[u8; 32]>,
        peer: [u8; 32],
    ) -> Result<Self> {
        Self::new_with_protocol(socket, remote, secret, peer, HandshakeProtocol::WireGuard)
    }

    /// Like [`Link::new`], but require an explicitly selected handshake.
    /// The client attempts its first initiation before this call returns.
    pub fn new_with_protocol(
        socket: UdpSocket,
        remote: Option<SocketAddr>,
        secret: Zeroizing<[u8; 32]>,
        peer: [u8; 32],
        protocol: HandshakeProtocol,
    ) -> Result<Self> {
        socket.set_nonblocking(true)?;
        let now = Timestamp::now();
        let mut seed = Zeroizing::new([0u8; 32]);
        SysRng
            .try_fill_bytes(&mut *seed)
            .context("could not seed WireGuard")?;
        let mut peer = Peer::new_with_protocol(remote, secret, peer, seed, now, protocol)?;
        let clock = Instant::now();
        peer.connect(|bytes, endpoint| {
            send_result(
                socket.send_to(bytes, endpoint),
                bytes.len(),
                protocol != HandshakeProtocol::WireGuard,
            )
        })?;
        Ok(Self {
            peer,
            socket,
            clock,
        })
    }

    /// Construct a server-side UDP link serving multiple distinct pinned peers.
    pub fn new_server_with_peers(
        socket: UdpSocket,
        secret: Zeroizing<[u8; 32]>,
        peers: &[[u8; 32]],
        protocol: HandshakeProtocol,
    ) -> Result<Self> {
        socket.set_nonblocking(true)?;
        let now = Timestamp::now();
        let mut seed = Zeroizing::new([0u8; 32]);
        SysRng
            .try_fill_bytes(&mut *seed)
            .context("could not seed WireGuard")?;
        let peer = Peer::new_server_with_peers(secret, peers, seed, now, protocol)?;
        let clock = Instant::now();
        Ok(Self {
            peer,
            socket,
            clock,
        })
    }

    /// Borrow the underlying UDP socket descriptor for event-driven polling.
    pub fn socket_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }

    /// Number of distinct pinned devices. Every [`Packet::peer_slot`] from
    /// this link is less than this count.
    pub fn peer_count(&self) -> usize {
        self.peer.slots.len()
    }

    #[cfg(feature = "test-driver")]
    /// Install the loopback test hook. It observes the application envelope
    /// and the actual transport binding. Actions that change the transport
    /// take effect on the next [`Self::tick`].
    pub fn test_filter(
        &mut self,
        f: impl FnMut(bool, [u8; 32], &crate::Msg<'_>) -> TestAction + Send + 'static,
    ) {
        self.peer.driver = Some((Box::new(f), TestAction::Pass));
    }

    /// Drive retries, key rotation, and keepalives even during terminal silence.
    pub fn tick(&mut self) -> Result<()> {
        // Advance by at least the elapsed monotonic time even when UTC
        // jumps backward. On systems where Instant stops during sleep,
        // UTC can be farther ahead. Taking the maximum accounts for that
        // interval once. Adding the two advances would count awake time twice.
        let clock = Instant::now();
        self.peer.now = (self.peer.now + clock.duration_since(self.clock)).max(Timestamp::now());
        self.clock = clock;

        #[cfg(feature = "test-driver")]
        if let Some((_, pending)) = self.peer.driver.as_mut() {
            match std::mem::take(pending) {
                TestAction::Roam => {
                    self.socket = UdpSocket::bind("127.0.0.1:0")?;
                    self.socket.set_nonblocking(true)?;
                }
                TestAction::Rekey | TestAction::DropAndRekey => {
                    self.peer.connect(udp(&self.socket))?
                }
                _ => {}
            }
        }
        self.peer.tick(self.peer.now, udp(&self.socket))
    }

    /// Send already encoded bytes on the current channel without a binding
    /// constraint. Use [`Msg::send_on`] for replies and attachment traffic.
    /// The returned binding describes local transmission. On `None`, the
    /// caller retains the message and decides when to resubmit it.
    pub fn send(&mut self, bytes: &[u8]) -> Result<Option<[u8; 32]>> {
        Ok(match self.send_for(bytes, None)? {
            Delivery::Sent(hash) => Some(hash),
            _ => None,
        })
    }

    /// Check a deferred decision against the current channel before taking
    /// action. Check the binding again at send time via [`Msg::send_on`].
    pub fn can_reply_on(&mut self, binding: [u8; 32]) -> bool {
        self.peer.can_reply_on(binding)
    }

    /// Observe the current sending channel for the client's continuity
    /// check. See [`Peer::sending_binding`] for the effect on send timers.
    pub fn sending_binding(&mut self) -> Option<[u8; 32]> {
        self.peer.sending_binding()
    }

    pub(crate) fn transmit(
        &mut self,
        message: &Msg<'_>,
        expected: Option<[u8; 32]>,
    ) -> Result<Delivery> {
        self.peer.transmit(message, expected, udp(&self.socket))
    }

    fn send_for(&mut self, bytes: &[u8], expected: Option<[u8; 32]>) -> Result<Delivery> {
        self.peer.send_for(bytes, expected, udp(&self.socket))
    }

    /// Read at most eight datagrams and deliver at most one plaintext.
    ///
    /// `None` can mean an empty socket, handshake traffic, a transient
    /// error, or eight datagrams without an application message. Return
    /// to the PTY and timers before polling again so a busy socket cannot
    /// monopolize a pass through the event loop.
    pub fn recv(&mut self) -> Result<Option<Message>> {
        self.recv_with(UdpSocket::recv_from)
    }

    fn recv_with(
        &mut self,
        read: impl Fn(&UdpSocket, &mut [u8]) -> io::Result<(usize, SocketAddr)>,
    ) -> Result<Option<Message>> {
        // The extra byte distinguishes an oversized datagram even if truncated.
        let mut buf = [0; MAX_DATAGRAM + 1];
        for _ in 0..8 {
            let (len, src) = match read(&self.socket, &mut buf) {
                Ok(packet) => packet,
                Err(e) if transient(&e) => break,
                Err(e) => return Err(e.into()),
            };
            if let Some(message) = self.peer.receive(src, &buf[..len], udp(&self.socket))? {
                return Ok(Some(message));
            }
        }
        Ok(None)
    }
}

#[cfg(feature = "std")]
fn udp(socket: &UdpSocket) -> impl FnMut(&[u8], SocketAddr) -> Result<bool> + '_ {
    |bytes, endpoint| send_result(socket.send_to(bytes, endpoint), bytes.len(), false)
}

#[cfg(feature = "std")]
fn send_result(result: io::Result<usize>, len: usize, initial_hybrid: bool) -> Result<bool> {
    match result {
        Ok(n) => Ok(n == len),
        // Report a local refusal of either initial hybrid fragment.
        // Later route errors must never tear down a listener or a live link.
        Err(e) if initial_hybrid && e.raw_os_error() == Some(nix::libc::EMSGSIZE) => Err(e)
            .with_context(|| {
                format!("cannot send {len}-byte handshake fragment, check the path MTU")
            }),
        Err(e) if transient(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(feature = "std")]
// A changing route or a full local UDP queue behaves like packet loss.
fn transient(error: &io::Error) -> bool {
    // A smaller path MTU can invalidate a datagram already in flight.
    // Keep the listener alive. The protocol still uses a fixed payload cap.
    if matches!(
        error.raw_os_error(),
        Some(nix::libc::EMSGSIZE | nix::libc::ENOBUFS)
    ) {
        return true;
    }
    matches!(
        error.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::AddrNotAvailable
    )
}

/// Construct the fixed inner [IPv6 header](https://www.rfc-editor.org/rfc/rfc8200#section-3).
/// The application is the only payload, with [experimental Next Header
/// 253](https://www.rfc-editor.org/rfc/rfc4727#section-3.3). These private
/// addresses stay inside the two processes. Nothing enters a TUN device.
fn header(from_client: bool, len: u16) -> [u8; HEADER] {
    let client = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let server = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let (src, dst) = if from_client {
        (client, server)
    } else {
        (server, client)
    };

    // IPv6 uses the high nibble of byte zero for the version. Traffic
    // class and flow label stay zero. A hop limit of one describes this
    // single inner link regardless of the route taken by the UDP packet.
    let mut ip = [0; HEADER];
    ip[0] = 6 << 4;
    ip[4..6].copy_from_slice(&len.to_be_bytes());
    ip[6] = 253;
    ip[7] = 1;
    ip[8..24].copy_from_slice(&src.octets());
    ip[24..].copy_from_slice(&dst.octets());
    ip
}

fn unpack(from_client: bool, ip: &[u8]) -> Option<&[u8]> {
    // Recover the payload length first. With direction and length fixed,
    // every header byte is known. Rebuilding the expected header checks
    // both addresses, protocol number, and flags in one comparison.
    let (head, body) = ip.split_first_chunk::<HEADER>()?;
    let len = u16::from_be_bytes([head[4], head[5]]);
    if head != &header(from_client, len) || !(1..=MAX_PAYLOAD).contains(&usize::from(len)) {
        return None;
    }

    // IPv6 excludes padding from the length. There is exactly one p in
    // 0..16 for which HEADER + len + p is divisible by 16. Checking the
    // range and alignment together rules out an extra full block of zeros.
    let (payload, padding) = body.split_at_checked(usize::from(len))?;
    (ip.len().is_multiple_of(16) && padding.len() < 16 && padding.iter().all(|&b| b == 0))
        .then_some(payload)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use std::time::Duration;

    // Keep the real packet queued for a second pass with its actual port.
    // Only the source metadata changes between the two receives.
    fn zero_port(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (len, mut src) = socket.peek_from(buf)?;
        src.set_port(0);
        Ok((len, src))
    }

    #[test]
    fn zero_port_cannot_set_the_paired_endpoint() -> Result<()> {
        let (peer, mut server) = pair()?;
        wait_for_packet(&server.socket)?;
        assert!(server.recv_with(zero_port)?.is_none());
        assert_eq!(server.peer.slots[0].endpoint, None);

        assert!(server.recv()?.is_none());
        assert_eq!(
            server.peer.slots[0].endpoint,
            Some(peer.socket.local_addr()?)
        );
        wait_for_packet(&peer.socket)
    }

    #[test]
    fn zero_port_cannot_trigger_a_cookie_reply() -> Result<()> {
        let authorized = sanstun::StaticSecret::from(Zeroizing::new(rand::random()));
        let mut server = Link::new(
            UdpSocket::bind("127.0.0.1:0")?,
            None,
            Zeroizing::new(rand::random()),
            PublicKey::from(&authorized).to_bytes(),
        )?;
        server.peer.interface = server.peer.interface.with_handshake_limit(0);
        let unknown = Link::new(
            UdpSocket::bind("127.0.0.1:0")?,
            Some(server.socket.local_addr()?),
            Zeroizing::new(rand::random()),
            server.peer.interface.static_public().to_bytes(),
        )?;
        wait_for_packet(&server.socket)?;
        assert!(server.recv_with(zero_port)?.is_none());
        assert_eq!(server.peer.slots[0].endpoint, None);

        assert!(server.recv()?.is_none());
        assert_eq!(server.peer.slots[0].endpoint, None);
        wait_for_packet(&unknown.socket)
    }

    #[test]
    fn recoverable_datagram_errors_are_loss() {
        for code in [nix::libc::EMSGSIZE, nix::libc::ENOBUFS] {
            assert!(transient(&io::Error::from_raw_os_error(code)));
        }
        assert!(!transient(&io::Error::from_raw_os_error(nix::libc::EBADF)));
    }

    #[cfg(feature = "ml-kem")]
    #[test]
    fn mtu_failure_is_reported_only_for_the_first_hybrid_initiation() -> Result<()> {
        let hybrid = HandshakeProtocol::TailscaleHybrid;
        let large = || Err(io::Error::from_raw_os_error(nix::libc::EMSGSIZE));
        let error = send_result(large(), fragment::FRAME, true).unwrap_err();
        assert!(error.to_string().contains("695-byte handshake fragment"));
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(nix::libc::EMSGSIZE)
        );
        for len in [fragment::FRAME, hybrid.response_size(), MAX_DATA] {
            assert!(!send_result(large(), len, false)?);
        }
        assert!(!send_result(
            large(),
            HandshakeProtocol::WireGuard.initiation_size(),
            false
        )?);
        let busy = Err(io::Error::from_raw_os_error(nix::libc::ENOBUFS));
        assert!(!send_result(busy, fragment::FRAME, true)?);
        Ok(())
    }

    #[test]
    fn only_exact_inner_packets_are_delivered() {
        let mut packet = [0; 48];
        packet[..HEADER].copy_from_slice(&header(true, 3));
        packet[HEADER..HEADER + 3].copy_from_slice(b"abc");
        assert_eq!(unpack(true, &packet), Some(b"abc".as_slice()));
        assert_eq!(unpack(false, &packet), None);
        assert_eq!(unpack(true, &packet[..44]), None);
        for offset in [0, 4, 6, 8, 24, 47] {
            let mut invalid = packet;
            invalid[offset] ^= 1;
            assert_eq!(unpack(true, &invalid), None);
        }
    }

    fn pair() -> Result<(Link, Link)> {
        pair_with_protocol(HandshakeProtocol::WireGuard)
    }

    fn pair_with_protocol(protocol: HandshakeProtocol) -> Result<(Link, Link)> {
        let client = Zeroizing::new(rand::random::<[u8; 32]>());
        let server = Zeroizing::new(rand::random());
        let public = |key| PublicKey::from(&sanstun::StaticSecret::from(key)).to_bytes();
        let mut listener = Link::new_with_protocol(
            UdpSocket::bind("127.0.0.1:0")?,
            None,
            server,
            public(client.clone()),
            protocol,
        )?;
        let peer = listener.socket.local_addr()?;
        assert!(listener.send(b"early")?.is_none());
        let dialer = Link::new_with_protocol(
            UdpSocket::bind("127.0.0.1:0")?,
            Some(peer),
            client,
            listener.peer.interface.static_public().to_bytes(),
            protocol,
        )?;
        Ok((dialer, listener))
    }

    fn deliver(sender: &mut Link, receiver: &mut Link, bytes: &[u8]) -> Result<[u8; 32]> {
        let start = Instant::now();
        let mut sent = None;
        loop {
            sender.tick()?;
            receiver.tick()?;
            assert!(sender.recv()?.is_none());
            if sent.is_none() {
                sent = sender.send(bytes)?;
            }
            if let Some((hash, data)) = receiver.recv()? {
                assert_eq!(sent, Some(hash));
                assert_eq!(&*data, bytes);
                return Ok(hash);
            }
            ensure!(
                start.elapsed() < Duration::from_secs(3),
                "loopback timed out"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn wait_for_packet(socket: &UdpSocket) -> Result<()> {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.peek_from(&mut [0; MAX_DATAGRAM])?;
        socket.set_nonblocking(true)?;
        Ok(())
    }

    #[test]
    fn unpaired_client_cannot_set_the_reply_address() -> Result<()> {
        let authorized = sanstun::StaticSecret::from(Zeroizing::new(rand::random()));
        let mut server = Link::new(
            UdpSocket::bind("127.0.0.1:0")?,
            None,
            Zeroizing::new(rand::random()),
            PublicKey::from(&authorized).to_bytes(),
        )?;
        let unknown = Link::new(
            UdpSocket::bind("127.0.0.1:0")?,
            Some(server.socket.local_addr()?),
            Zeroizing::new(rand::random()),
            server.peer.interface.static_public().to_bytes(),
        )?;
        // Ensure the initiation arrived before checking that it is ignored.
        wait_for_packet(&server.socket)?;
        assert!(server.recv()?.is_none());
        assert_eq!(server.peer.slots[0].endpoint, None);
        let error = unknown
            .socket
            .recv_from(&mut [0; MAX_DATAGRAM])
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        Ok(())
    }

    #[test]
    fn loopback_roaming_preserves_the_binding() -> Result<()> {
        let (mut client, mut server) = pair()?;
        let hash = deliver(&mut client, &mut server, &[1; MAX_PAYLOAD])?;
        let other = UdpSocket::bind("127.0.0.1:0")?;
        other.set_nonblocking(true)?;
        other.send_to(b"noise", server.socket.local_addr()?)?;
        assert!(server.recv()?.is_none());
        assert_eq!(
            server.peer.slots[0].endpoint,
            Some(client.socket.local_addr()?)
        );

        client.socket = other;
        assert_eq!(deliver(&mut client, &mut server, b"roamed")?, hash);
        assert_eq!(
            server.peer.slots[0].endpoint,
            Some(client.socket.local_addr()?)
        );
        assert_eq!(deliver(&mut server, &mut client, b"reply")?, hash);
        Ok(())
    }

    #[test]
    fn delayed_packet_keeps_its_original_binding_across_rekey() -> Result<()> {
        check_rekey(HandshakeProtocol::WireGuard)?;
        #[cfg(feature = "ml-kem")]
        check_rekey(HandshakeProtocol::TailscaleHybrid)?;
        Ok(())
    }

    fn check_rekey(protocol: HandshakeProtocol) -> Result<()> {
        let (mut client, mut server) = pair_with_protocol(protocol)?;
        let hash = deliver(&mut client, &mut server, b"before")?;

        // Leave a packet queued on the old socket while negotiating new keys.
        assert_eq!(server.send(b"delayed")?, Some(hash));
        let other = UdpSocket::bind("127.0.0.1:0")?;
        other.set_nonblocking(true)?;
        let original = std::mem::replace(&mut client.socket, other);
        client.peer.now += Duration::from_secs(1);
        server.peer.now += Duration::from_secs(1);
        client.peer.connect(udp(&client.socket))?;
        wait_for_packet(&server.socket)?;
        assert!(server.recv()?.is_none());
        wait_for_packet(&client.socket)?;
        assert!(client.recv()?.is_none());
        let next = deliver(&mut client, &mut server, b"after")?;
        assert_ne!(next, hash);
        // Every reply type must reject a retired binding, even if the UDP
        // socket is still usable. The next accepted datagram below must be
        // the current marker, with no stale response queued ahead of it.
        use crate::{Chunk, LoginReply, Msg};
        let id = [0; 16];
        let scope = crate::Scope { id, epoch: 1 };
        assert!(!server.can_reply_on(hash));
        assert!(server.can_reply_on(next));
        for response in [
            Msg::Pong(id),
            Msg::Challenge(id, [0; 32]),
            Msg::ProofAck(id, 1),
            Msg::Login(id, LoginReply::Denied),
            Msg::Welcome(id, id, 1, &[7; 32]),
            Msg::Ack(scope, 1),
            Msg::Frame(
                scope,
                Chunk {
                    id: 1,
                    base: 0,
                    prefix: 0,
                    suffix: 0,
                    length: 2,
                    offset: 0,
                    bytes: b"ok",
                },
            ),
            Msg::Current(scope),
            Msg::Detached(scope),
            Msg::Closed(scope, 1),
            Msg::MoveChallenge(id, [1; 32]),
            Msg::Moved(id, [1; 32], 1),
            Msg::Unavailable(scope),
        ] {
            assert_eq!(
                response.send_on(&mut server, hash)?,
                Delivery::BindingChanged
            );
        }
        assert_eq!(
            server.send_for(b"current", Some(next))?,
            Delivery::Sent(next)
        );
        wait_for_packet(&client.socket)?;
        let (binding, packet) = client.recv()?.expect("missing test datagram");
        assert_eq!(binding, next);
        assert_eq!(&*packet, b"current");

        client.socket = original;
        let (binding, packet) = client.recv()?.expect("missing test datagram");
        assert_eq!(binding, hash);
        assert_eq!(&*packet, b"delayed");
        Ok(())
    }

    #[test]
    fn loopback_expiry_creates_a_fresh_binding() -> Result<()> {
        check_expiry(HandshakeProtocol::WireGuard)?;
        #[cfg(feature = "ml-kem")]
        check_expiry(HandshakeProtocol::TailscaleHybrid)?;
        Ok(())
    }

    fn check_expiry(protocol: HandshakeProtocol) -> Result<()> {
        let (mut client, mut server) = pair_with_protocol(protocol)?;
        let hash = deliver(&mut client, &mut server, b"before")?;
        // Advance beyond WireGuard's longest inactivity deadline.
        for link in [&mut client, &mut server] {
            link.peer.now += Duration::from_secs(600);
        }
        assert_ne!(deliver(&mut client, &mut server, b"after")?, hash);
        assert_eq!(client.peer.slots[0].tunnel.handshake_protocol(), protocol);
        assert_eq!(server.peer.slots[0].tunnel.handshake_protocol(), protocol);
        assert_eq!(
            server.send_for(b"receipt", Some(hash))?,
            Delivery::BindingChanged
        );
        Ok(())
    }
}

#[cfg(test)]
mod memory {
    use super::*;
    use crate::parse;

    #[test]
    fn exchange_without_sockets_or_a_system_clock() -> Result<()> {
        assert_eq!(MAX_DATA, 1184);
        assert_eq!(
            MAX_DATAGRAM,
            if cfg!(feature = "ml-kem") { 1196 } else { 1184 }
        );
        exchange(None, None, &[148], 92)
    }

    #[cfg(feature = "ml-kem")]
    #[test]
    fn hybrid_requires_both_peers_to_opt_in() -> Result<()> {
        let hybrid = Some(HandshakeProtocol::TailscaleHybrid);
        exchange(hybrid, hybrid, &[695, 695], 1196)?;
        exchange(hybrid, None, &[695, 695], 0)?;
        exchange(None, hybrid, &[148], 0)
    }

    fn exchange(
        initiator: Option<HandshakeProtocol>,
        responder: Option<HandshakeProtocol>,
        init_lens: &[usize],
        reply_len: usize,
    ) -> Result<()> {
        let now = Timestamp::from_second(1_800_000_000)?;
        let a = SocketAddr::from(([192, 0, 2, 1], 30000));
        let b = SocketAddr::from(([192, 0, 2, 2], crate::PORT));
        // Fixed inputs make this an in-memory test fixture. Real peers need
        // independent random seeds and separately provisioned static keys.
        let key = |i| Zeroizing::new([i; 32]);
        let public = |i| PublicKey::from(&sanstun::StaticSecret::from(key(i))).to_bytes();
        let make = |remote, local, peer, seed, protocol| match protocol {
            None => Peer::new(remote, key(local), public(peer), key(seed), now),
            Some(mode) => {
                Peer::new_with_protocol(remote, key(local), public(peer), key(seed), now, mode)
            }
        };
        let mut client = make(Some(b), 1, 2, 3, initiator)?;
        let mut server = make(None, 2, 1, 4, responder)?;
        let mut initiations = Vec::new();
        client.connect(|packet, dst| {
            assert_eq!(dst, b);
            initiations.push(packet.to_vec());
            Ok(true)
        })?;
        assert!(client.deadline().is_some());
        assert!(
            initiations
                .iter()
                .map(Vec::len)
                .eq(init_lens.iter().copied())
        );

        // Only a complete, matching initiation may elicit a response
        // or a cookie. Preserve datagram boundaries for both receivers.
        let mut busy = make(None, 2, 1, 5, responder)?;
        busy.interface = busy.interface.with_handshake_limit(0);
        let mut to_client = Vec::new();
        let mut cookie = Vec::new();
        for datagram in &initiations {
            assert!(to_client.is_empty() && cookie.is_empty());
            server.receive(a, datagram, |packet, dst| {
                assert_eq!(dst, a);
                to_client.extend_from_slice(packet);
                Ok(true)
            })?;
            busy.receive(a, datagram, |packet, dst| {
                assert_eq!(dst, a);
                cookie.extend_from_slice(packet);
                Ok(true)
            })?;
        }
        assert_eq!(to_client.len(), reply_len);
        assert_eq!(cookie.len(), if reply_len == 0 { 0 } else { 64 });
        assert_eq!(busy.slots[0].endpoint, None);
        assert!(busy.sending_binding().is_none());

        if reply_len == 0 {
            assert_eq!(server.slots[0].endpoint, None);
            assert!(server.sending_binding().is_none());
            assert!(client.sending_binding().is_none());
            return Ok(());
        }
        client.receive(b, &to_client, |_, _| Ok(true))?;
        client.tick(now, |_, _| Ok(true))?;
        let mut to_server = Vec::new();
        let id = [11; 16];
        let sent = client.transmit(&Msg::Ping(id), None, |packet, dst| {
            assert_eq!(dst, b);
            to_server.extend_from_slice(packet);
            Ok(true)
        })?;
        let (binding, payload) = server
            .receive(a, &to_server, |_, _| Ok(true))?
            .expect("ping");
        assert_eq!(sent, Delivery::Sent(binding));
        assert!(matches!(parse(&payload), Some(Msg::Ping(received)) if received == id));

        to_client.clear();
        let reply = server.transmit(&Msg::Pong(id), Some(binding), |packet, dst| {
            assert_eq!(dst, a);
            to_client.extend_from_slice(packet);
            Ok(true)
        })?;
        assert_eq!(reply, sent);
        let (reply_binding, payload) = client
            .receive(b, &to_client, |_, _| Ok(true))?
            .expect("pong");
        assert_eq!(reply_binding, binding);
        assert!(matches!(parse(&payload), Some(Msg::Pong(received)) if received == id));
        Ok(())
    }

    fn run_multi_peer_isolation(protocol: HandshakeProtocol) -> Result<()> {
        let now = Timestamp::from_second(1_800_000_000)?;
        let secret = |byte| Zeroizing::new([byte; 32]);
        let public = |byte| PublicKey::from(&sanstun::StaticSecret::from(secret(byte))).to_bytes();

        let addr_server = SocketAddr::from(([192, 0, 2, 1], crate::PORT));
        let addr_a = SocketAddr::from(([192, 0, 2, 10], 40001));
        let addr_b = SocketAddr::from(([192, 0, 2, 20], 40002));
        let addr_c = SocketAddr::from(([192, 0, 2, 30], 40003));

        // Reject own key, empty list, and oversized list.
        assert!(Peer::new_server_with_peers(secret(1), &[], secret(9), now, protocol).is_err());
        assert!(
            Peer::new_server_with_peers(secret(1), &[public(1)], secret(9), now, protocol).is_err()
        );
        let too_many: Vec<[u8; 32]> = (2u8..=(MAX_PEERS as u8 + 2)).map(public).collect();
        assert!(
            Peer::new_server_with_peers(secret(1), &too_many, secret(9), now, protocol).is_err()
        );

        // Duplicate peer keys are deduplicated.
        let mut server = Peer::new_server_with_peers(
            secret(1),
            &[public(2), public(3), public(2)],
            secret(9),
            now,
            protocol,
        )?;
        assert_eq!(server.slots.len(), 2);
        // Unconstrained sends are refused when multiple peers share a listener.
        assert_eq!(
            server.transmit(&Msg::Ping([1; 16]), None, |_, _| Ok(true))?,
            Delivery::Retry
        );
        assert!(server.sending_binding().is_none());

        let mut peer_a = Peer::new_with_protocol(
            Some(addr_server),
            secret(2),
            public(1),
            secret(10),
            now,
            protocol,
        )?;
        let mut peer_b = Peer::new_with_protocol(
            Some(addr_server),
            secret(3),
            public(1),
            secret(11),
            now,
            protocol,
        )?;
        let mut peer_c = Peer::new_with_protocol(
            Some(addr_server),
            secret(4),
            public(1),
            secret(12),
            now,
            protocol,
        )?;

        // Handshake helper for one client against the shared server.
        let handshake = |client: &mut Peer, server: &mut Peer, src: SocketAddr| -> Result<()> {
            let mut inits = Vec::new();
            client.connect(|bytes, dst| {
                assert_eq!(dst, addr_server);
                inits.push(bytes.to_vec());
                Ok(true)
            })?;
            let mut resp = Vec::new();
            for pkt in &inits {
                server.receive(src, pkt, |bytes, dst| {
                    assert_eq!(dst, src);
                    resp.extend_from_slice(bytes);
                    Ok(true)
                })?;
            }
            assert!(!resp.is_empty(), "expected handshake response");
            client.receive(addr_server, &resp, |_, _| Ok(true))?;
            client.tick(client.now, |_, _| Ok(true))?;
            Ok(())
        };
        let ping = |peer: &mut Peer, id| -> Result<_> {
            let mut packet = Vec::new();
            let sent = peer.transmit(&Msg::Ping(id), None, |bytes, _| {
                packet.extend_from_slice(bytes);
                Ok(true)
            })?;
            Ok((sent, packet))
        };

        handshake(&mut peer_a, &mut server, addr_a)?;
        let id_a = [0xAA; 16];
        let (sent_a, pkt_a) = ping(&mut peer_a, id_a)?;
        let (binding_a, payload_a) = server
            .receive(addr_a, &pkt_a, |_, _| Ok(true))?
            .expect("peer A ping");
        assert_eq!(payload_a.peer_slot(), 0);
        assert_eq!(sent_a, Delivery::Sent(binding_a));
        assert!(matches!(parse(&payload_a), Some(Msg::Ping(id)) if id == id_a));

        // Peer B completes a handshake on the same server socket.
        handshake(&mut peer_b, &mut server, addr_b)?;
        let id_b = [0xBB; 16];
        let (sent_b, pkt_b) = ping(&mut peer_b, id_b)?;
        let (binding_b, payload_b) = server
            .receive(addr_b, &pkt_b, |_, _| Ok(true))?
            .expect("peer B ping");
        assert_eq!(payload_b.peer_slot(), 1);
        assert_eq!(sent_b, Delivery::Sent(binding_b));
        assert!(matches!(parse(&payload_b), Some(Msg::Ping(id)) if id == id_b));
        assert_ne!(binding_a, binding_b);

        // Peer A's binding and endpoint remain intact and never leak to Peer B.
        assert!(server.can_reply_on(binding_a));
        assert!(server.can_reply_on(binding_b));
        let mut reply_a = Vec::new();
        let delivered_a = server.transmit(&Msg::Pong(id_a), Some(binding_a), |bytes, dst| {
            assert_eq!(dst, addr_a, "reply bound to A must only go to A");
            reply_a.extend_from_slice(bytes);
            Ok(true)
        })?;
        assert_eq!(delivered_a, Delivery::Sent(binding_a));
        let (recv_binding_a, pong_a) = peer_a
            .receive(addr_server, &reply_a, |_, _| Ok(true))?
            .expect("peer A pong");
        assert_eq!(recv_binding_a, binding_a);
        assert!(matches!(parse(&pong_a), Some(Msg::Pong(id)) if id == id_a));
        // Peer B cannot decrypt Peer A's reply.
        assert!(
            peer_b
                .receive(addr_server, &reply_a, |_, _| Ok(true))?
                .is_none()
        );

        // Unknown 3rd peer is silently dropped.
        let mut c_inits = Vec::new();
        peer_c.connect(|bytes, _| {
            c_inits.push(bytes.to_vec());
            Ok(true)
        })?;
        for pkt in &c_inits {
            assert!(
                server
                    .receive(addr_c, pkt, |_, _| panic!("unknown peer got reply"))?
                    .is_none()
            );
        }

        // Unknown binding returns BindingChanged without emitting anything.
        assert_eq!(
            server.transmit(&Msg::Pong(id_a), Some([0xFF; 32]), |_, _| {
                panic!("stale binding emitted packet")
            })?,
            Delivery::BindingChanged
        );

        // Deliver A's earlier packet last, after it rekeys and roams to
        // B's socket address. Only the actual sending batch can authorize
        // a reply, even though both hashes select the same tunnel.
        let (_, delayed) = ping(&mut peer_a, id_a)?;
        let later = now + core::time::Duration::from_secs(1);
        peer_a.tick(later, |_, _| Ok(true))?;
        server.tick(later, |_, _| Ok(true))?;
        handshake(&mut peer_a, &mut server, addr_b)?;
        let (_, after_rekey) = ping(&mut peer_a, id_a)?;
        let (current, packet) = server
            .receive(addr_b, &after_rekey, |_, _| Ok(true))?
            .expect("peer A after rekey");
        assert_eq!(packet.peer_slot(), 0);
        assert_ne!(current, binding_a);
        let (previous, packet) = server
            .receive(addr_b, &delayed, |_, _| Ok(true))?
            .expect("peer A before rekey");
        assert_eq!(packet.peer_slot(), 0);
        assert_eq!(previous, binding_a);
        assert!(!server.can_reply_on(previous));
        assert_eq!(
            server.transmit(&Msg::Pong(id_a), Some(previous), |_, _| {
                panic!("retired binding emitted a packet")
            })?,
            Delivery::BindingChanged
        );
        assert!(server.can_reply_on(current));
        assert!(server.can_reply_on(binding_b));
        assert_eq!(
            server.transmit(&Msg::Pong(id_a), Some(current), |_, dst| {
                assert_eq!(dst, addr_b);
                Ok(true)
            })?,
            Delivery::Sent(current)
        );
        Ok(())
    }

    #[test]
    fn multi_peer_server_isolates_bindings_and_endpoints_wireguard() -> Result<()> {
        run_multi_peer_isolation(HandshakeProtocol::WireGuard)
    }

    #[cfg(feature = "ml-kem")]
    #[test]
    fn multi_peer_server_isolates_bindings_and_endpoints_hybrid() -> Result<()> {
        run_multi_peer_isolation(HandshakeProtocol::TailscaleHybrid)
    }
}
