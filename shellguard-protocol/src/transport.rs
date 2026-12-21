//! One WireGuard peer and a private IPv6 path for shell messages.
//!
//! The outer endpoint can roam. The peer's static key and inner addresses are fixed.
//! Each operation returns the Noise hash of the batch that actually carried the
//! message so a delayed packet still has the right binding after a rekey.

use alloc::vec::Vec;
use core::{
    net::{Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
};
#[cfg(feature = "std")]
use std::{
    io::{self, ErrorKind},
    net::UdpSocket,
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

const HEADER: usize = 40;

/// WireGuard section 5.4.6 pads to a multiple of 16, then adds a 16-byte header
/// and 16-byte tag. Including UDP and IPv6 this fits the 1280-byte minimum MTU.
const MAX_DATA: usize = (HEADER + MAX_PAYLOAD).next_multiple_of(16) + 32;

/// Largest UDP payload, including handshakes. The hybrid initiation is
/// larger than both its response and a full ShellGuard data packet.
pub const MAX_DATAGRAM: usize = {
    #[cfg(feature = "ml-kem")]
    {
        HandshakeProtocol::TailscaleHybrid.initiation_size()
    }
    #[cfg(not(feature = "ml-kem"))]
    {
        MAX_DATA
    }
};

/// An inbound plaintext can contain an attachment key. Keep it out of Debug,
/// and wipe the owned buffer when the handler finishes, even on early returns.
pub struct Packet(Zeroizing<Vec<u8>>);

impl core::ops::Deref for Packet {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

type Message = ([u8; 32], Packet);

/// Loopback integration harness only. No CLI, configuration or remote
/// input enables this filter. A test must install a callback explicitly.
#[cfg(feature = "test-driver")]
#[derive(Clone, Copy, Default)]
pub enum TestAction {
    #[default]
    Pass,
    Drop,
    Rekey,
    DropAndRekey,
    Roam,
}

#[cfg(feature = "test-driver")]
type Filter = dyn FnMut(bool, [u8; 32], &crate::Msg<'_>) -> TestAction + Send;

/// A paired WireGuard transport with caller-supplied datagrams and time.
///
/// Call `connect` once on the client, then drive `tick` and `receive`.
/// Every emit callback gets a complete UDP payload and its destination.
/// Return true only when the datagram has been accepted for transmission.
/// The caller owns retries of application messages.
pub struct Peer {
    #[cfg(feature = "test-driver")]
    driver: Option<(Box<Filter>, TestAction)>,
    endpoint: Option<SocketAddr>,
    client: bool,
    interface: Interface,
    tunnel: Tunnel,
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
    /// and rekey. Both peers must agree before connecting.
    pub fn new_with_protocol(
        remote: Option<SocketAddr>,
        secret: Zeroizing<[u8; 32]>,
        peer: [u8; 32],
        seed: Zeroizing<[u8; 32]>,
        now: Timestamp,
        protocol: HandshakeProtocol,
    ) -> Result<Self> {
        // A different dependency can enable additional sanstun features.
        ensure!(
            protocol.initiation_size() <= MAX_DATAGRAM && protocol.response_size() <= MAX_DATAGRAM,
            "handshake exceeds this build's datagram limit"
        );
        let mut interface = Interface::new(seed, now)
            .with_static_private(secret.into())
            .with_rate_limit_sources(64);
        let peer = PublicKey::from(peer);
        ensure!(peer != interface.static_public(), "peer key is our own key");
        let config = TunnelConfig::default().with_handshake_protocol(protocol);
        let tunnel = interface.new_tunnel(peer, config, now)?;
        Ok(Self {
            #[cfg(feature = "test-driver")]
            driver: None,
            endpoint: remote,
            client: remote.is_some(),
            interface,
            tunnel,
            now,
        })
    }

    /// Start a handshake on the client.
    pub fn connect(
        &mut self,
        mut emit: impl FnMut(&[u8], SocketAddr) -> Result<bool>,
    ) -> Result<()> {
        if self.client
            && let Some(endpoint) = self.endpoint
            && let Some(init) = self.tunnel.initiate_handshake(self.now)
        {
            emit(&init, endpoint)?;
        }
        Ok(())
    }

    #[cfg(feature = "test-driver")]
    fn discard(&mut self, outbound: bool, hash: [u8; 32], bytes: &[u8]) -> bool {
        let Some((filter, pending)) = self.driver.as_mut() else {
            return false;
        };
        let Some(mut message) = crate::parse_jobs(bytes) else {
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
    /// Earliest transport timeout. Application deadlines are independent.
    pub fn deadline(&self) -> Option<Timestamp> {
        self.tunnel.poll_timeout()
    }

    /// Advance the transport clock before processing incoming or outgoing
    /// datagrams. Supply nondecreasing UTC time, including elapsed suspend time.
    pub fn tick(
        &mut self,
        now: Timestamp,
        mut emit: impl FnMut(&[u8], SocketAddr) -> Result<bool>,
    ) -> Result<()> {
        self.now = self.now.max(now);
        self.tunnel.handle_timeout(self.now);
        while let Some(event) = self.tunnel.poll_event() {
            match event {
                Event::SendHandshakeInitiation(packet) | Event::SendKeepalive(packet) => {
                    if let Some(endpoint) = self.endpoint {
                        emit(&packet, endpoint)?;
                    }
                }
                Event::Established { .. } => {}
                Event::ConnectionExpired => {
                    // Keep the interface's handshake replay state across outages.
                    let peer = self.tunnel.remote_static_public();
                    let config = TunnelConfig::default()
                        .with_handshake_protocol(self.tunnel.handshake_protocol());
                    self.tunnel = self.interface.new_tunnel(peer, config, self.now)?;
                    self.connect(&mut emit)?;
                }
            }
        }
        Ok(())
    }

    /// Check a delayed authorization decision before allocating a PTY. This
    /// asks sanstun for its current sending batch and reserves no counters.
    /// The actual response also checks its own batch before sending.
    pub fn can_reply_on(&mut self, binding: [u8; 32]) -> bool {
        self.sending_binding() == Some(binding)
    }

    /// Inspect the current local channel. Every send must still check its own batch.
    /// `iq-sanstun` updates send timers here even when it reserves no counter.
    pub fn sending_binding(&mut self) -> Option<[u8; 32]> {
        self.tunnel
            .begin_encapsulate(self.now)
            .ok()
            .map(|batch| batch.handshake_hash())
    }

    /// Send one application message. Pass the binding of the
    /// authenticated request or attachment for every constrained send.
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
        let Some(endpoint) = self.endpoint else {
            return Ok(Delivery::Retry);
        };
        let batch = match self.tunnel.begin_encapsulate(self.now) {
            Ok(batch) => batch,
            Err(sanstun::Error::NoCurrentSession) => {
                self.connect(&mut emit)?;
                return Ok(Delivery::Retry);
            }
            Err(error) => return Err(error.into()),
        };
        let hash = batch.handshake_hash();
        // A delayed datagram may still authenticate with the previous keys.
        // Compare the actual sending batch before reserving a counter or
        // encrypting. Checking a returned hash after send would be too late.
        if expected.is_some_and(|binding| binding != hash) {
            return Ok(Delivery::BindingChanged);
        }
        let mut inner = Zeroizing::new([0u8; HEADER + MAX_PAYLOAD]);
        let ip = &mut inner[..HEADER + bytes.len()];
        ip[..HEADER].copy_from_slice(&header(self.client, bytes.len() as u16));
        ip[HEADER..].copy_from_slice(bytes);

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
        let incoming = match self.interface.receive(src, packet, self.now) {
            Ok(Received::SendCookieReply(reply)) => {
                emit(&reply, src)?;
                return Ok(None);
            }
            Ok(Received::Message(message)) => message,
            Err(_) => return Ok(None),
        };
        let reply = match incoming {
            ReceivedMessage::HandshakeInitiation(init) => {
                self.tunnel.handle_handshake_initiation(init, self.now)
            }
            ReceivedMessage::HandshakeResponse(response) => {
                self.tunnel.handle_handshake_response(response, self.now)
            }
            ReceivedMessage::CookieReply(cookie) => {
                let _ = self.tunnel.handle_cookie_reply(cookie, self.now);
                return Ok(None);
            }
            ReceivedMessage::TransportData(data) => {
                if packet.len() > MAX_DATA {
                    return Ok(None);
                }
                let Ok(batch) = self.tunnel.begin_decapsulate(data, self.now) else {
                    return Ok(None);
                };
                let mut plain = Zeroizing::new([0; MAX_DATA]);
                let decrypted = batch.finish().decrypt([(packet, plain.as_mut_slice())]);
                let Ok(mut accepted) = self.tunnel.commit_decapsulate(decrypted, self.now) else {
                    return Ok(None);
                };
                let Some(hash) = accepted.handshake_hash() else {
                    return Ok(None);
                };
                // This one-message batch passed both AEAD and replay checks.
                self.endpoint = Some(src);
                if let Some(Ok(Committed::Data { buffer, len })) = accepted.next()
                    && let Some(payload) = unpack(!self.client, &buffer[..len])
                {
                    #[cfg(feature = "test-driver")]
                    if self.discard(false, hash, payload) {
                        return Ok(None);
                    }
                    return Ok(Some((hash, Packet(Zeroizing::new(payload.to_vec())))));
                }
                return Ok(None);
            }
        };
        if let Ok(reply) = reply {
            self.endpoint = Some(src);
            emit(&reply, src)?;
        }
        Ok(None)
    }
}

/// Nonblocking UDP adapter for the same transport used by embedded callers.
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
        let mut link = Self {
            peer: Peer::new_with_protocol(remote, secret, peer, seed, now, protocol)?,
            socket,
            clock: Instant::now(),
        };
        link.connect()?;
        Ok(link)
    }

    fn connect(&mut self) -> Result<()> {
        self.peer.connect(udp(&self.socket))
    }

    #[cfg(feature = "test-driver")]
    pub fn test_filter(
        &mut self,
        f: impl FnMut(bool, [u8; 32], &crate::Msg<'_>) -> TestAction + Send + 'static,
    ) {
        self.peer.driver = Some((Box::new(f), TestAction::Pass));
    }

    /// Drive retries, key rotation, and keepalives even during terminal silence.
    pub fn tick(&mut self) -> Result<()> {
        // Advance by elapsed monotonic time across backward clock corrections.
        // Wall time also advances through suspend on systems where Instant stops.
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
                TestAction::Rekey | TestAction::DropAndRekey => self.connect()?,
                _ => {}
            }
        }
        self.peer.tick(self.peer.now, udp(&self.socket))
    }

    /// Return the binding only if the OS accepted the encrypted datagram.
    /// The caller owns all retransmissions and must resubmit plaintext.
    pub fn send(&mut self, bytes: &[u8]) -> Result<Option<[u8; 32]>> {
        Ok(match self.send_for(bytes, None)? {
            Delivery::Sent(hash) => Some(hash),
            _ => None,
        })
    }

    pub fn can_reply_on(&mut self, binding: [u8; 32]) -> bool {
        self.peer.can_reply_on(binding)
    }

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

    /// Drop invalid packets silently and bound work before returning to the PTY.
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
    |bytes, endpoint| match socket.send_to(bytes, endpoint) {
        Ok(n) => Ok(n == bytes.len()),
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

/// RFC 8200 section 3. This private link accepts one fixed header per direction
/// with experimental Next Header 253 (RFC 4727 section 3.3). Nothing enters a TUN.
fn header(from_client: bool, len: u16) -> [u8; HEADER] {
    let client = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let server = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let (src, dst) = if from_client {
        (client, server)
    } else {
        (server, client)
    };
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
    let (head, body) = ip.split_first_chunk::<HEADER>()?;
    let len = u16::from_be_bytes([head[4], head[5]]);
    if head != &header(from_client, len) || !(1..=MAX_PAYLOAD).contains(&usize::from(len)) {
        return None;
    }
    // IPv6 excludes WireGuard padding from its payload length. Accept only
    // the precise zero padding that our sender adds to reach a 16-byte boundary.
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
        assert_eq!(server.peer.endpoint, None);

        assert!(server.recv()?.is_none());
        assert_eq!(server.peer.endpoint, Some(peer.socket.local_addr()?));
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
        assert_eq!(server.peer.endpoint, None);

        assert!(server.recv()?.is_none());
        assert_eq!(server.peer.endpoint, None);
        wait_for_packet(&unknown.socket)
    }

    #[test]
    fn recoverable_datagram_errors_are_loss() {
        for code in [nix::libc::EMSGSIZE, nix::libc::ENOBUFS] {
            assert!(transient(&io::Error::from_raw_os_error(code)));
        }
        assert!(!transient(&io::Error::from_raw_os_error(nix::libc::EBADF)));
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
        assert_eq!(server.peer.endpoint, None);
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
        assert_eq!(server.peer.endpoint, Some(client.socket.local_addr()?));

        client.socket = other;
        assert_eq!(deliver(&mut client, &mut server, b"roamed")?, hash);
        assert_eq!(server.peer.endpoint, Some(client.socket.local_addr()?));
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
        client.connect()?;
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
        assert_eq!(client.peer.tunnel.handshake_protocol(), protocol);
        assert_eq!(server.peer.tunnel.handshake_protocol(), protocol);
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
            if cfg!(feature = "ml-kem") { 1348 } else { 1184 }
        );
        exchange(None, None, 148, 92)
    }

    #[cfg(feature = "ml-kem")]
    #[test]
    fn hybrid_requires_both_peers_to_opt_in() -> Result<()> {
        let hybrid = Some(HandshakeProtocol::TailscaleHybrid);
        exchange(hybrid, hybrid, 1348, 1196)?;
        exchange(hybrid, None, 1348, 0)?;
        exchange(None, hybrid, 148, 0)
    }

    fn exchange(
        initiator: Option<HandshakeProtocol>,
        responder: Option<HandshakeProtocol>,
        init_len: usize,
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
        let mut to_server = Vec::new();
        let mut to_client = Vec::new();
        client.connect(|packet, dst| {
            assert_eq!(dst, b);
            to_server.extend_from_slice(packet);
            Ok(true)
        })?;
        assert!(client.deadline().is_some());
        assert_eq!(to_server.len(), init_len);
        server.receive(a, &to_server, |packet, dst| {
            assert_eq!(dst, a);
            to_client.extend_from_slice(packet);
            Ok(true)
        })?;
        assert_eq!(to_client.len(), reply_len);
        if reply_len == 0 {
            assert!(server.sending_binding().is_none());
            assert!(client.sending_binding().is_none());
            return Ok(());
        }
        client.receive(b, &to_client, |_, _| Ok(true))?;
        client.tick(now, |_, _| Ok(true))?;
        to_server.clear();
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
}
