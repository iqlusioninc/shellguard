//! One isolated IP interface per authorized service. No host routing or forwarding.
use anyhow::{Result, ensure};
use shellguard_protocol::{IP_MTU, keys};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::{Socket, SocketBuffer},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpCidr, Ipv4Packet, TcpPacket},
};
use std::{collections::VecDeque, net::Ipv4Addr};

pub(super) use shellguard_protocol::network::{FIRST, LIMIT, SERVICE, SETUP};
pub(super) const BURST: usize = 32;

fn address(client: bool) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, if client { 1 } else { 2 })
}

/// One socket for setup (also the entire file transfer) and up to eight
/// distinct TCP tuples for a forward. No tuple is ever reassigned.
pub struct Stack {
    client: bool,
    pub binding: [u8; 32],
    pub listener: Option<bool>,
    iface: Interface,
    sockets: SocketSet<'static>,
    dev: DeviceIp,
    pub setup: SocketHandle,
}

fn socket() -> Socket<'static> {
    let buffer = || SocketBuffer::new(vec![0; 16384]);
    let mut socket = Socket::new(buffer(), buffer());
    socket.set_hop_limit(Some(1));
    socket.set_keep_alive(Some(Duration::from_secs(3)));
    // Leave room for transport recovery and the bounded move on top.
    socket.set_timeout(Some(Duration::from_secs(60)));
    socket
}

impl Stack {
    pub fn client(&self) -> bool {
        self.client
    }

    pub fn new(client: bool, binding: [u8; 32]) -> Result<Self> {
        let mut dev = DeviceIp::default();
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = u64::from_ne_bytes(keys::random()?);
        let mut iface = Interface::new(cfg, &mut dev, Instant::ZERO);
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(address(client).into(), 30)).unwrap());
        let mut sockets = SocketSet::new(Vec::new());
        let mut auth = socket();
        if client {
            auth.connect(iface.context(), (address(false), SETUP), FIRST - 1)?;
        } else {
            auth.listen(SETUP)?;
        }
        let setup = sockets.add(auth);
        Ok(Self {
            client,
            binding,
            listener: None,
            iface,
            sockets,
            dev,
            setup,
        })
    }

    pub fn tcp(&mut self, h: SocketHandle) -> &mut Socket<'static> {
        self.sockets.get_mut(h)
    }

    pub fn forward(&mut self, index: u16) -> Result<SocketHandle> {
        ensure!(index < LIMIT, "connection budget exhausted");
        let mut sock = socket();
        // Relays carry interactive traffic. Nagle would hold a second small
        // write until the peer's delayed ACK for the first one.
        sock.set_nagle_enabled(false);
        if self.listener == Some(true) {
            sock.connect(
                self.iface.context(),
                (address(!self.client), SERVICE),
                FIRST + index,
            )?;
        } else {
            ensure!(self.listener == Some(false), "no connector grant");
            sock.listen(SERVICE)?;
        }
        Ok(self.sockets.add(sock))
    }

    // Validate direction and both endpoints before smoltcp can respond
    // to an unknown tuple. The stack verifies IP and TCP checksums.
    fn admits(&self, data: &[u8], outbound: bool) -> bool {
        let Ok(ip) = Ipv4Packet::new_checked(data) else {
            return false;
        };
        let from_client = self.client == outbound;
        if ip.src_addr() != address(from_client)
            || ip.dst_addr() != address(!from_client)
            || ip.hop_limit() != 1
        {
            return false;
        }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            return false;
        };
        shellguard_protocol::network::admits(
            self.client,
            outbound,
            self.listener,
            tcp.src_port(),
            tcp.dst_port(),
        )
    }

    pub fn input(&mut self, binding: [u8; 32], ip: &[u8]) {
        if binding == self.binding && self.dev.rx.len() < BURST && self.admits(ip, false) {
            self.dev.rx.push_back(ip.to_vec());
        }
    }

    // These are IP datagrams authorized on the predecessor. Keep TCP's
    // sequence state and buffered bytes. TCP can retransmit after the move.
    pub fn discard_packets(&mut self) {
        self.dev.rx.clear();
        self.dev.tx.clear();
    }

    pub fn poll(&mut self, now: Instant) {
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
    }

    /// Return the earliest time the reactor needs to drive private TCP again.
    /// A full transmit queue can leave input on the device. Neither queue
    /// has an OS descriptor to wake us, so finish that work before waiting.
    pub fn next_poll(&mut self, now: Instant) -> Option<Instant> {
        if !self.dev.rx.is_empty() || !self.dev.tx.is_empty() {
            return Some(now);
        }

        // smoltcp uses the zero instant for immediate work and subtracts
        // instants by absolute difference. Clamp overdue timers before the
        // caller converts the deadline to a wait duration.
        self.iface.poll_at(now, &self.sockets).map(|at| at.max(now))
    }

    pub fn output(&mut self) -> Option<Vec<u8>> {
        while let Some(mut ip) = self.dev.tx.pop_front() {
            // Immediate ACKs and resets can use the stack default TTL even
            // when socket output uses one. Normalize the IPv4 header before
            // filtering. TTL is outside the TCP pseudo-header (RFC 9293).
            let Ok(mut header) = Ipv4Packet::new_checked(ip.as_mut_slice()) else {
                continue;
            };
            if header.hop_limit() != 1 {
                header.set_hop_limit(1);
                header.fill_checksum();
            }
            if self.admits(&ip, true) {
                return Some(ip);
            }
        }
        None
    }
}

// A receive token also reserves room for one immediate reply. Bound
// both queues so backpressure cannot turn into an unbounded allocation.
#[derive(Default)]
struct DeviceIp {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl Device for DeviceIp {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = IP_MTU;
        caps
    }
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.tx.len() >= BURST {
            return None;
        }
        Some((Rx(self.rx.pop_front()?), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.tx.len() < BURST).then_some(Tx(&mut self.tx))
    }
}
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

#[test]
fn a_lost_syn_wakes_the_reactor_without_new_input() -> Result<()> {
    let mut client = Stack::new(true, [1; 32])?;
    let now = Instant::from_secs(5);
    assert_eq!(client.next_poll(now), Some(now));
    client.poll(now);
    assert_eq!(client.next_poll(now), Some(now));
    let syn = client.output().unwrap();

    // Drop the first SYN. Drive the interface at its own deadline, which
    // must advance once it has retransmitted the missing segment.
    let retry = client.next_poll(now).unwrap();
    assert!(retry > now);
    client.poll(retry);
    assert_eq!(client.output().unwrap(), syn);
    assert!(client.next_poll(retry).unwrap() > retry);
    Ok(())
}

#[test]
fn an_idle_listener_waits_for_input_and_a_connection_schedules_keepalives() -> Result<()> {
    let mut client = Stack::new(true, [1; 32])?;
    let mut server = Stack::new(false, [1; 32])?;
    let now = Instant::from_secs(5);
    assert_eq!(server.next_poll(now), None);

    // Pass the three handshake packets without advancing the clock.
    client.poll(now);
    server.input(client.binding, &client.output().unwrap());
    assert_eq!(server.next_poll(now), Some(now));
    server.poll(now);
    client.input(server.binding, &server.output().unwrap());
    client.poll(now);
    server.input(client.binding, &client.output().unwrap());
    server.poll(now);

    let keepalive = now + Duration::from_secs(3);
    for endpoint in [&mut client, &mut server] {
        assert_eq!(endpoint.next_poll(now), Some(keepalive));
        endpoint.poll(keepalive);
        assert!(endpoint.output().is_some());
        assert!(endpoint.next_poll(keepalive).unwrap() > keepalive);
    }
    Ok(())
}

#[test]
fn early_wrong_binding_and_spoofed_syn_never_enter_the_queue() -> Result<()> {
    let mut a = Stack::new(true, [1; 32])?;
    let mut b = Stack::new(false, [1; 32])?;
    a.listener = Some(true);
    a.forward(0)?;
    a.poll(Instant::ZERO);
    let syn = std::iter::from_fn(|| a.output())
        .find(|ip| ip[22..24] == SERVICE.to_be_bytes())
        .unwrap();
    b.input(a.binding, &syn);
    assert!(b.dev.rx.is_empty());
    b.listener = Some(false);
    b.input([2; 32], &syn);
    for i in [8, 12, 16, 20, 22] {
        let mut bad = syn.clone();
        bad[i] ^= 1;
        b.input(a.binding, &bad);
    }
    assert!(b.dev.rx.is_empty());
    for _ in 0..=BURST {
        b.input(a.binding, &syn);
    }
    assert_eq!(b.dev.rx.len(), BURST);
    Ok(())
}

#[test]
fn a_small_relay_write_does_not_wait_for_the_previous_ack() -> Result<()> {
    use smoltcp::socket::tcp;

    let mut client = Stack::new(true, [1; 32])?;
    let mut server = Stack::new(false, [1; 32])?;
    client.listener = Some(true);
    server.listener = Some(false);
    let sender = client.forward(0)?;
    let receiver = server.forward(0)?;
    let now = Instant::from_secs(5);
    for _ in 0..4 {
        client.poll(now);
        while let Some(ip) = client.output() {
            server.input(client.binding, &ip);
        }
        server.poll(now);
        while let Some(ip) = server.output() {
            client.input(server.binding, &ip);
        }
    }
    assert_eq!(client.tcp(sender).state(), tcp::State::Established);
    assert_eq!(server.tcp(receiver).state(), tcp::State::Established);

    // Withhold every ACK and stop the clock. Both writes must still leave.
    for byte in [b"a", b"b"] {
        assert_eq!(client.tcp(sender).send_slice(byte)?, 1);
        client.poll(now);
        let ip = client.output().expect("held for an ACK");
        assert_eq!(ip.last(), Some(&byte[0]));
        assert!(client.output().is_none());
    }
    Ok(())
}
