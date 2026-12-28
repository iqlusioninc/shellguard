//! One isolated IP interface per authorized service. No host routing or forwarding.
use anyhow::{Result, ensure};
use shellguard_protocol::{
    IP_MTU, keys,
    network::{Connections, Dials},
};
use smoltcp::{
    iface::{Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::{Socket, SocketBuffer, State},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpCidr, Ipv4Packet, TcpPacket},
};
use std::{collections::VecDeque, net::Ipv4Addr};

pub(super) use shellguard_protocol::network::{FIRST, LIMIT, SERVICE, SETUP};
pub(super) const BURST: usize = 32;

fn address(client: bool) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, if client { 1 } else { 2 })
}

/// One socket for setup (also the entire file transfer) with a separate
/// service port. Approved ports and dial claims survive handovers.
pub struct Stack {
    client: bool,
    pub binding: [u8; 32],
    pub listener: Option<bool>,
    connections: Connections,
    active: u16,
    dials: Dials,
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
            connections: Connections::default(),
            active: LIMIT,
            dials: Dials::default(),
            iface,
            sockets,
            dev,
            setup,
        })
    }

    pub fn tcp(&mut self, h: SocketHandle) -> &mut Socket<'static> {
        self.sockets.get_mut(h)
    }

    pub fn start_unix(
        &mut self,
        listener: bool,
        connections: Connections,
        active: u16,
    ) -> Result<()> {
        ensure!(self.listener.is_none(), "forward already installed");
        self.listener = Some(listener);
        self.connections = connections;
        self.active = active;
        self.dials = Dials::new(connections);
        Ok(())
    }

    pub fn relay(&mut self, h: SocketHandle) -> (&mut Socket<'static>, &mut Dials) {
        (self.sockets.get_mut(h), &mut self.dials)
    }

    // TCP may still owe a FIN acknowledgment in TIME-WAIT or a reset
    // after abort(). Let smoltcp finish before releasing the buffers.
    pub fn reap(&mut self, h: SocketHandle) -> bool {
        let socket = self.tcp(h);
        if socket.state() != State::Closed || socket.remote_endpoint().is_some() {
            return false;
        }
        self.sockets.remove(h);
        true
    }

    pub fn forward(&mut self, index: u16) -> Result<SocketHandle> {
        ensure!(
            index < self.connections.get(),
            "connection budget exhausted"
        );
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
        self.connections.admits(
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

    // A new LISTEN socket can precede a live connection in the socket
    // set. Don't let a duplicate SYN consume it, or send a reset when
    // every relay is busy. TCP will retry a dropped fresh SYN.
    fn defer_syn(&self, packet: &[u8]) -> bool {
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return true;
        };
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            return true;
        };
        if tcp.dst_port() != SERVICE || !tcp.syn() {
            return false;
        }
        let source = tcp.src_port();
        if self.dials.spent(source) {
            return true;
        }
        let mut available = false;
        for (h, _) in self.sockets.iter() {
            if h == self.setup {
                continue;
            }
            let socket = self.sockets.get::<Socket>(h);
            if socket.remote_endpoint().is_some_and(|ep| ep.port == source) {
                return true;
            }
            available |= socket.state() == State::Listen;
        }
        !available
    }

    pub fn poll(&mut self, now: Instant) {
        if self.connections.get() <= self.active || self.listener != Some(false) {
            self.iface.poll(now, &mut self.dev, &mut self.sockets);
            return;
        }
        // Check each SYN against the result of the previous packet,
        // including duplicates delivered in the same receive burst.
        self.iface.poll_maintenance(now);
        while let Some(packet) = self.dev.rx.front() {
            if self.defer_syn(packet) {
                self.dev.rx.pop_front();
            } else if self
                .iface
                .poll_ingress_single(now, &mut self.dev, &mut self.sockets)
                == PollIngressSingleResult::None
            {
                break;
            }
        }
        while self
            .iface
            .poll_egress(now, &mut self.dev, &mut self.sockets)
            != PollResult::None
        {}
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
fn duplicate_syn_cannot_consume_a_slot_and_fresh_syn_can_retry() -> Result<()> {
    let mut listener = Stack::new(false, [1; 32])?;
    let mut connector = Stack::new(true, [1; 32])?;
    let budget = Connections::new(10).unwrap();
    listener.start_unix(true, budget, LIMIT)?;
    connector.start_unix(false, budget, LIMIT)?;
    let first = connector.forward(0)?;
    let second = connector.forward(1)?;
    for index in 7..10 {
        listener.forward(index)?;
    }
    assert!(listener.forward(10).is_err());
    listener.poll(Instant::ZERO);
    let syns: Vec<_> = std::iter::from_fn(|| listener.output()).collect();
    assert_eq!(syns.len(), 3);
    let burst = |connector: &mut Stack, indices: &[usize]| {
        for &index in indices {
            connector.input(connector.binding, &syns[index]);
        }
        connector.poll(Instant::ZERO);
        std::iter::from_fn(|| connector.output())
            .filter(|ip| ip[20..22] == SERVICE.to_be_bytes())
            .collect::<Vec<_>>()
    };
    // Only two free slots. The last fresh SYN must be retried.
    let replies = burst(&mut connector, &[1, 1, 0, 2]);
    assert_eq!(replies.len(), 2);
    for reply in replies {
        let ip = Ipv4Packet::new_checked(&reply)?;
        let tcp = TcpPacket::new_checked(ip.payload())?;
        assert!(tcp.syn() && tcp.ack() && !tcp.rst());
    }
    assert_eq!(
        connector.tcp(first).remote_endpoint().unwrap().port,
        FIRST + 8
    );
    assert_eq!(
        connector.tcp(second).remote_endpoint().unwrap().port,
        FIRST + 7
    );

    // Even a failed dial spends the source across handover. Keep the
    // aborted socket until TCP has sent the reset, then reuse its slot.
    assert!(connector.dials.claim(FIRST + 8));
    connector.tcp(first).abort();
    assert!(!connector.reap(first));
    connector.poll(Instant::ZERO);
    assert!(connector.output().is_some());
    assert!(connector.reap(first));
    connector.discard_packets();
    connector.binding = [2; 32];
    let replacement = connector.forward(2)?;
    assert!(connector.start_unix(false, budget, LIMIT).is_err());
    assert!(!connector.dials.claim(FIRST + 8));
    assert!(burst(&mut connector, &[0, 1]).is_empty());
    assert_eq!(connector.tcp(replacement).state(), State::Listen);
    assert_eq!(burst(&mut connector, &[2]).len(), 1);
    assert_eq!(
        connector.tcp(replacement).remote_endpoint().unwrap().port,
        FIRST + 9
    );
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
