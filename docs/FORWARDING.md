# A private network for ShellGuard

[Reading guide](README.md) / [Transport](PROTOCOL.md#transport) / [Authority](AUTHORITY.md) / [Privilege separation](PRIVSEP.md)

The [experimental network commands](NETWORK.md) implement fixed forwards
and one-file publication in a dedicated pair of processes. The shared
interactive listener and tailnet proxy below remain proposals.

**Design proposal.** Start with fixed TCP forwards in both directions.
Use dynamic forwarding to test the design. The commands below illustrate
proposed behavior. This document assigns no wire values and makes no change
to [ShellGuard Protocol V0.1](PROTOCOL.md).

## Two connections and a shell

A build host runs a preview server on its loopback interface. You want to
open it in a browser on your laptop while watching the build in a terminal.

```sh
sg -L 127.0.0.1:8080:127.0.0.1:3000 build
```

The browser opens two connections. One downloads a large image. The other
waits for live updates. What does the build host need to know?

* The user has permission to access one service for a limited time.
* The browser made two independent connections to that service.
* The terminal still needs its most recent screen and ordered input.

ShellGuard decides who may use the service and checks that authority
on each connection. TCP already distinguishes connections. The terminal
already knows which screen updates it can discard.

**Use the network inside WireGuard to multiplex traffic.** Publish a
service once. Give it a private address and port for its lifetime. Each
connection uses a distinct pair of TCP endpoints. Keep the current terminal
datagrams alongside those packets. A stalled download can consume
link capacity. The terminal can still acknowledge input without waiting
for a missing byte in the image.

## Where does the connection end?

ShellGuard should be able to act as an **access control proxy**. Suppose
a team needs the build preview, but only the build host can reach the
server. Publish one preview service to the tailnet. A teammate should
be able to open it with a browser, without needing a shell, a route to
the build subnet, or a ShellGuard client on the laptop.

On ingress, a Tailscale endpoint accepts the connection. Obtain the peer
identity associated with that connection from the trusted endpoint.
Distinguish a tagged workload from a user-owned device. Apply tailnet
policy and the local service rule together. A service that requires
a fresh user proof needs a way to obtain one or must refuse the request.
Neither a claimed address nor a forwarded HTTP header supplies that proof.

On egress, a worker can connect to the specific approved backend. The
backend normally sees the proxy as its peer. It receives no automatic
delegation of the caller's identity. The proxy can read the forwarded
bytes unless the application supplies its own end-to-end protection.
Make the terminating endpoint clear to the operator.

| Deployment | What the bastion sees | Who authorizes the service? |
| --- | --- | --- |
| [Existing Tailscale subnet route](NOTES.md) | ShellGuard ciphertext after the Tailscale hop ends | The target `sgd` verifies the ShellGuard login |
| Tailscale service proxy | A connection from a tailnet peer | The proxy checks the peer and the requested service. The backend retains its own policy |
| Private service over ShellGuard | An opaque datagram if the bastion only routes | The receiving ShellGuard endpoint checks the service grant and the actual WireGuard binding |

These deployments can compose. A tailnet-facing proxy can consume a
specific service over a separate ShellGuard connection. That second leg
runs under the proxy's own grant. A plain tailnet client need not send
a second WireGuard tunnel just to reach the proxy.

Keep Tailscale integration behind an adapter for accepting connections
and obtaining identity. A host-managed node and an embedded node have
different operational costs. [Tailscale's userspace API](https://tailscale.com/docs/features/tsnet)
illustrates the latter. The choice of Rust integration remains open.
Supporting the Tailscale hybrid WireGuard handshake alone does not join
a tailnet or provide its identity and policy decisions.

## Which end listens?

Keep the familiar [OpenSSH options](https://man.openbsd.org/ssh.1). Name
the two ends by what they do. The **listener** accepts connections from a
host application. The **connector** opens an approved host destination.
The connector publishes a private TCP service inside the tunnel. These
are distinct sockets even if the port numbers happen to match.

| Request | Host listener | Private TCP initiator | Host connector |
| --- | --- | --- | --- |
| `-L 127.0.0.1:8080:127.0.0.1:3000` | Laptop on 8080 | Laptop | Build host to its own 3000 |
| `-R 127.0.0.1:8080:127.0.0.1:3000` | Build host on 8080 | Build host | Laptop to its own 3000 |

For the local forward, suppose the published service is `10.0.0.2:9000`.
Inside the tunnel the laptop might use `10.0.0.1:49152` for the image and
`10.0.0.1:49153` for updates. Both connect to the same service. The source
ports distinguish them. Neither address goes into the host routing table.
For the reverse forward the build host initiates connections on the same
private link. WireGuard's handshake initiator need not change.

There are three TCP connections for an application outside the tunnel.
The browser connects to the laptop listener. The listener connects over
the private network. The receiving worker connects to the preview server.
The middle leg carries ordinary TCP segments in WireGuard datagrams. No
TCP segment travels inside another reliable byte stream. A native client
such as Shellport could open the middle socket directly.

Backpressure must reach the writer. Stop reading a leg when the next
leg's bounded buffer fills. Drain accepted bytes before propagating a
half-close. Continue copying in the other direction until it finishes.
The browser's local `connect` can succeed before the preview server
answers. A refused destination closes that connection, leaving the
listener ready for the next one.

### When is a forward ready?

1. The user requests one direction, bind address, destination, and
   lifetime. Each end checks its own policy. For `-R` the laptop pins the
   destination locally. A remote connection cannot name a different one.
2. Reserve the private endpoint and provision the connector. Bind the
   requested host socket under the listening user's identity. In the
   initial design use explicit numeric loopback addresses at both ends.
3. Enable acceptance only after both ends are ready. Report the actual
   bound address, including the assigned port if zero was requested.
   Readiness describes the listener. Future connects may still fail.
4. Keep one result per setup operation through its retry window. A lost
   reply must recover the same listener and port. On cancellation,
   expiry, or failed setup, retire both halves. A lost client must leave
   a bounded lease, even if the cleanup message never arrives.

A forward can have a lifetime independent of a shell. `-N` asks for no
shell. An explicit stop, an expired grant, and loss of the owning process
need defined cleanup even when no PTY ever existed.

## The acid test is dynamic forwarding

```sh
sg -N -D 127.0.0.1:1080 build
```

Can we implement this by changing only the service behind a local forward?

Run a [SOCKS5](https://www.rfc-editor.org/rfc/rfc1928.html) service on the
private network at the build host. The laptop relays each accepted socket
to that service as it would for `-L`. The browser speaks SOCKS directly to
the service. A request containing a domain name reaches the build host
without a laptop DNS lookup. An application that already resolved a name
can supply an address instead.

The first service supports `CONNECT` only. It checks the requested name
and port under its own policy before resolution, checks each candidate
address and port, and connects to the exact approved numeric endpoint.
Numeric requests receive the address check directly. Reply with SOCKS
success only after that connect succeeds. A refusal affects one request.
A fixed forward grants no permission to choose arbitrary destinations.

The test is two simultaneous requests through one listener. Allow one
destination and deny the other. Verify where DNS ran, the SOCKS replies,
and continued traffic on the accepted connection. There should be no
SOCKS parser in the packet dispatcher and no new per-connection ShellGuard
messages. Reverse dynamic forwarding would move the service to the laptop
and requires separate consent. Defer SOCKS `BIND` and `UDP ASSOCIATE`.

## A file needs one socket

For a single regular file, authorize the source or destination once and
give the peer a one-use private TCP service. Bind the operation to a
direction, the selected file, and an expected length. For an upload,
the receiver opens a temporary file in the approved directory. The sender
writes the bytes and shuts down its write half. The receiver checks the
length and EOF, publishes the file according to the overwrite policy,
and returns a result on the still-open read half at the sender.

TCP can acknowledge bytes before the filesystem accepts them. Report
success only after the receiver confirms publication. If that reply is
lost, query the operation's retained result or report an unknown outcome.
Never silently repeat the write. A download swaps the roles. A general
archive format, recursive walks, resumable offsets, and crash durability
can each be decided later. No host listener is needed for this service.

## Why Layer 3 matters

[SSH channels](https://www.rfc-editor.org/rfc/rfc4254.html#section-5)
multiplex conversations on one ordered transport. WireGuard already
[carries IP packets](https://www.wireguard.com/). SSH-style channels are
an antipattern here. An extra stream number, acknowledgement scheme,
credit window, and close handshake would give ShellGuard another
transport to maintain. [TCP](https://www.rfc-editor.org/rfc/rfc9293.html)
already supplies those semantics to each socket. UDP can preserve
datagram boundaries for services that need them.

Today's [transport](../shellguard-protocol/src/transport.rs) constructs
one exact inner IPv6 header. The addresses are `fd00::1` and `fd00::2`,
Next Header is 253, and Hop Limit is 1. The receiver checks every
header byte. A TCP packet does not match. Keep this check intact.

For an explicitly configured experiment, classify authenticated inner
packets before the ShellGuard message parser. Keep the receive binding
with each packet. The ordinary path continues to accept only the exact
current format. A separate path can deliver admitted IP packets to an
unprivileged network stack. Use a private point-to-point link with no
host routes, bridge, IP forwarding, or default gateway.

### Packet budget

The current maximum application payload is 1,100 bytes. Add the fixed
40-byte header and round 1,140 up to a multiple of 16 for WireGuard
padding. The result is 1,152 bytes. Adding the 32 bytes of WireGuard
overhead gives the existing 1,184-byte UDP payload budget for data.

A first experiment could use **inner IPv4 with MTU 1,152** for sockets
alongside the existing IPv6 control packets. An outer IPv6 path needs
`1152 + 32 + 8 + 40 = 1232` bytes. With minimum IPv4 and TCP headers
the segment holds at most `1152 - 20 - 20 = 1112` data bytes, less
when TCP options are present. Keep fragmentation out of the first
experiment and reject oversized datagrams explicitly.

An [IPv6 link](https://datatracker.ietf.org/doc/html/rfc8200#section-5)
must accommodate 1,280 bytes. With the same outer headers that requires
1,360 bytes or adaptation below inner IPv6. Reducing the TCP segment
size alone leaves UDP unsolved. The choice of inner family is independent
of the host sockets. A connector can still dial an IPv6 backend.

### Who owns the stack?

Evaluate a userspace stack such as [smoltcp's IP medium](https://docs.rs/smoltcp/latest/smoltcp/phy/enum.Medium.html)
behind an optional adapter. Keep sockets, clocks, and host I/O out of
the wire codec. A virtual device can exchange packets with the existing
sans-I/O peer. Keep the stack optional for embedded users who only want
a shell or pipes. A kernel TUN adapter would require a separate deployment
decision about device provisioning and host routing.

Bound simultaneous connections, pending connects, and buffer bytes per
service and per peer. Budget work per event loop turn so a bulk copy
cannot starve terminal traffic or expiry checks. Measure interactive
latency under load as well as throughput. Independent TCP ordering does
not guarantee fair scheduling at the shared UDP socket.

## Who holds authority?

Apply the [object-capability design](AUTHORITY.md). A service address is
a selector. The trusted dispatcher owns the mapping to a live grant.
Give the accept loop a handle for one service, and give the connector
only the authority to reach its approved destination. Keep listener
creation and host sockets with a service manager or an unprivileged
account worker. A forwarding grant must confer no job or PTY authority.

* Start with one authority domain per peer. Anyone able to inject raw
  packets through that peer could choose an inner source port. Mutually
  untrusted users need independent peers or a trusted local broker that
  owns packet injection and hands each user only approved sockets.
* A loopback listener is reachable by other local processes. Make that
  sharing explicit. Use a private, access-controlled Unix socket or an
  in-process handle when exposure must be limited to one local user.
* Check the live grant at admission and delivery. A route change alone
  leaves a connection intact. A new handshake must complete authorized
  handover before traffic moves. Preserve live TCP state during that
  pause, subject to ordinary TCP timeouts and the original grant deadline.
* On revocation, stop accepting, close active sockets, and discard queued
  work in both directions. Check the generation again at asynchronous
  completion and the actual binding before encryption. An internal
  generation cannot distinguish two identical packets on the wire.
  Retire the service address and port for the life of that binding.
  Never reassign them while old packets could select a new service.

### Future packet filters

An optional cBPF or eBPF filter could drop additional packets after
ShellGuard authorizes the service and admits the packet. A filter could
never grant access, change the destination, or extend a lease. Before
adding any virtual machine, bound its work and memory per packet and
review memory safety, who may install programs, and which host operations
the programs can reach.

## What to demonstrate first

1. In memory, run two real TCP connections to one service and exchange
   terminal datagrams on the same WireGuard peer. Lose and reorder
   packets on one connection. Show progress on the other and the terminal.
2. Exercise `-L`, then reverse the endpoints for `-R`. Cover bind failure,
   a lost setup reply, refused connects, half-close, rekey, and revocation
   with queued data. Verify that the unrelated service stays live.
3. Replace the fixed connector with SOCKS5. Add a file receiver as a
   second service. Neither should change packet dispatch. Test a denied
   destination, a short file, and loss of the publication receipt.
4. Accept a real tailnet connection to just the preview service. Verify
   that a denied caller causes no backend dial and that withdrawing
   access closes the approved connection. Compare the identities seen
   at the proxy and backend. Keep the existing routed path working.
