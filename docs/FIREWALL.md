# Networks and the ShellGuard UDP firewall

Two tailnets can both have a node at `100.64.0.42:51821`. A rule for the
build network must never authorize a connection to the same address on
the production network.

The embedding host gives each routing domain a `NetworkId` and each group
within it a `Zone`. Together they name a `Location`. The host also selects
the transport for that domain, such as a kernel socket bound to a network
interface or an embedded Tailscale device. Only the host assigns labels.
An IP address, peer name, or incoming datagram cannot select a zone.

## One firewall across several networks

Consider an operator laptop, a build tailnet, and a production tailnet.
The operator may talk to the build service. A separate agent in the build
network may talk to production. Neither grant gives the operator a direct
path to production. Each grant below names both directions explicitly.

```rust
use shellguard::tokio::{
    Firewall,
    firewall::{Flow, Location, NetworkId, Rule, Zone},
};

let operators = Location { network: NetworkId(1), zone: Zone(7) };
let builds = Location { network: NetworkId(2), zone: Zone(7) };
let production = Location { network: NetworkId(3), zone: Zone(7) };
let port = 51821;

let rules = [
    Rule::allow(Flow::send(operators, builds, port)),
    Rule::allow(Flow::receive(operators, builds, port)),
    Rule::allow(Flow::send(builds, production, port)),
    Rule::allow(Flow::receive(builds, production, port)),
];
let firewall = Firewall::new(rules);
let route = firewall.network(operators, builds)?;
route.check_send(port)?;
route.check_receive(port)?;
assert!(firewall.network(operators, production)?.check_send(port).is_err());
```

Pass the authorized attachment to `Target::connect_on(route.clone(), dir)`. The
adapter checks both directions before enrollment and restricts each
datagram to the single address and port resolved in the tailnet. For a
native socket, pass `route.clone().bind(socket, remote)` to
`Link::initiator_with_datagrams` after the socket becomes writable.
Only give the restricted transport to the driver. Keep the firewall
itself in the host that owns the policy.

Changing policy invalidates all attachments to that firewall. Attach
again only after checking that the transport and label assignment are
still appropriate. For example, before moving the build address to a
different peer or changing zones, retire every route using that policy.

```rust
firewall.replace([])?;
firewall.replace(rules)?;
assert!(route.check_send(port).is_err());
let fresh = firewall.network(operators, builds)?;
fresh.check_send(port)?;
```

Use different firewalls if two domains should have independent update
lifetimes. Their numeric identifiers and revisions are local to each
instance. The Rust API provides this policy surface. There is no global
rule file, transit router, or automatic bridge.

## Decision and lifetime

[Flow](../shellguard-protocol/src/firewall.rs) describes one encrypted UDP
datagram by its local location, peer location, direction, and remote port.
For a send the port is the destination port. For a receive it is the
source port. Direction is independent of location, so a send rule cannot
authorize a receive even inside one zone.

Start with two false bits. After each rule, the first records whether
any matching rule granted the flow, and the second whether any matching
rule denied it. Each rule can only set a bit. The result is independent
of order and duplicates. Release requires a grant, no denial, and an
attachment created under the current revision. The empty set denies
everything. Revision numbers increase on every replacement. Exhaustion
permanently closes that firewall.

The [host adapter](../shellguard-network/src/firewall.rs) checks the
resolved address separately and rejects port zero. It holds the policy
read lock through a nonblocking send or the final copy out of the
receive buffer. It never holds that lock across an await. The
[Tailscale worker](../shellguard/src/tokio/tailscale/embedded.rs) checks
again before queuing input and on each poll that can submit queued
output to the SDK, including shutdown. Replacement takes the write lock.
An idle task can remain asleep until input or its next deadline. A
retired route cannot release another queued datagram. Data already
accepted by the SDK or kernel is beyond this boundary.

## Scope of the checks

The [Shikaku specification](../shellguard-protocol/tests/shikaku/firewall.shk)
and [Kani harnesses](KANI.md#network-firewall) check the pure Rust rule
step and revision properties. The VM runs only in verification. Tests
exercise host labeling, queue boundaries, concurrent replacement, and
real ShellGuard handshakes over in-memory SDK UDP sockets.

The host must assign locations and select the correct network interface.
The local firewall cannot enforce that choice on an unrestricted socket.
It does not filter unrelated host traffic, Tailscale enrollment or relay
traffic, or the contents of a ShellGuard session. The SDK still enforces
its own network map and packet filtering. The inner WireGuard peer pin
still authenticates the server. SSH certificates and local service policy
still govern effects.

The [embedded client](../README.md#embedded-tailscale-client) creates an
isolated policy for just the requested service. Ordinary native UDP
continues to support authenticated roaming. Opting into a fixed endpoint
with `Network::bind` requires a new binding if the endpoint changes.
Neither mode gives the peer a route into a second network.
