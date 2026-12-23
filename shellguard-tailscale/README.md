# shellguard-tailscale

This experimental Unix adapter gives a ShellGuard client a nonblocking UDP
socket backed by [tailscale-rs](https://github.com/tailscale/tailscale-rs).
See the [client setup](https://github.com/iqlusioninc/shellguard#embedded-tailscale-client)
for credentials, tailnet policy and command examples.

Enable `embedded` with Rust 1.92 or later. Without that feature the crate
only parses destinations. `Target::connect` registers a fresh ephemeral
device, looks up a single peer in the network map and returns a socket
and destination for `shellguard_protocol::Link::with_datagram`. The caller
still supplies the ShellGuard secret, peer pin and handshake selection.
Only encrypted WireGuard datagrams cross the two bounded queues. Enqueueing
a datagram does not prove that the server received it.

The SDK runs on a dedicated thread with termination signals blocked for
the terminal owner's signal waiter. Dropping the socket allows up to one
second for pending sends and shutdown. The SDK takes ownership of a
plaintext auth key during registration. Use disposable credentials and
leave SDK tracing disabled.

`cargo test --locked -p shellguard-tailscale --all-features` uses two
in-memory SDK IP stacks. It exercises UDP and the ShellGuard handshakes
without enrolling a device. It does not test live registration, tailnet
policy, NAT traversal or relays.
