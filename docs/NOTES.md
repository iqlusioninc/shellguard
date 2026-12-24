# ShellGuard engineering notebook

[Reading guide](README.md) / [History](TOUR.md#where-the-ideas-came-from) / [Source map](README.md#find-the-code)

This is the background to the first three-crate prototype. Use the
[README](../README.md) for commands and [DESIGN.md](DESIGN.md) for the trust
model, implemented checks, and deployment blockers.

## The terminal we wanted

Imagine leaving a long build running, closing the laptop, and opening it
on another network. The useful answer is the shell's current screen. It
should cost roughly the same to come back after a million lines of build
output as after a few lines. The other direction needs a different rule.
One missing byte in a command can change what that command does.

That split drove the choice of a [Mosh-like state protocol](https://mosh.org/mosh-paper.pdf).
TCP preserves a stream that includes every intermediate repaint. After
an outage, catching up with the stream can itself make the terminal unusable.
The server still has to process the PTY output. It can skip transmitting
obsolete results because the emulator remembers what those bytes did.

| Direction | State that matters | What can be discarded |
| --- | --- | --- |
| Laptop to PTY | Ordered keystrokes and resizes, with the next sequence number and any unwritten suffix | Records already acknowledged by the PTY side |
| Host to laptop | The most recent complete screen the viewer has and the latest server image | Intermediate images and obsolete partial transfers |

The client keeps one input record in flight. This makes retry and
short writes easy to reason about at the cost of paste throughput. Its ACK
means the PTY accepted the bytes. The shell may still be running a command,
or it may never execute one. Losing both endpoints cannot give exactly-once
command semantics. Never carry an uncertain command to a new attachment.

The client pulls changes. If the two images share a prefix and suffix, the
server sends the middle and the lengths needed to splice it into the old
image. Losing the base just costs one full image. The viewer checks the
reconstructed image before repainting. An embedded viewer can separately
[pull retained rows](PROTOCOL.md#scrollback) from an opted-in listener.
Speculative local echo and adaptive congestion control remain open.
This is a separate protocol from Mosh, so there is no need to reuse
Mosh's packet cipher or add OCB.

## Replacing ProxyJump

Today the laptop reaches an SSH bastion over Tailscale and uses `ProxyJump`
to reach an internal machine. The target deployment keeps Tailscale on the
bastion. Configure it as a subnet router, authorize the route and UDP port,
and run `sgd` on the target's own private address. For example, connect to
`10.0.0.42` with the daemon listening on `10.0.0.42:51821`. The spike binds
loopback by default. Routing and firewall configuration are external.

The Tailscale hop ends at the bastion. The WireGuard session carrying the
terminal starts on the laptop and ends at the target. The result is nested
encryption on the first hop. Forwarding needs no copy of either ShellGuard
private key. The bastion can observe routing metadata and affect delivery.
The target still checks its paired device and independently authenticates
the user. A routed source address is insufficient for either decision.

We considered splicing tunnels. The two hops have different endpoints and
keys, so this design retains the inner tunnel. A later alternative for sites
without subnet routing is a small relay for opaque datagrams, with Tailscale
authorizing access to the relay. That would need separate decisions about
destinations, quotas, and relay lifetime. No relay service ships here.

## Keep the cryptography small

Use WireGuard as implemented by [iq-sanstun](https://crates.io/crates/iq-sanstun).
The application needs encrypted datagrams and a channel binding without
installing a TUN interface. The first upstream change we needed was access to
the handshake hash on the actual transport batch. The
[handshake-hash change](https://github.com/iqlusioninc/sanstun/pull/1)
lets us keep the ShellGuard login format out of the transport library.
The optional `ml-kem` feature also uses the fork's hybrid handshake.
Select it per peer so that Cargo feature unification cannot silently
change the handshake of another application using the same library.

Why split initiations in ShellGuard? The client and daemon know they
are talking to a paired ShellGuard peer on a path that may traverse a
subnet router. A path that carries a full initiation at login may give
way to a smaller path before rekey. Always use the same [two-piece
framing](PROTOCOL.md#fragmented-hybrid-initiations) for hybrid initiations
on every route. It sits in the portable `Peer` so a
bare-metal caller and the Unix adapter use the same limits and retries.
`iq-sanstun` still accepts a complete WireGuard packet and owns the
cookie check, replay state, handshake timer and channel binding. Moving
the envelope into that library would make sense if other applications
agreed on the same wire format and resource policy.

Why use the Noise handshake hash? Both peers already have this transcript
hash. Use that hash inside a domain-separated SSHSIG with a fresh challenge
and the full grant and request. A global "latest handshake" value can differ
from the batch a delayed datagram used. This is why binding checks also
belong in retransmission and outbound packet handling.

### Why use a MAC for handover?

In ShellGuard Protocol V0.1, the user signs the login. After authorizing
a new attachment, the listener sends a fresh secret inside the encrypted
`Welcome`. Subsequent handovers use HMAC-BLAKE2s. The client
authenticates the attachment, attempt, challenge,
target handshake, and allowed predecessors. Authenticating just the new
handshake hash would leave out which attachment to move and from which
epoch. Even the two-predecessor proof fits in a single packet.

A lost `Welcome` creates two questions. Did the server start the job?
Did the client get the secret? While the receipt and grant are live,
the original exchange can recover the same unconfirmed result. The
listener fetches the secret from the live attachment when forming the
reply. The receipt holds no copy of it. Once the handshake changes,
use a fresh signed listing and explicitly resume a surviving job. A
successful resume issues an independent secret.

The listener already controls admission and the PTY. Sharing a secret
with that listener keeps handover small, but anyone who can read the
secret can also create proofs. An alternative is to sign a fresh
delegated public key into each login. A separate verifier could then
check moves without acquiring the power to sign them. That benefit
would justify revisiting delegation if we split verification from the
trusted listener. Both designs require trustworthy evidence of the
actual transport batch.

See [the comparison](DESIGN.md#comparing-handover-proofs) for the trust
assumptions, wire costs, and executable authorization model.

### SSH identities

ShellGuard accepts the keys in the [algorithm table](../README.md#login-keys-and-user-cas).
[Standalone ML-DSA support](https://github.com/RustCrypto/SSH/pull/699)
lets an issuer or subject use ML-DSA directly. The two composites fix
their classical partners. We do not synthesize new pairings or try a
component after verification fails.

A user can migrate before the CA, and the CA can migrate before the user.
That is the reason for 7 x 7 tests. A classical issuer can still authorize
new subjects, and a classical user still signs the login. Report those
roles separately. These choices leave the WireGuard device identity
and handshake selection independent. The default handshake uses X25519.
The [hybrid experiment](../README.md#experimental-hybrid-key-exchange)
requires both endpoints to opt in. The prototype has no configured WireGuard PSK.

A future Laissez or agent integration could keep long-lived signing material
out of the client. Standalone ML-DSA is interesting for an Apple Secure
Enclave backed design because there is only one signing key to manage. Key
protection and which processor performs signing are separate questions.
ShellGuard currently reads an unencrypted OpenSSH private key. There is no
Secure Enclave, agent, or Laissez dependency in this tree.

## How the CLI settled

- `sg alice@host` is the common case. No `ssh` subcommand. Use clap for
  parsing, `wg` conventions for key plumbing, and short `status` and `ping`
  commands in the spirit of `tailscale`.
- Starting a new shell is the default. We dropped `-n` and `--new`.
  [OpenSSH uses `-n`](https://man.openbsd.org/ssh.1#n) for stdin handling.
  Keep `-i`, `-p`, and adjacent `-cert.pub` lookup familiar.
- Use GNU Screen's `-S build` to name a new shell. This is the intentional
  collision with OpenSSH's control socket option. `-r` asks for a detached
  shell, and `-r -S build` selects one. Ambiguity shows the choices. A
  typo must never create a job. Reserve `-x` for shared viewing.
- `Ctrl-]` by itself detaches. `exit` logs out. A name makes a shell easy to
  find but does not extend its lifetime. `sg sessions host` works without
  a TTY and requires the same proof as a login.

The point of the 24-hour timeout was to avoid accumulating forgotten shells
while preserving a foreground job through a laptop sleep. A server cannot
deduce job importance from output volume. A silent compiler might be busy,
and a prompt might redraw a clock. The foreground process group is a useful
hint, with well-defined blind spots. The 48-hour disconnected cutoff bounds
the exception. These are prototype defaults to revisit with real usage.

## Repository shape and next work

The client package installs with `cargo install --locked shellguard`.
Its executable is `sg`. The daemon package and
binary are both `sgd`. `shellguard-protocol` owns the shared wire types,
transport, login transcript, and screen synchronization. The endpoint
libraries let another host run the same login, handover, and job state
machines without a Unix runtime. The daemon owns PTYs and job policy.
CI checks the MSRV on Linux and builds the libraries for bare metal.
The [release guide](../RELEASING.md) covers publication of all five packages.

The first review made the distinction between a device, an authorized
operation, an active viewer, and a retained job especially important.
The listener now scopes retry state and isolates unwinding emulator
failures. A proper deployment still needs distinct Unix identities, a
trusted fixed-account launcher, a policy for expiring live access, and a
decision about which jobs survive revocation. Keep the initial launcher
small and supervisor-managed. Decide on arbitrary user switching and setuid
packaging only if an actual deployment needs them.

The follow-up review showed why a return address and an encryption context
must travel through the server as separate facts. Two sockets behind one
IP are enough to illustrate delivery failure. That result alone does not
show that either socket gained access to another user's screen. See
[the review evidence](DESIGN.md#what-the-review-established) for the
conditions, counts, and limits. The review also changed how we launch the
shell and restore the client's terminal. The server waits for a worker's
positive exec result. The client discards unread typeahead at handoff.
Both are examples of checking what the next owner will actually inherit.

The next useful field test is a disposable host behind a real subnet router.
Measure reconnect time and transferred bytes after a noisy job, suspend
through a rekey, compare a dropped login reply with a dropped display chunk,
and verify cleanup across daemon restarts. The current loopback suite cannot
answer questions about that network or a production supervisor.
