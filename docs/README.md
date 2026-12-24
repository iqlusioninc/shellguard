# Learn ShellGuard

Start with [one shell on two networks](TOUR.md). Follow a laptop from
its first ping to a running build, lose a reply, and pick up the same
shell again. The examples run locally. You can learn the protocol without
a VPN account or a server.

**To use the programs**, [open a terminal by hand](../README.md#open-a-terminal-by-hand)
with disposable credentials. Read the [test account limits](../README.md#before-you-try-it)
first. For a script, start with [commands and pipes](../README.md#commands-and-pipes).

## Pick a question

| What would you like to know? | Where to look |
| --- | --- |
| Why a terminal over UDP? Where do SSH, Screen, Mosh, WireGuard, and Tailscale fit? | [History and route](TOUR.md#where-the-ideas-came-from) and [engineering notebook](NOTES.md) |
| What bytes go on the wire? | [ShellGuard Protocol V0.1](PROTOCOL.md), the draft specification, and its [test vectors](PROTOCOL.md#test-vectors) |
| Can the server answer on a different handshake? | [Transport rules](PROTOCOL.md#transport), [handover](PROTOCOL.md#handover), and [why a return address is insufficient](DESIGN.md#why-a-return-address-cannot-authorize-a-reply) |
| What happens to typed input, a screen, or a file during an outage? | [Worked examples](TOUR.md#what-if-the-answer-gets-lost), [interactive shells](PROTOCOL.md#interactive-shells), and [byte delivery](PROTOCOL.md#byte-delivery) |
| What does this build enforce? What still needs work? | [Trust model](DESIGN.md#prototype-trust-model), [implemented checks](DESIGN.md#what-the-prototype-enforces), and [verification priorities](DESIGN.md#verification-priorities) |
| Who holds the keys and starts a process? | [Privilege separation proposal](PRIVSEP.md), [implemented Linux subset](PRIVSEP.md#linux-privsep), and [disposable VM fixture](../sgd/tests/privsep.md) |
| How do I forward one loopback service or copy a file? | [Experimental network commands](NETWORK.md) |
| How can I reach a tailnet peer without a system Tailscale client? | [CLI setup](../README.md#embedded-tailscale-client), [Rust API](../shellguard/README.md#embed-a-tailscale-client), and [UDP firewall](FIREWALL.md) |
| How could ShellGuard expose a service to a tailnet? | [Private network and access control proxy proposal](FORWARDING.md) |
| Did my build start? Can a colleague check its status? | [Jobs design](JOBS.md), [one-operation experiment](../README.md#recover-one-operation), and [restricted status reader](PROTOCOL.md#restricted-status-query) |
| What can the status reader do with a signed query? | [Reader authority](AUTHORITY.md#the-status-reader-as-a-caretaker), [compiler checks](../sgd/tests/authority.sh), and [Kani proofs](KANI.md#what-the-proofs-check) |
| Why does handover use a MAC? | [Original rationale](NOTES.md#why-use-a-mac-for-handover), [alternative designs](DESIGN.md#comparing-handover-proofs), and [executable model](DESIGN.md#executable-authorization-model) |

The [command reference](../README.md#cli) describes the checkout.
The design documents also explore future work. In particular, the
default listener shares its Unix account with the shell. Multiple
services under separate accounts require explicit Linux setup.
The jobs experiment requires its own listener and wire format.

## Find the code

Read the rustdoc for **this checkout** alongside the source. From the
workspace root, run

```sh
cargo doc --locked --workspace --no-deps --document-private-items
```

Open `target/doc/shellguard_protocol/index.html` and choose `Peer`.
Use the crate list to switch to `shellguard_client`, `shellguard_server`,
`sg`, or `sgd`. The **Source** link beside a method takes you straight
to its implementation. The private items include the socket and worker
loops that run on Unix.

| Follow one operation | Start on the client | Cross the wire | Finish on the server |
| --- | --- | --- | --- |
| Drive a Tokio listener | [Listener](../sgd/src/server.rs), [local wakes](../sgd/src/reactor.rs) | [Datagrams](../shellguard-network/src/udp.rs) | [Listener ownership](DESIGN.md#how-a-listener-wakes) |
| Embed a Tokio client | [Link](../shellguard/src/tokio.rs), [terminal](../shellguard/src/tokio/terminal.rs), and [pipes](../shellguard/src/tokio/pipe.rs) | [UDP readiness](../shellguard-network/src/udp.rs) | [Host integration](../shellguard/README.md#embed-a-client) |
| Reach a tailnet peer | [Destination](../shellguard/src/tokio/tailscale.rs) and [auth key](../shellguard/src/tokio/tailscale/key.rs) | [SDK adapter](../shellguard/src/tokio/tailscale/embedded.rs) and [tests](../shellguard/src/tokio/tailscale/embedded/tests.rs) | [Unchanged listener](DESIGN.md#embedded-tailscale-transport) |
| Pair devices and ping | [`sg` commands](../shellguard/src/main.rs) | [`Peer` and `Link`](../shellguard-protocol/src/transport.rs) | [Reply path](../sgd/src/reply.rs) |
| Open a shell | [Login](../shellguard-client/src/login.rs) | [Signed proof](../shellguard-protocol/src/auth.rs) and [fragments](../shellguard-protocol/src/proof.rs) | [Decision](../shellguard-server/src/login.rs) and [admission](../sgd/src/handshake.rs) |
| Type and repaint | [Input](../shellguard-client/src/terminal.rs) and [local repaint](../shellguard/src/render.rs) | [Screen updates](../shellguard-protocol/src/display.rs) | [Session](../shellguard-server/src/session.rs) and [PTY](../sgd/src/server/terminals/pty.rs) |
| Change transport keys | [Continuity](../shellguard-client/src/continuity.rs) | [Handover proof](../shellguard-protocol/src/handover.rs) | [Commit a move](../shellguard-server/src/handover.rs) |
| Pipe bytes through `cat` | [Client streams](../shellguard-client/src/pipe.rs) | [Windows and acknowledgments](../shellguard-protocol/src/pipe.rs) | [Command job](../shellguard-server/src/pipe.rs) and [process](../sgd/src/exec.rs) |
| Recover a submission | [Job client](../shellguard/src/jobs.rs) | [Job records](../shellguard-protocol/src/jobs.rs) | [Operation state](../shellguard-server/src/jobs.rs) and [listener](../sgd/src/server/jobs.rs) |

For a different platform, first read [what each library expects from
its host](DESIGN.md#library-and-host-responsibilities). Then follow
[one in-memory command](../shellguard-server/tests/streams.rs). Its
process writes just one byte at a time, making the exact points where
the acknowledgment can advance easy to see.

For changes to the repository, see [the contributor instructions](../AGENTS.md),
[development checks](../README.md#development-checks), and
[release checklist](../RELEASING.md).
