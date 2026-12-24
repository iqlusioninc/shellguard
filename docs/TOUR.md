# One shell on two networks

[Reading guide](README.md) / [Local demo](../README.md#open-a-terminal-by-hand) / [Wire specification](PROTOCOL.md)

A build is running on a machine in the office. You close the laptop
on your desk and open it on the train. The last thing you did was press
Enter. Did the command reach the shell? Has the build finished? Can you
still type into the same terminal?

Those are three different questions. By the end of this tour you'll be
able to point to the piece of state that answers each one. You'll also
see why a perfectly good encrypted connection can leave all three open.

- [Try a round trip](#start-with-a-ping) with two in-memory peers.
- [Meet the ancestors](#where-the-ideas-came-from) and [follow the route](#where-does-each-tunnel-end).
- [Open a shell](#from-a-paired-device-to-a-running-shell), [lose the answer](#what-if-the-answer-gets-lost), and [press Enter](#did-the-shell-get-my-command).
- [Change networks](#back-on-the-train) and [collect every byte](#what-if-i-want-the-whole-build-log).

## Start with a ping

From the repository root, try this with an ordinary Rust toolchain.

```sh
cargo test --locked -p shellguard-protocol exchange_without_sockets_or_a_system_clock
```

Look for one passing test. Open [`exchange` near the end of transport.rs](../shellguard-protocol/src/transport.rs).
The two vectors stand in for UDP. When one peer sends, the test copies
the packet into a vector and hands it to the other peer. This makes it
possible to stop after each step and inspect lengths without printing
any secret material.

1. The client already knows the server address. It emits a 148-byte
   WireGuard initiation. The server authenticates the opening exchange
   and sends a 92-byte response. Those sizes are for standard WireGuard.
2. The client can now encrypt a ShellGuard `Ping`. Both ends remember
   the same **binding**, a 32-byte identifier for the handshake that
   supplied the transport keys.
3. The server sends `Pong` on that binding. The client checks the
   request ID and the test compares the bindings. No user, certificate,
   or shell appears anywhere in this test.

With the [local demo](../README.md#open-a-terminal-by-hand), you can
repeat this using `sg ping` and a real socket. That is a useful dividing
line when troubleshooting. If ping works, you have evidence for the
route and the paired device keys. You still have to authorize a login.

### What fits in one packet?

Take the ping above and count from the inside out. You can check each
row in [the codec](../shellguard-protocol/src/protocol.rs) and the
[transport](../shellguard-protocol/src/transport.rs).

| After this step | Calculation | Bytes |
| --- | --- | ---: |
| Encode `Ping` | Two letters `SG`, one marker byte `05` in hex, one variant byte, and a 16-byte request ID | 20 |
| Wrap it in the private IPv6 header | 40 + 20 | 60 |
| Pad the inner packet to a multiple of 16 | 60 + 4 | 64 |
| Add the WireGuard data header and authentication tag | 16 + 64 + 16 | 96 |
| Add UDP and an outer IPv6 header without extensions | 8 + 40 + 96 | 144 |

The test exchanges **UDP payloads**, so the packet containing the ping
has 96 bytes. Replace 20 with the [maximum message length](PROTOCOL.md#wire-format)
of 1,100 and the same arithmetic gives 1,184 bytes of UDP payload, or
1,232 with the last row included. Handshakes have their own sizes.
The [experimental hybrid initiation](../README.md#experimental-hybrid-key-exchange)
occupies 1,348 bytes before [ShellGuard framing](PROTOCOL.md#fragmented-hybrid-initiations).
Each half travels with a 21-byte header, giving two 695-byte UDP
payloads. The largest packet is
the response, 1,196 + 48 = 1,244 bytes. Extra tunnels also have overhead.

Why put a second IP packet inside? WireGuard carries IP traffic.
ShellGuard gives the two directions fixed addresses, `fd00::1` and
`fd00::2`, and a single experimental Next Header value, 253. Both
programs construct and check those headers in memory. They need no
virtual network device. The inner payload length tells the decoder
where the message ends, even when its last byte is itself zero.

## Where the ideas came from

Imagine watching a progress counter advance through a hundred values.
Which ones would you pay to see after a minute offline?

- **SSH and GNU Screen.** The [SSH connection protocol, section 6](https://www.rfc-editor.org/rfc/rfc4254.html#section-6)
  standardized terminal and command sessions in 2006. A typical SSH
  connection runs over an [ordered TCP stream](https://www.rfc-editor.org/rfc/rfc4253.html#section-4).
  Every earlier redraw in that stream precedes the prompt. Run a
  multiplexer such as GNU Screen on the host, though, and you can
  detach a viewer while the shell keeps going. ShellGuard borrows
  Screen's `-S` and `-r` vocabulary. Its login uses OpenSSH certificates
  and signatures. It speaks its own protocol to `sgd`.
- **Mosh.** In [2012, Keith Winstein and Hari Balakrishnan](https://www.usenix.org/conference/atc12/technical-sessions/presentation/winstein)
  described a mobile shell that synchronizes terminal state. Once you
  know the counter reached 100, sending 37 is pointless. ShellGuard
  borrows this insight. It uses a client pull, a simple byte splice,
  and fixed timers. [Mosh](https://mosh.org/) also predicts local echo
  and normally starts its server through SSH. ShellGuard does neither.
- **WireGuard.** [Jason Donenfeld's 2017 paper](https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/wireguard-next-generation-kernel-network-tunnel/)
  describes a tunnel whose peers are identified by public keys even
  when their network endpoints move. In a [WireGuard interface](https://www.wireguard.com/),
  allowed IP prefixes tell the sender which peer to use and constrain
  the inner source addresses accepted from that peer. ShellGuard has
  one paired peer and checks one exact inner header per direction.
- **Tailscale.** [Tailscale's early account](https://tailscale.com/blog/hello-from-tailscale)
  describes the next problem. Who distributes peer information and
  makes the path between devices work? A tailnet is a private network
  of enrolled devices. The [control plane](https://tailscale.com/docs/concepts/control-data-planes)
  coordinates devices, keys, and policy. The devices carry encrypted
  traffic over the data plane, [directly or via a relay](https://tailscale.com/docs/reference/connection-types).

ShellGuard started with a more specific problem. The laptop could
already reach a bastion over Tailscale and use SSH `ProxyJump` to
reach a private host. Could the bastion just forward packets while
the two ends kept the shell alive? See the [original deployment sketch](NOTES.md#replacing-proxyjump).

The [first implementation](https://github.com/iqlusioninc/shellguard/pull/1)
answered that question for terminals. [Pipes](https://github.com/iqlusioninc/shellguard/pull/7)
added a different promise for programs. [Extracting the endpoint libraries](https://github.com/iqlusioninc/shellguard/pull/13)
let the very same state machines run without Unix. The
[jobs experiment](JOBS.md) asks how a different client process can
discover the fate of a submission after losing the first reply.

## Where does each tunnel end?

Suppose the build host is `10.0.0.42` and only the bastion runs
Tailscale at the office. Configure that machine as a [subnet router](https://tailscale.com/docs/features/subnet-routers).
It advertises a route to the private subnet. The laptop needs the
approved route installed **and** policy permitting traffic to UDP
port 51821. Approving a route and granting access are separate steps.

```mermaid
sequenceDiagram
    participant L as Laptop
    participant R as Subnet router
    participant H as Build host
    L->>L: sg encrypts a ShellGuard message for sgd
    L->>R: Tailscale carries the encrypted UDP packet
    R->>H: Forward the inner WireGuard datagram
    H->>H: sgd checks the device and the operation
    H-->>R: Encrypted reply for sg
    R-->>L: Tailscale carries the reply
```

On the first leg two sets of WireGuard keys are in use. Removing the
Tailscale layer at the router reveals a UDP packet for the build host.
Its ShellGuard contents are still encrypted between `sg` and `sgd`. The
router can observe destinations, sizes, and timing, and affect delivery.
Neither endpoint needs to give it a ShellGuard private key.

By default a subnet router rewrites the source address (SNAT). Two
laptops can therefore look like the same router to the destination.
Keep three questions separate in [`Peer::receive`](../shellguard-protocol/src/transport.rs).

| Question | Evidence | What can change? |
| --- | --- | --- |
| Where should a reply go? | The UDP source learned from authenticated traffic | IP address or port |
| Which device is paired? | The configured static public key | Device provisioning |
| Which channel carried this request? | The binding from this packet's accepted transport batch | A new handshake |

When the build host itself belongs to the tailnet, the laptop can run
[`sg --tailscale`](../README.md#embedded-tailscale-client). The embedded
SDK enrolls the laptop as an ephemeral node and looks up the host in
its network map. Both tunnels now end on the build host. Its Tailscale
installation delivers the encrypted UDP datagrams to the usual `sgd`.

Any reachable UDP path can carry ShellGuard. Tailscale is optional. The
[hybrid handshake](https://tailscale.com/blog/pqc-key-exchange) is an
independent choice for the **inner** connection. Both ShellGuard endpoints
must explicitly opt in with `--ml-kem`.

For a closer look, [WireGuard's handshake description](https://www.wireguard.com/protocol/)
explains the exchange of key material. The transport library derives
separate sending and receiving keys and exposes the final
[Noise transcript hash](https://noiseprotocol.org/noise.html#channel-binding)
as the binding. The hash identifies an exchange. Knowledge of the hash
alone grants no right to type into a terminal.

### Why the binding travels with the bytes

WireGuard pairs long-lived public keys. A handshake also uses fresh
ephemeral keys, so the same two devices can establish successive sets
of traffic keys. A data packet carries a receiver index to find a key
and a counter for that direction. The receiver checks the authentication
tag and tracks accepted counters in a replay window. This lets it
accept packets out of order while discarding duplicates.

Suppose a packet sent under keys A arrives just after a rekey to B.
The receiver can still have A available for reading while B is already
the sending choice. Looking up the newest handshake would label that
packet B. Instead, follow these calls in [the transport](../shellguard-protocol/src/transport.rs).

1. `begin_decapsulate` selects the receive keys. After decryption,
   `commit_decapsulate` applies the replay checks. `Peer::receive` takes
   the binding from that accepted batch and returns it with the bytes.
2. The listener carries A through any slow work such as checking a
   signature. `can_reply_on` lets it check the current sending choice
   before it commits resources.
3. The actual send asks `begin_encapsulate` for a batch. If the batch
   belongs to B and the reply requires A, `send_for` returns
   `BindingChanged` before encrypting anything. A check made before the
   slow work, or even just before the send, could be out of date.

The [delayed packet test](../shellguard-protocol/src/transport.rs)
holds back a real datagram across a rekey. Run it locally with
`cargo test --locked -p shellguard-protocol delayed_packet_keeps_its_original_binding_across_rekey`.

## From a paired device to a running shell

Let's name the shell `build`. Assuming your test account, listener,
and credentials are set up, the command is `sg -S build alice@host`.
To try it on loopback, follow [the local demo](../README.md#open-a-terminal-by-hand)
and add `-S build` before the host on the first interactive login.
Use the same `--config-dir` and `-i` options for later commands.

A device key got us through the ping. Now two more keys matter. A
certificate authority (CA) signed a certificate naming the account
and the user's public key. The user holds the matching private key.
Copying a certificate alone cannot answer the server's fresh challenge.

```mermaid
sequenceDiagram
    participant C as sg
    participant S as sgd
    participant W as Shell worker
    C->>S: Hello with New build and terminal size
    S-->>C: Challenge with a fresh nonce
    C->>S: Certificate and signed proof
    S->>S: Verify user, request, time, and binding
    S->>W: Launch shell on a PTY
    W-->>S: Confirm launch
    S--xC: Welcome lost in transit
    C->>S: Repeat the completing proof packet
    S-->>C: Same Welcome for the same live attachment
    C->>S: Pull first screen
    S-->>C: Frame chunks
```

Follow the rows in [the client](../shellguard-client/src/login.rs) and
[the server](../shellguard-server/src/login.rs). The server remembers
the attempt ID, operation, geometry, and binding when it issues the
challenge. The client signs the protocol marker, binding, nonce,
account, exact certificate, and encoded request. That last field
distinguishes creating `build` from resuming it. The signature uses
[OpenSSH's SSHSIG format](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig)
in ShellGuard's own namespace. [The transcript](PROTOCOL.md#signed-message)
specifies the bytes, including which lengths go in big-endian order.

For the ordinary listener, look at the [admission checks](PROTOCOL.md#admission).
The certificate must come from the pinned CA, explicitly name the
account, and cover the current time. The prototype requires `permit-pty`
even for a piped command and rejects critical options. A key accepted
by an SSH server elsewhere may have a different policy here.

Authorization can finish after the network has changed. The server
rechecks the certificate interval, challenge deadline, and outgoing
binding before acting. Even then, the operating system might reject
the shell executable. For `New`, [the worker](../sgd/src/worker.rs)
has to confirm launch before the listener reports success.

### What if the answer gets lost?

Suppose the certificate and signature take 2,100 bytes. A single
`Proof` has room for 1,050. The client splits larger proofs into
1,024-byte parts, so ours has lengths 1,024, 1,024, and 52.

| What reaches the listener | Parts in hand | Reply |
| --- | --- | --- |
| Part 0 | 0 | `ProofAck` with bit 0 set, value 1 |
| Part 2 | 0 and 2 | `ProofAck` with bits 0 and 2 set, value 5 |
| Part 1 on retry | All three | Verify and return the decision |

Now lose the `Welcome`. Which part must the server recognize on retry?
**Part 1** filled the gap. The highest index tells us which part
contains the end of the signature. Only the order of arrival tells
us which part completed this exchange.

For up to 15 seconds after the decision, the listener can recognize
the identical completing application packet on the same attempt and
binding. It can repeat the original welcome while the certificate is
valid and that attachment is still live and unconfirmed at epoch zero.
The receipt refers back to the attachment for its secret. No second
shell is launched. Each retransmission goes into a fresh WireGuard
data packet with its own counter.

This is a short-lived answer to a specific uncertainty. If you miss
the window, use `sg sessions alice@host` and explicitly resume the
retained shell if it is available. [Login receipts](PROTOCOL.md#lost-login-replies)
and [the proof assembler](../shellguard-protocol/src/proof.rs) explain
the two different kinds of retry.

## Did the shell get my command?

A pseudoterminal has two ends. The shell sees a terminal on the slave
side. The listener writes keyboard input to the master and reads back the
program's output. A successful write tells you how many bytes the
terminal accepted. Only the program can tell you what it did with them.

Suppose the last accepted input sequence is 6. You send record 7
containing `pwd` followed by a carriage return, four bytes in all.

1. A short write accepts `pw`. [`Session::pending`](../shellguard-server/src/session.rs)
   now exposes only `d` and the return. The accepted sequence stays 6.
2. A retry of record 7 arrives. The listener still owes the two
   remaining bytes. Rewriting the prefix would give the shell `pwpwd`.
3. The final write succeeds. The accepted sequence advances to 7.
   If the acknowledgment gets lost, another copy of 7 earns another
   `Ack(7)` without another write.

The [client terminal](../shellguard-client/src/terminal.rs) keeps one
record outstanding. A resize shares the sequence, so it cannot
overtake the keystrokes. An input acknowledgment settles the first
question on this page only as far as the PTY. To learn whether a build
succeeded, read the output or collect the command's exit status.

### How much of the screen comes back?

The server's terminal emulator keeps consuming bytes. A carriage
return can put the cursor back at the start of the line, ready to
overwrite an old counter. The viewer asks for an update relative to
its last **complete** image. Imagine just the counter changed.

| Old image | Copied prefix | New middle | Copied suffix | New image |
| --- | --- | --- | --- | --- |
| `build 8/9` | First 6 bytes, including the space | `9` | Last 2 bytes, `/9` | `build 9/9` |

The changed middle occupies one byte before framing. For a bigger
update the next offset counts bytes in that middle. With 960 bytes
received and a six-byte prefix already copied, the assembly buffer
contains 966 bytes and the client asks for offset **960**. If the
base disappeared, the server sends a complete image. Only after
reassembly can the client [validate the repaint](../shellguard/src/render.rs)
and emit terminal controls locally. A chunk can end inside a UTF-8
character.

Try the runnable example in [`display`](../shellguard-protocol/src/display.rs).
Change `8/9` to `8/10` on the old side and predict which ends still
match. This scheme preserves the current display. For scrollback or a
permanent log, arrange to save output separately.

## Back on the train

**A job** owns the running shell. **An attachment** gives one authorized
client access to it. **A binding** identifies the handshake currently
approved for that attachment. The attachment's epoch counts committed
moves. These lifetimes explain why the same prompt can return in three
different ways.

| Event | What the program does | What happens to record 7? |
| --- | --- | --- |
| New UDP address, same binding | WireGuard learns where to reply. The application keeps running. | Keep its sequence and retry if needed. |
| New handshake, same live attachment | Pause traffic and prove a handover. Resume on the confirmed epoch and pull a fresh screen. | Keep the sequence and any partial write across the move. |
| Deliberate detach and later `sg -r -S build alice@host` | Authorize a new attachment to the same job with a fresh key, sequence space, and snapshot. | Never replay uncertain input from the previous attachment. |

Where does the proof for the second row come from? The encrypted
`Welcome` delivered a fresh 32-byte secret. Both sides can authenticate
a move with it. The client answers a new challenge with a MAC covering
the attachment, attempt, target binding, and permitted starting state.
The server checks that state against the live attachment. It commits
the move once. The client waits for a matching `Moved` on the intended
new channel before releasing pending input.

Now suppose we last confirmed epoch 7 on A, tried to move to B,
and a third handshake C appears before the reply. If the server never
received the proof on B, it is still at 7. If only the reply was lost, it
has reached 8. The client can name both possible predecessors in one
proof for C. A successful move to C lands at 8 or 9, respectively.
[Work through the two histories](PROTOCOL.md#uncertain-handover) in
[the client](../shellguard-client/src/continuity.rs) and
[on the server](../shellguard-server/src/handover.rs).

A different clock governs who can still type. Certificate expiry
ends live access even if the build continues. After 15 seconds without
valid contact, a fresh login may be able to take over the quiet shell.
That interval alone neither ends the job nor invalidates the original
attachment. [Idle cleanup](../README.md#detach-resume-and-expiry)
uses longer intervals.

**Try it.** In the disposable demo shell you named `build`, enter
`tag=office` and press Ctrl-] by itself to detach. In the local shell
that still has the [demo variables](../README.md#open-a-terminal-by-hand),
list sessions and resume before the ten-minute certificate expires.

```sh
"$sg" --config-dir "$demo/client" sessions -i "$demo/login/id_mldsa" 127.0.0.1
"$sg" --config-dir "$demo/client" -r -S build -i "$demo/login/id_mldsa" 127.0.0.1
```

In the remote shell, run `echo "$tag"`.
The shell still knows `office` even though you started a new client.
Type `exit` to finish. To see the network cases under controlled
conditions, run the [loopback tests](../shellguard/tests/rekey.rs)
as a non-root user with `ssh-keygen` installed.

```sh
cargo test --locked -p shellguard --test resume
cargo test --locked -p shellguard --test rekey
```

## What if I want the whole build log?

Use [a piped command](../README.md#commands-and-pipes). A script
cannot reconstruct a missing byte by looking at the prompt. To see
the difference, run this test without a listener.

```sh
cargo test --locked -p shellguard-server --test streams short_writes_and_lost_stdout_delay_finish
```

The [fake process](../shellguard-server/tests/streams.rs) behaves like
`cat`. The client first uploads the argument bytes `cat` plus a NUL,
then three bytes of stdin, `A`, NUL, and `B`. The first four bytes
describe the program. Only the final three reach its input. A command
welcome reserves a job. The server checks the argument length and
digest from the signed request before dispatch.

Read the assertions in order. The input acknowledgment stays at 4
through two short writes and reaches 7 after the third. The test
drops stdout but delivers the exit result. The client still needs
three output bytes. After retransmission a local write accepts two,
so the client reports stdout offset 2. Only when the third byte has
been written, stderr is complete, and the exit reason is known can
the client finish. This is why receiving exit code zero can leave a
download in progress.

For ordinary commands, [`--recover`](../README.md#collect-a-command-after-a-disconnect)
collects retained output under a fresh login. If the question is
whether a particular submission was dispatched in the first place,
read about the separate [jobs experiment](JOBS.md#the-build-that-lost-its-reply).
A [status reader](PROTOCOL.md#restricted-status-query) can check a
job's lifecycle without receiving its output or the right to stop it.

From here, [choose a source file](README.md#find-the-code), look up the
[wire encodings](PROTOCOL.md#wire-format), or read how [the Linux
listener and worker](PRIVSEP.md#linux-privsep) divide responsibilities.
