# ShellGuard design

The [README](README.md) shows how to run the spike. [NOTES.md](NOTES.md)
records the design decisions and alternatives. This document separates the
behavior in wire version 5 from the policy and isolation work required before
deployment.

| Review question | Where to look |
| --- | --- |
| What would a compromised bastion learn? | [Deployment and evidence](#security-goal-and-deployment) |
| What does this code enforce? | [Implemented v5 rules](#what-the-prototype-enforces) |
| How should authorization survive retry, rekey, and resume? | [Proposed state and lifetimes](#proposed-authorization-and-session-lifetime) |
| How can I run and change the proposed rules? | [Executable authorization model](#executable-authorization-model) |
| Should the MVP use signatures or a MAC? | [Comparing handover proofs](#comparing-handover-proofs) |
| Who owns each key, process, and terminal? | [Proposed privilege separation](#future-work-on-privilege-separation) |
| Which guarantees still need tests? | [Verification priorities](#verification-priorities) |

## Security goal and deployment

**Controlling the network and possessing the paired device credential
must be insufficient to open, observe, resume, or control a user's shell
without that user's signing authorization.** This includes a compromised
bastion. The user and host endpoints, the enrolled trust policy, and the
user's signing key are assumed intact. A device may be allowed to ping.
Listing jobs is an authenticated operation. A routing intermediary can
always delay or discard packets.

The original spike violated this goal. Wire v5 requires proof of authority
for a new handshake and checks the binding of every application record.
It still trusts the listener with both transport and authorization. A
separate service UID, a policy lease and live revocation remain open.

### Replacing ProxyJump

The intended client addresses the internal host directly. Tailscale on the
bastion provides a subnet route, with policy and firewall access to the
host's UDP port. The outer Tailscale path ends at the bastion. The inner
WireGuard session runs between `sg` and the target's `sgd`. A forwarding
bastion needs no ShellGuard private key or SSH agent. The target needs a
route back, but need not be a tailnet node. The prototype defaults to
`127.0.0.1:51821`. Binding to a private IP is an explicit operator choice.

Keep these three objects distinct even when a single socket serves them all.

| Object | What identifies it | What it can establish |
| --- | --- | --- |
| UDP endpoint | Address and port for a route | Where the next datagram goes. Roaming can change it. |
| WireGuard transport | Negotiated keys and the accepted batch's handshake hash | Which handshake protected a message. Rekey can overlap an earlier handshake. |
| ShellGuard attachment | An authorized operation, job, and viewer generation | Who may view or change the terminal. A new transport alone grants no shell access. |

A packet's destination and the keys used to encrypt it are independent
decisions. In the original listener a frame could go to the right UDP
endpoint encrypted for the wrong handshake. The intended reader could
not decode it. The other party had to receive those bytes as well as
hold the matching transport keys. The frame also carried a live attachment
ID, which made a disclosure an integrity problem for the PTY.

### What the review established

Daybreak Red reported disclosure and a PTY resize on a shared loopback
return path. In a follow-up it used **two UDP sockets on one IP**. These
are the reviewer's measurements for the original spike and its candidate
patch, independent of the workspace tests in this archive.

| Separate-socket observation | Original spike | Review candidate |
| --- | --- | --- |
| Trials | 12 | 12 |
| First socket received a response for the other handshake | 12 | 0 |
| First client decoded a frame | 0 | 0 |
| Second socket received a frame | 0 | 0 |

The zero in the patched first-client row is important. Suppressing a
mismatched reply protects confidentiality. It does not prove that the
legitimate client recovered or that the session stayed available.

[Tailscale subnet routers](https://tailscale.com/docs/features/subnet-routers)
use source NAT by default. A common source IP need not imply common return
traffic. [Linux NAT](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_nat_core.c)
tries to keep connection tuples distinct, including by translating ports.
[Tailscale userspace routing](https://tailscale.com/docs/reference/kernel-vs-userspace-routers)
uses outbound UDP sockets. The [UDP forwarder](https://github.com/tailscale/tailscale/blob/main/wgengine/netstack/netstack.go)
can retry with an ephemeral port. The review did not test a live tailnet.

| Conditions | Assessment for the original screen disclosure |
| --- | --- |
| Tailnet membership or permission to reach the UDP port | Reachability alone provided no demonstrated access. |
| Same subnet router and a copied device key, ordinary separate flows | The separate-socket experiment did not demonstrate disclosure. Disruption remains possible. |
| Control of the router alone | Routing access alone did not establish the paired transport. |
| Control of return traffic plus the paired key | A credible exposure in the original design. Include shared proxies in this trust model. |

Do not rely on NAT behavior to enforce channel separation. Use a distinct
device key per enrollment. Verify real routing and recovery under rekey
before drawing deployment conclusions.

## Prototype trust model

One `sgd` instance pairs one pinned WireGuard client with one preselected,
unprivileged Unix account. It listens on loopback by default. Use disposable
keys and an isolated account for the prototype. The UDP address routes traffic.
WireGuard authenticates the configured peer key. SSH certificate and signature
verification establish the signing identity and the request it approved.
The server decides whether that identity may perform the request.

`sgd`, its shells, and piped commands currently share a Unix identity. The shell receives the
account's file access, groups, process access, and any ambient authority.
An authorized shell can read daemon files accessible to that account, including
the default WireGuard private key, and can affect sibling processes. The child
environment allowlist reduces accidental inheritance. Session ownership rules
control remote protocol operations. Unix credentials enforce host isolation.

The application signs a fresh server challenge, the WireGuard Noise handshake
hash, the protocol version, the local account name, the exact certificate, and
the typed operation and selector. The SSHSIG namespace is specific to
ShellGuard. Keep the signed encoding stable within a wire version. Take the
binding from the transport batch that actually carries the challenge. Check
the pinned CA, user certificate type, validity, explicit principal, applicable
certificate options, and proof of possession before granting access.

ML-DSA and composites apply to issuer and user signatures. Every login
algorithm uses the same symmetric proof for subsequent handovers.
The current tunnel uses classical WireGuard and a pinned server key. Classical
logins remain available. Deployment policy should select the allowed issuer
and subject algorithms independently and describe the transport's guarantees
separately.

## What the prototype enforces

### Admission and transport continuity

The trust decisions have separate inputs. The subnet router supplies a route
to the host's UDP socket. The peer pin admits a WireGuard device. The SSH CA
pin, user certificate, and proof admit an operation. The current rule grants
shell creation, resume, listing, command execution, and result recovery to
an eligible user certificate naming the local account with an empty
`permit-pty` extension and no critical options. While any jobs
exist, every operation must also use their original subject key. A fresh
certificate for that same key works. Changing the signing key requires
retiring all existing jobs. There is no online revocation check.

The issuer and subject can each use any of the seven algorithms in the
[key table](README.md#login-keys-and-user-cas).
Check the pinned SHA-256 issuer fingerprint and inexpensive eligibility
conditions before verifying signatures. These checks can reject a request.
Acceptance requires full certificate validation and an SSHSIG verified with
the certified public key. A composite must pass as a composite. The challenge
and SSHSIG are inside the WireGuard channel. A signature authenticates the
approved request and does not add key material to the tunnel.

The same static WireGuard key can establish many different handshakes.
The listener uses the [Noise channel binding](https://noiseprotocol.org/noise.html#channel-binding)
from each accepted batch and checks the actual outbound batch before
encrypting a reply. This matters whenever an earlier batch can still be
received after the local sending keys have changed.

The original spike could return a frame for a delayed request on a
different handshake. That frame also contained the attachment ID. The
return address and static peer key are insufficient to authorize delivery.
In `sgd`, `ServerLink::recv` now returns a `ReplyPath` with the packet.
Handlers have no unbound send method. Preserve the path through deferred
verification, retries, and teardown, and check the actual sending batch
for every chunk. A mismatch suppresses that response without changing the
wire format.

| State | Continuity rule | End of state |
| --- | --- | --- |
| Pending challenge | One attempt ID and handshake hash. A repeated hello must match geometry and request. Fragments and ACKs stay on that hash. | Superseded, completed, or 15 seconds from issue |
| Verification | One worker. The listener checks the original deadline, the reply binding and the certificate's half-open validity interval again at admission. | One decision or discard |
| Login receipt | Only the same attempt, binding, and exact completing packet can recover a reply. | One slot for the current unconfirmed welcome and one for the latest other result. Both expire after 15 seconds. |
| Attachment | Random 128-bit ID, monotonic epoch, approved handshake, live certificate, and independent MAC key. Only a proof can move it. | Expiry, detach, replacement after quiet time, or job removal |
| Handover | One challenge per pending attempt and target. Require a complete proof in one datagram. Verify off-thread, then recheck the current grant and actual sending channel. | One decision, displacement or 30 seconds |
| Move receipt | Only the full exact proof on the approved successor can recover the same epoch. The successor must still be live. | Another commit, loss of authority or 30 seconds from commit |
| Detach receipt | Same ID, epoch and original detach binding, within certificate validity. | Replaced, new attachment or 15 seconds |
| Close receipt | Final accepted input sequence only on the closed scope and binding, within certificate validity. | Replaced or one second from close |

The first matching session record or committed handover confirms the
attachment. The listener retires stale welcomes before another login,
including within one receive batch. A name or slot selects a job during
authentication. It has no authority to operate that job.

Earlier versions accepted an attachment ID on a different handshake.
The same binding and scope checks apply here to normal input, resize,
screen pulls, command streams, and teardown. Unknown and mismatched scopes get the same
`Unavailable` response. Only a genuine close returns `Closed`.
An unconfirmed detach is still ambiguous. Use a fresh signed listing.

A rekey while signing or transmitting a proof interrupts login. A client
missing the final welcome cannot know whether a shell was allocated. It
should authenticate a new `List` and explicitly `Resume` a surviving job.
An unrelated denial cannot evict the outstanding welcome. Repeating `New`
with a fresh attempt could still create another shell. A routine address
change with unchanged keys can continue the same exchange.

### Wire v5 handover

The login proof is an SSH string containing the exact binary certificate,
followed by the binary SSHSIG. The signed transcript encodes version 5,
the binding, challenge, user, certificate, and typed request. The listener
checks the certified subject's signature using SHA-512 in the namespace
`shellguard-auth@iqlusion.io`. The user's signing key is dropped when
authentication returns.

For a successful `New`, `Resume`, `Exec`, or `Recover`, the server returns
`Welcome(attempt, attachment, slot, key)` on the authenticated login
binding. The key is an independent 32-byte random value for this attachment.
An inventory or refusal uses `Login(attempt, result)` and carries no key.
See [provisioning](#provisioning-a-symmetric-attachment) for how retries
work. An address change under the same keys requires no new proof.

1. **Observe the local channel.** Ordinary address roaming changes no
   authorization state. When the client observes a different sending
   handshake, it pauses all session traffic. Retain one pending input
   record and its sequence. Send `MoveHello(attempt)` on the new channel.
2. **Challenge.** The listener returns `MoveChallenge(attempt, nonce)`
   on that binding with 32 fresh random bytes. It needs no job lookup to
   choose the challenge. Repeating the same pending attempt on the same
   binding gets the same nonce and deadline. Never disclose a predecessor.
3. **Prove.** The client uses the target handshake it observes locally
   with the pinned server. Compute HMAC-BLAKE2s-256 over these concatenated
   fields in order. The domain is the ASCII string
   `shellguard-handover-mac@iqlusion.io` followed by one zero byte.
   Then come version 5 (big-endian u32), attempt (16 bytes), nonce (32),
   target binding (32), and the claim. The claim contains attachment ID
   (16), prior epoch (big-endian u64), prior binding (32), and one byte,
   0 or 1. A 1 adds the 32-byte target of the one outstanding local move.
4. **Transport the proof.** Append the full 32-byte tag to the claim.
   `MovePart(attempt, total, 0, data)` carries all 89 or 121 bytes.
   Require the declared length and presence byte to agree with the full
   record. Retry identical bytes after 180 ms. Only the SSH login still
   needs a fragment bitmap. The listener limits handover verification to
   one worker with 100 ms between starts.
5. **Commit once.** The listener checks the MAC, exact
   predecessor, live certificate, unexpired challenge and actual target
   channel. After verification it checks the attachment again, increments
   the epoch without wrapping, replaces the binding, retires the welcome
   and resets screen state. It preserves any PTY write suffix, sequence
   and deadlines. Cache the proof before sending `Moved(attempt, nonce,
   epoch)`. A retry cannot advance the epoch or renew the grant.
6. **Resume traffic.** Only an ACK matching the authenticated attempt, nonce,
   locally selected channel and reachable epoch releases the client.
   Reset the viewer, pull a fresh screen and retry the outstanding input
   with its original sequence. A previously accepted write is acknowledged
   without writing its bytes again.

Every session request and response carries `Scope { id, epoch }`. Both
endpoints also check the actual authenticated receiving batch. The client
uses `Msg::send_on` and the listener uses `ReplyPath` for every scoped
send. Preflight alone cannot authorize a later packet. In `iq-sanstun`
0.2.0, `begin_encapsulate` updates send timers even during preflight.
It reserves no counter until the batch finishes. A read-only binding
query would avoid that bookkeeping side effect.

The client allows 30 seconds for the whole recovery. Losing B before
confirmation can be recovered on C. A further ambiguous move or timeout
stops the client. Use a fresh signed list and resume. Never send old input
to a new attachment. Concurrent paired connections can still disrupt
routing or displace an outstanding challenge. Wire v5 has no
negotiation or downgrade. The separate r4 reference requires wire v4.

### Job retention and live access

Up to four PTYs share one listener and one viewer. After 15 quiet
seconds, a fresh authorized attachment may replace the viewer. An existing
live viewer can continue on its approved channel until replacement. The 24-hour idle clock advances from
attachment or newly accepted keyboard input. At expiry, a foreground job
or unknown foreground group defers cleanup until the shell has the terminal
again. After 48 hours without contact, the PTY closes regardless of the
foreground group. These rules are identical for named and anonymous jobs.

The listener checks the certificate interval at admission, on cached
replies and during live I/O, including handover and frame release. Expiry
retires access and discards the unwritten suffix. A prefix already in
the kernel may have effects. A surviving job requires fresh authorization
to resume. If a launch spans expiry the shell may exist without a welcome.
The wall-clock check assumes trustworthy system time. A policy-specific
monotonic maximum lease remains future work.

Closing the PTY and reaping the
direct child can leave independent descendants running. The daemon waits
indefinitely for its first job. When the last attached job closes, it
spends up to one second answering retries of the final ACK with new logins
disabled, then exits.
Closing one job no longer blocks the event loop for repeated sends.

### Commands without a PTY

`Exec` and `Recover` are distinct signed operations. Both use zero terminal
dimensions and reserve slot zero in the welcome. The prototype requires
the existing unrestricted shell grant. This is full account access, even
if the caller is an automation tool. A dedicated restricted command policy
would need its own authorization and process isolation.

A welcome for `Exec` reserves one command. It does not report a successful
launch. The signature covers the job name, timeout, byte length, and
BLAKE2s digest of the exact NUL-terminated Unix argument vector. The
listener collects that bounded prefix on the authorized input stream,
checks it against the signed request, and rechecks certificate validity
before spawning. Only subsequent bytes can reach the child's stdin.
The listener starts a same-UID copy of `sgd` with the shell environment
allowlist, without `TERM`. A private socket carries the signed description,
the exact argument bytes, both certificate bounds, and an absolute
monotonic deadline. The worker calls [`setsid`](https://man7.org/linux/man-pages/man2/setsid.2.html)
without acquiring a controlling terminal. It checks the vector, validity
interval, and deadline again before starting the program in its own
process group. The listener receives the three pipe descriptors over
[`SCM_RIGHTS`](https://man7.org/linux/man-pages/man7/unix.7.html).
The command never inherits a control socket. Closing the worker's
copies lets each stream reach EOF independently.

On Linux the worker starts a private `sgd pipe-exec` in the command's
process group. This single-threaded helper becomes the program by
calling `execv`. It arms [parent-death SIGKILL](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html),
then checks its parent against the socket pair's original peer credentials.
If the worker died before the signal was armed, the parent check fails.
The helper validates the signed vector, installs the three standard
streams and sends their other ends to the worker. The worker checks for
listener cancellation again before authorizing exec. Each exec attempt
checks both certificate bounds and the original monotonic deadline.
Using `execv` for each PATH candidate avoids the implicit shell fallback
that `execvp` can perform on unrecognized executables.

Before forwarding any pipes, the worker requires the ready record with
all three descriptors and checks the private close-on-exec socket for a
launch error. An explicit failure or early EOF fails startup. A fatal
signal at the final exec boundary can look like a program terminated by
that signal. Neither a startup record nor an exit code proves which
side effects occurred. Other Unix targets use the normal Rust spawn
path and its exec-error reporting.

The worker watches for control socket closure and enforces the original
deadline independently of the listener. Only the worker signals the
command group, while its leader is still unreaped. It reaps the direct
child and reports the exit reason on the private socket. The listener
also bounds setup and output collection by the same deadline. A delayed
listener can delay reporting the result. Scheduling and uninterruptible
kernel operations can delay termination. Linux clears the parent-death
setting on some credential changes and privileged execs. The command
can also clear it itself. Other Unix targets have no equivalent guard
here. In these cases worker death can leave even the direct command
running. Descendants can escape the group or outlive its leader. A
timeout never proves that a retry is safe.

The attachment checks apply before every command operation and outbound
datagram. A rekey preserves the queues, partial writes, deadline, and
final status. Each receiver acknowledges contiguous local writes. The
server holds only the unacknowledged output window and the process result.
A blocked consumer can stall the child. Acknowledgments establish neither
durable storage nor successful downstream processing.

After 15 quiet seconds a fresh signed `Recover` can replace the attachment.
Certificate expiry retires it immediately. Recovery checks ownership and
both requested output offsets before releasing a prefix. It closes stdin,
drops any unwritten input, and creates a new scope and handover key.
The command is discarded after five minutes without contact, on explicit
cancellation, or on confirmation of both output lengths and the result.
Until the complete argument vector arrives, a reservation expires after
15 seconds without contact, even if a shorter deadline has already fired.
Recovery cannot extend an incomplete reservation.
The listener keeps no durable record of completed names. A fresh `Exec`
after cleanup can therefore repeat side effects.

### Launch and terminal handoff

The server creates a fresh PTY and starts a same-UID copy of `sgd` with
an inherited private Unix socket and the PTY slave. The worker establishes
a session and controlling terminal. It marks unrelated descriptors
close-on-exec before calling Rust's `Command::spawn`. This keeps descriptor
cleanup out of the post-fork path and leaves the standard exec error channel
intact. The child receives the PTY on all three standard streams.

The worker writes a four-byte shell PID to the control socket only after
successful spawn. The listener waits for the full record before assigning a
session. An error, short record, or timeout fails the request. Startup uses
a two-second socket read timeout and still runs synchronously. The worker
needs `sgd` to remain executable and `/dev/fd` to be available. On normal
control-channel closure, the worker stops and reaps its direct child. The
listener still owns the PTY master, keys, and emulator. Worker failure and
whole-job recovery still require supervisor policy.

Each daemon process installs a non-reaping `SIGCHLD` handler before
spawning. An inherited ignore disposition could otherwise allow the
kernel to reap a child between a wait and a signal. Only the owning
process waits for that child. A failed wait never authorizes a numeric
signal. An `ECHILD` result releases a stale reaper slot. Timed startup
socket operations retry interruption by a child's exit.

Teardown closes the private socket and sends `SIGCONT` to a live worker
so a stopped worker can process EOF and clean up its job. The listener
never resumes the command group. It defers unfinished workers to a
per-listener queue. Each turn uses `try_wait` and signals workers still
present after 500 ms. The listener refuses new launches while five or
more workers await reaping. With four PTYs and one command, live and
retiring workers together stay bounded. After the last session closes,
shutdown allows up to one second for final cleanup. These limits apply
to direct workers. Same-UID processes can still interfere with each other.

The interactive client saves the input terminal settings and suppresses
echo while waiting for login. It preserves the original line discipline
and signal handling flags until a welcome, then enters raw mode. A refusal
or timeout used to leave queued input for the invoking shell. At handoff,
including failed authentication, it uses [`TCSAFLUSH`](https://man7.org/linux/man-pages/man3/termios.3.html)
to restore those settings and discard queued input together. This drops
intentional typeahead too. Foreground command recovery uses the same
guard even though it never forwards stdin. A background recovery leaves
the foreground group's terminal alone. A signal waiter asks the main loop to exit on
`SIGHUP`, `SIGINT`, `SIGQUIT`, or `SIGTERM`. Cleanup is cooperative. Future
input, a stuck write, suspension, abrupt termination, and restoration errors
remain outside this guarantee.

### Resource and failure boundaries

- Login proofs are limited to 32 KiB. Handover proofs are at most 121
  bytes. Each path has its own worker slot and at least 100 ms between
  starts. A move receipt holds one proof and no key or assembly buffer.
  The listener applies a completed grant. The verifier cannot allocate a PTY.
- The server checks its 2 ms drain budget after each byte, retaining unread
  bytes in a per-PTY buffer. A single terminal operation can exceed the budget.
  Emulator creation, parsing, resizing, and rendering use an
  [unwind boundary](https://doc.rust-lang.org/std/panic/fn.catch_unwind.html).
  An unwinding parser failure retires the affected PTY. The source checkout
  pins [the upstream wrapping fix](https://github.com/doy/vt100-rust/pull/56)
  for width changes at the bottom row. The `vt100` 0.18.1 archive on
  crates.io lacks that change. Process aborts, hangs, and memory exhaustion
  require stronger isolation.
- The client reconstructs each frame in memory, validates UTF-8 and the
  restricted repaint grammar, and emits locally encoded terminal operations.
  Unknown controls, including clipboard commands, reject the whole frame.
  Version 5 still carries formatted screen bytes. A typed cell protocol
  would decouple the viewer from the emulator's exact output grammar.
- WireGuard private keys and peer and CA pins are read from checked file
  descriptors. See the [path rules](README.md#cli). A trusted path under
  the shell's UID still exposes the daemon's credentials to that shell.
  `sg status` and `sg show` reject a pin equal to the decoded local private
  key before formatting output. Other private keys have the same encoding
  as public keys and cannot be identified by this comparison.
- Local UDP buffer pressure and [message size errors](https://man7.org/linux/man-pages/man7/udp.7.html)
  count as packet loss. The listener can continue serving other requests.
  A persistently small path MTU still needs adaptive packet sizing.

## Proposed authorization and session lifetime

### Carry the grant through each operation

In v5 `Authority::verify_with_validity` returns the subject fingerprint
and certificate interval. The pairing, account, and CA pin are fixed
for the listener. The server enforces one live viewer. It still lacks an explicit grant with permissions, monotonic
lease, policy generation and revocation. These matter before adding
multiple roles, dynamic policy or an independently trusted worker.

Make that context explicit in the next design. The following is a sketch
of the Rust types, with private fields and construction restricted to the
authorization component. These types are not present in v5.

```rust
struct AuthorizedAttachment {
    id: AttachmentId,
    generation: AttachmentGeneration,
    device: DeviceId,
    owner: OwnerId,
    account: AccountId,
    job: JobId,
    grant: VerifiedGrant,
    continuity: TransportContinuity,
}

struct VerifiedGrant {
    issuer: IssuerFingerprint,
    subject: SubjectFingerprint,
    principal: Principal,
    request: SessionRequest,
    permissions: Permissions,
    certificate_deadline: SystemTime,
    lease_deadline: Instant,
    policy_generation: u64,
}
```

Resolve the job from the signed selector and server-owned inventory when
committing the grant. Bind it to an immutable job ID. A slot can be reused.
An authorization decision for its old occupant must never follow that
number. Include the approved handshake binding in `TransportContinuity`.
The v5 handover proof moves the existing attachment only. Future roles
must survive the move unchanged, including any read-only restrictions.

Check the credential's absolute validity and the local monotonic lease
independently. Recheck the generation and allowed operation before
accepting input, dispatching work, or releasing a deferred result. On
revocation, reject delayed replies from the previous generation even if
they were valid when computed. An SSH signature proves the request was
signed. Only the server can decide what the signer may do.

### Executable authorization model

Run the policy comparison and the live protocol tests from the workspace root.

```sh
cargo run --locked -p sgd --example authorization
cargo test --locked -p sgd --example authorization
cargo test --locked -p shellguard --test rekey
```

The first trace is a historical negative control. Give X an independent
authenticated handshake, the same device credential and the attachment ID.
The v3 record gate admits X's resize in one step. Keep those assumptions
when testing either candidate. The checker also models a read of frontend
verification state. Copying the public key does not enable a move. Copying a shared MAC
key does. A trusted MAC service that keeps both provisioning and verification
outside the exposed process preserves the same recovery behavior. See the
[trust comparison](#comparing-handover-proofs) for the limits of this result.

`IsolatedMac` assumes that the exposed frontend cannot read the MAC key.
The prototype puts that key in the listener. A read of listener memory
therefore corresponds to the exposed-key case. The passing isolated model
describes a possible process split. The current binary lacks that isolation.

#### When the first handover's outcome is unknown

Suppose the client last confirmed A at epoch 0, sent a proof for A to B and then
rekeyed again to C without seeing an ACK. Only two predecessors are credible.

| What happened at the server | Predecessor the client can justify | Result on C |
| --- | --- | --- |
| The proof was lost | Last confirmed A at 0 | C at 1 |
| The proof committed and the ACK was lost | Exact successor B at 1 of the one outstanding local proof | C at 2 |

The model represents the selected predecessor directly. Wire v5 authenticates
the small set of acceptable predecessors together. B can only appear as
the exact alternate at epoch 1. The listener matches its own current point
and returns the resulting epoch. The client keeps local intent separately
from retransmission buffers and rejects any other result. A delayed ACK for B cannot release input on C. Once confirmed,
retry the identical input with its original sequence. An already committed
write recovers its ACK. If the client cannot reconcile the grant, require
fresh user authorization. Never silently fall back to ID-only admission.

#### What the checker covers

[model.rs](sgd/examples/authorization/model.rs) starts after successful
login and launch. It models a single device, service, owner, account and job,
two attachment generations, two routes and three client handshakes. X can
compete for the server's send path. The client observes its own handshakes
independently. A, B and C denote local events. Never order handshake hashes.
A tick advances lease, challenge and retention deadlines. Certificate expiry
and revocation can occur separately. Restart loses the job in this policy.

[explore.rs](sgd/examples/authorization/explore.rs) checks every listed
event from each reachable state at depths zero through seven and reports
a shortest failing trace. It stops with an error if the state budget is
exhausted. [Directed tests](sgd/examples/authorization/tests.rs) also cover
longer traces, expiry boundaries, read-only access and the second rekey.
Recovery assumes a stable channel and timely delivery before expiry. A
competing device can still disrupt traffic or displace a pending challenge.

Keys and proofs are symbolic. The checker assumes authenticated batches,
fresh challenges and honest enforcement. It models whole input records and
one queued snapshot. It cannot establish wire security, fairness, process
isolation or exactly-once command execution. A logical offer in this model
includes context that the wire challenge deliberately omits. The model
has revocation, read-only viewers and a lease. Those are future policy
features. The executable wire tests cover current v5 behavior.

### Comparing handover proofs

**Prefer the MAC for a single trusted listener.** The listener controls
the PTY path and enforces the grant. Holding a shared key is consistent
with that role as long as we trust everyone who can read that key to
authorize moves. Keep the r4 delegated SSHSIG build as a separate reference.
Revisit it when a verifier needs to hold only public data or when a third
party must verify evidence of client approval. Neither build negotiates
between constructions.

In r4 the client generates a separate signing key matching the certified
subject algorithm and signs its public key into the login transcript.
Only that client needs the delegated private key. In r5 the listener
provisions the secret during login. Both constructions bind handover to
the same grant, local transport observation, challenge, and allowed
predecessors. Both check the scope and channel on ordinary traffic.

| Trust boundary or failure | Per-attachment HMAC | Delegated SSHSIG |
| --- | --- | --- |
| Opaque UDP forwarder sees only ciphertext | No continuity authority | No continuity authority |
| Other paired connection knows the ID and epoch | Needs the independent secret | Needs the delegated signing key |
| Read access to a copy of verification material | Can issue proofs for that grant if it can reach an eligible channel | Can verify only |
| Compromised decision maker controls the PTY path | Can bypass policy | Can bypass policy |
| Independent verifier with trustworthy transcript and binding evidence | Needs the secret or a trusted verification service | Needs the pinned public key and grant evidence |
| Later disclosure of an old encrypted bootstrap | Can expose the secret if that exchange becomes readable | Reveals public delegation data. The client retains the signing key. |

The decisive distinction is which **read** compromises should confer
**write** authority. There is little benefit to making a fully trusted
listener unable to sign proofs if it can already change the stored binding
and inject arbitrary PTY input. There is real benefit if a separate verifier,
audit component or memory snapshot may expose verification material while
the decision maker remains honest. Even then an independently checkable
signature establishes approval of a proposed channel. Proving which batch
carried a request still depends on an authoritative transport boundary.

A good first split puts the UDP relay outside the trust boundary and gives
it opaque datagrams only. One trusted service can initially terminate
WireGuard, verify login and continuity, and check each grant. Hand only
authorized job-scoped operations to the unprivileged PTY worker. If the
services split later, authenticate the IPC endpoint and keep the channel
identity with the received record through commit and delivery. An untrusted
process with plaintext or unrestricted PTY access can bypass both designs.
A verifier-only process cannot safely grant access by returning an unchecked
boolean. A supervisor must verify the evidence or trust that process.

#### Provisioning a symmetric attachment

The listener generates the key from the OS random source independently
of the attachment ID, before changing the PTY. Each successful resume
gets a new key even when the job and SSH subject stay the same.
`Admission::Welcome` records only an ID and slot. It has no wire encoding.
`Sessions::login_message` borrows the key directly from the live attachment
for the initial `Msg::Welcome` and for an eligible retry. The cache retains
the original completing proof packet and the decision, never the key.

If a reply is lost, the client retransmits the same proof on the original
binding. The listener requires the same attempt, binding, and exact
completing bytes within 15 seconds of the decision. It checks certificate
validity, initial epoch, attachment ID, slot, and unconfirmed status before
encoding the same key again. The first accepted session record or committed
move ends recovery. The actual sending batch must match the request. No
retry launches a shell, regenerates the secret, or delivers it on a new
handshake. An ambiguous login requires a fresh signed listing and explicit
resume. No handover proof renews a grant.

`HandoverKey` owns zeroizing storage and has no `Clone`, `Copy`, `Debug`,
or serialization implementation. The wire encoder, transport plaintext
buffers, and received packet use zeroizing storage. The test driver sees
only the envelope of a welcome. Detach, expiry, replacement, and termination
release the listener's reference. A queued worker holds a weak reference.
An active verifier can finish with its temporary strong reference, but
the listener must still check the live grant before committing. The
detached job never stores the key. This is best-effort erasure. In
particular, the RustCrypto `SimpleHmac` implementation in the lockfile
does not guarantee wiping the outer pad. We do not promise to erase all
compiler copies, prevent swapping, or protect process snapshots.

The implementation uses RustCrypto `SimpleHmac<Blake2s256>` and its
`verify_slice` API. WireGuard's
[protocol description](https://www.wireguard.com/protocol/) distinguishes
32-byte HMAC-BLAKE2s from its other keyed BLAKE2s operations. Never reuse
a tunnel key. The [Noise channel binding](https://noiseprotocol.org/noise.html#channel-binding)
is public context for authentication. It cannot provision the secret.

The current tunnel provides classical confidentiality. A captured welcome
that becomes readable only after the grant ends cannot revive it. Exposure
while the grant is usable is different. An ML-DSA delegation keeps the
private signing key off the wire, but cannot protect terminal plaintext
or authenticated batch attribution if transport security fails.

#### Reproduce the size comparison

```sh
cargo test --locked -p shellguard-protocol compare_handover_sizes -- --nocapture
```

Run the command separately in each unpacked tree. Each uses its actual
serializer at epoch 0. Use the SSHSIG rows from r4 and the HMAC rows from r5. The older test-only MAC estimate in r4 agrees with r5 for the
ordinary move. The second HMAC row covers the two possible predecessors
after an unconfirmed move. Counts include the hello, challenge, proof
datagrams, and confirmation. They exclude initial login, retransmissions,
WireGuard framing, and outer headers. The r4 diagnostic omits bare P-384.
Signatures involving P-384 can vary in length.

| Authenticator | Claim and proof bytes | Datagrams | Total application bytes |
| --- | ---: | ---: | ---: |
| r5 HMAC-BLAKE2s | 89 | 4 | 237 |
| r5 HMAC-BLAKE2s, two predecessors | 121 | 4 | 269 |
| r4 Ed25519 SSHSIG | 258 | 4 | 408 |
| r4 ML-DSA-44 SSHSIG | 3,896 | 7 | 4,121 |
| r4 ML-DSA-65 SSHSIG | 5,425 | 9 | 5,700 |
| r4 ML-DSA-87 SSHSIG | 7,383 | 11 | 7,708 |
| r4 ML-DSA-44 + Ed25519 SSHSIG | 4,006 | 7 | 4,231 |
| r4 ML-DSA-87 + P-384 SSHSIG, one run | 7,597 | 11 | 7,922 |

Every listed exchange takes two application round trips without loss.
The extra proof fragments travel together. SSHSIG includes its public key
even though the grant already pins it. With independent 5% datagram loss,
the chance of at least one missing packet on the first try is
`1 - 0.95^n`, about 19% for four and 43% for eleven. That is a sensitivity
estimate. It does not predict permanent failure or measure actual link
loss. Real loss can be correlated. The MAC's clearest benefit here is
eliminating fragmented rekey proofs for post-quantum logins.

### Lifetimes and recovery

| State | Created by | Ends or becomes invalid | Recovery |
| --- | --- | --- | --- |
| Authentication attempt | Fresh challenge bound to one immutable request | Completion, replacement, timeout, or change of binding | Start a fresh attempt. Resolve ambiguous creation before repeating it. |
| Authorization grant | Verified certificate, signature, and policy decision | Credential expiry, lease deadline, account disable, or policy change | Reauthorize under current policy. |
| Transport | Authenticated WireGuard handshake | Key retirement or expiry. Two may overlap during rekey. | Allow address roaming. Require continuity evidence on a new binding. |
| Attachment | Accepted launch or authorized resume | Detach, supersession, grant invalidation, close, or job loss | New proof, ID, input sequence, and full display on resume. |
| Retained job | Confirmed shell execution under a server-selected account | Exit, retention limit, explicit termination, or loss of supervision under the initial policy | Resume only if still retained and the owner is authorized. |
| Process tree | Supervisor creates a containment unit before launch | Verified termination of the complete contained job | Reconcile containment on restart. Never infer success from the shell's exit. |

The table describes the target. The [v5 rules](#what-the-prototype-enforces)
above are the authority for current behavior.

### Enrollment and permissions

For the next version, provision a dedicated ShellGuard CA or require a
ShellGuard-specific audience and grant in a trusted policy. A general OpenSSH
certificate with `permit-pty` is too broad as an enrollment policy. Define
authorization for `New`, `List`, `Resume`, and any future administrative close
operation. Resolve the Unix account from server-owned configuration. Associate
the grant with the enrolled device, authorized principal, target account,
operation, and policy generation. Fail closed on unsupported critical options.

Start with **one enrolled owner per listener**, configured before first use.
Today the first successful shell effectively chooses the subject key for
all retained jobs. Map approved signing keys to a stable owner ID so a
renewal preserves access. Require an audited rotation or recovery decision
to change that mapping. If supporting multiple owners later, filter before
selection, collision checks, and listing. Enforce per-owner and listener
quotas. Separate Unix accounts where owners must be isolated on the host.

The proposed policy checks each grant at the point of use.

| Operation | Required authorization |
| --- | --- |
| Ping | Paired peer, rate limit, no account or session details |
| List | Fresh signed List grant for this owner and account |
| New | Fresh signed New grant, name policy, quota, and launch approval |
| Resume | Fresh signed Resume grant for the selector and resolved owner. Require List authority before returning choices for an ambiguous selection. |
| Input, resize, pull, detach, close | Current attachment and approved binding, allowed action, live lease and matching policy generation |
| Handover | Live grant, matching predecessor, fresh handover proof for the actual new binding |
| Administrative termination | Separate audited grant. Do not overload a session selector or an old attachment ID. |

Treat the 15-second quiet threshold as a takeover rule. Silence alone does
not invalidate a live v5 grant. Expire attachment access at the
earlier of credential expiry and a policy-defined maximum lease. Check
revocation and account state on reload and before granting further I/O.
On expiry stop delivery in both directions, discard outstanding output and
unwritten input, and never replay a partially written record on a new PTY.
The prefix already accepted by the kernel may have effects.

Define job retention independently. Detach and ordinary lease expiry may
leave an authorized owner's job running with no viewer. For account disable
or explicit termination, have a supervisor stop the entire contained job.
A PTY foreground-group check is a job-control heuristic. On Linux use a
nondelegated per-job [cgroup](https://docs.kernel.org/admin-guide/cgroup-v2.html)
with no permission to move processes out. Verify teardown. Treat other
platform guarantees as separate work.

## Further failure containment

- Keep credential parsing and validation bounded. Check cheap policy and
  issuer eligibility before expensive signature work. Limit concurrent login
  work and its rate, and keep it from holding up PTY input, cleanup, and timers.
- Bound terminal parser work as well as input bytes and screen geometry.
  Contain parser and PTY failures to the affected session. Treat remote terminal
  content as data on the client. Prefer a bounded, typed screen format and a
  local renderer that emits a small set of terminal controls.
- Keep peer and CA pins in trusted storage. Verify ownership, permissions,
  and file type when reading trust material. Keep keys and trust configuration
  outside the login account's reach when using privilege separation. Load
  trust changes atomically and log identity, operation, and policy decisions
  with stable identifiers. Keep secrets, input, and screen contents out of
  authorization logs.

## Future work on privilege separation

Define five responsibilities before assigning processes. The network
frontend owns transport and routing. Authorization verifies identity and
decides policy. The supervisor owns jobs, leases, and termination. A
per-session worker handles PTY operations and terminal emulation. The
shell runs with the target account's ordinary privileges. Some roles can
share a process initially. Each decision still needs an identified owner.

The same-UID launcher in this archive only confirms exec and manages the
direct child. Moving the emulator and master out of the listener and
separating service credentials from shell access are future work.

For a fixed target, use the service manager to start two unprivileged
processes connected by a private inherited socket pair. The supervisor
starts each side under its configured UID. Merely running today's listener
as a service account would select that account for login too. Split account
selection and PTY ownership first.

| Component | Holds | Trust limit |
| --- | --- | --- |
| Supervisor | Static account mapping and authority over startup and teardown | Starts both sides, applies resource limits, closes stray descriptors, and owns restart policy. No remote protocol parser. |
| Listener under a service UID | WireGuard secret, peer and CA pins, policy, attachment state | Trusted for authenticated identity, authorization, and live plaintext. Cannot select an arbitrary Unix user. |
| Worker under the fixed login UID | PTY master and child handles for that account | Receives bounded typed operations over the private channel. No listener keys or trust store. Treat its replies as untrusted. |
| Shell | PTY slave on standard streams, explicit environment, and login credentials | Can affect its own account, including a same-UID worker. Inherit no control socket or unrelated descriptors. |

Bind each IPC request to the job, generation, allowed operation, and expiry.
Keep the master in the component enforcing access. Passing the master via
[`SCM_RIGHTS`](https://man7.org/linux/man-pages/man7/unix.7.html) duplicates
access. Closing the sender's copy cannot revoke a recipient's copy. For
independent lease enforcement, give a separate trusted guard sole control
of the master, the policy clock, and grant validation.
An account-owned worker alone cannot contain a hostile process under that
same UID. Isolate untrusted screen parsing per job. If the control channel
dies, stop I/O and require fresh authorization before any reattachment.
Choose explicit teardown on supervisor loss until recovery is implemented.

### Optional setuid launcher

If arbitrary account switching becomes a requirement, design a small launcher
with a fixed local interface. Prefer a service-manager-started launcher behind
an access-controlled Unix socket. A setuid helper is an option where a
supervisor is impractical. Its elevated entry point should accept requests
only from an explicitly configured local service through a bounded interface.
It must derive its target UID, GID, groups, executable, and launch environment
from administrator-owned policy. Peer credentials identify the local caller.
Launch authorization requires a separate trusted decision bound to the login.

Have the trusted authorization component issue a short-lived, single-use
launch decision scoped to a local account, operation, and request. Keep the
authority to mint that decision outside any frontend the launcher must contain.
If the frontend holds the WireGuard identity and supplies channel or peer
evidence, it remains trusted for that part of the decision. Put that evidence
under an independently trusted component if frontend-compromise containment
is a goal. Limit the elevated launcher to credential changes and job containment.
Allocate the PTY under the target UID where possible. Keep parsers, shell
argument selection, and network handling out of its elevated path.

Test the credential transition on each supported OS. Verify real, effective,
and saved IDs, groups, inherited descriptors, and Linux process capabilities
where applicable. Verify that the final child cannot regain privilege. Set the
child working directory and environment explicitly and use close-on-exec for
unrelated descriptors. Test descendant cleanup and authority recovery after
a frontend restart. Gate installation of any setuid binary on a separate
review of the entry point and of packaging and permissions.

## Verification priorities

The suite checks all 49 issuer and subject combinations with file-based keys,
an independent OpenSSH SSHSIG fixture, live OpenSSH signatures over all
six operation and selector forms, OpenSSL HMAC vectors for both claims,
seven interactive login algorithms, lost replies, binding changes, stale
records, detach, resume, and simulated parser failures in active and
detached sessions. The PTY tests include a missing interpreter, queued input,
cooperative termination, and Unicode wrapping at narrow and ordinary sizes.
The full 49-pair matrix runs at the authentication layer. Synthetic unwinds
exercise containment independently of the pinned emulator fix. A single
loopback rekey test checks every server reply variant on an earlier binding
and delivery on the current one. The PTY rekey suite runs the production
client loop with a test-only packet filter against a real daemon. It
changes the source socket, requests real WireGuard handshakes, drops a
welcome, input ACK, proof, or move confirmation, and checks the same job,
file witness, input ACK, and refreshed screen.

The matched Linux comparison ran the same three recovery scenarios in
both candidates. For r4 we used a scratch copy of the live test with its
separate peer probe omitted. The r4 production code was unchanged. The
r5 suite checks wrong keys and mismatched bindings with synthetic inputs.
It also drops the first welcome in `RetryOnB` and requires successful
rekey with the retried result. The test does not exercise a live tailnet
or establish process isolation.

| Scenario | Expected final state | r4 | r5 |
| --- | --- | --- | --- |
| `RetryOnB` | B at epoch 1 after a lost proof and confirmation | Pass | Pass |
| `LostProofBeforeC` | C at epoch 1 because B never committed | Pass | Pass |
| `LostAckBeforeC` | C at epoch 2 because B committed | Pass | Pass |

In an earlier Linux check, a UDP relay forwarded packets unchanged
between ordinary debug binaries. A second handshake was observed at
120 seconds. A shell variable set before the rekey was still available
to a command sent afterward and both endpoints exited cleanly. This was
a manual timer check. The automated loss cases request rekeys directly.

### Next steps in order

1. Keep channel checks mandatory for every reply. Exercise address changes,
   suspend, overlapping transports, and successful recovery on a real route.
2. Extend the live certificate bound to explicit grant policy. Cover
   revocation, lease renewal and recovery of ambiguous launch results.
3. Give the listener and login account distinct UIDs with a supervisor
   responsible for job lifetime and escalation policy.
4. Isolate emulator work by job with CPU and memory limits. Exercise
   malformed and ordinary output, slow readers, resize, and stalled writes
   without delaying sibling input or lease enforcement.
5. Extend the [model traces](#executable-authorization-model) to two
   owners, reused job slots, partial writes, independent policy changes
   and ambiguous launches. Keep exercising both interrupted-rekey outcomes
   on the real endpoints.

Treat the reliability state machine as part of the authorization protocol.
Across model, transport and real PTY tests, assert that

- every delivered sensitive response uses the binding that authorized it,
- retries commit an operation at most once within its exchange,
- no expired grant or old generation delivers output or mutates a job,
- fragments from different exchanges never combine,
- a terminal handoff leaves no queued remote input for the local shell, and
- an acknowledged close cannot revive a job or grant.

Check availability separately under an explicit assumption of eventual
delivery and stable policy. A valid client should recover the result or
receive a definite failure. Dropping every reply would pass a confidentiality
check while leaving the application unusable. Turn each counterexample
into a deterministic regression in the owning crate.
