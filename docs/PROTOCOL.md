---
description: A roaming remote shell and reliable command streams over WireGuard.
---

> [!WARNING]
> This specification is a draft. Use matching builds at both ends.
> A matching header alone does not guarantee support for piped commands.
> There is no negotiation or fallback.

# ShellGuard Protocol V0.1

[Reading guide](README.md) / [First packet](TOUR.md#start-with-a-ping) / [Test vectors](#test-vectors) / [Implementation](README.md#find-the-code)

ShellGuard lets a client open a shell on a pseudoterminal (PTY) or run a
program with pipes on a paired server. After a network interruption, a
terminal user wants the current screen. A program reading an archive needs
every byte in order. Both use the same [login](#login) and
[handover](#handover) protocols.

| Operation | What survives a handover | What a fresh login can recover |
| --- | --- | --- |
| [Interactive shell](#interactive-shells) | Ordered input and resizes, including a partial write | The running shell and a fresh screen |
| [Command](#commands-and-pipes) | Three byte streams, their offsets, the deadline, and the result | Retained stdout, stderr, and exit reason |

A **job** is a shell or command retained by the server. An **attachment**
is one client's access to a job under a particular certificate. A **binding**
identifies one WireGuard handshake. A handover changes the approved binding
of a live attachment. A resume or recovery creates a new attachment to
an existing job.

## Conventions

The terms MUST and MUST NOT, when capitalized, have the meanings in
[BCP 14](https://www.rfc-editor.org/info/bcp14)
([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html) and
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)).
All lengths and offsets count bytes. Ranges include both ends unless stated
otherwise. Hexadecimal examples omit the `0x` prefix. Quoted strings in
encodings are ASCII without a terminator. `||` denotes concatenation.

The client is `sg` and the server is `sgd`. Timers described for these
programs give the reference implementation's behavior. Elapsed times use
a monotonic clock. Certificate times use Unix seconds.

## Transport

The client initiates a [WireGuard](https://www.wireguard.com/protocol/)
handshake over UDP, by default to port 51821. Each endpoint pins the
other's static public key. The reference implementation configures no
preshared key. A server pairs one or more client devices with one local account.
Each device can probe the server. Every job operation also requires user
authorization.

Each application datagram occupies one inner IPv6 packet. The first four
header bytes are `60 00 00 00`. Payload Length is the length of the
application datagram, Next Header is 253, and Hop Limit is 1. The client
address is `fd00::1` and the server address is `fd00::2`. Source and
destination follow the direction of the message. There are no extension
headers. Append 0 to 15 zero bytes to make the inner packet length a
multiple of 16. These bytes are WireGuard padding, excluded from Payload
Length.

The binding is the final 32-byte [Noise handshake hash](https://noiseprotocol.org/noise.html#channel-binding)
from the handshake that established the packet's transport keys. In
WireGuard this is `h` after mixing in the response's `encrypted_nothing`,
including its authentication tag. The outer WireGuard MACs are excluded.

After authentication and replay checks, the receiver MUST keep this binding
with the message, including any deferred work. Before encrypting a reply,
the sender MUST check the binding of the keys it will actually use and
suppress the reply on mismatch with the request. Check every chunk and
retry separately. Unsolicited job traffic uses the attachment's approved
binding.

A UDP endpoint can change while the binding stays the same. No application
state changes in that case. A new handshake can use the same static keys
and address while having a different binding. An implementation that knows
only the latest handshake cannot determine which binding carried a delayed
packet.

### Multi-peer listeners

An ordinary `sgd` listener may accept up to `MAX_PEERS` (16) distinct pinned peer
static public keys on one `sanstun::Interface` and UDP socket via repeatable
`--extra-peer <PATH>` flags. Each peer owns an independent `Tunnel` and
learned endpoint. Initiations route strictly by `peer_static_public()` and
responses, cookies, and transport data route strictly by `tunnel_id()`.
Outbound replies with `expected = Some(binding)` encrypt and emit solely on
the matching peer slot's tunnel and endpoint. Unconstrained sends
(`expected = None`) are refused when more than one peer is configured.

The authenticated device slot is local to the listener and stable across
roaming and rekey. Keep login and handover challenges, proof assemblies,
and their receipts separate by slot. Each exchange still requires its
exact binding and attempt. Route lookups MUST NOT start batches on unrelated tunnels.
Check the actual outgoing batch even after a successful lookup. All slots
share a single login verifier and a single handover verifier, each with at
least 100 ms between starts. Neither a slot nor its UDP address grants
access to an attachment.

## Wire format

ShellGuard Protocol V0.1 uses a fixed marker. Its encoding is
`0x05` in the datagram header and `BE32(5)` in the [login](#signed-message)
and [handover](#handover-proof) transcripts. The name `V0.1` never appears
in these fields.

The application datagram is at most 1,100 bytes, including the three bytes
`53 47 05` (ASCII `SG` and the marker). Exactly one
[postcard](https://postcard.jamesmunns.com/wire-format.html) message follows.
Discard packets with an invalid header, length, padding, encoding, or tag,
and messages with trailing bytes.

The following rules suffice to encode the types used here.

* `u8` is one byte. `u16`, `u32`, and `u64` are unsigned varints. Emit
  seven bits at a time, least significant group first, setting the high
  bit on every byte except the last. Senders use the shortest representation.
  Reject overflow and unterminated varints. Postcard decoders can accept
  nonminimal encodings within the type's size limit.
* A record concatenates its fields in the given order. An enum starts with
  its `u32` variant number followed by that variant's fields. All tags in
  the tables are decimal. Each enum has its own numbering.
* `bool` is one byte, 0 for false and 1 for true. `T?` is byte 0 for
  absent, or byte 1 followed by a `T`. `T[n]` contains exactly `n` values
  without a count.
* `Id` is `u8[16]` and `Hash` is `u8[32]`. `Bytes` is a varint byte count
  followed by that many bytes. A `Name` is a `Bytes` value of 1 to 32 ASCII
  letters, digits, dots, underscores, or hyphens. It starts with a letter
  or digit, contains at least one non-digit, and is case-sensitive.
* `Scope` is `(attachment: Id, epoch: u64)`. `Pair<T>` is two consecutive
  values of type `T`, stdout first and stderr second.

In the message tables, C denotes the client and S the server.

| Tag | Sender | Message and fields in wire order |
| ---: | :---: | --- |
| 0 | C | `Ping(id: Id)` |
| 1 | S | `Pong(id: Id)` |
| 2 | C | `Hello(attempt: Id, cols: u16, rows: u16, request: SessionRequest)` |
| 3 | S | `Challenge(attempt: Id, nonce: Hash)` |
| 4 | C | `Proof(attempt: Id, data: Bytes)` |
| 5 | S | `Login(attempt: Id, result: LoginReply)` |
| 6 | C | `Input(scope: Scope, seq: u64, data: Bytes)` |
| 7 | C | `Resize(scope: Scope, seq: u64, cols: u16, rows: u16)` |
| 8 | S | `Ack(scope: Scope, accepted: u64)` |
| 9 | C | `Pull(scope: Scope, seen: u64, partial: u64, offset: u32)` |
| 10 | S | `Frame(scope: Scope, id: u64, base: u64, prefix: u32, suffix: u32, length: u32, offset: u32, data: Bytes)` |
| 11 | S | `Current(scope: Scope)` |
| 12 | C | `Close(scope: Scope)` |
| 13 | S | `Closed(scope: Scope, accepted: u64)` |
| 14 | C | `ProofPart(attempt: Id, total: u16, index: u8, data: Bytes)` |
| 15 | S | `ProofAck(attempt: Id, mask: u32)` |
| 16 | C | `Detach(scope: Scope)` |
| 17 | S | `Detached(scope: Scope)` |
| 18 | C | `MoveHello(attempt: Id)` |
| 19 | S | `MoveChallenge(attempt: Id, nonce: Hash)` |
| 20 | C | `MovePart(attempt: Id, total: u16, index: u8, data: Bytes)` |
| 21 | S | `Moved(attempt: Id, nonce: Hash, epoch: u64)` |
| 22 | S | `Unavailable(scope: Scope)` |
| 23 | S | `Welcome(attempt: Id, attachment: Id, slot: u8, key: Bytes)` |
| 24 | Both | `Pipe(scope: Scope, message: PipeMessage)` |
| 28 | S | `Signals(scope: Scope, signals: TerminalSignals)` |
| 29 | C | `SignalsAck(scope: Scope, rev: u64)` |

Tags 25 and 26 use the [experimental jobs envelope](#experimental-job-operations).
Tag 27 is reserved for job observers. [Terminal signals](#terminal-signals)
use the ordinary V0.1 marker.

The server echoes a `Ping` identifier in `Pong`. This exchange grants no
access to jobs or inventory. Generate each new `Id`, challenge nonce, and
handover key independently with a cryptographically secure random
generator. Retries reuse the original values in fresh WireGuard packets.

## Login

The client sends `Hello` with a fresh attempt ID and one `SessionRequest`.
Only `New` and `Resume` use terminal geometry, with 1 to 200 columns and
1 to 80 rows. All other requests MUST set both dimensions to zero.

| Tag | SessionRequest | Meaning |
| ---: | --- | --- |
| 0 | `New(name: Name?)` | Start a shell, optionally named. |
| 1 | `Resume(selector: Selector?)` | Attach to one existing shell. |
| 2 | `List` | List the account's shells. |
| 3 | `Exec(id: Name, digest: Hash, length: u32, seconds: u32)` | Reserve a [command](#starting-a-command). |
| 4 | `Recover(id: Name, offsets: Pair<u64?>)` | [Collect retained output](#recovering-a-command). |

`Selector` has variants 0 `Name(Name)` and 1 `Number(u8)`. A number MUST
be nonzero. An omitted selector matches all shells.

The server returns `Challenge` with the attempt ID and a fresh 32-byte
nonce. It remembers the binding, dimensions, request, nonce, and issue
time. A repeat of the same pending attempt MUST match the binding,
dimensions, and request to receive the same nonce. Retries leave the
original deadline and any assembled proof bytes intact. The server allows
15 seconds from challenge issue through verification. A different attempt
can displace a pending challenge only on the same device slot.

### Signed message

Let `BE32` and `BE64` encode unsigned integers in exactly four and eight
bytes, respectively, most significant byte first. Let `string(x)` be the
[SSH string](https://www.rfc-editor.org/rfc/rfc4251.html#section-5)
`BE32(len(x)) || x`. These encodings are distinct from postcard.

Let `binding` be the binding of the challenge, `user` the UTF-8 name of
the server account, `cert` the exact binary
[OpenSSH user certificate](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-cert), and
`request` the postcard encoding of the selected `SessionRequest`. Both
parties MUST encode the typed request with shortest varints for the
signature, even if a decoder accepted a longer encoding in `Hello`.
The client signs the following message with the certified key.

```text
M = BE32(5) || binding || nonce || string(user) ||
    string(cert) || string(request)
```

The binding and nonce are raw 32-byte values. The attempt ID and dimensions
belong to the challenge state and do not appear in `M`. Both parties know
the account name independently. Including the certificate binds the login
to the particular grant even if the same key has several certificates.

Use [SSHSIG](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig)
version 1, namespace `shellguard-auth@iqlusion.io`, and hash algorithm
`sha512`. The proof is `string(cert) || SSHSIG(M)`, where `SSHSIG(M)` is
the binary blob beginning with `SSHSIG`, without armor or another length
prefix. The verifier MUST consume the entire proof.

### Proof delivery

Sign once per challenge and retain the exact proof. The proof length
determines its transport.

* For 1 to 1,050 bytes, send a single `Proof`.
* For 1,051 to 32,768 bytes, send `ProofPart` messages. Set `total` to
  the proof length. Part `i` starts at `1024 * i`, counting from zero,
  and contains exactly `min(1024, total - 1024 * i)` bytes. Every part
  MUST start before `total`.

Accept parts only for the pending attempt and binding. The first valid
part fixes the length. Ignore inconsistent lengths, conflicting copies,
and invalid parts. For each incomplete assembly return `ProofAck` with
bit `i` set for every received part `i`. Duplicate copies count once.
The client combines masks with bitwise OR. On completion, process the
proof and send the login decision in place of a final bitmap.

`sg` retries the hello, the single proof, or the still missing parts every
180 ms within a 15-second login budget. The proof, acknowledgments, and
decision MUST stay on the challenge binding. A change of binding during
proof delivery requires a fresh login. An uncertain outcome needs the
[recovery procedure](#lost-login-replies).

### Admission

Before granting any V0.1 operation, including `List`, the server MUST verify
all of the following.

1. The issuer matches the pinned CA by SHA-256 fingerprint, and the
   certificate signature verifies with that key. The certificate is a
   user certificate and explicitly names the nonempty server account
   among its principals. It has no critical options and includes the
   `permit-pty` extension with a zero-byte payload, even for commands.
   A nested empty SSH string has a four-byte payload and does not qualify.
2. The time satisfies `valid_after <= now < valid_before`. Recheck this
   interval, the challenge deadline, and the sending binding before acting
   on a deferred result.
3. The SSHSIG public key equals the certified subject key. Verify the
   signature over `M` with that subject and the parameters above. Each
   signature algorithm MUST match its signing key.
4. While any job remains, the SHA-256 fingerprint of the certified subject
   matches its owner. A reissued certificate for that key can authorize a
   fresh login.

For both fingerprints, hash the binary SSH public key blob, including its
algorithm string. Exclude the enclosing string length, certificate, and
textual key comment. Issuer and subject independently use the algorithms
in the left column. The subject determines the certificate type.

| Public key and signature algorithm | User certificate type |
| --- | --- |
| `ssh-ed25519` | `ssh-ed25519-cert-v01@openssh.com` |
| `ecdsa-sha2-nistp384` | `ecdsa-sha2-nistp384-cert-v01@openssh.com` |
| `ssh-mldsa-44` | `ssh-mldsa-44-cert-v01@golang.org` |
| `ssh-mldsa-65` | `ssh-mldsa-65-cert-v01@golang.org` |
| `ssh-mldsa-87` | `ssh-mldsa-87-cert-v01@golang.org` |
| `ssh-mldsa44-ed25519` | `ssh-mldsa44-ed25519-cert` |
| `ssh-mldsa87-p384` | `ssh-mldsa87-p384-cert` |

For standalone ML-DSA keys and signatures see
[draft-sfluhrer-ssh-mldsa-08](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-08.html).
For composites see
[draft-ietf-sshm-composite-sigs-01](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-01.html).
Both component signatures MUST verify. A failed composite MUST NOT be
retried as one of its components.

### Results

The server admits at most one attachment, four shells, and one command.
Shell slots are numbered 1 through 4. `New` selects the lowest free slot
and requires a unique name if supplied. `Resume` requires one matching
shell and MUST NOT create a shell. It resizes the shell to the requested
dimensions. A shell that has exited or still has a partial write pending
is unavailable for resume. `List` reports only shells and can run while
a client is attached.

A successful attachment returns `Welcome` on the login binding. The slot
is zero for `Exec` or `Recover`. The server generates an independent
attachment ID and a fresh 32-byte handover key. The `Bytes` length prefix
on this key is required. Reject any other key length. Both endpoints
start at epoch zero. The client MUST match the attempt, binding, and
kind of job before using the welcome.

All other decisions use `Login` with one `LoginReply` and no key.

| Tag | LoginReply | Meaning |
| ---: | --- | --- |
| 0 | `Sessions(Entry?[4])` | A listing or an ambiguous resume, in slot order. |
| 1 | `Denied` | Authentication or authorization failed. |
| 2 | `Full` | No shell slot is free. |
| 3 | `Unavailable` | The job, runtime budget, requested offsets, or shell launch is unavailable. |
| 4 | `Exists` | A shell already has the requested name. |
| 5 | `Busy` | A conflicting attachment, shell, or command occupies the listener. |

`Entry` is `(slot: u8, name: Name?, attached: bool)`. An empty slot is
absent. While a shell is listed as attached, `New` and `Resume` return
`Busy`. After 15 seconds without contact it appears detached. A fresh
authorized shell attachment can then replace the old attachment. Silence
alone does not revoke it. `Exec` requires that no attachment or command
remain. A retained command prevents `New` and `Resume`.

### Lost login replies

For 15 seconds after a decision, the server can repeat it on receipt of
the same attempt, same binding, and byte-for-byte identical application
datagram that completed the proof. For fragmented proofs only the part
that filled the last gap matches, regardless of its index. The server
compares the original datagram bytes and keeps the unconfirmed welcome
separate from its latest other decision for that device. It MUST NOT
repeat the operation or generate a different key on retry.

To repeat a welcome, the original attachment MUST still be live,
unconfirmed, and at epoch zero on that binding with the same ID and slot.
Obtain the key from the attachment. The first accepted session record or
committed handover confirms it. Confirmation or retirement ends welcome
recovery. Only a denial can be replayed without a live certificate.

If the receipt cannot be recovered, distinguish three cases.

* For a shell, use a fresh signed `List` and explicit `Resume`. Repeating
  `New` with a fresh attempt can create another shell.
* If the client never received the `Exec` welcome, it sent no arguments.
  Such a reservation cannot launch a process or satisfy `Recover`. Once
  the client sends the complete argument prefix, the command can run
  even if the ACK is lost. Try [recovery](#recovering-a-command) in that
  case. Failure to recover cannot establish that no program ran.
* A lost `Recover` welcome can leave stdin closed and the requested output
  prefixes already released. A fresh `Recover` is subject to the quiet
  period and the remaining output window.

## Attachment lifetime

A job name or slot selects a job during login. For every subsequent job
operation the server MUST check the live certificate interval, the exact
`Scope`, and the approved binding. The client checks the scope and the
actual receiving and current sending bindings before applying job traffic.
Unknown and mismatched scopes receive the same `Unavailable(scope)` reply,
subject to the bounded detach and close receipts below.

The only scoped client request for a command is `Pipe`. Shells accept
`Input`, `Resize`, `Pull`, `SignalsAck`, `Detach`, and `Close`. A request for
the wrong kind of job MUST NOT confirm the attachment or refresh its
contact timer.

In `sgd`, contact starts at attachment. Authorized shell requests and
command `Input` or `Poll` messages refresh it, including duplicates.
A committed handover confirms the attachment but leaves the time of last
contact unchanged. Resume pulls or polls promptly after a move.

Certificate expiry, replacement, detach, or job removal retires the
attachment and its key. Discard unwritten input on retirement. An already
written prefix can still have effects. Surviving jobs require fresh
authorization. A handover never renews a certificate or extends a deadline.

## Handover

When its local sending binding changes, the client MUST pause job traffic.
It keeps its last confirmed binding `A` and epoch `e`, the handover key
`K`, and any unacknowledged data. It selects the new binding `T` from its
own transport to the pinned server.

1. Send `MoveHello` with a fresh attempt ID on `T`. The server returns
   `MoveChallenge` on `T` with a fresh 32-byte nonce, even if there is no
   active job. A repeated pending attempt on the same target gets the same
   nonce and deadline. Another device cannot replace this offer. The
   challenge reveals no predecessor state.
2. The client sends one `MovePart` on `T` with index zero and `total`
   equal to the full proof length. Retry identical proof bytes if needed.
3. The server verifies the proof, commits one change of binding and epoch,
   and returns `Moved` on `T` with the attempt ID, nonce, and new epoch.
4. The client resumes only after matching all three fields and verifying
   that `T` is both the receiving binding and its current sending binding.

### Handover proof

Normally the only allowed predecessor is `(A, e)`. If the outcome of a
move to `B` is uncertain, the client can also authorize `(B, e + 1)`.
The attachment identifier is `id`. All bindings are raw 32-byte hashes.
Use one of the following encodings for the claim.

```text
claim = id || BE64(e) || A || 0x00
claim = id || BE64(e) || A || 0x01 || B
```

Let `HMAC` be [RFC 2104, Section 2](https://www.rfc-editor.org/rfc/rfc2104.html#section-2)
with [BLAKE2s-256](https://www.rfc-editor.org/rfc/rfc7693.html).
The hash inside HMAC is unkeyed. Use the full 32-byte tag.

```text
domain = "shellguard-handover-mac@iqlusion.io" || 0x00
tag    = HMAC(K, domain || BE32(5) || attempt || nonce || T || claim)
proof  = claim || tag
```

The claim takes `16 + 8 + 32 + 1 = 57` bytes, plus 32 if `B` is present.
The proof is therefore 89 or 121 bytes. Reject split proofs, a mismatched
length or presence byte, repeated bindings among `A`, `B`, and `T`, and
any epoch increment that would wrap. The target comes from the local
transport, never from a field supplied by the peer.

The server MUST match the challenge, attempt, target, attachment ID, and
one exact predecessor, and verify the tag in constant time. A rejected
proof leaves the pending challenge intact. Before commit, recheck the
original 30-second challenge deadline, the live grant, the unchanged
predecessor, and the actual sending binding. Increment the server's
current epoch by one and install `T`. Retain the key, input sequence,
partial writes, pipe queues, result, and deadlines.

Record the move before sending `Moved`. For 30 seconds after commit, an
exact proof retry for that attempt on `T` can recover the same `Moved`
only while the resulting attachment, epoch, and binding are still live.
A retry MUST NOT increment the epoch a second time.

Once confirmed, retry outstanding data under the new scope with the
original sequence numbers or byte offsets. For a PTY, reset both sides'
screen transfers and pull a fresh image.

### Uncertain handover

Suppose the client last confirmed `(A, 7)`, prepared a proof for `B`, and
observes a new binding `C` before confirming that move. It uses a fresh
attempt and challenge on `C` and includes `B` in the claim.

| What reached the server | Server before the move to C | Acceptable confirmation on C |
| --- | --- | --- |
| The proof for B was lost | `(A, 7)` | Epoch 8 |
| The move to B committed and its reply was lost | `(B, 8)` | Epoch 9 |

The client MUST derive `B` from its own outstanding proof. Without an
alternate it accepts only `e + 1`. With one it accepts `e + 1` or `e + 2`.
If no proof was prepared for a previous target, changing targets introduces
no extra predecessor. A delayed confirmation on `B` cannot release traffic
on `C`. `sg` retries at 180 ms intervals, allows 30 seconds for the whole
handover, and stops if another uncertain move would be needed. A fresh
login MUST NOT replay input from the old attachment.

## Interactive shells

### Input and resize

`Input` and `Resize` share a sequence starting at 1. The client keeps one
record outstanding, retransmitting it until `Ack` reports that sequence.
An input record carries 1 to 960 bytes. A resize uses the same bounds as
`Hello`. The reference client retries a pending record every 180 ms.

The server starts with `accepted = 0`. Apply only the next sequence.
On a short write, retain the original record and retry only its unwritten
suffix. Advance `accepted` after the complete write or successful resize.
Reply with the highest accepted sequence, including on duplicates. An ACK
establishes PTY acceptance only. A handover preserves this sequence space.
A fresh attachment starts over.

### Screen synchronization

The server continuously processes PTY output into a terminal image. It can
discard intermediate images. The client pulls the current image using
`Pull`. Initially `seen`, `partial`, and `offset` are zero.

* `seen` is the last complete image ID. New image IDs increase from 1.
  The server keeps the acknowledged base and one newer image. Ignore pulls
  that would roll the base back or acknowledge a future ID.
* `partial` names an incomplete transfer and `offset` is the first missing
  byte of its changed middle. Both are zero for a fresh pull. Continue the
  named transfer if available. If a newer transfer has replaced it, restart
  from offset zero of that transfer.
* If the acknowledged image still matches the running shell's screen,
  the server returns `Current`. For a changed screen, send up to eight
  `Frame` messages per pull, each with at most 960 bytes. A missing base
  requires a full image.

For a delta, take a common prefix, then a common suffix of the remaining
bytes, so they cannot overlap. `base` identifies the client's complete
image. For a full image, `base`, `prefix`, and `suffix` are all zero.
`length` is the size of the changed middle, and `offset` is relative to
that middle. A deletion can have a zero-length middle. Assemble the result
as follows, where `first` and `last` select the indicated number of bytes.

```text
image = first(old, prefix) || middle || last(old, suffix)
```

Accept a new transfer only at offset zero. Require a newer ID, the correct
base, consistent metadata, and contiguous offsets. Check all bounds before
copying. The prefix and suffix together MUST fit the base, and the complete
image MUST fit 2,097,152 bytes. A chunk can split a UTF-8 character or
terminal operation. Render only a complete, validated image. After 800 ms
without progress, `sg` abandons that ID and pulls again with `seen` intact.

### Terminal signals

PTY output can supply untrusted hints. A writer can forge every
field, including the application name and requests for permission. Never
treat a signal as a command, approval or identity claim. The server
processes BEL and OSC 9, 99, 133, 777 and 7501 alongside its emulator.
It discards OSC payloads longer than 2,048 bytes. OSC 7577 requires explicit
local enrollment. The CLI never renders signal text or acts on a profile.

`TerminalSignals` is a complete snapshot of at most 960 encoded bytes.
The following records list fields in wire order. Every string is UTF-8
encoded as `Bytes` without Unicode control characters. Limit `app` to 48
bytes, `id` and `program` to 64 and each other string to 160. With the
widest counters and all optional fields present, the canonical snapshot
occupies at most 882 bytes. Status, notification and resume fit together.

| Record | Fields |
| --- | --- |
| TerminalSignals | `rev: u64, status: ProgramStatus?, notification: Notification?, resume: ResumeDescriptor?` |
| ProgramStatus | `state: State, kind: Kind?, app: Bytes?, title: Bytes?, msg: Bytes?, id: Bytes?, progress: u8?` |
| Notification | `seq: u64, source: Source, title: Bytes?, body: Bytes?` |
| ResumeDescriptor | `program: Bytes, time: u64, seq: u64` |

The following enums use consecutive tags from zero. State is Idle, Working,
Blocked, Done or Error. Kind is Permission, Question or Auth and may be
present only for Blocked. Progress is at most 100. Source is Bell, Osc9,
Osc99, Osc777 or Osc7501. Reject invalid fields. Missing status clears
the previous status. Missing resume clears the previous profile. Both
resume counters must be positive and the program must be a valid profile
ID as defined below. A notification can remain across either clear.

The server maintains a positive revision per PTY, increasing it on each
update. Each new notification advances its own sequence from one through
at most the revision. A `Pull` can return one additional `Signals` packet
on the same live attachment and reply path. The server sends the latest
unacknowledged snapshot at most once every 180 ms. Newer updates replace
older ones. Signal delivery never delays terminal close.

On the approved binding and scope, apply only a newer revision. Send
`SignalsAck` for that revision, including on a duplicate. Ignore older
updates. Acknowledge these snapshots independently of screen transfers
and input. The server ignores ACKs beyond the current revision. Handover
resets server ACK state. The client drops any pending ACK and keeps its
last applied revision so a retry on the new epoch cannot replay an event.
A new attachment starts with no prior revision.

#### OSC 7577 resume profiles

A profile is an opaque, case-sensitive ASCII ID matching
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. A set requires an exact match in the
daemon's local allowlist. The ID cannot specify an executable, arguments,
working directory or PID. Do not accept legacy reports carrying these
fields or try another authentication format.

With an empty allowlist, ignore OSC 7577 and omit `OSC7577_TOKEN`. Otherwise
generate 32 independent random bytes per new PTY and pass their 64 lowercase
hex digits to the shell in `OSC7577_TOKEN`. Keep the same token and ordering
state across viewer changes. The token and tag never go in `Signals`.

After `ESC ] 7577 ;` accept exactly one of these ASCII payloads terminated
by BEL or `ESC \`. Spaces between framing tokens encode no bytes.

```text
time=T:seq=N:program=ID:mac=TAG
time=T:seq=N:clear=1:mac=TAG
```

`T` and `N` are positive decimal u64 values without signs or leading zeros.
`T` is Unix time in seconds. Accept reports from the preceding 60 seconds
through the current second, inclusive. Time may stay equal but never
decrease. `N` must increase strictly across **both** sets and clears for
this PTY. Keep both counters even after clearing an empty slot. Ignore
invalid, duplicate or out-of-order reports without changing the revision,
either counter or the previous hint. A successful report advances the
snapshot revision once.

`TAG` is the full lowercase hexadecimal HMAC-SHA256. The key is the 64
ASCII bytes of the environment value. Authenticate the ASCII string
`shellguard-osc7577-v1`, one zero byte, then the exact payload through the
last byte before `:mac=`. For the test key `0123456789abcdef` repeated four
times, the following bodies and tags are interoperable test vectors.

| Body | Tag |
| --- | --- |
| `time=100:seq=1:program=demo` | `6809e7748fb9025393d2480183835126dfe84b705d764ac2d4125eff4a741938` |
| `time=100:seq=2:clear=1` | `b8de0230e694d9e089af9e1cadb939077980f349a755e3e656d72e4c305ab8b4` |

A producer can use `shellguard_protocol::signals::osc7577_mac_hex` or
compute the same report as follows. Coordinate the sequence across all
producers on a PTY.

```python
import hmac, os, sys, time

def report(seq, action):
    token = os.environ["OSC7577_TOKEN"].encode("ascii")
    body = f"time={int(time.time())}:seq={seq}:{action}".encode("ascii")
    tag = hmac.digest(token, b"shellguard-osc7577-v1\0" + body, "sha256").hex()
    sys.stdout.buffer.write(b"\x1b]7577;" + body + b":mac=" + tag.encode("ascii") + b"\x07")
    sys.stdout.buffer.flush()

report(1, "program=demo")
# Report the next sequence when clearing the hint.
report(2, "clear=1")
```

Any descendant with the token can forge these hints. Freshness applies at
ingestion only. A retained snapshot can be older and close can overtake
a clear. Discard cached hints when an attachment ends. A client must
authorize a restart independently and resolve the ID through trusted
local policy. Never execute text from a signal.

### Repaint format

The image is UTF-8. In control sequences, spaces separate tokens and
encode no bytes. `ESC` is byte `1b`, `CSI` is `ESC` followed by `[`, and
`BS` is byte `08`. A mode ends in `h` (set) or `l` (reset).

1. Start with `CSI ?25` and a mode ending for cursor visibility, then
   `CSI m`, `CSI H`, and `CSI J`.
2. The body permits Unicode text excluding control characters. The only
   allowed controls are line feed, carriage return followed by line feed,
   `BS`, the exact wrap sequence `ESC 7 BS CSI X ESC 8`, and the CSI
   operations below.
3. End with keypad mode (`ESC =` or `ESC >`), then `CSI ?1` for application
   cursor keys and `CSI ?2004` for bracketed paste, each with a mode ending.

CSI parameters are decimal integers from 0 to 255 without leading zeroes,
separated by semicolons, at most 14 per operation. The body allows `H`
with no parameters or a row and column in the supported range, bare `K`,
and `C` or `X` with no parameter or one count from 2 to 200. For `m`,
use no parameters to reset, or concatenate at most one choice from each
row below, in order.

| Attribute | Parameters |
| --- | --- |
| Foreground | 30-37, 39, 90-97, `38;5;n`, or `38;2;r;g;b` |
| Background | 40-47, 49, 100-107, `48;5;n`, or `48;2;r;g;b` |
| Intensity | 1, 2, or 22 |
| Italic | 3 or 23 |
| Underline | 4 or 24 |
| Inverse | 7 or 27 |

Indexed colors use `n` from 16 to 255. Each RGB component is a byte.
Reject the whole image on any other control or invalid encoding before
writing anything to the local terminal.

### Detach and close

`Detach` retires the attachment and leaves the shell running. Only
`Detached` confirms it. For up to 15 seconds the server can repeat this
receipt for the same scope and binding while the certificate remains
valid. A lost receipt leaves the outcome uncertain. Check with `List`.

`Close` requests shell removal. The server can also close the shell on
exit or failure. On normal exit, `sgd` allows an attached viewer up to
five seconds to acknowledge the final image. A pull confirming that
image receives `Closed` in place of `Current`.

`Closed` carries the final accepted sequence so the client can resolve
a lost input ACK. If the sequence falls short, report unconfirmed input.
The latest close receipt is available for one second on the same scope
and binding within the certificate interval. `Unavailable` proves neither
detach nor job exit.

`sgd` starts a 24-hour idle clock on attachment and resets it on accepted
keyboard input. It defers idle cleanup while a foreground job owns the
terminal or ownership is unknown. After 48 hours without contact it
removes the shell regardless of foreground state.

## Commands and pipes

A command runs with separate stdin, stdout, and stderr, without a PTY.
Each `Pipe` carries a scoped `PipeMessage`. The tags below are local to
this inner enum. In particular, pipe input uses a byte offset and terminal
input uses a record sequence.

| Tag | Sender | PipeMessage and fields in wire order |
| ---: | :---: | --- |
| 0 | C | `Input(offset: u64, data: Bytes)` |
| 1 | S | `Output(stream: Output, offset: u64, data: Bytes)` |
| 2 | C | `Poll(acks: Pair<u64>, fin: u64?)` |
| 3 | S | `Status(input: u64, input_closed: bool, base: Pair<u64>, eof: Pair<u64?>, exit: Exit?)` |
| 4 | C | `Cancel` |
| 5 | C | `Finish(acks: Pair<u64>)` |

`Output` is 0 `Stdout` or 1 `Stderr`. The wire distinguishes exit reasons
that can share a local exit code.

| Tag | Exit | Exit code returned by `sg` |
| ---: | --- | --- |
| 0 | `Code(code: u8)` | `code` |
| 1 | `Signal(number: u8)` | `128 + number` |
| 2 | `TimedOut` | 124 |
| 3 | `LaunchFailed` | 127 |
| 4 | `IoError` | 255 |

### Starting a command

Choose a job name and a runtime limit of 1 to 86,400 seconds. Encode the
program and each subsequent Unix argument as their literal bytes followed
by one NUL byte per argument, including the last. The program MUST be
nonempty. Later arguments can be empty. Arguments cannot contain NUL and
need not be UTF-8. There is no implicit shell parsing.

```text
argv   = program || 0x00 || arg1 || 0x00 || ... || argN || 0x00
length = len(argv)
digest = BLAKE2s-256(argv)
```

The digest is unkeyed and covers the trailing NUL. The length MUST be
between 2 and 32,768. Sign `Exec(id, digest, length, seconds)` as the login
request. The server starts the deadline at reservation, including time
spent transferring arguments and collecting output. If the requested
budget exceeds the listener's remaining worker lifetime, `sgd` replies
`Unavailable` before reserving the job. It never shortens the signed
timeout. This check applies to `Exec` only. A retained result can still
be recovered after the deadline.

**A welcome reserves the job.** Send `argv` as the first `length` bytes of
the input stream, starting at offset zero. A frame MUST NOT straddle this
boundary. The server collects the entire prefix and checks its length,
digest, program, and separators. It MUST recheck the certificate and
deadline before launching the program with those arguments. Only bytes
beginning at offset `length` go to the child's stdin. The client waits
for `Status.input` to acknowledge the full prefix before consuming local
stdin. This acknowledgment alone does not establish launch success.

### Byte delivery

Each stream has its own zero-based offsets and window of 32 frames. An
offset always counts original stream bytes, including the argument prefix
on input. An acknowledgment of `n` covers exactly the prefix `[0, n)`.
There is no ordering between stdout and stderr.

1. Send frames of 1 to 960 bytes. Retries MUST preserve the bytes and
   frame boundaries, including after handover. The sender can trim an
   acknowledged prefix.
   Stop reading a source when its window is full. Retransmit outstanding
   data after loss. The reference sender retries each frame after 150 ms
   and sends at most 12 eligible frames per stream per turn.
2. Buffer at most 32 nonoverlapping frames per stream. Ignore empty,
   oversized, overlapping, or already consumed frames, offset overflow,
   and frames ending more than `32 * 960 = 30,720` bytes beyond the next
   expected byte. Deliver only a contiguous prefix. Preserve an unwritten
   suffix across short writes and handovers.
3. Acknowledge consumed argument bytes and completed writes to the local
   destination. Queuing a frame or receiving it out of order cannot advance
   the acknowledgment. A write establishes neither durable storage nor
   successful processing by the next program.
4. Let `base` be the first retained offset and `sent` the greatest
   end offset ever sent on this stream. Discard bytes below an
   acknowledgment only if `base <= n <= sent`. An acknowledgment inside
   a frame releases just its prefix. Ignore stale or out-of-range ACKs.

For example, if the receiver has buffered `[2, 4)` and is missing
`[0, 2)`, retry `[0, 2)`. A single retry of `[0, 4)` overlaps buffered
data and the receiver discards the entire frame.

The client sends `Poll` with its two cumulative output acknowledgments.
The server sends `Status` with its cumulative input acknowledgment,
whether it has closed input, the first retained output offsets, any known
final output lengths, and the result when available. Send a poll promptly
after `Welcome` to confirm the attachment. `sg` and `sgd` repeat polls and
status on changes and at 180 ms intervals. The server sends output and
status only on a confirmed, live attachment. After 15 seconds without
contact, delivery pauses until a new poll or other valid stream traffic.

### End of stream and completion

On local EOF, include the final input length in `Poll.fin` and keep
reporting it. The first valid length is fixed and MUST cover the argument
prefix and all consumed input. It can arrive before the last input frame.
Close the child's stdin once input through that length has been consumed.
If the server reports `input_closed`, the client stops sending input,
even if bytes remain unacknowledged.

The server drains stdout and stderr independently. Each `eof` entry is
absent until the corresponding final length is known. Zero is a valid final
length. A client can close one destination as soon as its writes reach
that length, even while the command still reads stdin. The server reports
`exit` only with both final lengths. Output frames can still be in flight
when this status arrives.

The client MUST wait for the exit reason and completed writes through both
final lengths before sending `Finish` with those lengths. The server
accepts `Finish` only if it has the result, both offsets equal the final
lengths, and neither exceeds data sent or precedes the retained base.
`Cancel` requests termination and discards the job without requiring a
result. The server answers either accepted message with `Closed(scope, 0)`.
The client can retry the final message. Loss of this receipt does not
invalidate a complete result.

`sg` requests cancellation on interruption or local output failure.
Losing contact can prevent delivery. A disconnect alone leaves the job
eligible for recovery. Neither a timeout nor a close receipt proves that
every process terminated or that a command is safe to repeat. On timeout
or I/O failure, final lengths can describe only the output collected so far.

### Recovering a command

After a disconnect, authenticate a fresh `Recover(id, offsets)` with the
same certified subject. If the old attachment is still live, the server
requires 15 seconds without contact. The job name MUST match a retained
command with a complete argument prefix and either a child or a recorded
result. Recovery MUST NOT start a process.

For each output, an absent offset selects its first unacknowledged byte.
An explicit offset names the next byte wanted and MUST be between `base`
and `sent` inclusive. The server MUST validate **both** positions before
releasing either prefix. A successful recovery closes stdin, discards
pending input, and issues a fresh attachment ID and key at epoch zero.
The deadline and absolute stream offsets survive.

The first `Status` gives the two starting positions in `base`. Until it
arrives, `sg` polls with zero ACKs and no `fin`, and discards early
`Output` for retransmission. A zero ACK below `base` cannot rewind it.
The client checks any explicit offsets against the starting positions
and initializes its output writers once. A delayed `Status` MUST NOT
reset the writers, reopen input, or erase a known final length or result.
An omitted offset can repeat bytes written just before the previous
client lost contact. An explicit offset can resume in the middle of a
frame. Count only original output bytes, excluding local diagnostics and
any escaping applied for a terminal.

`sgd` discards a reservation with incomplete arguments after 15 seconds
without contact, even if a shorter deadline has already fired. Otherwise
it retains the command in memory until `Finish`, `Cancel`, or five minutes
without contact. Use a unique name per invocation. `Recover` signs the
name and offsets but carries no argument digest or execution identifier.
Reusing a name can associate saved offsets with a different invocation.
A new `Exec` after cleanup or restart can repeat side effects.

## Test vectors

### OpenSSH login

The [OpenSSH proof](../shellguard-protocol/tests/data/openssh-login-proof.b64)
is the base64 encoding of a binary proof for `alice` under the
[test CA](../shellguard-protocol/tests/data/openssh-login-ca.pub). The binding
is 32 copies of `04` and the nonce is 32 copies of `05`. The request is
`Resume` by name `build`. The final field of `M`, including its SSH string
length, is

```text
00 00 00 09  01 01 00 05 62 75 69 6c 64
```

The certificate occupies 338 bytes. The resulting `M` is 432 bytes and
has the following SHA-512 digest, split across two lines.

```text
6d863378e430f4180004359453c8e0ed2d9f8f45f6b81e2a21dcbd454272592e
38ff350889c47d6de9418720845d5e786d8098a48c2a8a7eef52562f38bac246
```

### Handover tags

Use a key containing the 32 consecutive bytes `00` through `1f`. Let
`A`, `B`, and `T` be 32 copies of `01`, `02`, and `03`, respectively.
The attachment ID is 16 copies of `04`, the attempt ID is 16 copies of
`05`, and the nonce is 32 copies of `06`. For epoch 7 the expected tags
are, in order, the claim without an alternate and the claim including `B`.

```text
f63e743cfa171ea3985f1060f9315e0978e3526020fc34be8601c3e0afbbc733
701581c06f8bd90aed116dcca0692da21fb8451f2e29427b4e910c91628f3f85
```

### Terminal signal vectors

Let `I` denote 16 copies of byte `07`. At epoch 3, revision 5 reports
Blocked for Permission with app `demo`, message `ok` and all other
optional fields absent. The [wire tests](../shellguard-protocol/src/protocol.rs)
check both directions.

| Message | Hex bytes |
| --- | --- |
| Signals | `53 47 05 1c I 03 05 01 02 01 00 01 04 64 65 6d 6f 00 01 02 6f 6b 00 00 00 00` |
| Signals with profile `demo` | `53 47 05 1c I 03 06 00 00 01 04 64 65 6d 6f 64 01` |
| SignalsAck | `53 47 05 1d I 03 05` |

### Command and recovery

Run `cat` with no additional arguments, job name `demo`, and a 60-second
limit. The argument prefix is `63 61 74 00`. The postcard `SessionRequest`
consists of the tag and name, the digest, then the length and timeout.

```text
03 04 64 65 6d 6f
60c152306e842817c8995de6e66287fb47dd0c20f7bb6b608afa2318396d5cb5
04 3c
```

With an attachment ID of 16 copies of `04` and epoch zero, prepend
`53 47 05 18`, the 16-byte ID, and `00` to each encoded `PipeMessage`
below. The three stdin bytes `41 00 42` include a literal NUL.

| Sender | Event | PipeMessage in hex |
| :---: | --- | --- |
| C | Confirm the attachment with a poll | `02 00 00 00` |
| C | Send the argument prefix at offset 0 | `00 00 04 63 61 74 00` |
| S | Acknowledge the four prefix bytes | `03 04 00 00 00 00 00 00` |
| C | Send stdin at offset 4 | `00 04 03 41 00 42` |
| C | Declare input length 7 | `02 00 00 01 07` |
| S | Send stdout at offset 0 | `01 00 00 03 41 00 42` |
| S | Report input closed, output lengths 3 and 0, and exit code 0 | `03 07 01 00 00 01 03 01 00 01 00 00` |
| C | Confirm both lengths and the result | `05 03 00` |

Suppose instead the connection drops before `Finish`, the server still
retains all output, and the client saved just `41 00`. The request
`Recover("demo", [2, absent])` encodes as `04 04 64 65 6d 6f 01 02 00`.
On the new attachment at epoch zero, the client polls with `02 00 00 00`.
If the command has completed as above, the server's `Status` is
`03 07 01 02 00 01 03 01 00 01 00 00`. Its base offsets are 2 and 0.
The frame `01 00 02 01 42` delivers the remaining stdout byte at offset 2.
The final lengths remain 3 and 0, so the client still sends `05 03 00`.

## Security considerations

The listener controls admission, transport, and access to jobs. Anyone
who can read a live handover key can compute proofs for that attachment.
Keep it out of logs, persistent storage, receipts, and detached jobs. Use
an independent random key for each new attachment. The attachment ID and
handshake hash are public context. Neither is a source of secret key
material.

Using ML-DSA for the user or issuer changes authentication only. The
default WireGuard exchange remains classical and protects both the handover key
and job traffic. See
[future work on post-quantum key exchange](#future-work-on-post-quantum-key-exchange).

The server depends on a trustworthy clock and checks certificate expiry
during use. There is no online revocation check.

Treat remote output as untrusted. Deliver literal pipe bytes to redirected
destinations. `sg` escapes bytes other than printable ASCII, tab, and line
feed when writing command output to a terminal. It validates screen images
before repainting.

Both job types grant the server account's privileges. The prototype runs
the listener and its children under that same Unix identity. Protocol
ownership checks cannot isolate those processes. See [DESIGN.md](DESIGN.md)
for deployment limits and [NOTES.md](NOTES.md) for design rationale.

## Alternatives considered

### Delegated signing keys

V0.1 uses HMAC-BLAKE2s for handover. The listener already controls
the authorization decision and the job. A MAC proof fits in one datagram
for every login algorithm. In the [size comparison](DESIGN.md#handover-sizes),
an ordinary handover took four application datagrams with HMAC or delegated
Ed25519 and nine with delegated ML-DSA-65. All took two round trips
without loss. SSHSIG includes the public key even when already pinned.

With delegation, the client would generate a signing key pair for each
attachment and include its public key in the user-signed login. The
server would pin that key to the grant. The client could release the
user key and sign subsequent moves with the delegated private key.
The server would still enforce the live grant and epoch checks. The
delegation could move only that attachment. It could neither authorize
another login nor extend the grant. V0.1 defines no delegated key
encoding, negotiation, or fallback.

#### When delegation would help

Both designs let the client release its user key after login. They differ
in what a verifier can do. Anyone who reads the MAC key can
also create proofs for that attachment. A delegated public key lets a
second component check proofs without gaining that authority.

An independent verifier needs the user-signed delegation and a trustworthy
record tying that login to the attachment ID the server assigned later.
The signature shows that the delegate approved the proposed move. It
cannot show which handshake carried the proof or whether the server
committed it. A supervisor still needs trusted evidence of the receiving
and sending bindings. If it distrusts a verifier, it must check the proof
itself. Neither design constrains a supervisor that can bypass job policy.

With delegation, decrypting a recorded `Welcome` would reveal no handover
secret. This matters while the grant is live. Reading old traffic cannot
revive a retired grant. Even with an ML-DSA delegate, job traffic would
still depend on the selected transport for confidentiality.

An opaque UDP relay works with either design. A trusted service can keep
both MAC provisioning (including the plaintext welcome) and verification
outside the relay. The
[authorization model](DESIGN.md#executable-authorization-model) compares
this split with delegation and with a verifier that holds the MAC key.
The MVP listener holds the key itself.

#### Future work

* Bind the scheme, algorithm, and encoded public key to the user-signed
  login. Use a fresh pair for each `New`, `Resume`, `Exec`, or `Recover`
  attachment, including a return to the same job. Reuse the pair on an
  exact login retry. Issue none for `List`. Retire the delegate with the
  attachment.
* Use a distinct, versioned handover signature domain. Sign the attempt,
  nonce, locally observed target, and complete [claim](#handover-proof).
  Verify with the pinned delegate. Recheck the live grant, predecessor,
  deadlines, and sending binding at commit. Preserve both outcomes of an
  [uncertain handover](#uncertain-handover).
* Bound the size, reassembly time, and verification work of fragmented
  proofs. Test exact retries, reordered fragments, and lost confirmations
  against the same recovery scenarios as the MAC.

## Experimental hybrid key exchange

The reference implementation can run ShellGuard Protocol V0.1 over
[Tailscale's hybrid handshake](https://github.com/tailscale/wireguard-go/blob/5d2f71d36889/device/noise-protocol.go).
The experiment uses `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s`.
Both peers MUST select the same handshake out of band before the first
initiation and retain it across retries, rekeys, and tunnel recreation.
Neither peer negotiates a mode or falls back to another handshake.

The [binding](#transport) is the final Noise hash of the selected
handshake. In hybrid mode this includes the encrypted ephemeral ML-KEM-768
encapsulation key and ciphertext. Data packet limits, login transcripts,
and handover rules are unchanged. Device authentication and protection
of the initiator's static identity still depend on X25519.

### Fragmented hybrid initiations

ShellGuard hybrid peers MUST send and accept initiations only in the
two-datagram form below. This applies in both directions to the initial
exchange, cookie retries, rekeys and tunnel recreation. There is no
negotiation or fallback to a single 1,348-byte UDP payload. The envelope
is specific to ShellGuard and leaves the handshake bytes intact.
Responses (1,196 bytes), cookies (64), keepalives (32) and application
data (at most 1,184) retain their original UDP representation.

Let `I` be the complete 1,348-byte hybrid initiation produced by the
transport, including both MACs and the original little-endian type
`0x00000001` or `0x80000001`. Define `id` as the first 16 bytes of the
32-byte unkeyed BLAKE2s-256 digest of `I`. Send exactly two UDP datagrams,
one per index. Offsets below are zero-based with an exclusive upper end.

| Bytes | Value |
| --- | --- |
| 0..4 | ASCII `SGF1` |
| 4 | One byte, index `i` equal to 0 or 1 |
| 5..21 | The same public `id` in both datagrams |
| 21..695 | `I[674*i .. 674*(i+1)]` |

Reject any other frame length or index and any head with a different
inner type. Discard source port zero. Match on the complete UDP source
address, port and ID. Either index may arrive first. Keep at most four
pending halves per peer. Expire each at two seconds from first receipt,
clear them on tunnel recreation and evict the oldest on overflow. Ignore
a second copy of an index, even a conflicting one, without refreshing the
deadline. On receiving the other index, consume the entry before further
processing. Join in index order, check the public ID and submit the exact
original packet to the ordinary hybrid receiver with that source address.
There are no per-piece ACKs, errors or retries. Loss relies on the existing
whole-handshake timer. A new attempt carries its own ID.

Anyone can compute the ID, reframe a packet, or disrupt delivery. The
envelope provides no evidence of identity or return reachability and is
outside the Noise transcript. No partial packet can trigger a cookie,
change the endpoint or move an attachment. Complete packets undergo the
ordinary cookie, peer, handshake and replay checks. Only an authenticated
handshake or accepted transport packet can establish a route. Application
authority and the V0.1 wire marker remain unchanged.

**Framing vectors.** For a synthetic initiation, concatenate the four
type bytes with 1,344 bytes whose byte at position `j` is `j mod 256`,
starting at `j = 0`. The expected IDs are
`336affc8a523a92965fdcb592d934f09` for the initial type and
`5fce621315b23366a81e18d2f82bf6cd` for the retry type. These fixtures
test the [envelope](../shellguard-protocol/src/transport/fragment/tests.rs)
only. They cannot establish a session.

## Future work on post-quantum key exchange

Suppose the server sends `Welcome` on binding `A` after a classical
handshake. The peers then complete a post-quantum key exchange and
the client moves to binding `B`. The [handover](#handover) retains the
same handover key `K` sent on `A`. The new transport keys protect
traffic on `B`, but cannot protect a recording of the original `Welcome`.
Learning `K` later cannot revive a retired attachment. Recorded terminal
input and pipe contents can remain sensitive for years.

### WireGuard v2 and related designs

In December 2026 the WireGuard project announced that it was investigating
[WireGuard v2](https://lists.zx2c4.com/pipermail/wireguard/2026-December/009817.html).
The announcement leaves the handshake and algorithms open. Three
independent projects illustrate different approaches.

* [Rosenpass](https://rosenpass.eu/about/) runs a separate authenticated
  post-quantum exchange and supplies its result to WireGuard's existing
  256-bit preshared key (PSK) input. The peers need to associate the
  keys for both protocols with the same device.
* [Tailscale v1.106](https://tailscale.com/blog/pqc-key-exchange) adds
  ephemeral ML-KEM-768 alongside X25519 when both peers support it.
  The goal is confidentiality against an observer who records traffic
  today for later decryption.
* The [PQ-WireGuard research protocol](https://cryptojedi.org/papers/pqwireguard-20210616.pdf)
  uses key encapsulation mechanisms for both key establishment and
  peer authentication.

WireGuard v1 can also use a random PSK provisioned offline for each
pair of devices. A fixed PSK adds protection for recorded traffic
while it remains secret. It provides no post-quantum forward secrecy
if the PSK is later disclosed. The
[handshake](https://www.wireguard.com/protocol/) mixes the PSK into the
response, after the initiator has sent its encrypted static public key.
The PSK therefore adds no protection for that identity in the first
message.

### Implications for ShellGuard

Protecting recorded traffic and authenticating a live peer are separate
goals. Even when both the user and issuer use ML-DSA, the client relies
on WireGuard to authenticate the server. A future revision would need
to specify which device keys to pin and what each handshake guarantees.
The [hybrid experiment](#experimental-hybrid-key-exchange) addresses
recorded traffic. V0.1 defines no post-quantum device authentication
or transport negotiation.

* **Before login.** If a classical tunnel carries a separate key exchange,
  wait for a fresh WireGuard handshake that incorporates the resulting
  PSK before sending `Hello`. Installing a PSK leaves existing traffic
  keys unchanged. Keep the PSK independent of the handover key.
* **At each rekey.** Define a [binding](#transport) that commits to the
  transport version and the complete handshake. Enforce the same peer
  policy at login and on every handover, with no silent fallback. Check
  the handshake that authenticated each packet and the one selected for
  each reply. A delayed packet on `A` still belongs to `A` after the move.
* **For an existing job.** To replace a handover key delivered on `A`,
  use a fresh signed [login](#login) on `B`. A successful `Resume` or
  `Recover` issues a new attachment ID and key. A transport rekey alone
  grants no access to the job.

## Experimental job operations

This appendix specifies a private experiment for [one operation](JOBS.md).
Use `sg jobs` with `sgd --jobs` on a dedicated listener. Ordinary V0.1
endpoints ignore experimental packets. The jobs listener rejects ordinary
login selections, including recovery by label. Neither end negotiates or
retries in another mode.

Use the [wire format](#wire-format) and 1,100-byte limit above. Exactly
five message forms use the header `53 47 4b` (`SGK`). Reject the previous
private marker `53 47 4a` (`SGJ`). That experiment discarded command
results on Stop and reader Cancel. A mixed pair must fail before either
side authorizes work.

| Tag | Sender | Fields in wire order |
| ---: | :---: | --- |
| 2 | C | `Hello(attempt: Id, cols: u16, rows: u16, Jobs(request))` |
| 5 | S | `Login(attempt: Id, Jobs(reply))` |
| 25 | C | `JobPart(job: JobRef, upload: Id, offset: u32, data: Bytes)` |
| 26 | S | `JobAck(job: JobRef, upload: Id, end: u32)` |
| 27 | Both | `Observe(scope: Scope, message: ObserveMessage)` |

Reject a mismatched header and message. Challenge, proof delivery,
ordinary login errors, Welcome, handover and owner attachment traffic retain
their V0.1 encodings. Each action uses a [signed login](#signed-message)
with `BE32(75)` replacing `BE32(5)` in the login message only. Sign the
full canonical selection, including the outer `SessionRequest` tag 5.
Only Attach carries nonzero geometry in Hello. Shell creation signs its
initial dimensions inside the selection.

### Job requests and decisions

An `OperationId` is two consecutive `Id` values, a server window and a
fresh client nonce. A `JobRef` is a server-generated `Id`. Generate all
IDs independently at random. The CLI uses lowercase hex, two digits per
byte in wire order. The `Command` fields below match [Exec](#login).

| Tag | Request |
| ---: | --- |
| 0 | `Window` |
| 1 | `Shell(op: OperationId, name: Name?, cols: u16, rows: u16)` |
| 2 | `Reserve(op: OperationId, command: Command)` |
| 3 | `Lookup(op: OperationId)` |
| 4 | `Inspect(job: JobRef)` |
| 5 | `Stage(job: JobRef, generation: u32, length: u32, digest: Hash)` |
| 6 | `Start(job: JobRef, ready: Id)` |
| 7 | `Attach(job: JobRef)` |
| 8 | `Recover(job: JobRef, offsets: Pair<u64?>)` |
| 9 | `Stop(job: JobRef)` |
| 10 | `Discard(job: JobRef)` |
| 11 | `Status(job: JobRef)` |
| 12 | `Observe(job: JobRef, offsets: Pair<u64?>)` |

The outer `LoginReply` tag for Jobs is 6. Successful Attach, Recover and
Observe requests use Welcome. Observe reserves slot `255` for the
[output observer](#output-observer-extension). All other successful
actions return a decision without an attachment or continuity key.

| Tag | Reply | Meaning |
| ---: | --- | --- |
| 0 | `Window(Id)` | The current owner may submit while the window is open. |
| 1 | `Known(JobRef)` | The operation has a record. A start reply acknowledges the dispatch decision only. |
| 2 | `Unseen` | No match in an open window. A delayed request could still arrive. |
| 3 | `Unknown` | Insufficient evidence. Execution cannot be ruled out. |
| 4 | `Conflict` | Same operation ID, different signed intent. |
| 5 | `Upload(JobRef, Id, u32)` | Job, upload ID and new generation. |
| 6 | `Status(JobRef, State)` | Detailed owner snapshot for the exact job. |
| 7 | `Summary(JobRef, Summary)` | Restricted reader snapshot for the exact job. |
| 8 | `DeadlineRefused` | Reserve cannot fit the worker lifetime. No claim occurred. |
| 9 | `ObserveGap(JobRef, Pair<u64>)` | An observer offset was evicted. The pair gives the first available stdout and stderr offsets, in that order. |

For requests 0 through 10 the guard authenticates the owner before disclosing a match. An unused
window lasts 60 seconds from issue. Asking again during that interval
returns the same window without extending it. Only one submission can
claim it. Compare the complete typed Shell or Reserve fields on retry.
Keep the decision through result retention, including after the window
closes. A duplicate returns the original reference. A restart discards
the record and rejects all submissions for previous windows.

### Restricted status query

Request 11 has its own credential and policy. Preserve the [login proof](#signed-message)
and [admission](#admission) checks with two changes for this action alone.

1. The user certificate MUST have exactly one principal, the literal
   `shellguard-status:` followed by the configured account. It MUST have
   no extensions and no critical options. The signed account field is
   still the unprefixed account. The issuer is the same pinned user CA.
2. Require the certified subject to match the independently pinned
   reader. Require a distinct pinned owner before issuing a window.
   Only the owner can claim it. The claim binds the reader grant to that
   window and job for a fixed monotonic interval starting at claim and
   excluding the end. A certificate renewal cannot extend the interval.

Check the grant, exact job and revocation at admission and again at
delivery, including retries. A reader has no operation lookup. Return
`Denied` for any missing or unauthorized target. Never grant an attachment
or issue an owner `Status` reply. A successful response is `Summary` with
the requested `JobRef` and exactly one of the following single-byte tags.

| Tag | Summary | Meaning |
| ---: | --- | --- |
| 0 | `Pending` | Command reserved, uploading or ready. |
| 1 | `DispatchPossible` | Dispatch committed. Launch, liveness and cleanup may be uncertain. |
| 2 | `Complete` | The command has final output lengths. Success and truncation are both possible. |
| 3 | `Cancelled` | Dispatch prevented. |
| 4 | `Retired` | Job record remains after work and results became unavailable. |

Keep one separate, bounded [receipt](#lost-login-replies) for the latest
reader decision per device. A retry can repeat that snapshot only while the
original grant and certificate remain live. Revocation is permanent for
this listener. It has no effect on execution or on owner access.

### Staging and dispatch

Reserve starts the original command budget. Only an explicit refusal
before claim can return `DeadlineRefused`. An ambiguous failure must
never imply that a replacement submission is safe. Generation starts at zero.
Stage checks the signed [argument length and digest](#starting-a-command)
against the reservation, compares the current generation and increments
it without wrapping. Replace any partial upload and bind its successor
to this login's handshake, certificate interval and fresh upload ID.

Send fragments of 1 to 960 bytes starting at offset zero. The receiver
accepts only a contiguous append or identical bytes already held. Check
the exact job, upload, current binding, certificate bounds, 15-second
upload lifetime and command deadline on every fragment. Acknowledge the
exclusive end of the accepted fragment. Since no gaps are buffered, this
also acknowledges all previous bytes. Before the final ACK, verify the
complete argument vector and generate the ready value once. A duplicate
cannot change it. A new Stage cannot replace a ready plan.

The client sends full 960-byte fragments except for the last, keeping up
to four outstanding. Accept an advancing ACK only on the original, still
current binding for the exact job and upload. Its end must be a fragment
boundary already sent or the sent final length. After 750 ms without
progress retransmit from the first missing byte. Retries never extend
the lease. On timeout or a binding change, inspect on a fresh login to
learn the current generation or ready value. Upload cannot dispatch.

Start requires a new login signed over that reference and ready value.
Consume the right to dispatch before calling the host, including for an
immediate Shell submission. Recheck authority and applicable deadlines
at dispatch. A duplicate Start for the same spent decision returns Known
while that decision is live. Never send work again on missing evidence.
Commands launch with closed stdin. The input offset counts the staged
argument bytes. Attach and Recover require the exact live reference and
follow the existing [shell](#interactive-shells) and [pipe recovery](#recovering-a-command)
rules, with the following changes for jobs.

### Stop and result retention

* Before command dispatch, Stop cancels staging and prevents Start.
  Stopping a shell retires it. Neither case creates a command result.
* For a dispatched command, Stop requests cancellation and returns the
  command snapshot. Preserve the start decision, observed worker status
  and all unacknowledged buffered bytes. If collection is still in progress,
  close the worker handle, freeze both buffered ends and set the local
  termination to Stopped. A late or repeated Stop cannot change an existing
  result. Neither outcome proves the execution group is empty.
* On a jobs recovery attachment, pipe Cancel acknowledges closure of the
  reader only. Keep the job and any unacknowledged bytes. A valid Finish
  still releases the result after receipt of both streams. Ordinary V0.1
  Cancel retains its original behavior.
* Discard requires a separate signed login. Release only the exact
  command with final buffered lengths and no live reader. Use the same
  15-second quiet rule as recovery. Return Retired on success and on a
  fresh retry while the retired command record survives. Refuse all
  other cases. An already cached reply remains scoped to its exchange.
* Expire retained output after 300 seconds from the later of completion
  and last reader contact. Stop retries, Lookup and Inspect never advance
  that clock. Keep the spent decision through retirement as described
  in [the listener design](DESIGN.md#one-operation-per-listener).

### Inspection

Lookup, Inspect and Status do not launch work, issue a key, change stream
positions or extend retention. A repeated login receipt can carry an
older snapshot. Use a fresh attempt for a new observation. When a rekey
crosses Lookup, Inspect or Status, the CLI can discard that attempt and sign the
same query once on the new binding. This requires a new attempt ID,
challenge and proof within the original login deadline. No other action
gets this retry.

| Tag | State | Meaning |
| ---: | --- | --- |
| 0 | `Shell(u8, bool)` | Slot and attached flag. |
| 1 | `Reserved(u32, u64)` | Current upload generation and remaining milliseconds. |
| 2 | `Ready(Id, u64)` | Frozen plan's fresh start challenge and remaining milliseconds. |
| 3 | `DispatchPossible` | Dispatch was consumed. The outcome is uncertain. |
| 4 | `Command(Status, Pair<u64>, Pair<u64>, Termination?)` | Observations, highest sent offsets, buffered ends and any local termination. |
| 5 | `Cancelled` | Dispatch permanently prevented. |
| 6 | `Retired` | Work and results unavailable. Prior execution and cleanup may be uncertain. |
| 7 | `InputBlocked` | The previous writer left an incomplete PTY record. Refuse another attachment. |

Encode the fields of [pipe Status](#commands-and-pipes) without a message
tag. Report the worker exit or confirmed launch failure independently
of observed EOFs. Collection can end early even after a successful
worker exit. The optional local Termination uses tags 0 for TimedOut,
1 for IoError and 2 for Stopped. Only positions from base through
highest sent are eligible for recovery.

For pipe delivery after local termination, report both frozen ends as
the final lengths. Use TimedOut for a timeout and IoError for an I/O
failure or explicit stop. This preserves the V0.1 pipe vocabulary. A
reader can collect retained bytes without mistaking a truncated result
for a successful exit. Inspect distinguishes all three causes and reports
only actual EOF observations.

### Jobs test vectors

In these [executable vectors](../shellguard-protocol/src/jobs.rs), `A`, `J`,
`R` and `U` denote 16 copies of byte `11`, `22`, `33` and `44`, respectively.
`D` is 32 copies of `55` for a synthetic digest. The signed selections below
include the SSH string length. The signed login begins with `00 00 00 4b`.

| Value | Hex bytes |
| --- | --- |
| Hello for Window | `53 47 4b 02 A 00 00 05 00` |
| Login with Known | `53 47 4b 05 A 06 01 J` |
| Signed Stage selection | `00 00 00 34 05 05 J 01 04 D` |
| Signed Start selection | `00 00 00 22 05 06 J R` |
| Signed Stop selection | `00 00 00 12 05 09 J` |
| Signed Discard selection | `00 00 00 12 05 0a J` |
| Hello for Status | `53 47 4b 02 A 00 00 05 0b J` |
| Signed Status selection | `00 00 00 12 05 0b J` |
| Pending reader snapshot | `53 47 4b 05 A 06 07 J 00` |
| Deadline refusal | `53 47 4b 05 A 06 08` |
| Stopped command with 5 and 6 unread bytes | `53 47 4b 05 A 06 06 J 04 04 01 00 00 00 00 00 00 00 05 06 01 02` |
| JobPart at offset 960 | `53 47 4b 19 J U c0 07 02 61 00` |
| JobAck through byte 961 | `53 47 4b 1a J U c2 07` |
| Hello for Observe (`[Some(50), None]`) | `53 47 4b 02 A 00 00 05 0c J 01 32 00` |
| Login with ObserveGap (`[64, 0]`) | `53 47 4b 05 A 06 09 J 40 00` |
| Observe Leave (epoch 0) | `53 47 4b 1b J 00 03` |

### Output observer extension

The opt-in jobs envelope (`SGK`) also carries read-only output observer
messages under `Request::Observe(JobRef, Pair<u64?>)` (tag `12`),
`Reply::ObserveGap(JobRef, Pair<u64>)` (tag `9`), and
`Msg::Observe(Scope, ObserveMessage)` (tag `27`). An observer certificate
MUST carry exactly one principal, `shellguard-observe:<account>`, and no
extensions or critical options. Its welcome uses reserved slot `255`
(`OBSERVE_SLOT`), disjoint from command slot `0` and PTY slots `1..=4`.

Require the pinned observer subject for the exact dispatched command.
The observer grant begins at claim and ends at its configured monotonic
deadline or revocation. Recheck the certificate, grant and revocation
before each status and output datagram, including retries and every
frame within a burst. Apply the same checks to `Leave` acknowledgments
and their cached retries. Revocation cannot recall a released datagram.

With live-only observation, take the listener's collected stdout and
stderr ends as tentative minimum offsets. Validate both requested offsets
before committing these minima with the first successful attachment.
A failed request MUST NOT change either minimum. Keep both across a lost
welcome, reconnect and handover. Bytes still in OS pipes at admission
can appear later. For example, if a refused request sees collected ends
`[5, 3]` and the first admission sees `[11, 7]`, an observer omitting
both offsets starts at `[11, 7]`, subject to subsequent eviction.

`ObserveMessage` tags are `0` `Poll(Pair<u64>)`, `1`
`Output(Output, u64, Bytes)`, `2` `Status(ObserveStatus)`, and `3`
`Leave`. `ObserveStatus` encodes `(base: Pair<u64>, eof: Pair<u64?>,
gap: Pair<u64?>, truncated: bool)` and discloses no stdin offset, exit
code, or owner recovery state. Observer acknowledgments advance only the
observer's own cursor and never release the primary consumer's buffer or
apply backpressure to the child process. Cached `ObserveGap` replies
recheck the window, live grant, and revocation before sending or retry.

## Experimental port forwarding (`SGT`)

Multiplexed TCP port forwarding uses its own envelope marker `53 47 54`
(`SGT`, `BE32(84)` in the signed login transcript). Ordinary V0.1
endpoints and `--jobs` listeners ignore `SGT` datagrams.

* `SessionRequest::Forward(req)` (tag `6`) commits to `ForwardKind::Local { target }`
  (`-L`) or `ForwardKind::Remote { bind }` (`-R`) and `max_streams` (`1..=32`).
  `Hello` carries `(0, 0)` terminal dimensions.
* `Msg::Tunnel(scope, message)` (tag `30`) carries multiplexed bidirectional
  stream messages (`Open`, `OpenOk`, `OpenErr`, `Data` up to 928 bytes,
  `Window` with cumulative ACK and additive credit, `Fin`, `Reset`, `Ping`,
  `Close`). Each stream has its own byte offsets, receive window (default
  128 KiB), and flow-control credit so a stalled connection cannot
  head-of-line-block sibling streams.
* `ForwardKind` also supports `LocalUnix { path }` (tag `2`), `RemoteUnix { path }`
  (tag `3`), and `Agent` (tag `4`). `SocketPath` requires an absolute UTF-8
  path of 1 to 96 bytes with no trailing slash, control characters, empty
  segments, `.`, or `..`. `Agent` never lets the client choose the server
  socket path; `sgd --allow-agent-forward PATH` sets it locally.
* Welcome slots `128..=131` (`TUNNEL_SLOT_BASE..TUNNEL_SLOT_BASE + 4`) are
  disjoint from command slot `0`, PTY slots `1..=4`, shared viewer slots
  `132..=135`, control slots `136..=139`, and observer slot `255`.
* Authorization accepts either a dedicated certificate with the sole
  principal `shellguard-forward:<account>` and no extensions, or an account
  certificate with the empty `permit-port-forwarding` flag. `ForwardKind::Agent`
  requires either the sole principal `shellguard-agent:<account>` with no
  extensions or `<account>` with the empty `permit-agent-forwarding` flag.
  A `permit-pty`-only certificate is rejected for all forwards, and
  `permit-port-forwarding` does not authorize `Agent`. Server-side policy is
  default-deny.
* Handover preserves all open streams and offsets using the same
  HMAC-BLAKE2s `MoveHello`/`MovePart`/`Moved` exchange. The listener
  rechecks certificate validity and `ReplyPath` before every outbound frame.

### Port-forwarding test vectors

In these [executable vectors](../shellguard-protocol/src/tunnel.rs), `A` and
`I` denote 16 copies of byte `11` and `44`, respectively. The signed login
transcript for `SessionRequest::Forward` begins with `00 00 00 54` (`BE32('T')`).

| Message | Hex bytes |
| --- | --- |
| Hello (`Local 127.0.0.1:3000`, `max_streams = 16`) | `53 47 54 02 A 00 00 06 00 00 7f 00 00 01 b8 17 10` |
| Tunnel `Open` (epoch 0, stream 1, window 131072) | `53 47 54 1e I 00 00 01 80 80 08` |
| Tunnel `Data` (epoch 0, stream 1, offset 0, `"ok"`) | `53 47 54 1e I 00 03 01 00 02 6f 6b` |

## Experimental PTY control and shared viewers (`SGC`)

Non-attaching PTY automation, shared viewers (`-x`), write-only `OSC 52`
clipboard updates, and validated `OSC 7578` URL open notifications use the
distinct envelope marker `53 47 43` (`SGC`, `BE32(67)` in the signed login
transcript). `--jobs` and `privsep` listeners ignore `SGC` datagrams.

* `SessionRequest::Control(req)` (tag `7`) and `LoginReply::Control(reply)`
  (tag `7`) require ordinary owner authorization (`<account>` + `permit-pty`).
  `ControlRequest` tags are `0` `StartDetached(Option<SessionName>)`, `1`
  `Capture { target, plain, scrollback }` (`scrollback <= 500`, output capped
  at 256 KiB), `2` `SendInput { target, len, digest }` (`1..=960` bytes with
  BLAKE2s-256 digest), `3` `Wait { target, kind, timeout_secs }`, and `4`
  `AttachShared { target, read_only }`.
* Welcome slots `132..=135` (`SHARED_SLOT_BASE..SHARED_SLOT_BASE + 4`) are
  reserved for shared viewers and `136..=139` (`CONTROL_SLOT_BASE..CONTROL_SLOT_BASE + 4`)
  for ephemeral control operations.
* `Msg::Control(scope, msg)` (tag `31`) carries `CapturePull`, `CaptureData`
  (up to 928 bytes), `CaptureClose`, `SendBytes`, `SendAck`, `WaitPoll`,
  `WaitStatus`, chunked write-only `Clipboard` (up to 4,096 UTF-8 bytes, `?`
  read queries rejected), `ClipboardAck`, `OpenUrl` (`http://` or `https://`
  only, max 512 bytes, no control chars or shell metacharacters), and
  `OpenUrlAck`. Both clipboard and URL open are opt-in on both `sgd` and `sg`.

### Control test vectors

In these [executable vectors](../shellguard-protocol/src/control.rs), `A` and
`S` denote 16 copies of byte `11` and `55`, respectively. The signed login
transcript for `SessionRequest::Control` begins with `00 00 00 43` (`BE32('C')`).

| Message | Hex bytes |
| --- | --- |
| Hello (`StartDetached(None)`, 80×24) | `53 47 43 02 A 50 18 07 00 00` |
| Control `WaitPoll` (epoch 0) | `53 47 43 1f S 00 05` |

## Canonical file transfer archive (`SGF\x01`)

`sg cp` runs over ordinary `SessionRequest::Exec` command pipes (invoking
`sgd fs-send` or `sgd fs-recv`, with no implicit shell or `tar`). The binary
stream begins with the 4-byte header `SGF\x01` followed by 4-byte big-endian
length-prefixed postcard `Record` values (`Dir`, `FileStart`, `FileData` of
1 to 16,384 bytes, `FileEnd` with BLAKE2s-256 digest, and `Done` followed by
EOF). Relative paths reject leading/trailing slashes, empty segments, `.`,
`..`, NUL bytes, and depth above 64. Permission bits are masked with `0o777`.

In ordinary (non-`privsep`) mode, `sgd` keeps command attachments (`job_active`)
separate from PTY attachments (`active`), so `sg cp` and `sg host -- cmd`
can run concurrently alongside an interactive shell. `sgd privsep` preserves
its strict single-slot exclusion.
