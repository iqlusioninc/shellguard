# Privilege separation for multi-user ShellGuard

[Reading guide](README.md) / [Implemented Linux services](#linux-privsep) / [Two-account test](../sgd/tests/privsep.md)

**Proposed Linux architecture.** Start one independently provisioned
service per Unix account. The host service manager assigns credentials
and connects processes before any packet arrives. A packet can request
work from an existing service. It cannot select a Unix identity for a
privileged process to assume.

Use [ShellGuard Protocol V0.1][wire] with one UDP endpoint per account.
Require a pinned device, an enrolled signing key, and a user certificate
from a pinned CA for each account. Start with administrator-managed
policy. Defer sharing endpoints. Plain keys and alternate certificate
principals require a later protocol review.

The [original implementation][tree] runs workers and the listener
under one UID. Its [listener][listener] derives the login from that
[UID][account]. The [Linux implementation of `sgd privsep`](#linux-privsep)
separates those identities while keeping the same wire protocol. The
wider [design][design] describes the target architecture.

Use the [first prototype](#first-prototype) to test two accounts,
cross-UID PTYs, and independent teardown. Add [OpenSSH sources][sources]
in stages. [Shared endpoints](#routing-a-handover) need a separate
routing design.

## Security boundary

Suppose Alice's laptop can reach both `alice` and `build`. A shell on
`alice` can run arbitrary code as Alice. It must have no way through
ShellGuard to read either listener's keys, operate `build`'s jobs, or
obtain a worker for `build`. A paired device without an authorized user
signature gets no inventory or job access, even if it knows a live
attachment ID and controls the UDP route.

Treat the network, the forwarding bastion, other enrolled users, job
output, target-UID processes, and everything they can write as hostile.
Trust the host kernel, service manager, administrator, and the enrolled
client. Each account also trusts its own transport, authorizer, and job
guard for the purposes below. Limit a compromise of any one of these
services to the account it serves.

**The Unix account is the local isolation boundary.** Two jobs under
one UID can share files, signal each other, and sometimes inspect each
other's processes. Separate remote owner IDs cannot fix this. Give
mutually distrustful owners different Unix accounts. Ordinary Unix
permissions, shared groups, writable build inputs, and any existing
route to another identity still matter. For example, if `build` executes
a script writable by Alice, isolating the two listeners does little good.

### Enrollment

The administrator provisions an immutable account record and explicit
authorization rules. Admit a login only when **one rule matches the
entire request**. Independent lists of devices and users can accidentally
authorize every combination. A laptop enrolled for Alice and a CI signing
key enrolled for a builder must not form a new login pair by accident.
For example, suppose the only approved combinations are as follows.

| Device | Account | Owner | Subject | CA and principal | Source | Operations |
| --- | --- | --- | --- | --- | --- | --- |
| Laptop | `alice` | Alice | Personal key | Staff CA, `alice` | Central | New, List, Resume |
| Build agent | `build` | CI | Build key | CI CA, `build` | Central | Exec, Recover |

Both rows require user certificates. The laptop with the build key
matches neither row, even if it can reach the build listener. A
successful lookup may fulfill the source condition of a matching row.
It cannot supply a missing device binding or add operations to the row.
Reject ambiguous matches. Record the rule ID and snapshot generation
with every decision.

Provision the following state for each service.

| Record | Fixed by the administrator |
| --- | --- |
| Account | Service ID, stable account ID, account generation, canonical login name, UID, primary and supplementary groups, home, working directory, and login shell |
| Device | Server identity and endpoint, pinned client key, eligible account, and service |
| Authorization rule | Device, account, stable owner, subject key, credential kind, permitted issuer and principal where applicable, allowed policy sources, operations, and maximum lease |
| Execution policy | Job types, limits, retention, permitted privilege transitions, and termination policy |
| Policy snapshot | Generation, revocations, validity deadline, and the sources whose decisions may narrow or satisfy each rule |

Resolve users and groups during provisioning. Reject root, service
identities, duplicate UIDs, ambiguous names, disabled accounts, and
mappings that cannot be kept current. Inspect effective group membership,
ACLs, file capabilities, and access to management sockets. Exclude
privileged groups and accounts with administrative paths such as control
of a privileged container daemon from the first deployment.

Pin the intended endpoint and server key together in a distinct client
configuration for each account. Rotate server credentials when an account
identity is replaced. Stop and drain the old service before reassigning
any login or service UID. Check external processes, files, ACLs, and
supervisor state for the old identity. A new generation invalidates
ShellGuard references but cannot change Unix ownership of existing files.

Enrollment grants access to ShellGuard explicitly. Sharing an OpenSSH
record does not import `Match`, `AllowGroups`, PAM account checks, MFA,
chroot, forced commands, or an SSH revocation policy. Leave an account
disabled if a required control cannot be enforced here.

## Processes and authority

The manager provisions this topology once per account. Only the transport
handles ShellGuard packets. Only the guard owns the service side of a job's
I/O. The monitor observes slot lifetime independently of both the guard
and the account. The arrows show runtime communication.

```mermaid
flowchart TD
    T["WireGuard transport"] <-->|"Login exchange"| A["Authorizer"]
    A <-->|"Bounded records"| R["Policy reader or lookup runner"]
    A <-->|"Decisions, revocations, and ACKs"| G["Job guard"]
    T <-->|"Bound records and replies"| G
    G <-->|"Arm, stop, and confirm"| M["Slot monitor"]
    M -->|"Supervise unit"| W["Fixed-UID worker"]
    G <-->|"Launch, child FDs, and status"| W
    W -->|"Start"| J["Shell or command"]
    G <-->|"PTY or pipes"| J
    G <-->|"Bounded screen data"| V["Per-job renderer"]
```

| Component | Authority if compromised | Required limit |
| --- | --- | --- |
| Host service manager | Can assign Unix credentials and stop units across the host | Only local, administrator-defined topology. No remote request parser or general launch RPC |
| Slot monitor | Can stop one provisioned slot and attest to its supervision state | No program selection or worker-supplied target. Obtain lifecycle evidence directly from the manager |
| Transport | Reads that account's plaintext, owns its WireGuard secret, identifies devices and bindings, and can inject live traffic | No policy decision channel to impersonate the authorizer, worker channel, or job descriptors |
| Authorizer | Can admit users within its account and invalidate grants | No network socket, job descriptors, choice of UID, or attachment secret |
| Job guard | Can exercise its account's worker and job authority, including launch, I/O, and handover | Cannot reach another account's workers, keys, or policy. Receives decisions directly from its authorizer |
| Central reader or lookup runner | Can influence access through its configured source | Separate identities by account and source trust. Cannot change the mandatory enrollment rule |
| User file reader, worker, and job | Can act as the target UID and misreport results | The reader gets a lookup channel. The worker gets a one-use launch channel. The job gets only standard streams. None can issue a decision |
| Renderer | Can observe and misrepresent one job's screen | No PTY master, input path, network, keys, or access to another job |

Use separate, non-login service identities for the transport, authorizer,
and guard of each account. Do not pool these identities, writable
runtime directories, helper state, credentials, or IPC endpoints across
accounts. A shared directory service is a shared trust dependency. Record
which accounts it can affect.

The transport sees the plaintext `Welcome`, including the V0.1 handover
key. It can already speak for a live attachment. A private grant channel
limits what it can do during admission, but cannot make its claims about
packet delivery independently trustworthy. An untrusted UDP relay can
forward opaque ciphertext. [Delegated signatures][delegation] could let
a verifier check a proposed move without acquiring signing authority.
They would still require trustworthy evidence of the actual transport.

### Host setup and worker slots

Keep all ShellGuard processes unprivileged. The manager starts each
worker with the final credentials for one account and places it in a
nondelegated [cgroup v2][cgroup] before handing out a launch channel.
Provision a bounded set of idle, single-use workers. Each slot has a
manager-owned identity, a generation, a fresh private channel to the
guard, and a way to stop that slot only. Report slot exhaustion only
after authorizing the operation.

The manager gives the guard its endpoints via inherited descriptors
or a private provisioning channel. It retains no data-channel copies.
Only the manager can assign or replenish a slot. Tie slot cleanup to
the lifetime of the guard and to an independent deadline monitor. Run
that monitor outside the subtree it supervises, beyond the login UID's
signal and tracing permissions. The manager must stop the slot if the
monitor fails or stalls, even while the guard is stopped.
The monitor accepts a stop request and a single absolute
deadline for its own slot, bounded by an administrator-set maximum.
It never accepts a caller-selected PID, cgroup path, unit name, UID,
executable, command line, PTY path, or environment.

Use native service-manager facilities where available. If a host needs
an adapter to wire channels or supervise slots, review its privileges
and fixed interface as part of the host trust boundary. Do not give a
daemon general service-manager access. The first implementation can use
a finite pool and drain before replenishment. Pre-enrolled accounts
need no setuid launcher.

Apply these rules before accepting work.

* Set and verify real, effective, and saved IDs, supplementary groups,
  umask, resource limits, and empty capability sets. Drop the capability
  bounding set and enforce the [Linux default](#privileges-of-retained-jobs)
  on each service and worker independently.
* Load service binaries, libraries, keys, policy, working directories,
  and startup configuration from administrator-controlled locations.
  Never source the target's dotfiles or environment in a service.
  Reserve the target's home and login shell for target-UID code.
* Deny job access to service memory, control sockets, manager APIs,
  credential stores, and other accounts' process data. Check procfs,
  ptrace, [`pidfd_getfd`][pidfd], shared groups, dumps, and crash collectors.
  Disable core collection for sensitive processes. Set non-dumpable
  state after the final exec and credential changes where applicable.
  Check visibility from other host accounts too. A private procfs
  mount in a job controls only what that job sees.
* Open admission only when the processes agree on the account record,
  active policy generation, and channel roles. Fail startup on a mismatch
  or missing control path. Test deliberate swaps between account units.

### Privileges of retained jobs

**Keep [`no_new_privs`][nnp] as the Linux default beyond the prototype.**
For the restricted profile, set it in the manager before service startup.
Verify it before accepting work and fail closed on error.
Fork and exec preserve the flag and a process cannot clear it. Shells
and pipe commands inherit it. No login request, certificate, environment
variable, or terminal operation may relax it. Ordinary setuid [`sudo`][sudo]
elevation is intentionally unavailable.

The Linux implementation accepts a local `--no-new-privs=false` opt-out
for a whole daemon lifetime. This explicitly leaves the restricted
profile. In ordinary mode the listener forks its own workers and must
also leave the bit unset. With `sgd privsep` the listener always sets the
bit on itself, as does the monitor. The listener and worker must
independently configure the same **job** policy and agree during
registration before binding UDP. An inherited bit is irreversible.
A worker or ordinary listener configured for
`false` rejects an inherited `true`. Private helpers preserve the
effective setting. Root refusal, equal credential checks, capability
checks and all enrollment rules remain in force in both modes.

The opt-out allows what local exec policy otherwise permits. It does
not guarantee working `sudo`. In particular the privsep units still
require an empty capability bounding set. Changing the setting requires
replacing the service. Treat every retained job under the relaxed
policy as potentially privileged. Do not mix policies on one login UID.

Suppose Alice starts a root shell with `sudo -i` and her certificate
expires. If the job survives, an authorized `Resume` can deliver input
to that same root shell. Even after the shell exits, a still-valid
[per-terminal sudo timestamp][sudoers] may survive on the original PTY.
Disabling timestamp caching alone cannot retire a running root shell.
The transport and guard could both inject privileged input while it runs.

The flag prevents gaining privileges through setuid, setgid, and file
capabilities at exec. It leaves existing authority intact. An independent
[user service manager][systemd-exec] can start processes under its own
policy when asked over IPC. Audit reachable sockets, scheduled jobs,
passed descriptors, and other sessions under the same UID. Use distinct
Unix accounts where these paths would undermine isolation.

Any future administrative profile needs separate review and explicit
host enrollment. Provision a separate login UID and worker pool. Keep
the flag on all ShellGuard control services. Treat the entire job as
privileged from admission. Require termination on detach, expiry, or
revocation and forbid resumption or recovery under ordinary grants.
Review persistence separately before allowing privileged jobs to survive
loss of access.

### Private channels

Use private, inherited Linux `AF_UNIX` `SOCK_SEQPACKET` pairs with a
single role and direction for each message kind. Bind each endpoint to
its account generation, peer role, service instance, and permitted
operations at provisioning. A trusted service restart gets new channels
and a fresh instance ID. Discard pending state from the old instance.

Provisioning assigns the peer's role. Linux [`SO_PEERCRED`][unix] can
reflect credentials from socket creation. Inherited endpoints may all
identify the manager. Verify the channel manifest and prevent descriptor
leaks. On **every** receiving endpoint, enable `SO_PASSCRED` before any
traffic. Require exactly one kernel-validated `SCM_CREDENTIALS` per record.
Compare UID and GID with the provisioned sender in the same user namespace.
Reject missing or unexpected credentials. Keep real, effective, and saved
IDs equal for each sender. Credentials alone cannot distinguish two
processes under the same UID or establish a role from a PID. Treat any
sender on a target-UID channel as that account.

| Channel | Permitted records |
| --- | --- |
| Transport to authorizer and guard | The same local exchange ID, enrolled device, receive binding, attempt, and immutable request. Only the authorizer assembles and verifies login proofs |
| Authorizer to transport | Challenges, partial-proof bitmaps (`ProofAck`), and denials on the original exchange and binding. Ordered policy changes with an acknowledgment path |
| Authorizer to reader or runner | One lookup ID, source ID, generation, deadline, and the fields needed for that lookup. One bounded result on that channel |
| Authorizer and guard | Guard confirms the exact pending exchange and job sequence before challenge issue. Authorizer issues one-use decisions and ordered policy invalidations. Guard acknowledges each invalidation. A transport message cannot substitute for either |
| Transport and guard | Bound job records, handover exchanges, send checks, and generation-tagged replies. No launch instructions from the transport |
| Guard and slot monitor | Arm and acknowledge a fixed slot and deadline once, stop it, and confirm cleanup. Bind all records to the service instance and slot generation |
| Guard to worker | One launch for a reserved job and slot generation, carrying one slave FD or three child pipe ends and the approved launch data |
| Worker to guard | Bounded launch result and exit status for that slot. No descriptors, executable choices, or authority to address another job |

Use a fixed versioned record header, exact lengths, checked arithmetic,
and explicit state transitions. Reject missing, duplicate, late, or
unexpected records, except for defined retries. Bound queued bytes,
records, descriptors, and in-flight operations per channel. Reserve
capacity for revocation and cleanup. A blocked peer cannot block the
control loop or another account.

Receive with [`recvmsg(MSG_CMSG_CLOEXEC)`][recv]. Take ownership of
**every** delivered FD before any fallible parsing. Reject `MSG_TRUNC`,
`MSG_CTRUNC`, unknown control messages, unexpected credentials, wrong
counts, types, or directions. Close every received FD on every rejection,
including partial ancillary delivery. A truncated control buffer can
still contain live FDs. The kernel closes only excess descriptors.
Forbid [`SCM_RIGHTS`][unix] except for provisioning and launch. Check
socket kind, access modes, and role-specific invariants before installation.
Never accept a job-supplied FD as a trusted channel.

A queued descriptor can outlive its sender. Passing it duplicates access
to the open file description. Closing one copy cannot recall the others.
Close spare endpoints at startup, after sending, on cancellation, and on
every error path. Start a new slot with entirely new kernel objects.

## From login to a running job

### Admission under V0.1

Keep one device, account, enrolled owner, pinned subject key, and pinned
CA per listener. Pre-enrolling the subject is an extra local requirement.
V0.1 checks the subject against the owner while a job remains.
The proposed check also applies before the first job and after the last.

`Hello` contains no account selector. The authorizer
reconstructs the canonical account from its own enrollment. Preserve
the [signed message][signed], including the exact certificate and
canonical typed request. The attempt ID and geometry are challenge
state, outside the signature. Freeze them with the nonce, request, and
actual receive binding.

Apply every [V0.1 admission check][admission], including the explicit
account principal, empty critical options, and an empty `permit-pty`
extension for **every** operation, including `Exec` and `List`. Require
the exact certified subject and algorithm in SSHSIG, the expected
namespace, hash, and version, and complete consumption of the proof.
Check issuer and subject algorithms independently. Verify both parts of
a composite. Additional policy may only narrow admission. A reissued
certificate for the enrolled key can preserve ownership. Changing the
subject key cannot transfer a retained V0.1 job.

Check the exact certificate payload for `permit-pty`. A flag contains
zero bytes. A nested empty SSH string contains four zero bytes and
fails this check. The text view in [`ssh-key` 0.7.1][option-map] cannot
distinguish these cases. Require a lossless option decoder before relying
on this distinction. Reject unsupported critical options even when their
binary payloads decode successfully.

### Optional jobs status reader

The [jobs experiment](../README.md#grant-status-access) adds one local
reader enrollment outside V0.1. The provisioned `--subject` remains
the only owner, including before the first claim and after revocation.
An explicit second fingerprint and [status-only certificate](PROTOCOL.md#restricted-status-query)
allow one signed lifecycle query at a time on the claimed job. The reader
gets no login, worker request, PTY, pipe or manager privileges. The listener
resolves the query without any worker IPC. Provision and revoke the reader
at the listener. A status reply cannot establish worker teardown.

### One decision, one effect

The guard serializes job mutations for an account. Advance the account's
job sequence on every creation, removal, or replacement, even when the
same name and slot are reused. Never reuse a sequence within one service
instance. The sequence and local deadlines travel only over IPC. They
do not change what the client signs.

| Object | Required context |
| --- | --- |
| Pending exchange | Service instance, account and policy generations, device, receive binding, wire attempt, fresh local exchange ID, immutable request and geometry, job sequence, and registration deadline |
| Decision | Pending exchange with the same job sequence, challenge identity and deadline, one-use decision ID, owner, verified subject, credential kind, issuer, matched principal and source, permitted actions, restrictions, validity interval, and lease deadline |
| Attachment | Consumed decision, immutable job ID and generation, original job permission ceiling, random attachment ID and key, epoch, approved binding, and live deadlines |

1. The transport sends the same registration request to the authorizer
   and guard. The guard adds the current job sequence to the pending
   exchange exactly once. The transport cannot select the sequence.
   **Before issuing the challenge**, the authorizer must receive the
   guard's direct acknowledgment of that sequence and the exact exchange.
   Otherwise a client could sign a resume before the guard even records
   which jobs existed. Bound registration with a local deadline. On
   timeout cancel both records. Allocate no PTY and reveal no inventory.
   The authorizer's 15-second proof window begins when it issues the
   challenge. Neither step extends the client's login budget. Exact
   retries keep the original sequence, nonce, and deadlines. Displacement
   cancels both records and any lookup.
2. The authorizer verifies the credential, signature, enrollment,
   revocations, and operation policy. It sends a decision directly to
   the guard, echoing the recorded sequence and including the exact
   completing datagram for receipt handling.
   Accept only a matching pending exchange on the expected channel.
   Reject mismatches, even if the local ID matches.
3. The guard filters by account, generation, and verified owner **before**
   checking names, collisions, selectors, quotas, or ambiguity. Resolve
   the selector to an immutable job ID and generation. In the single-owner
   prototype, require the recorded sequence to match the current sequence.
   On a mismatch require fresh intent. Never let an old decision follow a
   reused name or slot.
4. Confirm the transport can still reply on the original binding. Under
   the guard's serialization, recheck the live grant, policy generation,
   job sequence, selection, job generation, state, quiet period, and
   deadlines after the last wait. For recovery, recheck both output
   ranges before closing stdin or releasing either prefix. Consume the
   decision and record the result or reservation in one transition.
   Concurrent copies see the same outcome. A failure consumes the decision too.
5. Transport readiness is a preflight check. At each actual send, the
   transport checks the selected encryption batch against the expected
   binding and the current authorization state for that reply. If either
   changed, suppress the reply. A launch may already have taken effect.
   Resolve it through the [lost reply rules][receipts].

At creation, store the job's ownership and limits on future access
separately from the one-time right to create it. Intersect those
limits with each new grant and current policy. A retained job may
require a particular issuer, principal, device, or role at reattachment.
The same subject under a weaker grant cannot read output or acquire
rights that the job forbids.

| Request | Required effect and boundary |
| --- | --- |
| `List` | Return only permitted shells for this owner. No launch, attachment, or handover key. Protect the cached inventory like the original reply |
| `New` | Reserve an unused shell slot after checking name, quota, and PTY rights. Require a positive launch result before `Welcome` |
| `Resume` | Require PTY and resume rights for one eligible shell. Require listing rights to return choices. Never create a replacement. Reset attachment input sequencing and send a fresh screen |
| `Exec` | Reserve the invocation and start its runtime deadline. `Welcome` permits argument delivery. Validate the complete length, digest, and exact argument vector before dispatch. No implicit shell or interpreter fallback |
| `Recover` | Require authority to reclaim this invocation, close stdin, and release prefixes. Check both output offsets before mutating either stream. Never launch or replay input |
| Scoped traffic | Require the exact job kind, live grant, action, attachment, epoch, and receive binding. Check before confirmation, timers, writes, acknowledgment, resize, output, detach, close, cancellation, and completion |

Preserve [V0.1's limits][results] of one live attachment, four shells,
and one command per listener. After 15 seconds without contact, an
authorized `New` or `Resume` can replace a shell attachment. A retained
command still blocks both. `Exec` requires no attachment and no command.
[Command recovery][recover] requires a complete argument prefix and a
child or recorded result. A live command attachment must also have been
quiet for 15 seconds. Silence alone never retires a grant.

The sequence check protects one exchange. Suppose `List` shows shell 2,
that shell exits, and another shell takes slot 2 **before** the next
`Resume` begins. The signed selector can legitimately match the
replacement. V0.1 cannot prove it is the shell the user saw. Recheck
owner and permissions on the selected job. Never replay queued input
on a fresh attachment.

An ordinary `Poll` can release output. `Recover` closes stdin even if
the new `Welcome` is lost. Use unique invocation names because V0.1
recovery signs a name and offsets without a unique execution ID.
Where exact selection across requests matters, a later protocol should
return a stable job ID and generation in listings and launch replies,
and sign them in `Resume` and `Recover`. They remain selectors only.

### Launch and terminal ownership

The guard reserves one worker generation. For commands, start the
deadline at reservation, including argument transfer. Validate the signed
argv prefix separately from stdin. Before passing any child descriptors,
obtain the independent monitor's acknowledgment for this slot, generation,
and absolute deadline. For a command, arm the original runtime deadline.
For a shell, arm the site's hard lifetime limit. The guard separately
enforces the shorter launch timeout and the shell's idle policy.
If the monitor cannot arm the slot, fail the reservation.
Recheck authorization, deadline, binding, and slot before dispatch.
The worker checks the generation and deadline again before exec.
The guard cannot rely on this last check to enforce revocation.

**Treat the first successful enqueue of launch authority as irreversible.**
A stopped worker can receive the record later. Never redeliver it to
another worker after a timeout. Mark uncertain launches for teardown,
close the slot's channels, and wait for the manager to reconcile it. A
retry cannot turn one signed operation into two launches.

* The guard allocates the PTY after authorization, opens the slave via
  [`TIOCGPTPEER`][ptpeer] with `O_NOCTTY` and close-on-exec, and retains
  the only master. Give the worker the already open slave. A fresh
  session leader acquires it as the [controlling terminal][ctty] and
  installs standard streams. The guard owns resizing and bounded I/O.
* Verify the actual [slave owner and mode][grantpt] and devpts mount
  isolation. A guard-owned slave can work as an inherited FD yet fail
  when a program reopens it by name. Check job control, `/dev/tty`, slave
  reopen, and access by unrelated UIDs. A successful open can also reach
  the [wrong terminal][ttyname]. Each [devpts instance][devpts] allocates
  its own numbers. Expose the allocating instance at the job's slave
  path. Never broaden access to a host-wide group to make reopen work.
  Disable PTYs on unsupported hosts. Never let a worker nominate a path
  to chown or hand it the master.
* For commands, pass exactly the stdin read end and stdout and stderr
  write ends. The guard holds the complementary ends. Close unused copies
  promptly so EOF remains observable. Give the final program only FDs
  0, 1, and 2, a clean environment, explicit working directory, validated
  executable selection, and known signal masks and dispositions.
* Treat every renderer result as untrusted. Isolate its memory, FDs, and
  CPU budget from other renderers. Validate complete repaint frames on
  the client. Confine a renderer failure to its job. Other accounts'
  I/O and timers must continue.

Keep three observations separate.

| Observation | Evidence | Consequence |
| --- | --- | --- |
| Supervision is armed for this generation | Independent slot monitor | The guard may dispatch once if the grant is still valid |
| Reported program startup or exit | Worker supplies account-local status only | A positive shell launch report is required for `Welcome`. A command `Welcome` only reserves argument delivery |
| The old slot is clean | Manager confirms termination and the guard retires the old endpoints | Only then may the manager provision a fresh generation |

The worker must distinguish successful exec from program exit.
EOF, a PID, or service startup is insufficient. For example,
[systemd service startup][service] with `Type=exec` observes exec of the
configured service binary. For a prestarted worker that binary is the
worker itself. Withhold shell success on missing or uncertain
status and reconcile the slot. Recheck the grant before publishing
a success.

A hostile account can fabricate its own program status. No worker
report can extend a lease, authorize another operation, prove termination,
or release capacity. The general shell profile offers no attestation of
which executable ran. A policy requiring that guarantee needs an
independently trusted launch path and protected executable dependencies.
Reject such a policy until those exist.

### Continuity and retries

Issue a fresh random 32-byte handover key and attachment ID at epoch
zero on each successful attachment. Keep the key independent of all
IDs, handshake hashes, and tunnel keys. The guard owns the live copy.
Send it only in the encrypted `Welcome` on the original login binding.
The transport necessarily sees it. Minimize plaintext lifetime and
clear buffers on disposal.

The guard keeps an unconfirmed welcome receipt separate from the latest
other decision. Keep the original completing bytes in bounded sensitive
storage. Require byte equality, attempt, device, account, generation, and
binding within 15 seconds of the decision. A retry borrows the same key
from the live, unconfirmed attachment at epoch zero with the same ID and
slot. First accepted use, committed move, retirement, or timeout ends
welcome recovery. Invalidate stale inventory too. Only a denial may
outlive the certificate.

An uncertain shell launch calls for a signed listing and explicit resume.
Without a delivered `Exec` welcome there is no argument prefix to recover.
After sending the full prefix, try `Recover`. Failure to recover cannot
establish that the command never ran.

A changed UDP address on the same binding needs no new proof. On rekey,
pause job traffic. Preserve the [V0.1 handover checks][handover], including
a fresh challenge, exact predecessor, locally observed target, and the
actual send binding. Recheck the original 30-second challenge deadline,
current grant, and predecessor at commit.
Record the move before replying. A retry of the exact proof can recover
the same acknowledgment for the live successor within 30 seconds.
A rejected proof leaves the pending challenge alone.

Suppose the client last confirmed `(A, 7)` and prepared a proof for B.
Only its own outstanding proof can justify B as an alternate predecessor.
A move to C finishes at epoch 8 if the proof was lost or 9 if the reply
was lost. A late reply on B cannot release traffic on C. Preserve partial
writes, stream offsets, owner, restrictions, and deadlines across a move.
A fresh login gets no automatic replay of input from the old attachment.

### Replies already in flight

Give each queued reply a local authorization record with its service
instance, policy generation, device, expected binding, scope, and expiry.
The transport must know when these records become stale. A policy
generation alone cannot distinguish two successive viewers.

Give each retriable result its own lifetime too. Cancel queued welcome
retries on confirmation and queued listings on inventory invalidation,
even if the attachment and policy are unchanged.

Serialize retirement with actual sends. For a move, detach, replacement,
or close, stop new work on the old scope. Tell the transport to cancel
that scope, discard queued batches, and acknowledge before publishing
the successor. Bound the wait and stop the account on loss of control.
Recheck the binding, certificate interval, and deadlines at encryption
and before handing the packet to the socket. Keep transport-local
authorization records off the wire.

A move changes the approved binding and epoch of the same attachment.
Preserve accepted input, including a pending partial write, across that
change. Retirement of the attachment discards unwritten input. Never
transfer an old viewer's queued writes to a new attachment.

Allow a separate, narrowly scoped [final receipt][close] after retirement.
For shells, repeat only the matching `Detached` for up to 15 seconds
or `Closed` with its final input sequence for up to one second. For an
accepted command [`Finish` or `Cancel`][finish], allow only the matching
`Closed(scope, 0)` under the same one-second close limit. Enforce the
original scope, binding, grant limits, and policy on each retry. Explicit
revocation cancels even these receipts. A receipt cannot confirm a
successor, reopen I/O, or prove process termination.

## Expiry, revocation, and teardown

Check certificate wall time at admission and use, including both bounds
of `valid_after <= now < valid_before`. Also cap the lease with an
absolute monotonic deadline. On Linux use [`CLOCK_BOOTTIME`][clock]
in one time namespace so suspension counts. Bound the initial lease by
the remaining certificate interval, policy freshness, and local maximum.
A clock rollback cannot extend that deadline or revive retired state.
Never start a fresh relative timeout on each IPC hop.

Check policy before every effect, including deferred work. A revoked
grant might already have input in the guard's queue and a frame in the
transport's queue. Purging only the authorizer would leave both usable.
When online policy changes are supported, have the authorizer coordinate
the following barrier for its account. Invalidate the entire account
snapshot on any change until every grant dependency can be tracked.

1. **Fence the old generation.** Stop issuing decisions. Serialize the
   change with guard operations and final transport sends. Give both
   processes the new minimum accepted generation over trusted control
   paths. Discard pending lookups, old decisions, attachments, secrets,
   queued work, and receipts for affected grants. Reject late arrivals
   even after the queues have been emptied. Serialize the final generation
   check with each nonblocking write, launch dispatch, and socket send.
   A check at dequeue followed by an unguarded send is insufficient.
2. **Confirm access stopped.** Each participant acknowledges only after
   its old work can no longer commit or reach the socket. For **each**
   of the guard and transport, require either its acknowledgment for this
   service instance and generation or independent manager confirmation
   that the old instance stopped. Ignore stale acknowledgments. Report
   revocation as pending until both participants satisfy this rule and
   the [restart checks](#revocation-across-restarts) hold. Bytes already
   handed to the kernel can still arrive. Released descriptors and earlier
   effects cannot be recalled.
3. **Resolve the job separately.** Detach or ordinary lease expiry may
   leave a supervised job for fresh authorization. Drop unwritten input
   and close old command stdin. Retain only bounded job output under the
   original ownership and retention policy. Kill pending launches on
   invalidation. Account disable, explicit termination, or lost supervision
   requires stopping the affected units.
4. **Fail closed on lost control.** Bound the wait for acknowledgments.
   On a missing heartbeat, broken trusted channel, or failed barrier,
   isolate the affected account, stop its service and jobs through the
   manager, and report incomplete cleanup. A timeout cannot stand in for
   an acknowledgment. Keep other accounts running. Start fresh only after
   reconciliation. A new service instance accepts no previous decision,
   attachment, receipt, or slot channel.

The barrier assumes the trusted processes enforce it. A compromised
transport could retain plaintext it has already seen. The barrier only
bounds future service actions.

### Revocation across restarts

Suppose generation 12 revokes a key, both services acknowledge, and
the host restarts from generation 11. A fresh service ID blocks old
decisions, but the revoked key can obtain a **new** decision.

Before reporting success, commit the new policy or disabled state to
the authority used at startup. Bind each increasing generation to one
immutable snapshot for that account and account generation. A local
store needs [durable publication][fsync] as well as atomic replacement.
Alternatively, require a fresh read from the authoritative service on
every start. If backups can roll back the entire local store, verify
the current generation independently before enabling a restored host.

On startup or reload, keep admission closed until all participants agree
on that current snapshot. Reject stale, conflicting, or unverifiable
state. Never carry a previous boot's monotonic deadline into a new boot.
A directory lookup at login provides no immediate revocation. Bound the
delay by policy freshness and propagation time, or require a monitored
revocation feed and stop access when it goes stale.

### What cleanup proves

The manager disables restart and new placement into the old slot,
requests termination of the entire nondelegated subtree, escalates via
[`cgroup.kill`][cgroup] where supported and verifies `populated 0` in
`cgroup.events`. Keep one owner for direct-child waits. Use stable
process handles where individual signaling is needed. A failed wait
cannot justify signaling a recycled PID. Quarantine an unreconciled slot
and count it against capacity. Never wait indefinitely in a destructor.

An empty subtree establishes that it has no live processes. It says
nothing about a pipe end sent to another process, a request submitted
to a user service, a file already written, or work started elsewhere.
Close the guard's old endpoints and invalidate the slot generation even
after a clean kill. Prevent migration, cgroup delegation, and access to
outside launchers where containment is required. A general Unix account
with external services cannot promise reversal of all side effects.
Report access revocation, unit termination, and command outcome separately.

## OpenSSH authorization sources

Adopt an explicit subset of [OpenSSH record formats][sshd] and
[lookup directives][config]. Keep the host's effective SSH configuration
out of the parser. Use a separate administrator-owned policy file per
account. Reject duplicate settings, unknown directives, unsupported
tokens, `Include`, and `Match` at load time. Start with all optional
sources disabled. A failed policy load cannot enable a broader route.

### Who can authorize

Use **central policy by default**. A proposed configuration for a
certificate-only deployment is shown below. The enrollment rule and
revocation checks always apply. In V0.1 the CA file must agree with the
single pin, and a principals match can only narrow the mandatory account
principal check.

```text
StrictModes yes
AuthorizedKeysFile none
TrustedUserCAKeys /etc/shellguard/user_ca.pub
AuthorizedPrincipalsFile /etc/shellguard/principals/%u
```

Do not configure `AuthorizedKeysCommand` in this profile. Keep both
principals sources under independent administrative control. A user
who can edit a principals file can decide which principals to admit
within the enrollment rule, even if the CA file is root-owned.

In a later version supporting alternate principals, suppose enrollment
permits `release` on `build` but a mandatory central file omits it.
A user-written `cert-authority,principals="release"` line for
the same issuer could satisfy the keys-file route before the central
file is consulted. In OpenSSH, [central principal rules][principals]
apply to the trusted-CA route. **Each alternative can grant access
independently.** Changing the order still leaves a second route on
a miss. If a condition must hold for every login, enforce it as a
mandatory check outside route selection or disable the other routes.

An administrator may explicitly delegate a separate route to a user or
directory. Define which accounts, subjects, issuers, credential kinds, and
operations that source can authorize. Treat the writer or helper as an
authorizer within this scope. Reject configurations that combine a
mandatory central decision with an alternative that can skip it.

The same distinction applies **inside** the trusted-CA route. With the
[OpenSSH lookup order][fallback], `AuthorizedPrincipalsCommand` can supply
a principal after a clean miss in `AuthorizedPrincipalsFile`. A helper
match then suffices for that principal check. If file membership is
mandatory, disable the fallback or enforce file membership independently
before selecting a route. Treat a mandatory file miss as denial.

### Lookup order and failure behavior

Before any external lookup, verify proof of possession, applicable
certificate signatures, issuer eligibility, and the enrolled device and
subject together. Select the unique candidate rule and consult only
sources that rule permits. In this profile a helper can confirm an
enrolled key or principal. It cannot enroll a new key on first contact.
Reject unsupported algorithms or restrictions early. Check revocations
of the subject, exact certificate, and issuer on every route.
An unsigned probe cannot invoke a helper.

For deployments that explicitly enable alternatives, use the
[OpenSSH search order][order] with the following stricter failure rules.

1. Search `AuthorizedKeysFile` paths in order. An ordinary line matches
   only an exact plain key. A certificate needs a `cert-authority` line
   matching its signing key. Require one exact name in that line's
   `principals="release,ops"` list if supplied, otherwise the account
   name. Central principals sources do not apply to this route.
2. For a certificate signed by a CA in `TrustedUserCAKeys`, consult
   `AuthorizedPrincipalsFile`, then `AuthorizedPrincipalsCommand` on a
   clean miss. If neither is configured, require the account name.
   Once either is configured, a miss cannot restore the default match.
3. On a clean miss, try `AuthorizedKeysCommand` once. Parse its output
   as in step 1. Deny when no enabled route succeeds.

Classify the result of each source explicitly.

| Result | Action |
| --- | --- |
| Clean miss | Only a valid source with no applicable identity, a successful empty lookup, or an explicitly optional, absent user file permits the next enabled route |
| Identity match | Validate the entire bounded source. Keep the first applicable line, exact principal, and all options. An operation denied by this match stays denied |
| Error | Deny on malformed or unsupported input, unsafe ownership, unreadable required file, ambiguous identity mapping, timeout, overflow, truncated response, or unsuccessful helper exit |

Never union permissions across lines. For a certificate with multiple
principals, use the first applicable record in source order. Require
**one and the same principal** to satisfy enrollment, that record, and
the operation. A certificate naming both `build` and `release` cannot
combine a `build` enrollment with a `release` permission. Record the
principal used. Reject ambiguous owner or permission mappings. Never
let certificate principal order choose a more permissive rule.

### Files and restrictions

Expand `%%`, `%h`, `%u`, and `%U` once from enrollment as literal percent,
home, login name, and numeric UID. Support ordered keys paths and one
principals path. `none` must stand alone. Reject traversal, globbing,
symlinks, and unexpected mount crossings. Resolve relative user paths
beneath an enrolled home and absolute paths beneath an approved root.
A path string cannot establish whether a source is central or delegated.

* Require `StrictModes yes`. Anchor each lookup at a trusted directory
  FD. Walk and check opened parents and the final regular file with
  [constrained resolution][openat]. Use the same objects for validation
  and reading. Refuse unsafe file types before I/O can block or acquire a
  controlling terminal. Prefer local administrator-managed files.
* Require root-owned central files and parents, with no writable path
  for the target, group, or others. Read them under a separate trusted
  identity. Load a complete validated snapshot before publishing it.
  Never consult a target-UID reader for a central policy decision.
* For delegated files, use a reader with the target's access. Require
  root or target ownership and no group or other writes along the path.
  A hostile target can lie about its own files. These checks protect
  against other users. They cannot turn user input into a mandatory
  administrator restriction. Isolate slow filesystems from the I/O loop.

Parse bounded UTF-8 input and reject NUL, malformed quoting, invalid
field counts, and incomplete records. Keys records contain optional
options, key type, base64, and an optional comment. Preserve a quoted
`#` in a keys option. A principals record has optional comma-separated
options and one exact name. Strip text from its first `#` before
parsing. The CA file contains plain CA public keys without options.

**Parser prerequisite.** The locked [`ssh-key` 0.7.1 parser][parser]
splits keys lines at the first `#` and uses literal space counts to
distinguish options from a key comment. For example, an option, key
type, and blob with no comment take the plain-key path. Do not depend
on that iterator to preserve this grammar.

Use corrected `AuthorizedKeys` and proposed `AuthorizedPrincipals`
iterators with `alloc` so the caller retains the raw options in order.
Feed each iterator the bounded buffer read from the validated FD.
A path-based `read_file` call would reopen the name. Consume the whole
source before publishing a match. ShellGuard owns file checks, option
semantics, enrollment, and the final decision. Reject unsupported forms
as errors, never as a miss or an unrestricted key.

| Options | Rule |
| --- | --- |
| `cert-authority`, `principals="..."` | Keys records only. A principal list needs the CA marker. Reject empty elements and duplicate lists |
| `restrict`, `no-pty`, `pty` | Process in order. A later `pty` can remove only the line's PTY restriction. It cannot override a certificate or policy. Apply to both `New` and `Resume` |
| `no-agent-forwarding`, `no-port-forwarding`, `no-X11-forwarding`, `no-user-rc` | Provide none of these SSH facilities. Never run SSH user rc files |
| `command=`, `from=`, `expiry-time=`, environment, forwarding exceptions, security-key flags, or unknown options | Deny until the exact semantics are supported. A roaming UDP endpoint cannot stand in for an SSH source policy |

Compare option names without regard to ASCII case and preserve case in
values. A forced command cannot silently become direct argv execution.
`no-pty` and `restrict` do not constrain what a program can do. Treat
unrestricted `Exec` as shell-equivalent. A command-only account must
explicitly authorize that power or use a separately enforced restricted
execution profile.

### Lookup programs

Pair each command with its `AuthorizedKeysCommandUser` or
`AuthorizedPrincipalsCommandUser`. Require a dedicated fixed non-root
UID separate from the target and other services. Use an absolute,
root-owned executable with trusted parents, interpreter, libraries, and
configuration. Reject missing users and unsafe paths at policy load.
Pin the object checked for execution or use an immutable deployment.
An executable checked by name and reopened later can change. The runner
can invoke only the enrolled helper for that source.

Use the [OpenSSH token meanings][tokens] with SHA-256 fingerprints.
Split configured arguments before expansion and substitute each once.
With no configured arguments, supply the canonical username as one
argument. Never invoke a shell or reparse substituted text.

| Source | Available input |
| --- | --- |
| Both commands | File tokens plus `%t` for offered type, `%k` for the base64 credential, and `%f` for the [subject key fingerprint][fp] |
| Principals command only | `%T` for CA type, `%K` for the base64 CA key, `%F` for its fingerprint, `%i` for key ID, and `%s` for decimal serial |
| Neither | Reject `%C` and `%D`. No stable SSH connection tuple or routing domain exists here |

For example, a directory can supply the principals for a certificate
under the central CA. Replace the optional principals file with these
two directives only if the directory is meant to decide membership.

```text
AuthorizedPrincipalsCommand /usr/libexec/sg-principals %u %F %f
AuthorizedPrincipalsCommandUser sg-build-principals
```

An administrator could instead delegate a keys route to a different
program that returns complete authorized keys records.

```text
AuthorizedKeysCommand /usr/libexec/sg-keys %u %f
AuthorizedKeysCommandUser sg-build-keys
```

In V0.1 only an eligible CA entry can match.
Plain keys require a [new protocol](#account-selection-and-credentials).
The current daemon does not run either program.

**Do not use `%F %s` as a unique certificate identity.** Two certificates
from one CA can share a serial. [OpenSSH defaults to zero][serial].
Scope subject lookups to the account, issuer, and `%f`. Renewals for the
same key can share all three. Keep the exact binary certificate in the
authorizer for certificate-specific checks. If an explicitly trusted
helper needs the full credential, `%k` supplies its base64 encoding.
A key ID is untrusted text. Use a fixed positional contract that treats
leading hyphens as data. Limit argument lengths and the set of tokens
available to each helper. Consider [process argument visibility][proc].
Disable a helper if its contract would expose protected data.

Use a clean environment, safe working directory, null stdin, and no
inherited service FDs. Drain stdout and diagnostic stderr concurrently.
Never pass proof material, handover keys, or job descriptors. Require
bounded, complete output, EOF, and a zero exit before using any match.
A descendant keeping stdout open cannot extend the original deadline.

Start with 64 KiB per line, 1 MiB per source, a finite source count and
total byte budget, one outstanding lookup per attempt, and two seconds
per helper within the original 15-second login window. Bound work per
device, account, and host, including failed attempts, process starts, and
queued FDs. Coalesce exact retries. Cancel stale lookups, discard late
results, stop the helper unit, and reap it. Do not reuse positive results
across logins.

## Future protocol work

Separate endpoints cost a port, a server key, and idle workers per account.
They also let the server route a request before learning who signed it.
Keep that option even if a later version adds shared endpoints.

### Account selection and credentials

Use a new signing domain. Specify the encoding and publish test vectors
before deployment. Bind the service, version, login purpose, canonical
account, explicit credential kind, exact binary credential, challenge
nonce, locally observed binding, and canonical operation to the signature.
Require SSHSIG proof of possession by the exact subject for both kinds.
Keep the [algorithm allowlist][admission] initially. Parsing another
algorithm does not enable it.

* **Plain key.** Opt in per rule. Require the exact binary public key
  on an ordinary keys line and a finite local lease. Ignore only the
  text comment. A CA entry cannot authorize an ordinary login.
* **User certificate.** Verify the issuer, signature, validity interval,
  nonempty principal list, and all restrictions. Require a principal
  authorized for this account. For example, a certificate naming only
  `release` can admit its subject to `build` only through an explicit
  issuer and principal mapping. A command without `permit-pty` needs
  explicit policy and must never acquire a PTY through ShellGuard.

Never retry a rejected certificate as a plain key or negotiate down to
V0.1. Enforce certificate-only rules even on a fresh plain-key attempt.
Allow key rotation to preserve an owner only through an audited
administrator mapping. A reused UID, login name, key ID, or principal
cannot transfer a job. Do not import live V0.1 grants into a new version.

### Routing a handover

Sharing a UDP port alone need not change V0.1. A transport that can
authenticate multiple device keys could map each key to exactly one
account before dispatch, including on a fresh handshake. A laptop
could use different keys for different accounts. This requires a new
transport deployment and gives it access to multiple accounts. The
current one-peer listener does not implement this arrangement.

A shared terminating transport sees every account's plaintext and
supplies all binding evidence. Restrict its channels to enrolled device
and account pairs. Each authorizer reconstructs the signed account from
its own configuration. Bind a successful decision to one route for that
attachment's lifetime. Check it on replies and retries too.

Now consider a laptop using **one device key** for live attachments
to both `alice` and `build`. On rekey the new binding has no established
account route. The V0.1 `MoveHello` carries **only an attempt ID**. There
is no attachment ID to look up yet. Do not guess the last active
account or broadcast to every guard.

One option is to add a bounded account selector to the new move request.
Treat it only as a routing hint within the device's enrolled set. Bind
service, account, and attachment to the verified move, validate the
existing route at commit, and reject ambiguous mappings. Preserve the
same response for unknown and disallowed selectors and keep challenges
independent of live job state. Test observable timing and work limits
as well as response bytes. A successful move changes the binding and
epoch only. Keep separate endpoints when a shared trust boundary or
account discovery would be unacceptable.

## First prototype

Run V0.1 for two fixed accounts on one Linux host. Give each a unique UDP
endpoint, server key, service identities, login UID, and single-use slot.
Use administrator-managed enrollment and no external lookups. Keep
the existing client and packet formats. Start with separate client
configurations so the same laptop can exercise both services.

Before adding directory helpers or a shared endpoint, demonstrate two
properties on a real deployment.

1. **Cross-UID PTYs work.** Run an interactive job under each login UID
   while its guard holds the master under a different UID. Check the
   actual slave owner and mode, controlling terminal, job control,
   resize, detach, resume, and reopen by name. In a test under the job's
   credentials and mount namespace, open the slave path with
   `O_RDWR | O_NOCTTY`. Compare [`st_dev` and `st_ino`][inode] on both
   live slave FDs and verify traffic against the intended master. Test
   denial and a same-number slave on a different mount. Never use a
   worker's report to authorize a path operation in the guard.
   Record the kernel and devpts configuration. Leave PTYs disabled on
   unsupported hosts.
2. **The service manager can stop a job independently.** Run commands
   and shells concurrently across the accounts. Check the monitor's
   deadline and teardown evidence separately from worker messages, the
   client's result, and the guard's slot table. Observe the old subtree
   empty and the old channels retire before provisioning a new slot. Confirm
   that the second account remains usable throughout.

### Linux privsep

Bare `sgd` runs in ordinary mode. Administrators can opt into
`sgd privsep` by provisioning all three services and their channels.
The listener logs the mode and job `no_new_privs` setting at startup.
It never falls back to launching jobs under its own UID.

The [account model](../sgd/examples/privsep/accounts.rs) explores synthetic
authorization decisions, grant expiry, lost startup reports, cleanup
and restart. A [manager probe](../sgd/examples/privsep/supervision.rs)
checks systemd timeouts using stable invocation and cgroup references.
These tests cover future policies beyond the current daemon.

The [VM test](../sgd/tests/privsep.md) runs the real client against two
independent listeners. Each listener has **one prestarted worker and
one launch for its lifetime**. The test stops and kills services, checks
the original cgroups for surviving tasks and counts command executions
across retries. A surviving listener can return buffered data even if it
lost the worker's exit report. Killing the listener loses its in-memory
results. The manager must still remove the worker and its descendants.

| Decision | Enforcement in this tree |
| --- | --- |
| Which account? | The manager selects distinct non-root listener, monitor and login UIDs before startup. The listener uses the fixed `--login` for the certificate principal. The worker checks it against its own account at registration and rechecks its local account record before launch. |
| Who may use it? | One paired device, one pinned user CA and one enrolled SHA256 subject fingerprint per listener. Check the verified subject even for the first inventory request. A different key signed by the same CA gets no access. |
| What crosses the UID boundary? | Two inherited sequenced-packet socket pairs. Every receiver checks the sender UID and primary GID per record. The monitor generates the shared random instance ID. Only the listener sends FDs, exclusively to the worker. |
| How is launch failure reported? | Consume the slot before dispatch. A timely, explicit command launch failure for that slot gives `LaunchFailed`. A missing or invalid reply leaves execution uncertain and gives `IoError`. The command deadline still takes precedence. Withhold shell success on any launch error. Never redispatch or fall back to a local worker. |
| What survives detach? | The original job and its I/O remain with the same listener and worker. Fresh authorization can resume it. Neither a new attachment nor a rekey grants a second launch. |

By default the manager sets `NoNewPrivileges=yes` and empties the
capability bounding set. Linux `sgd` also sets the bit by default and
checks the [configured policy](#privileges-of-retained-jobs) at startup.
Privsep checks the bounding set, limits supplementary groups and
disables dumping in all three services. They must share the host user,
PID and time namespaces. The manager must enable `SO_PASSCRED` on both
ends of each private channel before any send.

For a PTY, the manager exposes the same private devpts instance at
`/dev/pts` in the listener and worker. The listener checks the newly
opened slave for exclusive owner access, sets its group to the pair's dedicated
supplementary GID and sets mode `0660` on the open FD. This allows
programs to reopen the slave by name. The VM verifies bidirectional
traffic through that reopened descriptor while a sibling has a different
slave with the same number. Never reuse that GID for other
accounts or other resources. The worker receives only the slave.
For a command, the listener creates all three pipes and sends only
the child ends. It accepts no FDs from the login UID in either case.

**Deployment limits.** The network listener still holds the
keys, verifies logins, owns job I/O and runs the terminal parser.
Compromising it gives control of its account's service. The test
uses disposable service-owned keys and static pins. There is no
independent authorizer, isolated renderer, online policy invalidation,
external lookup or restart reconciliation. Stop all units and verify
cleanup before changing enrollment or starting a fresh instance.

#### Independent deadline monitor

The [monitor](../sgd/src/slot/monitor.rs) starts an absolute Linux
`CLOCK_BOOTTIME` timer for its own lifetime ceiling and registers a fresh
instance ID. The manager binds one worker to that monitor and to its
listener. The monitor never receives a PID, service name, command,
path or descriptor. It has no management privileges.

1. After authentication, subject and occupancy checks, compute the
   absolute command deadline once. If it exceeds the registered ceiling,
   return `Unavailable` before `Welcome`. Keep the slot available. A
   24-hour monitor cannot accommodate the default 24-hour command once
   it has started. Allow for idle time when setting the ceiling.
2. Charge argument transfer to the original deadline. After validation,
   spend the slot and recheck the deadline before asking the monitor to
   arm it. Shells use the monitor's absolute ceiling. An arm failure
   leaves the slot spent. Recovery of an existing result needs no worker.
3. The monitor installs the absolute timer before acknowledging the exact
   instance ID and deadline. It accepts one request. Extra records, channel
   closure or timer expiry end the service. Its timer loop also services
   the manager's watchdog so a stalled loop loses the worker.
4. Keep all child FDs until the acknowledgment arrives. Recheck the
   certificate and the shorter launch limit before sending them. The
   acknowledgment and launch share at most two seconds. The exec helper
   rechecks the limit before each attempt. Never replay an uncertain launch.
5. The manager stops the worker's entire control group on monitor or
   listener loss. The VM checks the original service invocation and
   cgroup with a stopped worker and descendants. It repeats expiry with
   the listener running and stopped, then tests monitor watchdog failure.

The listener is trusted to choose the correct deadline. The monitor
bounds it but cannot validate the signed operation. The manager must
install the [unit dependencies and watchdog](../sgd/tests/privsep.md).
An acknowledgment confirms timer installation only. It cannot attest to
the manager configuration, ongoing health or completed teardown. Stop
latency includes scheduling, watchdog detection on stalls and manager
escalation. Jobs can outlive the nominal deadline. Systemd manages
processes inside its unit, with no control over work an account arranged
elsewhere. Only the fixture verifies cleanup. There is no slot reuse.

### macOS and Windows privsep

Neither `launchd` nor the Windows service manager can connect services with
private channels, tie the life of one to another, or watch a heartbeat on
behalf of a third. `sgd supervise` does this. **It is an addition to the
trusted base:** on macOS it runs as root and on Windows as SYSTEM. It takes
its whole policy from its command line. It opens no keys, reads no packets
and accepts no requests. Its only input from the other roles is the
monitor's heartbeat and process exits. Every other role still refuses root,
SYSTEM and elevated administrators.

```text
sgd supervise --listener GUARD --monitor TIMER --login USER \
    --subject SHA256:... --max-seconds 86400 [--tty-gid GID] \
    -- --config-dir DIR --listen ADDR
```

The supervisor refuses to start unless only root or administrators can
replace `sgd` and its parent directories. It checks that the three accounts
differ and that none is privileged. Options after `--` go to the listener.
Store its configuration where only the listener's account can read it. On
macOS let `launchd` start the supervisor again after each slot. On Windows
pass `--repeat` and start it at boot from the Task Scheduler as SYSTEM.

The slot protocol, the single launch, the monitor's arm barrier and the
rejection of late or uncertain replies match Linux. The rest differs.

| Concern | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Channel | Sequenced packets | Byte stream with length and descriptor count in each record | Message-mode pipe |
| Who sent this? | Kernel credentials on every record | Audit token of the connected process, checked on the first record and before sending any descriptor | Possession of the inherited handle. Records carry no identity |
| Terminal | Slave on a private devpts mount | Slave on the shared `/dev`, group `tty-gid`, mode `0660` | The worker creates the pseudoconsole. The listener holds only its byte pipes |
| Job pipes | Sent after the arm reply | Sent after the arm reply | The worker holds its ends from the start and uses them only after the launch record |
| Monitor stall | systemd watchdog | Heartbeat pipe, four seconds | Heartbeat pipe, four seconds |
| Teardown | Control group | Freeze and kill the worker's session and all descendants | Job object |
| Supervisor crash | systemd stops the units | Closed channels end the roles. Detached programs can survive | Windows kills all three jobs |
| `no_new_privs` | Yes | No counterpart | No counterpart |

- **macOS cannot contain every process.** A program that starts its own
  session and whose parents have exited is no longer connected to the worker.
  Pass `--dedicated-login` if nobody else uses the login account. The
  supervisor then kills every process of that account at the end of the slot.
  Do not use an account that may run `sudo`.
- **Windows can start processes outside the job.** A program can ask the Task
  Scheduler, WMI or another service to do so, within the login account's
  rights. The supervisor does not find these.
- The Windows supervisor logs on local accounts without a password, as
  OpenSSH does. Such a session has no network credentials. Domain accounts
  are not supported. An administrator would log on with full rights, so the
  supervisor refuses one.
- The Windows supervisor loads the login account's profile for each slot and
  unloads it afterwards. If the supervisor itself is killed, which includes
  stopping its scheduled task, the jobs still end but Windows keeps the
  profile loaded until a restart. That profile cannot be deleted meanwhile.
- The Windows worker cannot write to the supervisor's log. Its exit code
  appears there instead.

CI runs the [account tests](../sgd/tests/privsep-platforms.md) on GitHub-hosted
macOS and Windows runners. Both check the login account, access to the
listener's key, an interactive shell, the idle ceiling, and cleanup after
losing the monitor or the listener. Only Windows checks the loss of the
supervisor.

## Acceptance tests

Extend the [executable authorization model][model]
with two accounts, overlapping names, independent generations, queued
actions, and lost acknowledgments. Check that a valid owner can still
make progress after each rejected action.

| Exercise | Required observation |
| --- | --- |
| Log in as each account, then mix devices, subjects, accounts, and issuers. Try a known name, slot, and attachment ID from the other account | Only each complete rule works. No unauthorized PTY, helper invocation, inventory, collision, or occupancy result |
| Inspect a real child and try to reach the other services from it | Exact IDs, groups, limits, environment, and standard FDs. No access to keys, service memory, channels, PTY masters, or unrelated slaves. Verify job control and slave reopen |
| Inspect a shell, a descendant after exec, and a pipe command. Detach and resume the shell. Repeat with the explicit job opt-out | Jobs report `NoNewPrivs: 1` by default and `NoNewPrivs: 0` with the opt-out. Check the shell itself again after resume. The privsep listener and monitor always report 1. Privsep capability sets stay empty under both policies |
| Request a longer timeout than the remaining monitor lifetime, then submit a shorter command | The first request gets `Unavailable` before `Welcome` or dispatch. The second command runs on the same slot |
| Request a missing executable, run a program that exits 127, and lose a command startup reply in separate slots | Observe `LaunchFailed`, `Code(127)` and `IoError` respectively. None permits another dispatch |
| Inherit a manager-created socket. Send a record from a wrong role, excess FDs, or a truncated control message | Reject it. Test the actual writer separately from the creator. FD count returns to baseline even on partial delivery |
| Stop a worker before receipt, lose its launch reply, restart a slot, and send late records | At most one dispatch. No reuse on uncertainty. A stale channel cannot affect a replacement. A missing interpreter gives no shell welcome |
| Delay the monitor acknowledgment. Report success or exit from the worker alone | No dispatch before the monitor is armed. Neither report permits slot reuse or establishes independent termination |
| Freeze the job subtree. Stop the guard and stall the monitor | Independent manager supervision stops the unit or quarantines the slot. No uncertain slot returns to service |
| Let registration time out before the guard acknowledges it. Retry after challenge issue | No challenge after registration timeout. A retry cannot extend the proof deadline |
| Delay the guard's exchange acknowledgment. Replace a job after the challenge or during the final send check, reusing its name and slot | No early challenge. No stale decision can affect the replacement, even if the visible inventory looks identical |
| Reuse a slot between `List` and a fresh `Resume`. Separately advance an output cursor during `Recover` so one offset becomes invalid | The replacement needs its own authorization check. No input follows the slot. Failed recovery neither closes stdin nor releases either prefix |
| Retry a lost welcome on its original binding. Test same-binding roaming. Separately lose the proof or reply before a second rekey | One job and one key on an eligible retry. The correct owner resumes at the expected epoch with partial writes intact. A late ACK cannot release traffic |
| Revoke with queued input, output, and receipts. Deliver a stale acknowledgment, suspend, roll the clock back, or stall a participant | No old effect or send after the barrier. No revival. For each participant require its current acknowledgment or independent confirmation of shutdown |
| Crash immediately after revocation succeeds. Try an older snapshot, different contents at the same generation, and the current snapshot | No stale startup or fresh login with the revoked key. An eligible key works with the current policy |
| Retry shell detach and command completion on either side of expiry or revocation | Only the original bounded receipt before expiry and revocation. No further I/O or proof of process termination |
| Kill the guard, stop a worker, and pass a child pipe end outside its unit in separate runs | Verify independent termination and quarantine on failure. An escaped FD cannot access a new job. Sibling accounts and their timers continue |
| Replace an account or reuse a UID with an old decision in flight | No access to retained jobs or service secrets. Require a clean reconciliation and new enrollment before reuse |

Add each optional policy source behind its own tests. Compare the shared
subset with OpenSSH fixtures and record deliberate differences. Include
a user CA alongside mandatory central policy, a principals file miss
followed by a helper match under both mandatory and fallback policies,
a certificate with two principals satisfying different parts of a rule,
a quoted `#`, an options line without a comment, a malformed line after
a match, two subjects with the same issuer and serial, a replaced
parent directory, a helper that prints a match and fails, a descendant
holding stdout open, and a late result after rekey. Retries must share
one lookup. Errors cannot select a weaker route.

Before sharing a port, test a fresh binding with one account per
device key and with two accounts on one key. Require a unique route in
the first case. Reject the second configuration on V0.1. A future routing
hint must not select another account at move commit or leak its jobs.

Audit enrollment changes, source, operation, account, and owner references,
generation, outcome, revocation completion, and unit cleanup separately.
Restrict access to audit records. Bound event rates and encode untrusted
fields. Omit credentials, helper output, argv, terminal data, attachment
IDs, proofs, and secrets, including from diagnostics and crash reports.

[sources]: #openssh-authorization-sources
[tree]: https://github.com/iqlusioninc/shellguard/tree/216ee17b690d4800e5bbc396ee1708085669f48558534989a75a5cd50efb562d
[wire]: PROTOCOL.md
[design]: DESIGN.md#future-work-on-privilege-separation
[listener]: https://github.com/iqlusioninc/shellguard/blob/216ee17b690d4800e5bbc396ee1708085669f48558534989a75a5cd50efb562d/sgd/src/main.rs#L88
[account]: https://github.com/iqlusioninc/shellguard/blob/216ee17b690d4800e5bbc396ee1708085669f48558534989a75a5cd50efb562d/shellguard-protocol/src/lib.rs#L27
[delegation]: PROTOCOL.md#delegated-signing-keys
[signed]: PROTOCOL.md#signed-message
[admission]: PROTOCOL.md#admission
[receipts]: PROTOCOL.md#lost-login-replies
[results]: PROTOCOL.md#results
[handover]: PROTOCOL.md#handover
[close]: PROTOCOL.md#detach-and-close
[model]: DESIGN.md#executable-authorization-model
[recover]: PROTOCOL.md#recovering-a-command
[finish]: PROTOCOL.md#end-of-stream-and-completion
[service]: https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html
[cgroup]: https://docs.kernel.org/admin-guide/cgroup-v2.html
[nnp]: https://docs.kernel.org/userspace-api/no_new_privs.html
[sudo]: https://man7.org/linux/man-pages/man8/sudo.8.html
[sudoers]: https://man7.org/linux/man-pages/man5/sudoers.5.html
[systemd-exec]: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
[pidfd]: https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html
[unix]: https://man7.org/linux/man-pages/man7/unix.7.html
[recv]: https://man7.org/linux/man-pages/man2/recvmsg.2.html
[ptpeer]: https://man7.org/linux/man-pages/man2/TIOCGPTPEER.2const.html
[ctty]: https://man7.org/linux/man-pages/man2/TIOCSCTTY.2const.html
[grantpt]: https://man7.org/linux/man-pages/man3/grantpt.3.html
[devpts]: https://docs.kernel.org/filesystems/devpts.html
[ttyname]: https://man7.org/linux/man-pages/man3/ttyname.3.html#NOTES
[inode]: https://man7.org/linux/man-pages/man7/inode.7.html
[fsync]: https://man7.org/linux/man-pages/man2/fsync.2.html
[clock]: https://man7.org/linux/man-pages/man2/clock_gettime.2.html
[openat]: https://man7.org/linux/man-pages/man2/openat2.2.html
[proc]: https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html
[sshd]: https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT
[config]: https://man.openbsd.org/sshd_config.5#AuthorizedKeysFile
[principals]: https://man.openbsd.org/sshd_config.5#AuthorizedPrincipalsFile
[tokens]: https://man.openbsd.org/sshd_config.5#TOKENS
[serial]: https://man.openbsd.org/ssh-keygen.1#z
[fallback]: https://github.com/openssh/openssh-portable/blob/52f50107b6d1fe000e76c3bd14e1b81cc230e2e3/auth2-pubkey.c#L588-L614
[order]: https://github.com/openssh/openssh-portable/blob/52f50107b6d1fe000e76c3bd14e1b81cc230e2e3/auth2-pubkey.c#L841-L925
[fp]: https://github.com/openssh/openssh-portable/blob/52f50107b6d1fe000e76c3bd14e1b81cc230e2e3/sshkey.c#L1007-L1029
[option-map]: https://github.com/RustCrypto/SSH/blob/34e2b5557e5765a028669b74a6c9701edbdf4241/ssh-key/src/certificate/options_map.rs
[parser]: https://github.com/RustCrypto/SSH/blob/34e2b5557e5765a028669b74a6c9701edbdf4241/ssh-key/src/authorized_keys.rs#L67-L185
