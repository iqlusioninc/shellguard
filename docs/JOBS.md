# Jobs, authority, and recovery in ShellGuard

[Reading guide](README.md) / [Try a submission](../README.md#recover-one-operation) / [Wire format](PROTOCOL.md#experimental-job-operations)

**Design proposal.** [ShellGuard Protocol V0.1][protocol] remains the wire
specification. This document assigns no message numbers and adds no
negotiation or fallback.

The [one-operation spike](../README.md#recover-one-operation) exercises
shell and command recovery with real workers. Its [private encoding](PROTOCOL.md#experimental-job-operations)
is opt-in. A second certified key can [query lifecycle status](../README.md#grant-status-access)
or [observe output read-only](../README.md#grant-output-observation) with an
independent cursor, optional live-only floor, and bounded retention under
separate local grants. Interactive `sg -x`, driver takeover, general
action grants and the isolated build remain proposals.

## The build that lost its reply

You submit a build, close the laptop and open it on another network. The
server might still be waiting for input. It might already be compiling.
How do you find out without starting a second build?

Now a colleague wants to follow the log. You should both be able to leave
without killing the build. Neither of you needs a shell on the builder.

A roaming terminal poses much the same problem. Replace the log with a
screen and add a keyboard. Two people can watch. Only one should type.
Changing networks should preserve who can type. Taking over should change it.

**Make the job the unit of execution and the attachment the unit of live
access. Give the request an identity before either exists.**

A job can run with zero attachments. An authorized caller can ask what
happened without acquiring one.

## Author a workflow plan locally

The [plan codec](../shellguard-protocol/src/workflow.rs) preserves the
order of commands and the exact boundaries of their arguments. For
example, this plan places a fast check ahead of the test suite.

```json
{
  "name": "CI",
  "steps": [
    { "name": "Check", "argv": ["/usr/bin/cargo", "check", "--locked"] },
    { "name": "Test", "argv": ["/usr/bin/cargo", "test", "--locked"] }
  ]
}
```

Parse JSON with `serde_json::from_str::<Plan>`. Unknown fields fail at
either level. Then call `Plan::to_bytes` to validate all steps and encode
the plan with SSH strings. `Plan::from_bytes` checks the entire record on
read. Give each of up to 16 steps a unique name and an absolute program
path. The encoded plan must fit in 20 KiB.

This is a local library format. Neither `sg` nor `sgd` accepts a plan for
execution. The [round-trip test](../shellguard/tests/workflow.rs) exercises
the format without launching either command.

### Reporting completion

The [client history](../shellguard-client/src/workflow.rs) receives
observations from a trusted caller. For a remote command, the caller
must authenticate the owner reply and match the job, run, step and attempt.
An observation cannot authorize dispatch. A terminal hint or a reader's
`Complete` summary cannot establish success.

Only exit zero with both final lengths and uninterrupted collection can
advance the counter. Stdin must be closed and the consumed argument length
must be between 2 and 32,768 bytes. Each stream can retain at most 30,720
bytes between its base and buffered end. Recovery may still have unread
bytes. Retain a local
interruption separately from an observed process exit. A launch refusal
has no child pipes, output, EOFs or independent termination. A refusal
before argument validation can have an input offset of zero. Treat a
consistent refusal as final and distinct from exit code 127. Contradictions
leave the result uncertain.
Freeze the two output ends with the result and allow late recovery within
them. The [policy check](../shellguard-client/tests/shikaku/README.md)
describes the verified decision and its prerequisites.

## What belongs in the core?

This is an alternative to [the architecture and protocol RFCs in #14][rfc].
The shared goal is **resumable remote computing**. Start with the decisions
a server still has to make when the client disappears, returns on another
connection or shares the work with someone else.

| Start with a use case | Keep in common | Leave to the application or host |
| --- | --- | --- |
| A shell, command or agent request loses its reply | Identify one invocation and recover its disposition | Command syntax, recipes and application messages |
| A human and an agent share a terminal or desktop | Authorize each view and decide who controls input | Grids, scenes, accessibility trees and rendering |
| A log, artifact or image crosses a slow link | Say which bytes must survive and which state a newer version can replace | Object formats, compression and scheduling |
| A build continues after logout | Remember whose authority it depends on and enforce its limits | Approval UI, isolation mechanism and worker provisioning |

That leaves six primitives. The **job guard** is the trusted server component
that owns the job table and decides when a request can take effect. The
worker runs the workload.

| Primitive | Question it answers | Who keeps the state |
| --- | --- | --- |
| [Operation](#1-identify-the-operation-before-sending-it) | Have we acted on this request? | The client remembers the intent. The guard records the decision. |
| [Job](#2-draw-the-line-at-dispatch) | Which computation and results did it create? | The guard owns the reference, plan, limits and results. |
| [Grant](#3-authorize-effects) | Who may do what, to which target, until when? | The authorizer establishes it. Each component checks it when acting. |
| [Attachment](#4-move-an-attachment-or-replace-a-driver) | Who has live access over this transport? | Client and guard retain the binding, role and continuity state. |
| [Stream](#5-share-data-without-sharing-acknowledgements) | What can this reader recover? | The producer retains bounded data. Each reader has its own cursor or image base. |
| [Supervisor](#6-supervise-execution-independently) | Which limits will hold if the guard stalls? What has stopped? | The host enforces limits and provides cleanup evidence. |

A **profile** says how a locally installed service uses these primitives.
A **view** is an independently authorized representation of a job. A build
might expose progress, a log and an artifact to different people. Two
renderers can display the same view. Switching to a GPU renderer changes
no permissions. Adding an accessibility tree can disclose text outside the
visible screen and requires a separate decision.

## 1. Identify the operation before sending it

[V0.1 already has two kinds of lost welcome][receipts].

| What the client lost | What may have happened |
| --- | --- |
| `New` welcome | The shell may already be running. A fresh `New` can create another shell. |
| `Exec` welcome | The server may have reserved the job. The client has yet to send arguments, so the program cannot have run. |
| ACK of the final argument byte | The command may have run. [Recover][recover] selects by name, closes stdin and can release output. Reusing the name risks selecting another invocation. |

Saving a server-issued reference before uploading arguments would cover
the third case. A shell can start before the caller has a reference. Give
all three cases the same recovery path.

| Name | Assigned by | Purpose |
| --- | --- | --- |
| `AttemptId` | Client, per login exchange | Match a challenge, proof fragments and a short-lived reply on one binding. |
| `OperationId` | Client, before sending, within a service-issued window | Find one logical request across fresh logins. |
| `JobRef` | Guard, at reservation | Select one immutable job instance even after a label or slot is reused. |

Use distinct Rust types. Scope the reference to the service incarnation and
account generation. Never reuse it. Resolve a human label under authorization,
then bind subsequent actions to the exact reference selected. None of these
names grants access.

### Submit once, ask two questions

1. **Submit** binds an operation ID to one canonical intent and reserves at
   most one job. Save the ID, target and intent before sending if recovery
   must survive a client restart.
2. **Lookup** asks which job, if any, the guard assigned to this operation.
3. **Inspect** asks what happened to that exact job and what data remains.

Authenticate each request on its actual binding. Check access before
revealing a match, conflict or status. Permission to see that a plan is
frozen need not reveal its contents. Neither query can launch, attach, issue
a continuity key, close stdin, acknowledge data or extend a deadline.
A fresh login can use both queries even after the original login receipt
has expired. An exact retry of the old login follows its own receipt rules.

Sign the operation ID and intent, including the installed service and
revision, immediate or staged launch, executable or recipe, immutable inputs,
input policy and requested limits. Compare canonical intent independently of
the changing attempt, challenge and binding. Claim the ID and reserve
record capacity atomically. Concurrent copies see the same pending decision
or its result. Changed intent under a retained ID fails. Keep raw inputs,
proofs and attachment secrets out of the operation journal.

### When can we forget an operation?

Use one authoritative guard. Bind a submission window to its instance,
service, account generation and stable enrolled owner. An operation ID pairs
that window with a fresh client nonce. A renewed credential for the same
owner may permit recovery. A recreated account with the same name cannot
inherit the old window.

**A submission window limits new work. It does not limit discovery.** A
six-hour build in a one-minute window must still be discoverable in hour
five. Closing the window leaves accepted reservations intact.

| What ends first? | What the guard must keep |
| --- | --- |
| The window closes | Keep `OperationId` → `JobRef` while the job is pending, running or available for result recovery. Reject new IDs in that window. |
| The job and its results expire | Keep at least a record that the ID is spent until the window closes. Refuse reuse even if the full intent has been discarded. |

Budget for both obligations at admission. Refuse new work at capacity.
Never evict a decision and then accept the same ID as new.

| Observation after authorization | Safe conclusion |
| --- | --- |
| `Unseen` in an open window | A delayed submission can still arrive. Lookup places no barrier in its way. |
| Reserved, awaiting inputs or approval | No dispatch yet. An authorized start may still arrive. |
| Recorded cancellation or expiry that permanently prevented dispatch | This operation cannot run. A transient refusal of a retry gives no such assurance. |
| Dispatch possible, outcome missing | It may have run. Inspect again or reconcile the effects. |
| `Unknown` after evidence was lost or discarded | The guard cannot tell you whether it ran. |

When retrying, keep the same operation and intent. Never silently choose a
new nonce, window or host after an inconclusive answer. An in-memory guard
starts a new window after restart. Fence its predecessor and reconcile its workers
before allowing replacement work. A durable design must also prevent
rollback and concurrent ownership of the same window.

## 2. Draw the line at dispatch

A shell submission can request immediate launch of a fixed plan. Require
both submission and start authority in that exchange. A staged command or
reviewed build first returns a reservation. Save the `JobRef`
before sending inputs. Both paths pass through the same dispatch decision.

- **Stage** bounded inputs against the reservation. A fresh authorized upload
  advances the upload generation and discards partial bytes. A late fragment
  from the old upload cannot finish the new one. Verify the signed length
  and digest before freezing the exact plan.
- **Approve**, when required, binds a single-use decision to that job,
  requester, frozen plan, policy generation and expiry. Show the actual plan
  in a trusted local UI. Include arguments, environment, mounts, credentials,
  network access, input policy and limits.
- **Start** a staged job with a fresh challenge issued only after the plan
  is ready. Bind it to the job, frozen plan and any required approval. A
  delayed start cannot borrow a later approval. Neither upload nor approval
  launches work. Both consume the original time budget.

This build loses two different replies.

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Job guard
    participant S as Supervisor
    participant W as Worker
    C->>G: Submit operation O
    G--xC: Reservation naming J is lost
    C->>G: Fresh login and lookup of O
    G-->>C: Job J
    C->>G: Stage inputs for J
    G->>G: Freeze plan and obtain approval
    C->>G: Start J
    G->>S: Arm slot with absolute deadline
    S-->>G: Confirm slot generation and deadline
    G->>G: Commit DispatchPossible
    G->>G: Recheck authority and limits
    G->>W: Dispatch J once
    G--xC: Start reply is lost
    C->>G: Fresh login and inspect J
    G-->>C: Status and permitted recovery ranges
```

**Consume the right to dispatch before handing work to the worker.** Record
`DispatchPossible` first. A durable journal must commit it before the send.
Only the live transition that made this record can send. Reading it back
during recovery never sends anything.

A commit can block. After it returns, recheck the plan, grant, approvals,
policy generation, binding, supervisor acknowledgement and deadline.
Serialize that final decision and nonblocking handoff with cancellation
and revocation. Suppress the send if any check fails. Keep the right spent.

A crash between commit and send can strand a job that never ran. Accept
that cost. The guarantee is **at most one dispatch per accepted operation**
under this authority. An external side effect can still occur more than
once, and two different IDs can request the same work.

Keep four facts separate.

| Fact | What it tells us |
| --- | --- |
| Dispatch history | Whether the guard can rule out a handoff. |
| Worker report | Preserve `LaunchFailed` and exit code 127 separately. Neither report from an untrusted worker justifies another launch. |
| Output completeness | Exit can precede the last output byte. Close input and let authorized readers drain retained output. |
| Cleanup evidence | Only independent confirmation establishes that the execution group is empty. Files and external effects may survive. |

**Stop** targets one exact job and returns the current disposition on retry.
Before dispatch it can prevent launch. After dispatch it stops further input
and requests termination. A lost stop reply calls for inspection. A stopped
job can still have unread results. **Recover** collects the remaining
authorized bytes. **Discard** explicitly releases retained results without
reading them. A failed reader must be able to leave without requesting a
stop or giving up those bytes.

## 3. Authorize effects

Trust the configured authorizer, the transport's evidence of the actual
authenticated batch and the host mechanisms enforcing isolation. A paired
device, an agent with valid credentials and a worker may each be hostile.
Treat remote output as untrusted even from an authenticated server.

A grant names a principal, target, actions, restrictions and lifetime. Match
one authorization rule to the whole request. Carry its decision with deferred
work. Recheck credential validity, monotonic lease, policy generation and
revocation dependencies at the point of effect.

Authorize submission, staging, approval, start, inspection, observation,
input, takeover, cancellation and export separately. Ask two questions
before granting access to an existing job.

1. Do this principal's current grant, the job's access policy and host
   policy all permit this action on this exact job?
2. Is the caller allowed the effects reachable through this interface under
   the job's **actual** execution conditions?

An offline-only agent cannot drive a networked shell. Removing a network
permission from the attachment leaves the shell's sockets intact. Likewise,
approving `/bin/sh -s` with caller-controlled stdin lets the writer supply a
program. Specify whether input is closed, fixed to an immutable object or
controlled by named writers. Deny control if compatibility is unknown.

Record launch dependencies at admission. Revoking an observer removes that
observer. Revoking the grant that justified execution can require termination
even after the creator disconnects or another person takes over.

## 4. Move an attachment or replace a driver

**Attach** authorizes a role and view on an exact job. Each attachment has
its own ID, grant, binding, continuity key, handover epoch and delivery state.
Begin with one driver and one read-only observer.

| Event | What changes | What survives |
| --- | --- | --- |
| UDP roaming on the same handshake | Return route | All application state |
| Verified handover | One attachment's binding and epoch | Its grant limits, partial writes and cursors |
| Detach | Retire that attachment and its pending work | Job and permitted results |
| Fresh resume | Issue a new attachment and key after authorization | Job identity and original limits |
| Observer joins | Add an independent reader | Driver and other readers |
| Takeover | Replace the driver and advance the job's driver generation | Job state and separately authorized views |

A handover epoch belongs to an attachment. The driver generation belongs to
the job. Advance it on acquisition, release, expiry and replacement. A signed
takeover names the expected generation. Of two requests racing for the same
generation, at most one wins. A detach and resume also fences a delayed
takeover. An observer never inherits control by waiting for the driver to leave.

Retire the former driver's attachment, pending moves, queued replies and
unwritten input before enabling a successor. The former driver needs fresh
authorization to stay as an observer.

Check job, attachment, epoch, action, direction and actual binding on each
record, including ACKs. Carry that scope and the applicable driver generation
to the final write or socket submission. A queued write from the old driver
must fail even if the successor has the same account and handshake. A local
broker sharing a handshake must identify and isolate its callers. If it
cannot, use separate authenticated connections.

Recover lost move acknowledgements independently, including [another rekey
before confirmation][moves]. Keep symmetric continuity as the starting
point. [Client-held signing keys][delegated] remain an option where a
verifier should lack the power to issue proofs. Either approach needs
trustworthy evidence of which channel carried the request.

Takeover controls future input. A PTY can already contain a partially typed
line. Even a complete record boundary cannot make an untrusted shell safe
for entering secrets. Show who can observe the session and use a separate
trusted destination for secrets.

## 5. Share data without sharing acknowledgements

Start with two data contracts and a few typed controls.

| Contract | Receiver needs | Recovery |
| --- | --- | --- |
| Ordered bytes | Every byte in order or an explicit failure | Resume at an absolute offset inside the permitted retained range. Keep final length separate from exit. |
| Replaceable state | One complete, validated current view | Apply a delta to the named base or fetch a full snapshot. Intermediate versions may be skipped. |

**Order controls where the application requires it.** Keep PTY input and
resize in [one sequence][input]. If the PTY accepts two bytes of a five-byte
paste, the same attachment finishes the remaining three after handover before
ACK or resize. Refuse takeover mid-record. If that writer disappears, discard
the suffix and block further input until the host can establish a safe
boundary. Detach and stop must work even when output stalls. These rules
need no general record stream.

**Give each reader its own progress.** Only the designated primary consumer's
ACK after local acceptance releases reliable output. Reject ACKs beyond what
that reader was sent. If the primary accepts six bytes and an observer sees
ten, keep bytes `[6, 10)` for the primary. A full reliable window applies
backpressure or fails explicitly.

An observer can follow a separately bounded log. A live-only grant issued
at byte 50 forbids every read below 50, including after rekey. If retention
overtakes the observer, report the gap and first available offset. Skipping
missing bytes requires an explicit new subscription. A slow observer cannot
stall the producer, pin history indefinitely or keep a shell alive.

Each viewer has its own acknowledged image and partial transfer. Evicting a
base requires a new full image. Bound pinned images and validate the complete
result before display. A current screen can reveal past output. Require
permission for the entire snapshot, even for someone allowed to read new
log bytes.

Preserve the distinction between moving a live pipe writer and [recovering
after losing one][recover]. Explicit recovery validates both stdout and
stderr positions before releasing either prefix, closes stdin and discards
uncertain input. Inspection and observer attachment do none of these things.

## 6. Supervise execution independently

Reject plans the host cannot enforce before spending a worker slot. Require
the supervisor to acknowledge the exact service instance, job, slot generation
and absolute deadline before dispatch. If cancellation wins during arming,
a late ACK cannot revive the request.

The independent deadline covers the earliest mandatory stop. A six-hour
runtime timer cannot enforce a five-minute policy freshness limit while the
guard is suspended. With a one-shot monitor, reject a request that cannot
fit. Never silently shorten its timeout. Renewable supervision would need
authenticated renewal and a rule for loss of control.

Preserve [Linux privilege separation][privsep], default `no_new_privs` and
one launch per provisioned worker. A local privilege opt-out cannot satisfy
a profile that requires the restriction. Never fall back to weaker execution.
Keep uncertain slots quarantined and charged against capacity until the
manager supplies [cleanup evidence][cleanup]. Any replacement needs a fresh
generation.

## Three workloads to test the design

| Question | Interactive shell | Piped command | Headless build |
| --- | --- | --- | --- |
| What runs? | Enrolled account's shell | Exact argument vector | Installed recipe over pinned inputs |
| Who writes? | One driver | Original writer until stdin closes | Nobody after submission |
| What survives disconnect? | PTY and screen | Retained bytes and result | Supervised work, bounded log and result |
| Who can stall it? | PTY consumer within local limits | Designated reliable consumer within deadline | No viewer |
| What can a fresh reader request? | An authorized screen | Permitted output ranges | Progress or a permitted log |

The build is the test of whether the design works without a terminal or
even a connected client. Give one recipe a local immutable source snapshot,
pinned toolchain and dependencies, disposable scratch, closed stdin, no
network and no inherited secrets. Treat build scripts as arbitrary code.
Bound CPU, memory, processes, disk and elapsed time. Refuse the job on a
host that cannot provide this isolation.

Drain the log with zero viewers. For the first recipe, stop on log quota
exhaustion and mark the retained prefix incomplete. Keep artifacts private.
Reading a log never authorizes publication. A future transfer needs authority
to export that object and import it at the destination.

## What to implement first

1. **Validate V0.1.** Exercise subnet routing, sleep, roaming and rekey.
   Verify independent deadlines and teardown in the [cross-UID fixture][fixture].
2. **Recover one operation.** Use the [executable model][model] to lose
   the first shell and command replies on one guard with one slot. Start
   the first wire proposal here, with exact encodings, bounds and test
   vectors for identity, staging and read-only recovery.
3. **Separate grants and readers.** Start with a leased lifecycle query
   on one immutable job. Test a lost reply across rekey and revocation.
   Give an output observer an independent cursor and retention policy
   before trying read-only `sg -x` or takeover. Concurrent jobs are a
   separate capacity and supervision problem.
4. **Run one headless build.** Demonstrate isolated execution, independent
   log collection and result access. Measure latency and throughput under
   loss before generalizing scheduling or batching.

Keep the [existing Rust library boundaries][libraries]. The protocol crate
owns wire types and encodings. The client remembers intent and delivery
progress. The server owns transitions and rechecks deferred host actions.
Keep the [process adapter][process] narrow. Hosts supply policy, storage,
clocks, randomness, I/O and supervision. Keep the libraries usable with
`no_std` and `alloc`.

### Acceptance tests

| Disturbance | Required observation |
| --- | --- |
| Race identical submissions, then change one argument under the same ID | One reservation, at most one dispatch and a conflict for the changed intent. |
| Lookup beats the first submission in an open window | Report `Unseen`. Deliver the delayed request and observe one dispatch. |
| Lose the first shell reply after launch | Fresh login and lookup find the same shell. Dispatch count stays at one. |
| Lose the command reservation reply before uploading arguments | Lookup and inspection recover the reservation and original deadline. Zero dispatches. |
| Restart staging, then deliver the old upload's final fragment | Only the current upload can freeze the plan. Launch still requires start authority. |
| Lose the final upload ACK | Confirm that the plan is frozen. Inspection leaves stdin and both output positions unchanged. |
| Close the window during a build, then reverse the expiry order in another run | Find the build through result retention. In the reverse case its spent ID still prevents reuse. |
| Lose the start reply, rekey twice and inspect | Same job, no second worker, attachment or secret. |
| Stop after exit with unread output, then retry Stop | Recover both streams and the original result. |
| Stop during collection, then fail a local write | Preserve the unacknowledged prefix and mark collection incomplete. |
| Discard while running, then retry after termination | Refuse the first request. Release only the retained result on the second and keep the dispatch record. |
| Recreate the account under its old name | The new account cannot submit the old ID. |
| Crash before or after the dispatch record, then replay | No redelivery. Missing evidence permits `Unknown`. |
| Cancel during arming, then deliver the old ACK | No dispatch. If dispatch won first, track stop and cleanup separately. |
| Revoke during a journal write | A late commit gives no authority to send. |
| Suspend the guard across mandatory policy expiry | The independent supervisor initiates teardown. Observer expiry alone has no effect on execution. |
| Ask for status before claim or present a full certificate for the reader key | No owner authority. No lookup, status or job claim. |
| Drop a reader reply, rekey, drop the fresh reply and revoke | Require fresh authorization on the new binding. Deny the cached retry. The owner can still collect the original result. |
| Lose both viewers' move ACKs on one handshake, then stall the observer | Both moves recover independently. The driver continues. |
| Race takeovers with a queued write and a queued reply | At most one winner. Neither old effect commits under the new driver. |
| Join a live log at byte 50, rekey and ask for byte zero | No prefix below 50 is exposed even if retained. |
| Give an offline-only caller a selector for a networked shell | Deny control. Permit only a separately authorized view. |
| Disconnect build viewers and revoke an observer, then revoke the launch grant | The build survives the first revocation. The second requires teardown. |

Keep delegation chains, interactive media, distributed scheduling and
cross-host retry in separate proposals. Add a shared mechanism when another
workload changes what the guard must authorize, remember or recover.

[rfc]: https://github.com/iqlusioninc/shellguard/pull/14
[protocol]: PROTOCOL.md
[receipts]: PROTOCOL.md#lost-login-replies
[input]: PROTOCOL.md#input-and-resize
[moves]: PROTOCOL.md#uncertain-handover
[delegated]: PROTOCOL.md#delegated-signing-keys
[recover]: PROTOCOL.md#recovering-a-command
[privsep]: PRIVSEP.md#linux-privsep
[cleanup]: PRIVSEP.md#what-cleanup-proves
[libraries]: DESIGN.md#library-and-host-responsibilities
[process]: ../shellguard-server/src/pipe.rs
[fixture]: ../sgd/tests/privsep.md
[model]: DESIGN.md#executable-authorization-model
