# Who can cause an effect in ShellGuard?

[Design](DESIGN.md) / [Jobs](JOBS.md) / [Proofs](KANI.md)

A status reader asks whether a build finished. What does the code that
answers actually need? One job, one question, and a way to return a
restricted receipt. Giving it the owner's login interface, a mutable
inventory and a socket would make the safety of every future edit depend
on the author remembering which of those powers to ignore.

**Make each protected effect require the narrowest authority that can
cause it. Check the resulting state changes and disclosures separately.**

The first application is the restricted status reader in the experimental
`--jobs` protocol. It uses the existing credentials and messages. Ordinary
ShellGuard Protocol V0.1 has no such reader. The examples below record
findings from review. See the [protocol](PROTOCOL.md) for current behavior.

[Terminal signals](PROTOCOL.md#terminal-signals) travel to the active viewer
under the existing attachment grant. The OSC 7577 token filters reports
from sources without the token. Shell descendants can inherit it, so the
profile ID remains untrusted. The listener carries no command in the hint
and the client grants no restart authority. A consumer must independently
authorize a restart and supply the executable, arguments and directory.

## What went wrong in review

| Example | Kind of failure | Check that should catch it |
| --- | --- | --- |
| A refused live observer join fixed an earlier history cutoff | A rejected request changed future access | Compare the first successful join with and without an earlier rejection at identical collection offsets |
| Revocation between a status and the first output frame left the burst running | A check lived longer than its authority | Inject revocation or expiry before each individual release |
| A child-supplied resume hint named an arbitrary path with an allowed basename | Confused deputy if a consumer executes it | A parsed hint cannot be passed to launch. Resolve a local recipe, arguments and directory under independent authority |
| An old clear erased newer metadata | A retired update remained effective | Check monotonic revisions and idempotence across set, clear and replay |
| A second paired device replaced a pending challenge or changed another tunnel's timers | Shared mutable state crossed principals | Compare two runs of A, inserting one unrelated action by B |
| A combined status and resume record exceeded the wire budget | A resource limit suppressed an update | Test aggregate encoding and mandatory clearing under maximum valid fields |

These have different consequences. The metadata client ignored the event.
The multi-peer examples demonstrated interference with progress. Neither
observation establishes remote execution or plaintext disclosure.

## Separate naming, evidence and authority

A `JobRef`, attachment ID, command name, PID or claimed handshake hash
selects something. All may be known to an adversary. A verifier checks
evidence about a request. A local policy decides which effect a particular
caller may cause on a particular object. Keep those steps distinct even
when they happen on one thread.

The [verifier](../sgd/src/handshake/credential.rs) checks each request
under one explicit credential profile. A new request variant requires a
choice at compile time. The worker returns evidence. When the listener
takes the result, it matches the original attempt and binding, checks
the certificate clock, and obtains one of three opaque Rust values.

| Value | Listener entry point | Remaining conditions |
| --- | --- | --- |
| `OwnerGrant` | `Sessions::login(&mut self, …)` | The local subject pin, inventory, operation state, worker and deadline still apply |
| `StatusQuery` | `StatusReader::query(self, query) -> Option<StatusAnswer>` | The signed job and subject must still match the live reader policy. Resolve the receipt again at delivery |
| `ObserverGrant` | `ObserverGrant::join(self, slot)` | The signed observer, job and offsets must match the live policy and available output. Recheck each release |

The cache cannot undo an earlier worker launch. Separate these paths
**before** consulting mutable owner state. The query carries its target
and can consult a completion predicate only through the window's status
check. It cannot choose a new target or return a Welcome. Verifying a
status or observer request can never produce an `OwnerGrant`.

The dispatcher lends an observer a single `ObserverSlot`. The slot
can install a cursor on the command and commit the live cutoff. Its
command reference is immutable. The signed offsets and binding stay
inside the grant until admission. Only the handshake can open the
sealed answer and cache the resulting welcome or observer receipt.
An observer's `Busy` and `Unavailable` replies disclose earlier occupancy
or offset checks. Resolve them under the same live grant as a gap.

An `OwnerGrant` lets the listener attempt owner admission. Suppose the
key enrolled as a status reader also has a full login certificate.
A separate owner request presenting that certificate can pass
verification and enter `Sessions::login`. The jobs listener must still
reject it because the reader's key differs from the pinned owner key.

This is a small application of [object capabilities][ocap]. Private
constructors control who can create a reference or permit. A consuming
method on a value without `Copy` or `Clone` lets a caller spend it at most
once. It can still be dropped. Two successful verifications can create
two values, so the operation ledger must enforce at-most-once dispatch
across retries. Never depend on a destructor to spend a slot.

### Terminal lifetimes

**Authority follows object identity. Resolve names at admission, retain
authority on the selected object, and make destruction revoke outstanding
access. Reusing a name must never resurrect authority.**

Suppose a signed request approved a paste into shell 1 named `build`.
The owner closes it and creates another `build` in slot 1. Every byte
can still match the signed digest. Even the owner and handshake can be
identical. The approval covered only the first shell. A pending wait must
never learn that its replacement reached a prompt either.

The [listener](../sgd/src/server/dispatch.rs) owns a bounded inventory.
[Admission](../sgd/src/server/admission.rs) consumes verified owner evidence,
checks the subject and operating mode, and seals the signed request.
Only the [terminal owner](../sgd/src/server/terminals.rs) can see the PTY
masters. Each shell holds its own driver, ordered session and screen
state. The [command owner](../sgd/src/server/commands.rs) likewise holds
the one command and its collector. Siblings can inspect both but need
an admitted permit or a dispatched record to change either. The four-shell bound
lets the listener find a driver directly without a second index of
live grants. Rearranging the inventory cannot move a driver.

| Identity | When it changes | What it protects |
| --- | --- | --- |
| Local instance serial | Every new PTY, including a detached job | Reuse of a shell name, number or position |
| Driver generation | Every acquisition, including resume by the same owner | Unfinished work of a retired driver |
| Attachment ID and epoch | Fresh login creates an ID. A committed handover advances its epoch | Late records from another attachment or binding |
| `JobRef` in jobs mode | Fresh execution claim | Signed selection of an exact job for inspection, attachment or stop |

The [portable check](../shellguard-server/src/session/authority.rs)
uses non-wrapping counters scoped to one listener. The allocator survives
an empty inventory. On retirement the occupied flag clears immediately.
No counter or stamp is a credential. Never move work between inventories.
The local serial suffices for ordinary V0.1. An ordinary resume by name
selects the object present when admitted. To approve a particular object
seen earlier, a client needs an authenticated immutable reference in its
signed request, as in jobs mode.

The dispatcher binds the received path, scope and payload to one local
instance and driver generation in a single-use record. Before it touches
the terminal the owner checks that original stamp, scope, binding and
certificate again. A queued write uses the driver's tenure and the
session's original suffix. Only a complete write or applied resize advances
the input ACK. Each screen fragment and signal release rechecks the live
driver. Readiness carries no authority. The single cached terminal
Welcome carries its original tenure alongside the portable receipt.
A retry cannot borrow a replacement driver's key.

A verified handover preserves the instance, driver, limits and accepted
input. The verifier returns a weak reference to the exact key allocation.
A late result cannot move a fresh driver even if the public fields
repeat. A pre-handover record still awaiting admission to the queue
fails the new epoch check. Detach or expiry discards unwritten input.
Bytes already accepted by the kernel cannot be recalled. Jobs mode
blocks reattachment after a partially committed record.

Close, exit, parser failure, idle expiry and signed job stop remove
the affected shell with its driver. A final ACK may survive as data
bound to its old scope, path and deadline. It has no method for obtaining
the successor's screen or issuing another operation.

### Local choices and remote grants

**A client mediates delegation. ShellGuard enforces the resulting authority.**

A split window can display two shells, send resize events to both and
accept typing for just one. A clipboard read belongs to one pane, one
focus interval and one pending request. Switching away and back must
invalidate the callback. A frozen selection gives the renderer pixels
or text from one frame. It grants no right to read later frames.

These choices belong to the client. The listener cannot see focus.
Closing a view does not prove a remote stop, and a locally restricted
owner key remains an owner key at the server. Use dedicated credentials
and independently enforced grants for remote restrictions. Check both
boundaries by moving focus during an asynchronous callback and by
bypassing the UI entirely in a protocol test.

### Adding terminal automation and sharing

The following are separate proposals for the features explored in
[PR 40](https://github.com/iqlusioninc/shellguard/pull/40). V0.1 still
has one interactive driver.

1. **Start with capture and wait.** Sign the exact job and action. Give
   a reader either a bounded immutable snapshot or one condition on the
   original shell. Store live waits there and arm their deadlines even if
   the caller disappears. On exit return only the permitted final outcome
   or revoke the wait. Limit both counts and retained bytes per listener.
2. **Add read-only viewers.** Keep a distinct grant, scope, lease,
   acknowledged screen base and cursor for each view. Give the handler a
   revocable read interface. Recheck each release, including cached data.
   A slow viewer cannot delay the driver or advance anyone else's ACK.
3. **Serialize writes.** Give an automation request one exact payload
   and one input permit under a defined driver policy. Commit it through
   the same queue as keyboard input. Start with one driver. An explicit
   takeover compares the expected generation and retires outstanding
   writes before a successor can type. Exercise short writes, lost ACKs,
   failed resize, cancellation and handover. Never grant close by implication.
4. **Separate local effects.** Give a client explicit independent choices
   for clipboard writes and opening a URL. Treat terminal output as hostile
   and test arbitrary UTF-8 boundaries. Keep Unix sockets, agent forwarding
   and local multiplexing under distinct service grants. Bind a request to
   the approved endpoint and local caller for its entire lifetime.

For each step, suspend an admitted action, replace its target and
resume the old action. Check the write and disclosure adapters. Keep
the original alive in a control run. Repeat after swapping the grant
generation, expiring it, rekeying and losing the last reply. Require the
[compiler](../sgd/tests/authority/terminals/invalid.rs) to reject more
powerful calls by a sibling handler. Add independent policy facts for
the new role and permitted effects before relying on the proof.

### Network service admission

The [service verifier](../shellguard-protocol/src/auth/service.rs) checks
the client proof against the server's pending selection. Its result is
evidence. The verifier has no live connection, lease, or local file.
Verifying the same proof twice can return two values.

The [adapter](../shellguard-network/src/admission.rs) owns the live run.
It checks the binding and certificate interval, enrolls both attachment
IDs, and reduces the operation to the action for this host. For example,
an upload permits the server to publish exactly the agreed byte count at
its own destination. The client can only send from its own source.
The private grant keeps the run, local action, and any path together.
`execute(self)` takes no new selection. One forward can serve multiple
connections under the original dial limit. A handover resumes that same
operation with the original deadline and dial history.

The caller mediates delegation. ShellGuard enforces the grant. The
[CLI options](../shellguard-network/src/service.rs) describe a proposal and
remain editable until consumed. Reject conflicting selectors even if
they came from separate parses. Keep open files out of this type.
A future broker that promises to send a particular file to a particular
peer must bind those choices in one immutable operation. Passing a path
alone relies on it staying stable until the adapter opens it.

The [file adapter](NETWORK.md#file-operations) resolves the local path
after admission. The blocking writer gets one file and one buffer.
Only the connection owner holds the destination name and cleanup guard
during writes. Finishing that same stage yields a single-use publication
handle. Both types are `!Send`. The owner checks the stream and the live
grant again before publishing. The [compile checks](../sgd/tests/authority.sh)
reject moving either type to a worker or spending the handle twice.

The Unix adapter remains trusted. It has ambient access to local files
and sockets. The Rust interface limits what a caller can request through
the grant. The [network tests](NETWORK.md#verification-and-limits) also
check how the adapter actually uses those resources.

### The status reader as a caretaker

A shared borrow of `Sessions` would let a new reader handler call other
inspection methods. Instead the trusted [dispatcher](../sgd/src/handshake.rs)
asks the inventory for a [one-shot reader](../sgd/src/server/jobs.rs).
It holds a live policy and a closure that answers only whether this
command completed. The query supplies the signed subject and job. The
caller cannot substitute a different target, completion function, or
clock. The window checks enrollment and the lease before consulting
the closure. A successful read yields a sealed `StatusAnswer`.

Only the handshake module can open the answer and place its
`StatusReceipt` in the login cache. This distinction matters because
the [portable server](../shellguard-server/src/jobs.rs) trusts its host
to allocate unique window and job IDs. A caller with a raw receipt
could construct a second window with the same IDs and resolve the
snapshot under a different policy. The daemon keeps that interface
inside the trusted code.

Suppose a reply saying `Pending` is lost and the owner starts the job.
An exact retry may recover only the old snapshot. Observing the change
to `DispatchPossible` requires a fresh signed query. Revocation or expiry blocks
disclosure of either snapshot.

The [login cache](../shellguard-server/src/login.rs) checks the original
attempt, completing packet, path, retry deadline and certificate on a
retry. Only the handshake module can pair a checked first decision or
retry with its exchange in a single-use `LoginDelivery`. The
[listener](../sgd/src/server.rs) consumes it to resolve and send the
reply on that path. Callers cannot submit a bare receipt and choose
another destination. Debug formatting also hides the receipt contents.

On every release the listener checks the window, job and lease. It
samples the revocation flag before and after looking up the snapshot.
A signal observed during the lookup suppresses the reply. A signal
after the final check can race the send. The transport still checks the
actual sending binding before encryption.

The verifier, the listener's policy and inventory code, and the effect
adapters remain trusted. The owner path still unpacks ordinary request
data inside that boundary. Rust permits ambient file, socket and process
access in this binary. A shared borrow alone cannot prevent I/O or
interior mutation. The compiler protects specific interfaces from mistakes.
Use [OS isolation](PRIVSEP.md) against a compromised component.

## A small authorization logic

Use a transition system with **explicitly permitted effects**. Keep the
reference rules independent of the implementation. Each rule states the
preconditions, exact target, allowed ordered effects, fields that can
change, and permitted failure outcomes. In the absence of a rule the
only permitted result is the defined rejection or silence. Even a public
challenge, a coarse denial and an admission rate charge need a rule.

Let `P` project the implementation onto security-relevant state. Given
the same external inputs, including elapsed time and I/O results, require

```text
(P(after), observed_effects) ∈ Allowed(P(before), event, external_inputs)
```

Start with finite Rust enums and exhaustive matches, with no wildcard
grant. The reference must derive expected behavior from prior facts.
Calling the production guard again to decide whether its output was legal
would accept a bug in that guard twice. Capture effects at the actual
send, write and dispatch adapters in tests. A handler's stated intention
or return code cannot stand in for those observations.

For an observer, use the following rules.

| Event | Allowed effect | Protected state |
| --- | --- | --- |
| Refused join or failure before commit | Generic denial or a grant-checked observer receipt | No new floor, grant, cursor, owner ACK or extension |
| Successful first live join | Install one attachment and both floors together | Validate both offsets and complete fallible setup before commit. Floor equals the listener's collected ends at that point |
| Release one frame | Send one permitted range of one stream to this reader on its approved path | Check the live job, grant generation, both clocks, revocation, scope and actual sending binding. No owner cursor advances |
| Reader ACK | Advance only this reader's acknowledged prefix | Require delivery on this scope and reject ACKs beyond bytes sent |
| Handover | Replace one verified live predecessor with one successor | Preserve job, reader rights, floors, deadlines and stream progress |
| Revoke | Disable further releases under the old grant | Preserve the job and unrelated grants. Invalidate cached authority |

A live floor can only describe bytes the listener has collected. A child
may have written earlier bytes still waiting in a full pipe. Document
that distinction. At a release, sample revocation and the live clocks
again. With a signal flag, a release that has passed its final check can
race a signal. If the API promises that no new send can begin after a
revocation acknowledgement, serialize that acknowledgement with sends.
A datagram already released cannot be recalled.

Use a separate [revoker][revocation] held by policy. An observer gets a
handle that can request one permitted range. The trusted adapter derives
the bytes, scope and destination from that handle. An API taking arbitrary
bytes and a destination would still let a caller substitute the owner's
data. An output handle has no operation for acknowledging the owner,
writing stdin or issuing another grant. Re-enrollment needs a fresh
generation, with exhaustion failing closed.

For the fixed enrollment in V0.1, keep this logic in Rust. If operators
later need configurable policy, a rule engine could decide who may
request which job operation. Leave the state changes and release checks
in the same narrow adapters. A policy decision evaluated at login cannot
answer whether a particular retry may disclose a byte now.

## What to prove

1. **Induction.** Construction establishes an invariant. For every
   admissible state, each public transition preserves it, including
   failure. State which clocks, bytes and identities remain unchanged.
   This covers arbitrary compositions of those steps if the state
   generator covers all reachable representations and every mutator is
   included. Prove the behavior of each effect as well as the invariant.
2. **Refinement.** Compare the actual effect trace and projected next
   state with the table. Record commitment before dispatch. An ambiguous
   worker failure may consume a slot. A lost reply after commit can leave
   a job running. Neither qualifies as a pre-commit rejection. Model
   housekeeping independently so expiry can still retire a lease.
3. **Noninterference.** Run the same implementation twice. Keep A's
   initial state, clock, inputs and relevant randomness aligned. Insert
   B's event in only one run. Compare what A observes and check A's
   nonce, assembly, epoch, timers and released bytes for changes.
   Specify any global admission budget explicitly.
   It may defer work but must never replace A's proof. For confidentiality,
   vary a hidden result such as stderr while keeping the allowed summary
   fixed. Compare the reader's plaintext replies, lengths and decisions.
   This test does not establish absence of timing channels.
4. **Progress.** An allowed operation must still be possible. Include
   positive witnesses and bounded recovery schedules. With eventual
   delivery, a responsive worker and a live lease, require completion or
   a specified failure. Under permanent packet loss, require bounded
   local waiting and an honest uncertain outcome. A reachable success
   in Kani establishes possibility. Eventual progress needs a separate
   argument about scheduling and delivery.

For rekey, distinguish the two histories after the first move's reply
was lost. The client may still believe A is current when the server has
installed B. A move to C advances the server exactly once from its own
live predecessor. The client can observe an increase of two. An exact
retry must recover the ACK without repeating the transition. Same-channel
roaming changes no application authority.

## CI and next steps

Run the existing checks from the workspace root. The Kani runner
requires the [verification toolchain](KANI.md).

```sh
cargo test --locked -p sgd --all-features
bash sgd/tests/authority.sh
cargo test --locked -p shellguard-server --test jobs
cargo test --locked -p shellguard --all-features --test loopback status_reader
bash scripts/kani.sh
```

The [compiler checks](../sgd/tests/authority.sh) use Bash and jq. They
first compile a valid caller against the non-test daemon, then require
the expected Rust error on each [prohibited call](../sgd/tests/authority/invalid.rs).
These include retargeting a query, reusing a reader, resolving a sealed
answer on another window and delivering a copied receipt on a
caller-selected path. The [network cases](../shellguard-network/tests/authority/invalid.rs)
check that a sibling cannot fabricate, redirect, clone, or replay a live
grant or dispatch a verifier result directly.

Kani checks that a reader decision preserves both owner cache entries
and that the original snapshot survives changes to the job only while
its grant remains live. A [daemon test](../sgd/src/server/jobs.rs)
sets the revocation flag during lookup. The
[loopback test](../shellguard/tests/loopback/jobs.rs) loses a status
reply, rekeys, signs a fresh query, and loses its answer too. It requires
a successful cached retry, revokes the reader, and expects denial on the
next identical retry. The owner recovers both streams and the exit status.
A file records how many times the command ran. Run this test as a
non-root user with OpenSSH installed.

The [job tests](../shellguard-server/tests/jobs.rs) enumerate
32,768 five-step schedules against the production window and job. A
separate test compares five histories with the same public job and
different arguments, upload states, and ready tokens. The reader must
see identical encoded replies, including after an intervening owner
start. A fresh query then observes the new public state.

The [status comparison](../shellguard-server/tests/shikaku.rs) runs an
independent [Shikaku predicate](../shellguard-server/tests/shikaku/status.shk)
against the portable window and login cache. A lost reply can still say
`Pending` after the reservation expires. A new query sees `Cancelled`.
Revoking the reader prevents either disclosure. The test derives the
exchange binding from input events, never from whether Rust accepted a
retry. The driver separately distinguishes a denial from no reply and
checks the owner's reservation after every step.

Run `cargo test --locked -p shellguard-server --test shikaku`. This covers
all five-step sequences over eight fixed retry events from one admitted
state. The [Kani comparisons](KANI.md#comparing-status-decisions-with-shikaku)
check the fixed interpreter program on every fact table and compare
server transitions with the same authorization relation. A separate
retry step checks that the cache preserves the original receipt or
drops it without replacement. These checks assume a verified query
and synthetic proof bytes. They exclude the daemon's private types,
concurrent signals and actual sends.
The [fixture notes](../shellguard-server/tests/shikaku/README.md) describe
the proof boundary and how to regenerate the bytecode.

Next, extend the [existing explorer][explorer] with an independent table
and a driver for production transitions. Start with two devices, one
owner, one reader, two jobs, adjacent epochs and a fresh or expired grant.
Explore schedules across verification, commit, each release, revocation
and receipt retry. Save minimal failing traces as deterministic tests.
A finite exploration gives evidence within its stated bounds. Add a paired
run for each shared resource before allowing another principal to use it.

Keep a few negative controls. Remove a target check, latch a floor before
validation, admit an unrelated receipt or recheck revocation only at
burst entry. A control passes only when the designated property fails
on a concrete witness. Compilation failure, an unreachable cover and a
solver running out of memory are different results. Run controls when
changing the checker and periodically in CI.

Prioritize the observer release path, then handover installation and
acknowledgement, then peer isolation. Keep tenant identity explicit at
every boundary. Review changes to the allowed effects, their observation
points, the trusted modules and CI itself as policy changes. A new
feature should usually have to change only its own narrow interface,
its permitted effects and their tests.

[ocap]: https://www.erights.org/talks/thesis/index.html
[revocation]: https://www.erights.org/elib/capability/duals/myths.html
[explorer]: ../sgd/examples/authorization/explore.rs
