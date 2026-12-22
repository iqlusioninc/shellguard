# Who can cause an effect in ShellGuard?

[Design](DESIGN.md) / [Jobs](JOBS.md) / [Proofs](KANI.md)

A status reader asks whether a build finished. What does the code that
answers actually need? One job, one question, and a way to return a
restricted receipt. Giving it the owner's login interface, a mutable
inventory and a socket would make the safety of every future edit depend
on the author remembering which of those powers to ignore.

**Make each protected effect require the narrowest authority that can
cause it. Check the resulting state changes and disclosures separately.**

This proposal starts with a boundary in `sgd` between owner logins and
status queries. A separate prototype implements that split without
changing the wire protocol or adding credentials. The observer,
terminal metadata, and multi-peer examples remain proposals.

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

In the prototype, the verifier checks each request under one explicit
credential profile. The listener checks the exchange and
certificate clock when taking the verifier result. It then consumes one
of two opaque Rust values.

| Value | Listener entry point | Remaining conditions |
| --- | --- | --- |
| `OwnerGrant` | `Sessions::login(&mut self, …)` | The local subject pin, inventory, operation state, worker and deadline still apply |
| `StatusQuery` | `Sessions::status_login(&self, …) -> Option<StatusReceipt>` | The signed job and subject must still match the live reader policy. Resolve the receipt again at delivery |

The cache cannot undo an earlier worker launch. Separate these paths
**before** consulting mutable owner state. The query carries its target
and can consult a completion predicate only through the window's status
check. It cannot choose a new target or return a Welcome. Verifying a
status request can never produce an `OwnerGrant`.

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
| Refused join or failure before commit | Generic denial or the authorized gap response | No new floor, grant, cursor, owner ACK or extension |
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
cargo test --locked -p shellguard-server --test jobs
cargo test --locked -p shellguard --all-features --test loopback status_reader
bash scripts/kani.sh
```

The prototype adds compiler checks in `sgd/tests/authority.sh`. They
build a valid caller and then require specific diagnostics from invalid
callers using the non-test daemon. Its Kani proof checks a symbolic
target and four candidate response classes against a pending owner
Welcome. The existing [loopback test](../shellguard/tests/loopback/jobs.rs)
uses real certificates, loses a status reply, revokes the reader and
checks owner recovery. Run it as a non-root user with OpenSSH installed.

The job tests in `shellguard-server/tests/jobs.rs` already enumerate
32,768 five-step schedules against the production window and job. A
separate test in the prototype runs three histories with the same public job
and different arguments, upload states, and ready tokens. The owner can
tell those histories apart. The reader must see identical encoded replies.
The test also checks that the owner can still start the exact ready plan.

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
