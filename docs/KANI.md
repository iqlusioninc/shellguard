# Checking authorization and input delivery with Kani

What can a retry do after the listener has spent the authority to start
a job? Can a status reply outlive the reader's grant? These questions
have small inputs and precise answers. The harnesses below call the same
Rust decision functions that handle live connections. For terminal input,
they check two different decisions. When may the server acknowledge a
write? When may the client treat it as accepted?

## Run the checks

From the workspace root with Rust, rustup, Bash and jq installed, run

```sh
cargo install --locked kani-verifier --version '=0.68.0'
cargo kani setup
bash scripts/kani.sh
```

[CI](../.github/workflows/kani.yml) pins the Linux bundle and verifies its
digest. The [script](../scripts/kani.sh) runs the launch policy directly,
then the protocol and server proofs with default features disabled.
Separate runs enable `network` for service checks and `terminal` for the
resume, input, lifetime, session and detach proofs.
Ordinary builds need no Kani dependency.

Every harness includes `kani::cover!` checks. For example, the status
proof must reach a successful delivery, revocation while time remains,
and expiry in flight. A change that denies every request would make some
of those cases impossible. The script checks the JSON reports because
Kani can exit successfully with unsatisfied cover properties. Each run
lists the expected harness names and the number of reachable covers for
each. Update that list alongside new or renamed proofs.

## What the proofs check

| Decision | Property within the harness |
| --- | --- |
| [Worker handoff](../sgd/src/worker/launch.rs) | From every launch state, checking a deadline leaves ownership intact. Only a ready slot can be taken. Taking it consumes it permanently and preserves privilege separation. |
| [Login](../shellguard-server/src/login/proofs.rs) | Recording a welcome requires a valid certificate interval and clock. For both owner and observer receipts, only an exact retry on the original binding and attempt can recover an unconfirmed welcome within both deadlines. |
| [Handover](../shellguard-protocol/src/handover/proofs.rs) | For distinct bindings A and B, a lost proof and a lost ACK give exactly the permitted predecessor and successor epochs. Neither calculation wraps. |
| [Reservation and retries](../shellguard-server/src/jobs/proofs.rs) | An open window admits a command only within the signed budget. A second shell claim cannot dispatch again, even after retirement. An identical retry still identifies the original job. |
| [Start](../shellguard-server/src/jobs/proofs.rs) | Given a staged command, only the right job and ready token before the deadline can release its arguments. Cancellation prevents dispatch. A corrected retry can succeed and a duplicate success returns the original decision. |
| [Status](../shellguard-server/src/jobs/proofs.rs) | The reader cannot acquire the owner's guard. A query outside the reader grant cannot sample completion. Revocation or expiry before delivery invalidates an outstanding receipt. |
| [Status retry](../shellguard-server/src/jobs/proofs.rs) | A receipt can disclose a snapshot only for its original window and job. After retirement, a fresh query sees the change and a retry retains the earlier answer. Expiry and revocation disable both receipts. |
| [Status cache](../shellguard-server/src/login/proofs.rs) | Recording a status decision preserves the pending owner Welcome and ordinary reply. Only a receipt for the signed job can survive as a successful reader decision. The reader and owner have independent retry deadlines and certificate intervals. |
| [Terminal lifetime](#terminal-lifetimes) | A live driver's local stamp must match both the PTY and acquisition. Retiring an instance or changing drivers cannot make an old stamp current again. |
| [Workflow success](../shellguard-client/tests/shikaku/README.md) | Activity and workflow completion agree with Shikaku on success for an owner command report. Success requires exit zero, uninterrupted collection, consistent stream positions and two final lengths. Unread output is allowed. |

## Network firewall

Run the [two checks](../shellguard-protocol/src/firewall/proofs.rs) with

```sh
cargo kani --lib --no-default-features -p shellguard-protocol --harness firewall::proofs
```

The first harness starts with the empty policy and checks one arbitrary
step from any prefix summary. It compares both retained bits to the
existence of a matching grant or denial and checks release against
[Shikaku](../shellguard-protocol/tests/shikaku/firewall.shk). The unwind
bound of 62 covers 61 VM instructions and the final loop test. The step
gives an induction argument for any list length. Kani does not unroll
an unbounded list.

The second harness checks the production fold over an explicit grant and
one arbitrary rule in both orders. For any attachment issued at or before
the current revision, the successor strictly increases the revision and
rejects that attachment. The last revision has no successor. Unwinding
four times suffices for both two-rule loops.

The [host tests](../shellguard-network/src/firewall/tests.rs) exercise
the assumptions about labeling, address binding, and queue release.
The proofs exclude these assumptions, the lock, Tokio, the SDK, and
all cryptography. See [the firewall model](FIREWALL.md).
## Terminal emulator

The listener feeds untrusted PTY output to `iq-vt100`. Run just its
proofs from the workspace root with

```sh
cargo kani --lib --no-default-features -p iq-vt100
```

The emulator harnesses use the production transitions directly, without
stubbing. Kani checks for panics within each harness as well as the
explicit postconditions. The script above also checks cover reachability.

| Source | Inputs and checks |
| --- | --- |
| [Decoder](../iq-vt100/src/decoder.rs) | One byte from any control state and bounded occupancy preserves the buffer bounds. An OSC action requires BEL or completion of ST. Bytes with the high bit set leave DCS data pending, including `0x9c`. Cancellation resets the decoder. An arbitrary prefix of up to three bytes and one more byte fit the UTF-8 staging window. |
| [Field slicing](../iq-vt100/src/decoder.rs) | At the real OSC and CSI capacities, check a single arbitrary field with arbitrary stored ends. An out-of-range index, reversed bounds, or an end beyond the payload returns no field. A valid field has the exact expected length. |
| [Width](../iq-vt100/src/width.rs) | Every Unicode scalar has a table entry. Printable widths fit in two columns. Separate tests compare every scalar and selected presentation sequences with the build dependency. |
| [Cursor](../iq-vt100/src/grid/cursor.rs) | Check fit, advance, backspace, and vertical motion against widened arithmetic across the full coordinate range. A pending wrap has no cell index. Vertical motion starts inside the supplied margins. |
| [Cells](../iq-vt100/src/cell.rs) and [rows](../iq-vt100/src/row.rs) | Check any packed cell length and any scalar, and compare column clipping against a widened intersection. Placement uses four cells. Erase followed by truncation uses one to four cells. Edit offsets span all `u16` values. Both edits must preserve wide pairs. |
| [REP](../iq-vt100/src/parser.rs) | For any scalar and nonzero `u16` count, one batch consumes 1 to 32 copies. The remainder and the batch add up to the original request. |

These are local proofs. In particular, a decoder step ends before command
dispatch. The harnesses do not compose arbitrary streams with the complete
screen, resizing, history eviction, callbacks, and repainting. Four-cell
examples cover adjacent wide pairs but do not prove an induction step
for arbitrary row lengths. Keep the listener's unwind boundary.

### Release symbol check

On Linux with GNU `nm`, run

```sh
bash iq-vt100/ci/check-symbols.sh
```

This builds the workspace release library and a [caller](../iq-vt100/ci/consumer.rs)
with no features, each of `embedded-io` and `std` alone, and both together.
The caller instantiates the generic parser with default and custom
callbacks and exercises parsing, cooperative yields, resize, and repaint.
It also consumes the iterators from `rows`, `rows_formatted`, and
`rows_diff` with caller-supplied bounds. Each row goes to an opaque
function pointer so the optimizer must retain the formatting work.
The script requires exported entry points and rejects direct references to
panic helpers, including bounds checks and failed assertions.

The workspace uses one code generation unit for `iq-vt100` so the optimizer
can see checked operations together with their callers. Overflow checks
are enabled for the library and unwinding remains enabled. This gate
checks the emitted archives on the CI toolchain. Other profiles, targets,
or instantiations can produce different code. The archives still reference
allocation and unwinding routines. The check does not cover the linked
daemon, allocator failures, or application-defined callback behavior.

## Private TCP services

Run the [six checks](../shellguard-protocol/src/network/proofs.rs) with

```sh
cargo kani --lib --no-default-features --features network \
  -p shellguard-protocol --harness network::proofs
```

* **Certificate permissions.** For any principal matches, extension flags,
  and requested operation, compare [`Permissions::allows`](../shellguard-protocol/src/network.rs)
  with the [permission policy](../shellguard-protocol/tests/shikaku/permissions.shk).
  An account match and PTY permission are both necessary for a shell.
  Each service requires an eligible principal and its own extension.
  Clearing unrelated flags preserves the decision. The unwind bound of
  22 covers all 21 instructions and the final loop test. Certificate
  parsing, flag extraction, and local approval are outside this proof.
* **Host effects.** Given an authorized operation and either host role,
  independently propose an action and a 16-bit port or 64-bit byte count.
  The [effect policy](../shellguard-protocol/tests/shikaku/effect.shk)
  accepts exactly when [`Operation::effect`](../shellguard-protocol/src/network.rs)
  returns that proposal. For every accepted proposal, the role and
  action must also imply the permission selected by `Operation::permission`.
  Covers require all eight successful roles and
  rejection of a swapped port, a reversed transfer, a changed high length
  bit, and a port used as a file length. The unwind bound of 56 covers
  all 55 instructions. This check assumes the operation and role are
  authentic. It excludes file paths and execution of the effect.
* **Reciprocal handover.** Compare [`confirmed`](../shellguard-protocol/src/network.rs)
  with [Shikaku](../shellguard-protocol/tests/shikaku/confirmed.shk) for
  arbitrary 32-byte bindings. The receipt for our proof and the verified
  peer proof must both name the current sending binding. Its absence
  denies resumption. The unwind bound of 33 covers the binding comparisons
  and all 17 instructions. Each handover maintains its own epoch.
* **Lease and binding.** Compare [`live`](../shellguard-protocol/src/network.rs)
  with [Shikaku](../shellguard-protocol/tests/shikaku/live.shk) for any two
  32-byte bindings, observed binding availability, revocation flag and two
  64-bit millisecond values. Both halves must match. Reaching the lease
  deadline denies delivery. The unwind bound of 33 covers the full binding
  comparison and the 16-instruction policy.
* **Tuples.** The [sender policy](../shellguard-protocol/tests/shikaku/network.shk)
  selects setup traffic by WireGuard role and forwarding traffic by host
  role. Compare both the sender's egress and the receiver's ingress with
  that decision for all pairs of 16-bit ports and all three Boolean flags.
  The unwind bound of 46 covers 45 instructions and the final loop test.
* **Dial budget.** Construction leaves all eight ports unspent. For every
  prior bitmap and every 16-bit source port, one claim may spend only the
  selected port. An invalid or repeated claim fails without changing any
  slot. The unwind bound of nine covers all eight slots.

These are local decisions. The adapter must authenticate the service,
validate the proof and receipt, supply the actual binding, clocks and
roles, keep one dial budget per forward across moves and check the grant
before each effect. The harnesses exclude
packet parsing, TCP state, host I/O, the timing of cancellation and the
transport's final batch check. See the [fixture notes](../shellguard-protocol/tests/shikaku/README.md#private-network-policies)
for reproduction and negative controls.

## Comparing status decisions with Shikaku

Run the [four comparisons](../shellguard-server/src/login/proofs/shikaku.rs)
with the following command.

```sh
cargo kani --lib --no-default-features -p shellguard-server -Z stubbing --harness shikaku
```

The question is whether ShellGuard can disclose a snapshot that the
[policy](../shellguard-server/tests/shikaku/status.shk) forbids, or
withhold one the policy permits. Prove the comparison in two parts.
First check the Rust interpreter against a small predicate called
`allowed` for every input. Then check the server against **that same
function**. This lets Kani unroll the interpreter in just one harness.
All four proofs must pass together.

* **Interpreter.** Validate the checked-in [72 bytes](../shellguard-server/tests/shikaku/status.shkc)
  and require evaluation to return `Ok(allowed(...))`. Both flags, all
  nine 64-bit words and all four 16-byte IDs are independently symbolic.
  There are no input assumptions. The unwind bound of 35 covers 34
  instructions and the final loop test on each pass. The predicate
  transcribes Lean's `ShellGuard.allowed` and adds in 128 bits so an
  endpoint above `u64::MAX` is representable.
* **Query, first release and immediate retry.** Vary the same tables.
  Enroll a reader and claim a shell at the window's opening tick.
  Check the query against the original window with the host's certificate
  and binding checks satisfied. Retire the shell after the snapshot.
  Revocation can precede the query or follow it. At a later or equal
  tick, check the certificate again when recording the decision and
  resolve the receipt against the live grant. A retry at this instant
  can change the path or select a different window with the same job ID.
  Only the original snapshot may be released. A failed query cannot
  become a successful delivery just because the clock advanced.
* **One retry step.** Start from a successful query at any whole second
  within a grant starting at zero. The reader cache can be empty after
  eviction or contain the original receipt. Establish that invariant
  with `Login::default` and `Login::record`. Call `expire` and `receive`
  with independently sampled clocks, including missing Unix time.
  Check silence, a cache hit denied by the window, and successful delivery
  separately. Check every retained field again, including the original
  timestamp, certificate interval, exchange, packet and snapshot.
  This gives an induction step for repeated proof packets in this
  isolated cache. Housekeeping evicts expired entries permanently.
  Packet processing checks eligibility again without refreshing the entry.

* **Observer replies.** Start with an authenticated observer, a dispatched
  command and a positive lease beginning at zero. Check release of
  `Busy`, `Unavailable` and `ObserveGap` against the same predicate,
  additionally requiring a retained command. Vary the elapsed duration,
  lease, revocation, retirement and both gap offsets. This proof fixes
  the window, job and identities and assumes a cache hit with a live
  certificate. The ordinary tests check rejection of raw replies, vary
  the exchange and certificate, and exercise the daemon on loopback.

The server comparisons use 64-bit subject labels and whole-second policy
ticks. The retry step admits arbitrary nondecreasing Rust durations for
the two samples. Rounding down preserves both comparisons because their
deadlines fall on whole seconds. The unwind bound of 17 covers identifier
comparisons. The successful exchange uses a byte-sized binding and an
opaque two-byte completing packet. Other logins, owner traffic, concurrent
signals, credential verification, wire parsing and network sends are
outside these harnesses. The [ordinary tests](../shellguard-server/tests/shikaku.rs)
also exercise staged commands, nanosecond leases and encoded retries.

The [fixture notes](../shellguard-server/tests/shikaku/README.md) describe
the separate Lean proof. Review the transcription and the mapping from
events to facts. No machine-checked translation connects Lean with Rust.
Shikaku is a verification dependency. Production authorization stays
in the server.

## Checking OSC 7577 with Shikaku

The [resume harness](../shellguard-protocol/src/signals/resume/proofs.rs)
compares the production transition with a [separate Shikaku policy](../shellguard-protocol/tests/shikaku/resume.shk).
Run it directly with the terminal feature.

```sh
cargo kani --lib --no-default-features --features terminal \
  -p shellguard-protocol --harness shikaku_matches_resume_transition
```

Vary all five u64 words and both flags independently. On acceptance,
both retained counters must match the incoming report. Rejection must
preserve both counters. The unwind bound of 21 covers 20 instructions
and the final loop test. Covers require a clear without enrollment,
a same-second set, acceptance at age 60 near the end of the time domain,
a stale clear at age 61 and a repeated sequence with a newer timestamp.

The proof starts after authentication and parsing. It takes the lookup
result as input. The [fixture notes](../shellguard-protocol/tests/shikaku/README.md)
describe the separate signed parser test and how to rebuild the program.

## Terminal lifetimes

The [two harnesses](../shellguard-server/src/session/authority/proofs.rs)
exercise the [production check](../shellguard-server/src/session/authority.rs).
The first compares it with the [terminal policy](../shellguard-server/tests/shikaku/terminal.shk)
over every combination of two flags and seven 64-bit words, including
unreachable tables. The approval and current identities are independent
inputs. The VM gets 19 instructions and the harness unwinds 20 times.
Four covers require admission at the lower bound and refusal on a new
instance, a new driver or the exclusive upper bound.

The second starts with an arbitrary prior serial no greater than the
allocator's high-water mark, and a prior generation no greater than the
last issued one. It checks retirement, reacquisition and replacement,
including exhaustion. Four covers require reuse of a driver number
on another instance, successful reacquisition and both exhaustion cases.
The host must keep one allocator for the lifetime of the inventory.

These are local authority checks. They assume host-supplied clock
samples and certificate bounds. They exclude transport authentication,
PTY syscalls, scheduling, adapter wiring and the correctness of the Lean
compiler. The [daemon tests](../sgd/src/server/terminals/tests.rs) separately
suspend stamped work, force the public scope to repeat, and count writes
and frame submissions. Repeating the scope stress-tests local work.
Rejecting old wire traffic also relies on fresh attachment IDs and the
authenticated transport. The queue and handover proofs have separate
bounds below.

## Terminal input across handover

Suppose the PTY accepted `pw` from `pwd` before a handover. The client
retries all three bytes. The server writes only `d` and acknowledges the
record. If the shell exits before that last byte, the final `Closed`
receipt must still report the previous sequence. If it exits after
accepting the whole record, the receipt can recover a lost ACK.

* The [server proof](../shellguard-server/src/session/input_proofs.rs)
  varies the last accepted and incoming 64-bit sequences independently.
  A stale, skipped or wrapped sequence cannot queue keys or apply a resize.
  For the next record it uses three arbitrary bytes, any incomplete prefix
  and any write count, including zero and counts beyond the suffix.
  A conflicting retry or resize cannot displace the pending bytes. Only
  completion advances the ACK and resets the input clock. Exit discards
  a pending suffix and preserves the last fully accepted sequence.
* The [client proofs](../shellguard-client/src/terminal/input_proofs.rs)
  send `pwd` at any nonzero sequence and immediately retry it after a
  confirmed move from epoch zero to one. They vary both bindings, the
  attachment ID, epoch and reply number. A stale reply leaves the bytes
  due for retry. An ACK never returns `Event::Closed`. A matching ACK
  advances once or reports sequence exhaustion. On the current path and
  scope, only an exact `Closed` receipt reports a successful exit with
  input pending. A different final sequence or `Unavailable` reports an error.

The two client input harnesses pass only `Ack`, `Closed` or `Unavailable`
to `Terminal::accept`. They replace `TerminalSignals::valid` with an
unreachable assertion. This keeps the unrelated text parser and postcard
encoder out of the input proofs. Reaching that check fails verification.
Unit tests cover signal validation, retries, and handover separately.

The host supplies the confirmed move and preserves the server session.
These three-byte examples check the exact bytes at each endpoint. They
exclude the adapter that routes packets and the actual PTY. An ACK
establishes PTY acceptance. The shell might still be waiting to read
the bytes.

## Panic freedom for session and detach transitions

Suppose a write stops one byte before the end of a 960-byte record.
The next write can stall, finish, or report an impossible count. We
can check all three cases without replaying the writes that got there.
First prove that construction establishes a state invariant. Then
check each operation starting from any state satisfying it, and prove
that the invariant still holds on return. This covers arbitrary
sequences of the modeled operations by induction.

### Server

The [session proofs](../shellguard-server/src/session/state_proofs.rs)
check these conditions at the boundary of each `Session` operation.

* An empty queue has a zero cursor.
* A pending record belongs to a live session with `accepted < u64::MAX`.
  Its length is in `1..=MAX_INPUT` and the cursor is strictly below it.
* The public accessors agree with the stored clocks, exit state,
  sequence, and remaining length.

| Operations | What the harness varies and checks |
| --- | --- |
| `new` | Any initial clock establishes an empty, live session at sequence zero. |
| `contact`, `expired` | Independent clocks and all foreground answers cover abandonment, throttling, and saturation. Neither operation consumes input. |
| `queue` | An arbitrary byte slice and sequence exercise admission, rejection, and retries. |
| `written` | Any cursor and any `usize` count must preserve the remaining length on error or advance by exactly the committed prefix. Only completion spends the sequence. |
| `resize` | Any dimensions and sequence, with success or failure from the host, check when a resize can spend a sequence. |
| `discard_input`, `poll_exit` | Retirement clears the cursor without advancing the ACK. Repeated polls preserve the first exit time. |

The pinned Kani version supplies `any_slice_ref_unbounded` for the
incoming slice. This lets the harness check the length guard before
assuming any protocol limit. Stored records have arbitrary contents
and every legal length. These checks use an unwind bound of 3.

The harnesses also track one arbitrary byte of the pending suffix.
Checking every possible index this way rules out a retry overwriting
unwritten input even when both records have the same length. After a
short write of `n` bytes, byte `i` must equal the old byte `i + n`.
Each transition checks the clocks and exit state it must leave alone.

### Client

The [detach proofs](../shellguard-client/src/terminal/detach_proofs.rs)
start with `Terminal::detach` on an empty viewer. They model an empty
input slot, a pending key, or a pending resize. Only the empty slot
can produce a `Detach`, with the approved binding and scope and
`start == next`.

* `transmit` starts from arbitrary `start <= next`. A retry can move
  `next` forward but must preserve the original three-second deadline.
  The host can send on the requested binding, ask for a retry, report
  a binding change, or fail.
* `accept` checks arbitrary bindings, attachment IDs, and epochs for
  `Detached`, `Closed`, `Unavailable`, `Current`, a one-byte `Frame`,
  `Detach`, and an input ACK. Of these, only a matching `Detached`
  confirms the request.

The constructor proof checks the ID and binding copies at arbitrary
byte positions with an unwind bound of 3. The other two proofs use 33
for the 32-byte binding comparisons. This scope excludes arbitrary
viewer state and the rest of `Terminal`.

## Boundaries

The host has already authenticated the subject and supplied the binding,
clocks and live attachment. The login harnesses start at the cache boundary.
They use byte-sized binding labels and a two-byte opaque final packet.
The status proof records an owner Welcome and an ordinary owner reply.
Two seconds later it proposes a receipt, a Welcome, a raw summary, or an
owner result for a symbolic reader target. Each entry has a distinct
attempt, packet and certificate interval. The proof checks the fields
stored by `Login::record` for all three entries. At arbitrary later
monotonic times and arbitrary wall clock readings it checks the Welcome
and reader lifetimes. The owner retry deadline can pass while the
reader entry remains live, or the reader certificate can expire first.
A denial can be repeated without a live certificate because it discloses
no job information.
The [loopback test](../shellguard/tests/loopback/jobs.rs) exercises the
packet retry and signal path with real certificates.

The handover proof checks the epoch predicates with arbitrary 64-bit epochs
and an arbitrary current binding. Signature and MAC verification, parsing
and the host's final send check are outside these proofs.

The jobs harnesses use byte-sized subjects and symbolic requests. The
status retry proof claims a shell ten seconds after opening the window.
It resolves a receipt, then checks a second window with an arbitrary
different pair of window and job IDs. Either ID alone may match. The
host must keep the pair unique. The proof compares both snapshots at
an arbitrary retry time after the claim, with or without revocation.
The other jobs proofs consider a single window. The shell retry varies
the operation and column count. The command harness starts after upload
validation with a two-byte argument and models one request and one retry.
It checks permission to dispatch. It cannot establish that a process ran.
Kani checks the loop bounds, including comparisons of 16-byte IDs and
32-byte bindings.

The transition proofs assume successful allocation and non-panicking
host callbacks. They check errors at the return boundary. `ManuallyDrop`
keeps the indirect destructor of `anyhow::Error` outside the model.

The full-length proofs also use `ManuallyDrop` for the generated session.
The write and retirement harnesses replace only `Session::wipe_record`
with a no-op on the retired buffer. Queue removal and cursor reset run
before that call. This avoids unrolling a volatile wipe for every byte.
The three-byte input proofs, detach constructor, and Start proof still
run the writes with a portable `black_box` observer in place of the
assembly in `zeroize::optimization_barrier`. Erasure and panic freedom
inside excluded destructors remain outside these claims.

The launch harness uses an opaque slot ID and either result of the
monitor deadline check. The [two-account VM](../sgd/tests/privsep.md)
exercises the surrounding IPC, credentials, timers and process cleanup.
Keep the VM and live rekey tests alongside these bounded checks.

## Extending the panic checks

For pipes, check the two directions separately. The server can write
part of a stdin frame while reporting only complete frames to the
client. The client acknowledges each output stream up to the byte its
writer has committed. For either output, the committed offset cannot
exceed the queued offset. Check that a short write on one stream leaves
the other stream unchanged and that a handover preserves both offsets.

Keep a record of the covered methods, feature sets, input bounds, loop
bounds, and assumptions about host callbacks and allocation. A short
trace alone cannot establish panic freedom for an entire crate.
