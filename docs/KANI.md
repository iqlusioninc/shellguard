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
Separate runs enable `terminal` for the input, session, and detach proofs.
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
| [Login](../shellguard-server/src/login/proofs.rs) | Recording a welcome requires a valid certificate interval and clock. After expiry processing, only an exact retry on the original binding and attempt can recover an unconfirmed welcome within both deadlines. |
| [Handover](../shellguard-protocol/src/handover/proofs.rs) | For distinct bindings A and B, a lost proof and a lost ACK give exactly the permitted predecessor and successor epochs. Neither calculation wraps. |
| [Reservation and retries](../shellguard-server/src/jobs/proofs.rs) | An open window admits a command only within the signed budget. A second shell claim cannot dispatch again, even after retirement. An identical retry still identifies the original job. |
| [Start](../shellguard-server/src/jobs/proofs.rs) | Given a staged command, only the right job and ready token before the deadline can release its arguments. Cancellation prevents dispatch. A corrected retry can succeed and a duplicate success returns the original decision. |
| [Status](../shellguard-server/src/jobs/proofs.rs) | The reader cannot acquire the owner's guard. A query outside the reader grant cannot sample completion. Revocation or expiry before delivery invalidates an outstanding receipt. |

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
The handover proof checks the epoch predicates with arbitrary 64-bit epochs
and an arbitrary current binding. Signature and MAC verification, parsing
and the host's final send check are outside these proofs.

The jobs harnesses consider a single window. They use byte-sized subjects,
fixed reference values and symbolic requests. The shell retry varies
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
