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
then the protocol and server proofs with default features disabled. A
separate run enables `terminal` in the client and server and selects their
`input_proofs` modules. Ordinary builds need no Kani dependency.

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
  due for retry. An ACK must never tell `sg` to exit. A matching ACK
  advances once or reports sequence exhaustion. On the current path and
  scope, only an exact `Closed` receipt reports a successful exit with
  input pending. A different final sequence or `Unavailable` reports an error.

The host supplies the confirmed move and preserves the server session.
These are separate endpoint checks. They do not exercise the adapter
that routes packets, the actual PTY, or every record length up to 960
bytes. An ACK establishes PTY acceptance. The shell might still be
waiting to read the bytes.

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

The Start and terminal harnesses substitute a portable `black_box`
observer for `zeroize::optimization_barrier` because Kani cannot execute
its inline assembly. The writes still run. This proves nothing about
erasure in compiled code.

The terminal harnesses check the returned `Result`, including the client
event on success. They use `ManuallyDrop` to exclude the destructor of
`anyhow::Error`, which leads the verifier into recursive error handling.
Records and sessions still drop normally.

The launch harness uses an opaque slot ID and either result of the
monitor deadline check. The [two-account VM](../sgd/tests/privsep.md)
exercises the surrounding IPC, credentials, timers and process cleanup.
Keep the VM and live rekey tests alongside these bounded checks.

## Extending the panic checks

Kani checks for panics along the modeled paths. To cover an arbitrary
number of retries, write down the invariant at each public boundary.
For example, an empty PTY queue has a zero cursor. A pending record has
a cursor strictly below its length and a sequence that can still be
acknowledged. Check that construction establishes these conditions,
then start each transition from any state satisfying them. Check the
resulting state on success, backpressure, and recoverable errors. Model
terminal errors separately when the caller must discard the state.

For pipes, check the two directions separately. The server can write
part of a stdin frame while reporting only complete frames to the
client. The client acknowledges each output stream up to the byte its
writer has committed. For either output, the committed offset cannot
exceed the queued offset. Check that a short write on one stream leaves
the other stream unchanged and that a handover preserves both offsets.

Keep a record of the covered methods, feature sets, input bounds, loop
bounds, and assumptions about host callbacks and allocation. A short
trace alone cannot establish panic freedom for an entire crate.
