# Checking authorization decisions with Kani

What can a retry do after the listener has spent the authority to start
a job? Can a status reply outlive the reader's grant? These questions
have small inputs and precise answers. The harnesses below call the same
Rust decision functions that handle live connections.

## Run the checks

From the workspace root with Rust, rustup, Bash and jq installed, run

```sh
cargo install --locked kani-verifier --version '=0.68.0'
cargo kani setup
bash scripts/kani.sh
```

[CI](../.github/workflows/kani.yml) pins the Linux bundle and verifies its
digest. The [script](../scripts/kani.sh) runs the launch policy directly
and the two libraries with default features disabled. Ordinary builds
need no Kani dependency.

Every harness includes `kani::cover!` checks. For example, the status
proof must reach a successful delivery, revocation while time remains,
and expiry in flight. A change that denies every request would make some
of those cases impossible. The script checks the JSON reports because
Kani can exit successfully with unsatisfied cover properties. Keep the
minimum harness and cover counts current when adding proofs.

## What the proofs check

| Decision | Property within the harness |
| --- | --- |
| [Worker handoff](../sgd/src/worker/launch.rs) | From every launch state, checking a deadline leaves ownership intact. Only a ready slot can be taken. Taking it consumes it permanently and preserves privilege separation. |
| [Login](../shellguard-server/src/login/proofs.rs) | Recording a welcome requires a valid certificate interval and clock. After expiry processing, only an exact retry on the original binding and attempt can recover an unconfirmed welcome within both deadlines. |
| [Handover](../shellguard-protocol/src/handover/proofs.rs) | For distinct bindings A and B, a lost proof and a lost ACK give exactly the permitted predecessor and successor epochs. Neither calculation wraps. |
| [Reservation and retries](../shellguard-server/src/jobs/proofs.rs) | An open window admits a command only within the signed budget. A second shell claim cannot dispatch again, even after retirement. An identical retry still identifies the original job. |
| [Start](../shellguard-server/src/jobs/proofs.rs) | Given a staged command, only the right job and ready token before the deadline can release its arguments. Cancellation prevents dispatch. A corrected retry can succeed and a duplicate success returns the original decision. |
| [Status](../shellguard-server/src/jobs/proofs.rs) | The reader cannot acquire the owner's guard. A query outside the reader grant cannot sample completion. Revocation or expiry before delivery invalidates an outstanding receipt. |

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

Only the Start harness substitutes a portable `black_box` observer for
`zeroize::optimization_barrier` because Kani cannot execute its inline
assembly. The drops and writes still run. This proves nothing about
erasure in compiled code.

The launch harness uses an opaque slot ID and either result of the
monitor deadline check. The [two-account VM](../sgd/tests/privsep.md)
exercises the surrounding IPC, credentials, timers and process cleanup.
Keep the VM and live rekey tests alongside these bounded checks.
