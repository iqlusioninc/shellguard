# Reporting workflow success

[The policy](success.shk) is an independent reference for one decision.
Can an owner inspection report success and advance the local history?
The [harness](../../src/workflow/proofs.rs) constructs a real command
inspection, evaluates the pinned bytecode with the Shikaku Rust VM,
and compares both the Activity projection and the workflow completion
predicate. The shipping client uses Rust alone.

Vary the exit variant and code or signal, collection termination,
stdin closure, the input cursor, both EOF flags and all eight 64-bit
stream positions independently. Word slots 9 through 13 hold the input
cursor, the 32,768-byte argv limit, the two end minus base differences
and the 30,720-byte retention bound. The harness uses wrapping differences.
The policy checks ordering independently, so underflow cannot pass.
Only the observed output ends have to be final. The two delivery cursors
can still lag. The seven covers include an unconsumed success, the maximum
length, a timeout after exit zero, missing stderr EOF, a contradictory
stdout length, a full retained window and launch refusal without pipes.

The caller authenticates the inspection and binds it to the intended run,
job, step and attempt. A separate assertion checks refusal with no child
pipes. This proof covers neither authentication nor a scheduler. A
matrix of 18,432 observations
runs the actual two-step history with duplicate completions. Server
tests supply the original refusal and timeout observations.

## Reproduce

From the ShellGuard root run

```sh
cargo test --locked -p shellguard-client compare_collection_reports
cargo kani --lib --no-default-features -p shellguard-client --harness success_matches_shikaku
```

Use [Shikaku v0.1 source at ff5c320](https://github.com/shikaku-lang/shikaku/tree/ff5c320837fed07a589591936617348af298fd72b182903bdaecf4eb5f3d7a63)
with Lean 4.37.1. Set `fixture` to the absolute path of this directory.
In the compiler's `lean` directory run

```sh
lake build
lake env lean --run Main.lean compile "$fixture/success.shk" ../success.shkc
lake env lean --run Main.lean inspect ../success.shkc
cmp ../success.shkc "$fixture/success.shkc"
(cd "$fixture" && sha256sum success.shk success.shkc)
```

Review the source and bytecode hashes in the protocol workflow together
with the slot order, the 54 instructions and the unwind bound of 55.
For a negative control, let a draining command with exit zero report
success in a disposable checkout. Both checks must fail.
