# Terminal and status policies

Read the predicates first. The `entry` block at the end of each policy
maps the named inputs to the slots supplied by the Rust harness.

## Terminal effects

[terminal.shk](terminal.shk) asks whether the admitted driver can still
affect or observe this PTY. A replacement terminal can reuse a name.
A replacement driver can take over the same terminal. Check both the
instance and the generation, then check the certificate at the current
Unix second. A vacant terminal or an unavailable clock denies access.

The [Rust comparison](../../src/session/authority/proofs.rs) evaluates
[42 bytes](terminal.shkc) in 19 instructions. Keep the availability and
identity checks grouped so the compiler emits the same conjunctions.
See the [proof bounds](../../../docs/KANI.md#terminal-lifetimes).

## Status disclosure

[status.shk](status.shk) matches the [upstream example][source].
The policy and its compiled form are from The Shikaku Developers,
under [Apache-2.0](../../../LICENSE-APACHE).

May this reader observe a summary of this job now? The [Lean theorem][proof]
relates the [72 bytes](status.shkc), executed by the Lean VM with a budget
of 34 instructions, to the independent [authorization relation][relation].
The Rust interpreter, host input mapping, and server are outside that proof.

The [Kani comparisons](../../../docs/KANI.md#comparing-status-decisions-with-shikaku)
check this fixed program with the Rust interpreter on every fact
table. The same independent Rust predicate is used to check the
server. Review its correspondence with the Lean relation and the
entry slots whenever the policy changes.

The ordinary Rust driver checks enrollment, admission, the first reply and retries.
It supplies monotonic nanoseconds, Unix seconds, and synthetic identities.
The driver models retention and exact retries separately. The program
never selects the snapshot or decides whether a refusal gets a reply.

The certificate can expire between taking a snapshot and recording the
decision. A refused snapshot must stay unavailable even if the wall clock
moves back. On retry the daemon samples time separately for housekeeping
and packet processing. An entry that survived housekeeping can still be
ineligible when the packet arrives. Missing Unix time fails closed in
the host before the predicate can be evaluated.

The driver also checks the return value of `Window::expire`. The daemon
uses that event to release the reserved buffers and begin retention.
Inspection alone can report `Cancelled` from the clock even if the host
never received the event.

## Output observer comparisons

The [observer driver](observer.rs) uses the same 34-instruction program for
the shared grant conditions. The reader slot holds the separately enrolled
observer key. The tests compare the production window's admission, cutoff
commit and release checks with facts chosen before the call. For each of
`ObserveGap`, `Busy` and `Unavailable`, the driver retries an encoded proof
and distinguishes silence, denial and recovery of the original decision.
The 1,200 cases vary the lease, certificate, revocation, exchange and
window independently.

The driver separately requires a dispatched command and checks that a
status reader cannot preview output. The fixture has no rule for dispatch,
cutoff selection or eviction. Gap offsets and verification results are
synthetic. These tests exclude the daemon's signal handler, transport
and actual byte delivery.

## Check both policies

Use [Shikaku at ff5c320](https://github.com/shikaku-lang/shikaku/tree/ff5c320837fed07a589591936617348af298fd72b182903bdaecf4eb5f3d7a63)
with Lean 4.37.1. From its `lean` directory, set `fixture` to the absolute
path of this directory in ShellGuard. Build into `.lake` to keep the
checked-in programs intact for comparison.

```sh
lake build
cmp ../examples/status.shk "$fixture/status.shk"
lake env lean --run Main.lean compile ../examples/grant.shk .lake/grant.shkc
lake env lean --run Main.lean compile "$fixture/status.shk" .lake/status.shkc
lake env lean --run Main.lean compile "$fixture/terminal.shk" .lake/terminal.shkc
lake env lean --run Check.lean --binaries .lake/grant.shkc .lake/status.shkc
cmp .lake/status.shkc "$fixture/status.shkc"
cmp .lake/terminal.shkc "$fixture/terminal.shkc"
(cd "$fixture" && sha256sum status.shk status.shkc terminal.shk terminal.shkc)
```

The [protocol workflow](../../../.github/workflows/shellguard-protocol.yml)
pins each source and binary to catch drift without installing Lean. Review
the entry slots, proofs, and instruction budgets before updating any pins.
The normal ShellGuard test run needs only Cargo.

## Status negative controls

To check that the comparison catches a disagreement, use a disposable
copy. Delete `require !facts.revoked;` from its source, compile that
copy over its test bytecode, and run `delivery_boundaries`. A valid
admission followed by revocation and an exact retry must now disagree.
ShellGuard denies and the altered predicate permits disclosure.

For a control with the same instruction count, change the owner slot
to the start of the certificate interval in a copy of the bytecode
(byte offset 15, from 1 to 3). Run `fixed_status_matches_relation`.
Require a counterexample to the evaluation assertion. A build failure,
a checksum mismatch or an unreachable cover does not count. Discard
the changed files.

[source]: https://github.com/shikaku-lang/shikaku/blob/ff5c320837fed07a589591936617348af298fd72b182903bdaecf4eb5f3d7a63/examples/status.shk
[proof]: https://github.com/shikaku-lang/shikaku/blob/ff5c320837fed07a589591936617348af298fd72b182903bdaecf4eb5f3d7a63/lean/Shikaku/Status.lean#L94
[relation]: https://github.com/shikaku-lang/shikaku/blob/ff5c320837fed07a589591936617348af298fd72b182903bdaecf4eb5f3d7a63/lean/Shikaku/Reference.lean#L62
