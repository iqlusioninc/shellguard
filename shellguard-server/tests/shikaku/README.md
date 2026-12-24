# Terminal and status policies

## Terminal effects

The [source](terminal.shk) and [bytecode](terminal.shkc) compare the
original instance and driver generation with the current PTY, occupancy
and half-open certificate interval. See [proof bounds](../../../docs/KANI.md#terminal-lifetimes).
The program occupies 42 bytes and takes 19 instructions.

Regenerate with Shikaku at `ff5c320837fed07a589591936617348af298fd72b182903bdaecf4eb5f3d7a63`.
From its `lean` directory, set `fixture` to the absolute path of this
directory and run

```sh
lake build
lake env lean --run Main.lean compile "$fixture/terminal.shk" ../terminal.shkc
cmp ../terminal.shkc "$fixture/terminal.shkc"
(cd "$fixture" && sha256sum terminal.shk terminal.shkc)
```

The older status fixture below uses the original extensions.

## Status disclosure fixture

[status.shikaku](status.shikaku) is the [Shikaku example][source] at
`d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e`.
The policy and its compiled form are from The Shikaku Developers,
under [Apache-2.0](../../../LICENSE-APACHE).

The program answers one question at one instant: may this reader
observe a summary of this job? The [Lean theorem][proof] relates these
72 bytes, executed by the Lean VM with a budget of 34 instructions, to
the independent [authorization relation][relation]. It does not prove
the Rust interpreter, the test's input mapping, or ShellGuard correct.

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

## Check the fixture

From the pinned Shikaku checkout's `lean` directory, set `fixture` to
the absolute path of this directory in ShellGuard. Run:

```sh
lake build
cmp ../examples/status.shikaku "$fixture/status.shikaku"
lake env lean --run Main.lean compile ../examples/grant.shikaku ../grant.shk
lake env lean --run Main.lean compile "$fixture/status.shikaku" ../status.shk
lake env lean --run Check.lean --binaries ../grant.shk ../status.shk
cmp ../status.shk "$fixture/status.shk"
(cd "$fixture" && sha256sum status.shikaku status.shk)
```

The [protocol workflow](../../../.github/workflows/shellguard-protocol.yml)
pins both files to catch drift without installing Lean. For an intentional
update, review the source, entry slots, proof, and instruction budget
together. Update the pins only after the comparisons above pass.
The normal ShellGuard test run needs only Cargo.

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

[source]: https://github.com/shikaku-lang/shikaku/blob/d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e/examples/status.shikaku
[proof]: https://github.com/shikaku-lang/shikaku/blob/d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e/lean/Shikaku/Status.lean#L94
[relation]: https://github.com/shikaku-lang/shikaku/blob/d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e/lean/Shikaku/Reference.lean#L62
