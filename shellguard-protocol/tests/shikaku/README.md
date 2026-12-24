# Protocol policy fixtures

## Compiler

Use Lean 4.37.1 and [Shikaku][source]. This revision supports named
disjunctions and decimal word literals. The Git tree ID below pins the
complete `lean/` directory independently of changes to upstream docs.
Verify the compiler sources from a clean Shikaku checkout before building.

    test "$(git write-tree --prefix=lean/)" = a8901350d7cb14fde776faeca6fa7c290e08a6606d751f8cf04afc8b3d78ffbc &&
        git diff --exit-code -- lean/

## OSC 7577 resume policy

[resume.shk](resume.shk) answers one question: may an authenticated
report on an opted-in PTY replace or clear its resume hint?

Both operations share the previous timestamp and sequence, including
after a clear. A set also needs an exact match in local policy. The
window is half-open with width 61 seconds, so age 60 passes and age 61
fails.

The [parser comparison](../shikaku.rs) feeds signed reports to the real
streaming parser. It computes expected history from the generated inputs
and the [compiled program](resume.shkc) alone. It compares the revision,
profile and change indication after every report, including retransmissions
and reports following a clear. Run it from the workspace root.

```sh
cargo test --locked -p shellguard-protocol --test shikaku
```

The [Kani harness](../../src/signals/resume/proofs.rs) checks one step for
all input words and flags. It compares the production decision and both
retained counters with the policy. The enrollment flag represents the
answer to an exact lookup. Input framing, profile syntax, the lookup and
MAC verification are outside this proof. A shell descendant can inherit
the token. The policy grants no authority to launch a program.

### Reproduce the fixture

From the [compiler's](#compiler) `lean` directory, with `fixture` set to
the absolute path of this directory, run the following commands.

```sh
lake build
lake env lean --run Main.lean compile "$fixture/resume.shk" .lake/resume.shkc
lake env lean --run Main.lean inspect .lake/resume.shkc
cmp .lake/resume.shkc "$fixture/resume.shkc"
(cd "$fixture" && sha256sum resume.shk resume.shkc)
```

The program has 44 bytes and 20 instructions. Review the slot mapping,
instruction count, proof bounds and [CI hashes](../../../.github/workflows/shellguard-protocol.yml)
together on changes. Lean compiles this source. The upstream status
theorem covers a different predicate.

For a negative control, use a disposable copy. Change the width in `within`
from `61` to `60`, rebuild the bytecode, and run the parser comparison
and the [Kani comparison](../../../docs/KANI.md#checking-osc-7577-with-shikaku).
Both should find a disagreement at age 60. A checksum failure alone
cannot establish that either comparison detects the change.

[source]: https://github.com/shikaku-lang/shikaku/tree/d32172cc04b5bbbb322becd3a49f60db79ac20a99ebaabb03a3e5dfda06c4887

## Private network policies

[Permissions](permissions.shk) decides one certificate permission at a time.
Flags 0 and 1 are the account match and dedicated network principal match.
Flags 2 through 5 report empty extensions for PTY, forwarding, upload, and
download. Exactly one of flags 6 through 9 selects the corresponding request.
The Rust comparison tests all 256 combinations of six facts and four
requests, including combinations that a parsed certificate cannot produce.

[Effect](effect.shk) checks the host action and its exact argument. Flag 0
identifies the client. Exactly one of flags 1 through 4 selects local
forward, reverse forward, upload, or download. Independently, one of flags
5 through 8 proposes listen, connect, send, or publish. Words 0 through 2
carry the approved listener port, backend port, and length with unused
slots set to zero. Word 3 is the proposed port or length. The ordinary
test tries 14 proposals per role on each of eight sample operations and
requires exactly one match each time.

[Network](network.shk) describes the sender's TCP ports. The three flags
say whether the sender initiated WireGuard, a forward is active and the
sender hosts the listener. Words 0 and 1 carry the source and destination
ports. Words 2 through 5 hold the four fixed policy values independently of
the Rust constants. Word 6 is the approved source port count. The comparison
uses eight for ordinary services and checks every agent budget from 1 through
256. The same count limits the listener's source and the service's replies.
[Live](live.shk) checks revocation, elapsed time and the entire binding.
[Confirmed](confirmed.shk) compares both handover decisions with the
observed sending binding. It takes one presence flag and six 16-byte ID
slots in pairs for the outgoing proof's receipt, the verified incoming
proof and the actual sending binding. Only matching bindings permit a
move. The lease remains a separate check.

Run the [Kani comparisons](../../../docs/KANI.md#private-tcp-services) and
the ordinary tests. The tests exercise both wire directions, change each
binding byte and claim every 16-bit source port twice.

```sh
cargo test --locked --lib -p shellguard-protocol --features network network::proofs
```

From the [compiler's](#compiler) `lean` directory with `fixture` set to
this directory's absolute path, rebuild and compare all five programs.

```sh
lake build
for name in confirmed effect live network permissions; do
    lake env lean --run Main.lean compile "$fixture/$name.shk" "../$name.shkc"
    lake env lean --run Main.lean inspect "../$name.shkc"
    cmp "../$name.shkc" "$fixture/$name.shkc"
    (cd "$fixture" && sha256sum "$name.shk" "$name.shkc")
done
```

Review both [CI hashes](../../../.github/workflows/shellguard-protocol.yml)
and slot assignments when changing a policy. The handover program has
38 bytes and 17 instructions. The live program has 36 bytes and 16
instructions. The tuple program has 94 bytes and 45 instructions.
The permission program has 46 bytes and 21 instructions.
The effect program has 114 bytes and 55 instructions.
As negative controls in a disposable checkout, replace `require cert.upload;`
with `require cert.download;` in the permission policy, compare `op.listener`
instead of `op.backend` in `backend_matches`, or replace `p.count` with
`8` in both port windows. In the handover policy, replace
`matches(incoming, observed)` with `matches(outgoing, observed)`.
In the live policy, change
`lease.elapsed < lease.duration` to `lease.elapsed <= lease.duration`.
Recompile the corresponding bytecode.
Both the ordinary and Kani comparisons should reject each change.
