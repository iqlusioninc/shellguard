# OSC 7577 resume policy

[resume.shikaku](resume.shikaku) answers one question. May an authenticated
report on an opted-in PTY replace or clear its resume hint? Both operations
share the previous timestamp and sequence, including after a clear. A set
also needs an exact match in local policy. The window is half-open with
width 61 seconds, so age 60 passes and age 61 fails.

The [parser comparison](../shikaku.rs) feeds signed reports to the real
streaming parser. It computes expected history from the generated inputs
and the [compiled program](resume.shk) alone. It compares the revision,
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

## Reproduce the fixture

Use the same [Shikaku revision][source] as the
[status checks](../../../shellguard-server/tests/shikaku/README.md).
From the pinned checkout's `lean` directory, with `fixture` set to the
absolute path of this directory, run the following commands.

```sh
lake build
lake env lean --run Main.lean compile "$fixture/resume.shikaku" ../resume.shk
lake env lean --run Main.lean inspect ../resume.shk
cmp ../resume.shk "$fixture/resume.shk"
(cd "$fixture" && sha256sum resume.shikaku resume.shk)
```

The program has 44 bytes and 20 instructions. Review the slot mapping,
instruction count, proof bounds and [CI hashes](../../../.github/workflows/shellguard-protocol.yml)
together on changes. Lean compiles this source. The upstream status
theorem covers a different predicate.

For a negative control, use a disposable copy. Change `const:61` to
`const:60`, compile over that copy's bytecode and run the parser comparison
and the [Kani comparison](../../../docs/KANI.md#checking-osc-7577-with-shikaku).
Both should find a disagreement at age 60. A checksum failure alone
cannot establish that either comparison detects the change.

[source]: https://github.com/shikaku-lang/shikaku/tree/d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e
