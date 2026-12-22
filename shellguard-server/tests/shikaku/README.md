# Status disclosure fixture

[status.shikaku](status.shikaku) is the [Shikaku example][source] at
`d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e`.
The policy and its compiled form are from The Shikaku Developers,
under [Apache-2.0](../../../LICENSE-APACHE).

The program answers one question at one instant: may this reader
observe a summary of this job? The [Lean theorem][proof] relates these
72 bytes, executed by the Lean VM with a budget of 34 instructions, to
the independent [authorization relation][relation]. It does not prove
the Rust interpreter, the test's input mapping, or ShellGuard correct.

The Rust driver checks a successful admission and each delivery. It
supplies monotonic nanoseconds, Unix seconds, and synthetic identities.
It models retention and exact retries separately. The program never
selects the snapshot or decides whether a refusal gets a reply.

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
```

For an intentional update, review the source, entry slots, proof,
and instruction budget together before replacing the fixture.
The normal ShellGuard test run needs only Cargo.

To check that the comparison catches a disagreement, use a disposable
copy. Delete `require !facts.revoked;` from its source, compile that
copy over its test bytecode, and run the retry test. A valid admission
followed by revocation and an exact retry must now disagree: ShellGuard
denies and the altered predicate permits disclosure. Discard the copy.

[source]: https://github.com/shikaku-lang/shikaku/blob/d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e/examples/status.shikaku
[proof]: https://github.com/shikaku-lang/shikaku/blob/d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e/lean/Shikaku/Status.lean#L94
[relation]: https://github.com/shikaku-lang/shikaku/blob/d0ff4f376c352276aa1caa31b7198a6e54f8210221b7cf6471360d10c08bb13e/lean/Shikaku/Reference.lean#L62
