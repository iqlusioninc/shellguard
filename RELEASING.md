# Releasing ShellGuard

Each tag publishes one crate. The [publish workflow](.github/workflows/publish.yml)
matches the tag against Cargo metadata, runs the package tests, and does a
dry run. Only the subsequent publish job can request a crates.io token.

## Trusted Publishing

Use the [GitHub environment](https://github.com/iqlusioninc/shellguard/settings/environments)
named `publish`. Restrict deployments to release tags and limit who can
create those tags. Configure a GitHub trusted publisher on crates.io for
each package.

| Package settings | Release tag pattern |
| --- | --- |
| [cap-async](https://crates.io/crates/cap-async/settings/new-trusted-publisher) | `cap-async/v*` |
| [iq-vt100](https://crates.io/crates/iq-vt100/settings/new-trusted-publisher) | `iq-vt100/v*` |
| [shellguard-protocol](https://crates.io/crates/shellguard-protocol/settings/new-trusted-publisher) | `shellguard-protocol/v*` |
| [shellguard-winpal](https://crates.io/crates/shellguard-winpal/settings/new-trusted-publisher) | `shellguard-winpal/v*` |
| [shellguard-network](https://crates.io/crates/shellguard-network/settings/new-trusted-publisher) | `shellguard-network/v*` |
| [shellguard-client](https://crates.io/crates/shellguard-client/settings/new-trusted-publisher) | `shellguard-client/v*` |
| [shellguard-server](https://crates.io/crates/shellguard-server/settings/new-trusted-publisher) | `shellguard-server/v*` |
| [shellguard](https://crates.io/crates/shellguard/settings/new-trusted-publisher) | `shellguard/v*` |
| [sgd](https://crates.io/crates/sgd/settings/new-trusted-publisher) | `sgd/v*` |

All packages use the same values.

| Field | Value |
| --- | --- |
| Repository owner | `iqlusioninc` |
| Repository name | `shellguard` |
| Workflow filename | `publish.yml` |
| Environment | `publish` |

## Release order

Update each affected manifest, the corresponding version requirements in
`[workspace.dependencies]`, and `Cargo.lock`. Check the complete set before
tagging.

```sh
cargo test --workspace --locked
cargo publish --workspace --locked --dry-run
```

For a daemon release, check that [Linux privilege separation](.github/workflows/privsep.yml)
passed on the release commit. If path filters skipped that commit, run the
workflow on the candidate branch or [run the VM locally](sgd/tests/privsep.md).
Check the [macOS and Windows](.github/workflows/privsep-platforms.yml) runs too.

The workspace dry run builds dependent packages together. A tag build
resolves its dependencies from crates.io, so publish the Windows
wrapper and then the protocol first. Cargo resolves the wrapper on every platform.
The following sequence uses `0.1.0-pre`.

1. Push `shellguard-winpal/v0.1.0-pre` from the reviewed release commit and
   wait for Cargo to resolve it.
2. Push `shellguard-protocol/v0.1.0-pre` from the same commit.
3. Wait until `cargo info --registry crates-io shellguard-protocol@0.1.0-pre`
   finds the new version.
4. Push `shellguard-client/v0.1.0-pre` from the same commit. Wait for
   `cargo info --registry crates-io shellguard-client@0.1.0-pre` to succeed.
   The server's in-memory integration test uses this crate as a dev-dependency.
5. Push `shellguard-server/v0.1.0-pre` and check it with `cargo info` as above.
6. Publish `cap-async/v0.1.0-pre` and wait for Cargo to resolve it. This
   library needs only the Windows wrapper and can also be released alongside
   the protocol.
7. Publish `shellguard-network/v0.1.0-pre` after both portable endpoint crates.
   Check that Cargo can resolve it before tagging either binary, even with default features.
8. Push `shellguard/v0.1.0-pre` and `sgd/v0.1.0-pre` from that commit.
   These two can run in parallel.

## Terminal emulator releases

`iq-vt100` has its own version and retains the library name `vt100`. Before
its first release here, configure the publisher above, allow `iq-vt100/v*`
in the environment's deployment rules, and retire the previous publisher.
Version 0.18.2 was already published at the time of import.

For a parser change that ships with the daemon, update the crate version,
the [changelog](iq-vt100/CHANGELOG.md), the workspace dependency minimum,
and both the workspace and `iq-vt100/fuzz` lockfiles. Check the
[parser tests](.github/workflows/iq-vt100.yml), daemon history tests, and
client repaint tests together. Tag the parser first and wait for crates.io
to serve it before tagging `sgd`. Inspect the packaged daemon's manifest
and lockfile to confirm that it resolves the tested release.
