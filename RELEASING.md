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
| [shellguard-protocol](https://crates.io/crates/shellguard-protocol/settings/new-trusted-publisher) | `shellguard-protocol/v*` |
| [shellguard-winpal](https://crates.io/crates/shellguard-winpal/settings/new-trusted-publisher) | `shellguard-winpal/v*` |
| [shellguard-network](https://crates.io/crates/shellguard-network/settings/new-trusted-publisher) | `shellguard-network/v*` |
| [shellguard-client](https://crates.io/crates/shellguard-client/settings/new-trusted-publisher) | `shellguard-client/v*` |
| [shellguard-server](https://crates.io/crates/shellguard-server/settings/new-trusted-publisher) | `shellguard-server/v*` |
| [shellguard](https://crates.io/crates/shellguard/settings/new-trusted-publisher) | `shellguard/v*` |
| [sgd](https://crates.io/crates/sgd/settings/new-trusted-publisher) | `sgd/v*` |

All eight entries use the same values.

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
CI cannot create the accounts for the [macOS and Windows
tests](sgd/tests/privsep-platforms.md). Run those by hand.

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

Check the daemon archive's manifest and lockfile when reviewing terminal
changes. The `vt100` dependency names the `iq-vt100` package on crates.io.
Run the server's Unicode repaint test before switching back to upstream.
