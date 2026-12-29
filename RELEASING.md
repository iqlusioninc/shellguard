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

The workspace dry run builds dependent packages together. A tag build
resolves its dependencies from crates.io, so publish the protocol first.
The following sequence uses `0.1.0-pre`.

1. Push `shellguard-protocol/v0.1.0-pre` from the reviewed release commit.
2. Wait until `cargo info --registry crates-io shellguard-protocol@0.1.0-pre`
   finds the new version.
3. Push `shellguard-client/v0.1.0-pre` from the same commit. Wait for
   `cargo info --registry crates-io shellguard-client@0.1.0-pre` to succeed.
   The server's in-memory integration test uses this crate as a dev-dependency.
4. Push `shellguard-server/v0.1.0-pre` and check it with `cargo info` as above.
5. Publish `cap-async/v0.1.0-pre` and wait for Cargo to resolve it. This
   library is independent and can also be released alongside the protocol.
6. Publish `shellguard-network/v0.1.0-pre` after both portable endpoint crates.
   Check that Cargo can resolve it before tagging either binary, even with default features.
7. Push `shellguard/v0.1.0-pre` and `sgd/v0.1.0-pre` from that commit.
   These two can run in parallel.

## Terminal emulator releases

`iq-vt100` has its own version and retains the library name `vt100`. Before
its first release here, configure the publisher above, allow `iq-vt100/v*`
in the environment's deployment rules, and retire the previous publisher.
The first parser release from this workspace uses the tag
`iq-vt100/v0.1.0`. It starts an independent version series after the
0.18.x releases from the old repository. Consumers on 0.18.x must update
their manifests explicitly.

For this one-time transition, publish 0.1.0 first. Wait until
`cargo info --registry crates-io iq-vt100@0.1.0` succeeds and verify
that a fresh project can resolve and build it. Then yank the three
0.18.x releases, which sort above 0.1.0.

```sh
cargo yank --registry crates-io iq-vt100@0.18.0
cargo yank --registry crates-io iq-vt100@0.18.1
cargo yank --registry crates-io iq-vt100@0.18.2
```

Check that `cargo add iq-vt100 --rename vt100` in a fresh project now
selects 0.1.0. [Yanking](https://doc.rust-lang.org/cargo/commands/cargo-yank.html)
leaves existing lockfiles usable. Fresh resolutions requiring 0.18.x
will fail until the dependency requirement changes.

For a parser change that ships with the daemon, update the crate version,
the [changelog](iq-vt100/CHANGELOG.md), the workspace dependency minimum,
and both the workspace and `iq-vt100/fuzz` lockfiles. Check the
[parser tests](.github/workflows/iq-vt100.yml), daemon history tests, and
client repaint tests together. Tag the parser first and wait for crates.io
to serve it before tagging `sgd`. Inspect the packaged daemon's manifest
and lockfile to confirm that it resolves the tested release.
