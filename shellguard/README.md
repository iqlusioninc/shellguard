# ShellGuard client

[![Crates.io](https://img.shields.io/crates/v/shellguard.svg)](https://crates.io/crates/shellguard)
[![CI](https://github.com/iqlusioninc/shellguard/actions/workflows/shellguard.yml/badge.svg?branch=main)](https://github.com/iqlusioninc/shellguard/actions/workflows/shellguard.yml)
[![MSRV](https://img.shields.io/crates/msrv/shellguard.svg)](https://github.com/iqlusioninc/shellguard/blob/main/Cargo.toml)
[![License](https://img.shields.io/crates/l/shellguard.svg)](https://github.com/iqlusioninc/shellguard#license)

`sg` opens an interactive shell on a host running [`sgd`](https://crates.io/crates/sgd).
Start a build, detach, and come back from another network. The daemon
keeps the shell running and sends the current screen when you reconnect.

**Experimental.** Use disposable keys, a dedicated test CA, and an isolated
Unix account. The remote shell and daemon run under the same UID.

## Install

```sh
cargo install --locked shellguard
"$HOME/.cargo/bin/sg" --help
```

The package installs the `sg` binary. On Linux, `/usr/bin/sg` may already
be the system group utility. The examples use Cargo's default install path.
For prereleases, pass the same `--version` to both install commands.

For an experimental userspace tailnet connection, build with
`--features tailscale` on Rust 1.92 or later. See
[embedded Tailscale setup](https://github.com/iqlusioninc/shellguard#embedded-tailscale-client)
before using `sg --tailscale`. Each invocation enrolls a new ephemeral node.

## Stream a command

Use `--` to pass literal arguments after the host. Use a shell with
`pipefail` to check the remote program as well as the local reader.

```sh
set -o pipefail
"$HOME/.cargo/bin/sg" alice@host.example -- tar -cf - project | tar -tf -
```

The client forwards stdin, keeps stdout and stderr separate, and waits
for both output streams before returning the remote status. For deadlines
and recovery, see [commands and pipes](https://github.com/iqlusioninc/shellguard#commands-and-pipes).

## Detach and resume

Follow the [loopback setup](https://github.com/iqlusioninc/shellguard#open-a-terminal-by-hand)
to pair the WireGuard keys and issue a user certificate. With a configured
host and identity, start a named shell.

```sh
sg="$HOME/.cargo/bin/sg"
"$sg" -S build alice@host.example
```

Press **Ctrl-]** to detach. List the sessions, then reconnect to `build`.

```sh
"$sg" sessions alice@host.example
"$sg" -r -S build alice@host.example
```

Resuming requires a fresh login. If the session is gone, `-r` reports
an error. Type `exit` in the remote shell to end the session.

[Protocol tour](https://github.com/iqlusioninc/shellguard/blob/main/docs/TOUR.md) |
[Command reference](https://github.com/iqlusioninc/shellguard#cli) |
[Session lifetime](https://github.com/iqlusioninc/shellguard#detach-resume-and-expiry) |
[Limitations](https://github.com/iqlusioninc/shellguard#limits-and-next-steps)

Licensed under Apache-2.0 or MIT, at your option.
