# ShellGuard daemon

[![Crates.io](https://img.shields.io/crates/v/sgd.svg)](https://crates.io/crates/sgd)
[![CI](https://github.com/iqlusioninc/shellguard/actions/workflows/sgd.yml/badge.svg?branch=main)](https://github.com/iqlusioninc/shellguard/actions/workflows/sgd.yml)
[![MSRV](https://img.shields.io/crates/msrv/sgd.svg)](https://github.com/iqlusioninc/shellguard/blob/main/Cargo.toml)
[![License](https://img.shields.io/crates/l/sgd.svg)](https://github.com/iqlusioninc/shellguard#license)

`sgd` runs on the destination host. It accepts a paired [ShellGuard client](https://crates.io/crates/shellguard)
over WireGuard, verifies an OpenSSH user certificate and login signature,
and runs interactive shells in pseudoterminals or a command with three
pipes. It keeps the screen up to date while the client is detached.

One Tokio task drives a listener. Incoming UDP, terminal and pipe
readiness, child status, verification results and deadlines all wake
the same owner. A quiet peer can leave a build running without sending
packets to keep its output moving. Worker launch and the independent
Linux deadline monitor retain their separate process boundaries.

**Experimental.** Use disposable keys, a dedicated test CA, and an isolated
account. Start `sgd` from an ordinary terminal. It refuses to run as root,
SYSTEM or an elevated Windows administrator. In the default mode the
shell shares the daemon's account and can read its keys.

Linux jobs run with `no_new_privs` by default. This prevents ordinary
setuid `sudo` and file capability elevation through exec. An administrator
may start `sgd --no-new-privs=false` to leave that bit unset. A manager
that already set it makes this opt-out fail at startup. With `sgd privsep` set
the same job policy on the listener and worker. The listener and timer
remain restricted. The client cannot choose this policy. An elevated process
can survive detach and accept input on resume. Use a separate account
for administrative access.

On Linux, `sgd privsep` opts into privilege separation. The service
manager must supply two connected socket pairs, three fixed unprivileged
accounts, service dependencies and a watchdog. The listener reports the
mode and job `no_new_privs` policy at startup. Missing or mismatched
services cannot trigger local execution. See the [VM test](tests/privsep.md)
for the manager configuration and its limitations. On macOS and Windows
the optional [`sgd supervise`](../docs/PRIVSEP.md#macos-and-windows-privsep)
takes the service manager's part. Only this supervisor requires root on
macOS or SYSTEM on Windows.

## Install

```sh
cargo install --locked sgd
sgd --help
```

Use a matching client and daemon. For prereleases, pass the same `--version`
to both install commands. The daemon uses [iq-vt100](https://crates.io/crates/iq-vt100)
to preserve [wide emoji during a scrolling wrap](https://github.com/doy/vt100-rust/pull/56).

## Run on loopback

Start with the [local demo](https://github.com/iqlusioninc/shellguard#open-a-terminal-by-hand).
The [server reading guide](https://github.com/iqlusioninc/shellguard/tree/main/docs)
connects the listener, job lifetimes, and worker processes to the protocol.
It creates separate key directories for the client and daemon. The daemon
reads these files from its configuration directory.

| File | Purpose |
| --- | --- |
| `private.key` and `public.key` | Server WireGuard key pair created by `sgd init` |
| `peer.pub` | Paired client's WireGuard public key |
| `user_ca.pub` | OpenSSH user CA public key |

To run the listener with the demo's server directory, use the account
that will run the shells.

```sh
sgd --config-dir "$demo/host" --listen 127.0.0.1:51821
```

The default address is loopback. In ordinary mode one [piped command](https://github.com/iqlusioninc/shellguard#commands-and-pipes)
can run while shells are detached. Privsep allows one shell or one
command per listener lifetime. A command has the same account privileges
as a shell. The daemon exits after the last job closes. See the [design notes](https://github.com/iqlusioninc/shellguard/blob/main/docs/DESIGN.md)
for the deployment limits.

Licensed under Apache-2.0 or MIT, at your option.
