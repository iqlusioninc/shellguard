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

## Embed a client

Use the library on an existing Tokio runtime with I/O and timers enabled.
The default `cli` feature builds `sg`. Disable it to omit command-line
parsing and Unix terminal control.

```toml
shellguard = { version = "0.1.0-pre", default-features = false, features = ["tokio"] }
```

The library re-exports the state machines as `shellguard::client` and the
wire types as `shellguard::protocol`. Use `shellguard::tokio::Link::initiator`
with an unconnected Tokio UDP socket, approved address, device secret,
peer pin and handshake protocol. Check that local approval still holds,
then call `link.connect()?`. Construction alone sends nothing.

For a userspace transport implement `shellguard::tokio::Datagram` and use
`Link::with_datagrams` with a fresh `Peer`. Give it a single reader,
bounded queues and a nonblocking return route. Treat a wake as a hint.
The application still approves the destination and signing operation.

Use the same drivers as `sg` on a task owned by the host.

- `link.terminal` consumes the link. On `Decision::Attached(shell)`, call
  `shell.run(&mut host).await`. Implement `terminal::Host` to supply ordered
  key, resize and detach events. The driver delivers complete validated
  repaints, activity hints and acknowledged sizes. A detach succeeds
  only on receipt of the matching answer.
- `link.command` handles execution or recovery. Implement `pipe::Host`
  for stdin and `pipe::OutputHost` for separate stdout and stderr. Accept
  whole frames into bounded queues. Report completed original bytes only
  after the destination writes them. An observer uses `link.observe` and
  only the output interface. Use `Observation::run_with_offsets` to keep
  committed positions distinct from the server's first available offsets
  on a gap. Escape untrusted bytes before terminal display.
- `link.control` borrows the link for a session list or a specific job
  request. Match each answer against its permit before disclosing it or
  authorizing a follow-up. Use `link.upload` for an admitted argument upload.

Supply a signer that checks the exact operation on every invocation.
A lookup, inspection or status request can require a fresh signature
after rekey. The attachment runs without the signer. One task owns the
link and completes handover before resuming application traffic.

Keep callbacks short. Only readiness waits race the network and timers.
Preserve pending events when a wait is cancelled. Give each operation
a fresh `Cancellation` and signal a clone to wake the owner. Dropping a
future cannot confirm whether a remote effect took place.

For custom drivers, `Link::new` accepts an existing fresh `Peer`. Call
`tick` and `try_recv` on each wake. Use `begin` for a fresh ping or hello,
keep the receive binding with a reply and pass it to `send_on`. Supply
the earliest application deadline to `wait`. The link also accounts for
the transport timer.

### Embed a Tailscale client

On Unix, enable `tailscale` with `default-features = false` and Rust 1.92
or later. This includes the Tokio driver and leaves the CLI and private
TCP services disabled. First [provision a test auth key](https://github.com/iqlusioninc/shellguard#embedded-tailscale-client).
While testing the unreleased dependencies, use the workspace lockfile.
An external workspace must carry the same `iq-sanstun` override at its
[Cargo root](https://doc.rust-lang.org/cargo/reference/overriding-dependencies.html#the-patch-section).

Approve enrollment and load the local ShellGuard keys before calling
`Target::connect`. This call sends a registration request, which can
consume a one-off auth key even if the caller cancels the future.
The host supplies a trusted configuration directory and an approved
peer name or address.

```rust
use anyhow::Result;
use shellguard::{
    protocol::{HandshakeProtocol, keys},
    tokio::{Link, tailscale::Target},
};
use std::path::Path;

pub async fn prepare_link(dir: &Path, host: &str) -> Result<Link> {
    let target = Target::parse(host, None)?;
    let secret = keys::secret(dir)?;
    let pin = keys::peer(dir)?;
    let (socket, remote) = target.connect(dir).await?;
    Link::initiator_with_datagrams(socket, remote, secret, pin, HandshakeProtocol::WireGuard)
}
```

Recheck local approval after the await. Call `link.connect()?` to begin
the ShellGuard handshake, then use the same terminal, pipe, or control
drivers. The transport permits UDP only to and from the selected address
and port. Use `target.connect_on(network, dir)` to supply your own
[network policy](https://github.com/iqlusioninc/shellguard/blob/main/docs/FIREWALL.md).
Dropping the transport requests asynchronous shutdown.

## Install

```sh
cargo install --locked shellguard
"$HOME/.cargo/bin/sg" --help
```

The package installs the `sg` binary. On Linux, `/usr/bin/sg` may already
be the system group utility. The examples use Cargo's default install path.
For prereleases, pass the same `--version` to both install commands.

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
