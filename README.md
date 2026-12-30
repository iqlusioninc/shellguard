# ShellGuard

[![Crates.io](https://img.shields.io/crates/v/shellguard.svg)](https://crates.io/crates/shellguard)
[![Workspace](https://github.com/iqlusioninc/shellguard/actions/workflows/workspace.yml/badge.svg?branch=main)](https://github.com/iqlusioninc/shellguard/actions/workflows/workspace.yml)
[![Protocol docs](https://docs.rs/shellguard-protocol/badge.svg)](https://docs.rs/shellguard-protocol)
[![MSRV](https://img.shields.io/crates/msrv/shellguard.svg)](Cargo.toml)
[![License](https://img.shields.io/crates/l/shellguard.svg)](#license)

ShellGuard is a Rust experiment in remote shells and commands over WireGuard.
Imagine closing your laptop halfway through a build. When you open it on
another network, you want the prompt and the last page of compiler output.
If you were copying the resulting binary, you want **every byte**.

The `sg` client and `sgd` daemon use the same encrypted UDP path for both.
For a terminal, `sgd` runs the shell on a pseudoterminal (PTY) and keeps
the screen up to date while you're away. The client can skip obsolete
redraws. For a pipe, each end tracks how many bytes the other has accepted.

**[Follow a shell from the first packet to the next network](docs/TOUR.md)**
or [browse the documentation by topic](docs/README.md).

Embed the same [Tokio client](shellguard/README.md#embed-a-client) as
`sg` for terminals, commands and job inspection. Both endpoint state
machines remain independent of any runtime.

The experimental [network feature](docs/NETWORK.md) is off by default.
Build the private TCP services with
`cargo build --locked -p shellguard -p sgd --features network`.
Use the same SSH identity to [copy a file](docs/NETWORK.md#copy-a-regular-file-on-loopback),
[forward a loopback service](docs/NETWORK.md#forward-a-fixed-loopback-service),
or forward a Unix socket (`--unix-local`/`--unix-remote`) or gated SSH agent
(`--agent`) using independent certificate extensions.
The user certificate grants forwarding, upload, and download independently
of shell access. Both operators must also approve the exact operation.
For [service-only access](docs/NETWORK.md#service-only-certificates), issue
a dedicated network principal, especially if OpenSSH trusts the same CA.
Established TCP connections can survive UDP roaming and
[mutually confirmed rekeys](docs/NETWORK.md#roaming-and-rekey) within
the original lease and certificate lifetime. During a [file copy](docs/NETWORK.md#file-operations),
the connection keeps processing network events and deadlines while
disk reads and writes are pending.

## Before you try it

ShellGuard pairs one WireGuard peer with one unprivileged Unix account.
**Only use disposable keys, a dedicated test CA, and an isolated test account.**
By default the shell shares the daemon's UID and can read its keys. Certificate
expiry ends live access. The job can survive for a fresh login. The default
mode has no revocation service or process-tree supervisor.

Linux jobs run with `no_new_privs` by default. This prevents ordinary
setuid `sudo` and file capability elevation through exec. An administrator
may start `sgd --no-new-privs=false` to leave that bit unset. A manager
that already set it makes this opt-out fail at startup. With `sgd privsep` set
the same job policy on the listener and worker. The listener and timer
remain restricted. The client cannot choose this policy. An elevated process
can survive detach and accept input on resume. Use a separate account
for administrative access.

On Linux, [`sgd privsep`](docs/PRIVSEP.md#linux-privsep) opts into privilege
separation. A service manager provisions a listener, deadline monitor
and single-use worker under three distinct UIDs per account. The listener
still controls the job. The [disposable VM test](sgd/tests/privsep.md)
shows the required service wiring. There is no fallback to ordinary mode.

**Run matching builds at both ends.** The client and daemon implement
[ShellGuard Protocol V0.1](docs/PROTOCOL.md) with a per-attachment MAC for
handover. There is no negotiation or fallback. The [engineering
notebook](docs/NOTES.md#why-use-a-mac-for-handover) explains why we chose
a MAC over delegated signatures.

## Where to start

| I want to... | Start here |
| --- | --- |
| See a real shell survive packet loss | [Run a loopback test](#try-it), then [open your own terminal](#open-a-terminal-by-hand) |
| Come back to a running build | [Detach and resume](#detach-resume-and-expiry) |
| Run a program from a script | [Commands and pipes](#commands-and-pipes) and [output recovery](#collect-a-command-after-a-disconnect) |
| Check whether a submission ran | [One-operation experiment](#recover-one-operation) and [job design](docs/JOBS.md) |
| Reach a tailnet peer from a laptop without Tailscale installed | [Embedded Tailscale client](#embedded-tailscale-client) |
| Understand the two layers of WireGuard | [Follow the route](docs/TOUR.md#where-does-each-tunnel-end) and [use a Tailscale subnet router](#through-a-tailscale-bastion) |
| Write a client or server | [Embedding](#embedding-shellguard), [code tour](docs/README.md#find-the-code), and [wire specification](docs/PROTOCOL.md) |
| Review the trust model | [Design](docs/DESIGN.md), [Linux privilege separation](docs/PRIVSEP.md#linux-privsep), and [deployment limits](#limits-and-next-steps) |

## Workspace

| Package | Output | Responsibilities | Release |
| --- | --- | --- | --- |
| [shellguard](shellguard/README.md) | `sg` and Rust library | Tokio client, command line, terminal display, and pipe I/O | [![shellguard](https://img.shields.io/crates/v/shellguard.svg)](https://crates.io/crates/shellguard) |
| [sgd](sgd/README.md) | `sgd` | Tokio listener, unprivileged workers, PTYs, commands, and cleanup | [![sgd](https://img.shields.io/crates/v/sgd.svg)](https://crates.io/crates/sgd) |
| [iq-vt100](iq-vt100/README.md) | [Rust library](https://docs.rs/iq-vt100) | Terminal emulation, screen updates, and scrollback | [![iq-vt100](https://img.shields.io/crates/v/iq-vt100.svg)](https://crates.io/crates/iq-vt100) |
| [shellguard-network](docs/NETWORK.md) | Rust library | Shared Tokio datagram driver and optional Unix TCP and file services | Experimental |
| [cap-async](cap-async/README.md) | Rust library | Directory-relative file transfers with owner-controlled publication | Experimental |
| [shellguard-client](shellguard-client/README.md) | [Rust library](https://docs.rs/shellguard-client) | Client login, handover, terminal input, and command streams | [![shellguard-client](https://img.shields.io/crates/v/shellguard-client.svg)](https://crates.io/crates/shellguard-client) |
| [shellguard-server](shellguard-server/README.md) | [Rust library](https://docs.rs/shellguard-server) | Server admission, handover, session state, and command jobs | [![shellguard-server](https://img.shields.io/crates/v/shellguard-server.svg)](https://crates.io/crates/shellguard-server) |
| [shellguard-protocol](shellguard-protocol/README.md) | [Rust library](https://docs.rs/shellguard-protocol) | WireGuard transport, SSH proofs, packet format, screens, and streams | [![shellguard-protocol](https://img.shields.io/crates/v/shellguard-protocol.svg)](https://crates.io/crates/shellguard-protocol) |

### Embedding ShellGuard

On a host with Tokio, enable `shellguard/tokio` without default features.
Supply a socket, an approved route and a signer. Implement the terminal
or pipe [host callbacks](shellguard/README.md#embed-a-client) to use
your own event queue and display.

Both endpoint libraries use `no_std` and `alloc`. Supply the event loop,
clock, random bytes, credential operations, and local I/O. The default
`terminal` feature includes screen synchronization. For a device that
only needs commands and pipes, disable default features on the endpoint
you use. Each endpoint re-exports the shared library as `protocol`.

```toml
[dependencies]
shellguard-client = { version = "0.1.0-pre", default-features = false }
```

Use `shellguard-server` for the other end. The
[in-memory test](shellguard-server/tests/streams.rs) drives both ends
through packet loss and short writes. The Unix daemon uses `iq-vt100` for
interactive shells. Neither portable endpoint depends on a PTY or emulator.

## Installation

Install the client on your laptop and the daemon on the destination host.

```sh
cargo install --locked shellguard
cargo install --locked sgd
```

For a prerelease, pass the same version to both commands, for example
`--version 0.1.0-pre`. On Linux, `/usr/bin/sg` may already be the system
group utility. Use `"$HOME/.cargo/bin/sg"` with Cargo's default install path.

To use this checkout, run the following from the workspace root.

```sh
cargo install --locked --path shellguard
cargo install --locked --path sgd
```

The daemon builds against the [terminal emulator in this workspace](iq-vt100/README.md).
When installed from crates.io, it uses the published [iq-vt100](https://crates.io/crates/iq-vt100)
release recorded in its lockfile.

## Try it

From the workspace root, try one round trip without keys on disk, a
listening socket, or a Tailscale account.

```sh
cargo test --locked -p shellguard-protocol exchange_without_sockets_or_a_system_clock
```

Look for one passing test. Two in-memory peers perform a real WireGuard
handshake, send a `Ping`, and check that the `Pong` came back on the same
handshake. [Work through the packet sizes](docs/TOUR.md#what-fits-in-one-packet)
or continue to a shell with a real OS process.

Use a non-root Unix account with a current stable Rust toolchain. The
host needs `/dev/fd` and a runnable copy of `sgd` for each PTY worker.
Run these commands from the source directory. The integration
test creates temporary identities, signs a user certificate, starts both
ends on loopback, and drives a real interactive terminal through packet loss.

```sh
cargo build --workspace --locked
./target/debug/sg --help
./target/debug/sgd --help
cargo test --locked -p shellguard --test loopback --test resume -- --nocapture
```

Run the interactive tests as a non-root user. The two classical login cases
and the session test need OpenSSH's `ssh-keygen`. The five ML-DSA cases use
`ssh-key` to generate the keys and certificates, then drop a proof fragment
in transit. The session test runs separate clients against one server,
keeps a foreground job across detach, fills all four slots, and verifies
that a different certified key cannot take over a session. It also checks
that a missing interpreter leaves the inventory empty and that the same
listener can launch a working shell afterward.

### Open a terminal by hand

Use one local terminal. These keys are only for this demonstration. The
shell runs as your current UID with a temporary home directory and retains
your account's access to the rest of the system.

Watch for three different successes. `status` reads the local files.
`ping` reaches the paired device. Only the last command asks the daemon
to verify the user's certificate and signature and start a shell.

```sh
umask 077
sg=./target/debug/sg
sgd=./target/debug/sgd
demo=$(cd "$(mktemp -d)" && pwd -P)
"$sg" --config-dir "$demo/client" init
"$sgd" --config-dir "$demo/host" init
cp "$demo/client/public.key" "$demo/host/peer.pub"
cp "$demo/host/public.key" "$demo/client/peer.pub"

cargo run --locked --example mldsa-login -- "$demo/login"
cp "$demo/login/user_ca.pub" "$demo/host/user_ca.pub"

HOME="$demo/host" SHELL=/bin/sh "$sgd" --config-dir "$demo/host" &
listener=$!
"$sg" --config-dir "$demo/client" status
"$sg" --config-dir "$demo/client" ping 127.0.0.1
"$sg" --config-dir "$demo/client" -i "$demo/login/id_mldsa" 127.0.0.1
```

The example generates independent ML-DSA-65 keys for the user and CA.
It writes a ten-minute certificate for your current username and keeps
the CA private key in memory only. Choose any [supported name](#login-keys-and-user-cas)
for `--algorithm`. The CA defaults to the same algorithm with its own key.
Use `--ca-algorithm` to vary the issuer independently. For example, replace
the issuance command above with this one for a composite user key and a
standalone issuer. Each run requires a fresh output directory.

```sh
cargo run --locked --example mldsa-login -- "$demo/login" \
    --algorithm ssh-mldsa87-p384 --ca-algorithm ssh-mldsa-65
```

The demo always names the identity file `id_mldsa`, even for classical keys.

Try `stty size`, resize the window, and run it again. Run `yes`, interrupt it
with Ctrl-C, then press Ctrl-] by itself to detach. Resume the shell before
the demo certificate expires.

```sh
"$sg" --config-dir "$demo/client" -r -i "$demo/login/id_mldsa" 127.0.0.1
```

Type `exit` to log out. After the last shell exits, run
`wait "$listener"` and remove the disposable directory named by `$demo`.

### Use an OpenSSH-issued certificate

For an Ed25519 demo, replace the `cargo run` and CA copy steps above with
these commands, then omit `-i "$demo/login/id_mldsa"` from `sg`.

```sh
ssh-keygen -q -t ed25519 -N '' -f "$demo/ca"
cp "$demo/ca.pub" "$demo/host/user_ca.pub"
ssh-keygen -q -t ed25519 -N '' -f "$demo/client/id_ed25519"
ssh-keygen -q -s "$demo/ca" -I loopback -n "$(id -un)" -V -1m:+10m \
    -O clear -O permit-pty "$demo/client/id_ed25519.pub"
```

## CLI

`sg` uses clap. The global `--config-dir DIR` option overrides
`SHELLGUARD_DIR`, which defaults to `~/.config/shellguard`.

| Command | Behavior |
| --- | --- |
| `sg init` | Create `private.key` and `public.key` without overwriting either. Print the public key. |
| `sg genkey --output PATH` | Create a new WireGuard private key with owner-only permissions. Refuse to overwrite an existing file. |
| `sg genkey \| sg pubkey` | Generate and derive WireGuard keys with the standard padded base64 format. `genkey` refuses a terminal on stdout. |
| `sg status` or `sg show` | Show local configuration and the peer pin. This reads files and does not query a running process. |
| `sg ping HOST[:PORT]` | Measure an authenticated WireGuard round trip including setup. This does not test user authorization. |
| `sg --tailscale [USER@]HOST[:PORT]` | Reach an existing peer through an [ephemeral Tailscale node](#embedded-tailscale-client). Requires the `tailscale` feature. |
| `sg [USER@]HOST[:PORT]` | Start a new anonymous shell. The username defaults to the current account. |
| `sg [USER@]HOST[:PORT] -- PROGRAM [ARG]...` | Run a program with separate stdin, stdout, and stderr pipes. |
| `sg --recover NAME HOST` | Authenticate again to collect the rest of a retained command. |
| `sg -S NAME HOST` | Start a named shell. An existing name is an error. |
| `sg -r HOST` | Resume the sole detached shell. If several are detached, list the choices and exit with an error. |
| `sg -r -S NAME HOST` | Resume a detached shell by exact name or number. A missing session is an error. |
| `sg sessions [-i KEY] [-p PORT] [USER@]HOST[:PORT]` | Authenticate and list sessions without opening a PTY. |
| `sg jobs HOST ACTION` | [Submit, inspect or recover one operation](#recover-one-operation) on a dedicated listener. |
| `sg jobs -i KEY HOST status JOB [--json]` | [Read lifecycle status](#grant-status-access) with a separately enrolled key. |
| `sg jobs -i KEY HOST observe JOB` | [Follow stdout and stderr](#grant-output-observation) using a read-only observer key. |
| `sg network --connect IP:PORT --user USER [-i KEY] ...` | Initiate one [network operation](docs/NETWORK.md) with an SSH user certificate. Requires the `network` feature. |
| `sgd --user-ca CA --listen IP:PORT network --user USER ...` | Authorize one matching operation on a dedicated listener. Requires the `network` feature. |
| `sgd --jobs` | Opt in to the one-operation experiment. Place `--jobs` before `privsep` when using a managed slot. |
| `sgd init` | Create server keys and print the public key. |
| `sgd [--listen IP:PORT]` | Listen as the current account until the last job closes. The default is `127.0.0.1:51821`. |
| `sg serve` | Forward to the `sgd` binary installed beside `sg`. |

Use `-p PORT` or a port suffix, as in `sg -p 51821 alice@host` or
`sg alice@[::1]:51821`. Use `sg -- status` for a hostname that matches a
subcommand. The session options follow GNU Screen's conventions. Use
`-r` (`--resume`) to request an existing shell and `-S` (`--session`) to
specify a session. [OpenSSH's `ssh -S`](https://man.openbsd.org/ssh.1#S)
selects a local control socket for connection sharing. ShellGuard reserves
`-x` for future shared attachments.

In the optional `network` commands, [OpenSSH's `-L` and `-R`](https://man.openbsd.org/ssh.1)
select which end listens. ShellGuard requires the same option on **both**
ends with explicit IPv4 loopback addresses. Every local process that can
connect to the listener can use the forward.

Each endpoint needs the other endpoint's authenticated public key in
`peer.pub`. Use independent keys for the endpoints. Keep each configuration
directory private and protect the integrity of the peer and CA pins.
Prefer `init` or `genkey --output` for key files. Redirection opens or
truncates a file before `sg` runs. The client refuses to print private keys
to a terminal or a regular file with group or other permissions.

When loading `private.key`, `peer.pub`, and the CA pin, both the file and
the directories traversed must belong to root or the effective user.
They must have no group or other write bits. A root-owned sticky directory
such as `/tmp` can occur above the containing directory. Use regular files,
physical paths without symlinks or `..`, and owner-only private keys.

`sg status` and `sg show` refuse a peer pin whose decoded bytes equal
the local private key. They cannot detect a copy of an unrelated private
key. If you shared a diagnostic containing private key material, replace
that key and update the other endpoint's pin.

The client reads
`id_ed25519` and `id_ed25519-cert.pub` unless overridden with `-i` and
`--certificate`. The default certificate path appends `-cert.pub` to the
identity path. The listener reads `user_ca.pub` or `--user-ca PATH`.

## Commands and pipes

Use `--` after the host to pass the remaining arguments directly to a
program. For example, to extract a remote directory locally, run this in
an empty directory you control, with a trusted archive source.

```sh
set -o pipefail
sg alice@host -- tar -cf - project | tar -xf -
```

To send the directory the other way, use a fresh listener.

```sh
tar -cf - project | sg alice@host -- tar -xf -
```

The remote program starts in the account's home directory in a fresh
session without a controlling terminal. It has the same account privileges
as an interactive shell. The argument vector may contain up to 32 KiB
including one NUL separator per argument.
Shell metacharacters, empty arguments, and whitespace survive literally.
Use `sg alice@host -- sh -c 'cd project && cargo test'` for shell syntax.

- The three pipes are independent. Closing local stdin lets the remote
  program finish and write a response. A slow reader applies backpressure.
  A rekey preserves each byte position.
- Redirected output is binary. Local terminal destinations escape bytes
  outside printable ASCII, tab, and newline. Local diagnostics, including
  warnings for classical keys, also use stderr. Use `--log-file sg.log`
  to append those diagnostics to a local file and capture just the remote
  bytes on stderr. Stdout contains only program output.
- `sg` waits for both output streams and returns the remote exit code.
  A signal maps to 128 plus its number. A deadline returns 124, launch
  failure returns 127, and connection or I/O failure returns 255. A lost
  worker startup reply leaves execution uncertain and returns 255. Programs
  can also return those codes. Never infer that a retry is safe from an
  exit code alone. Check both sides of a pipeline.
- Use `--timeout SECONDS` for a shorter server deadline. The default and
  maximum are 86400 seconds, including argument transfer. With `sgd privsep`
  the full timeout must fit the monitor's remaining lifetime. Refusing
  an overlong timeout leaves the worker free for a shorter request such as
  `sg HOST --timeout 30 -- true`. A dedicated worker watches the deadline
  independently of interactive shells. Ctrl-C or a broken local output
  pipe requests cancellation. A disconnect can prevent delivery. On Linux
  the direct command normally receives `SIGKILL` if its worker dies. A
  program can clear this setting. Other Unix hosts lack this fallback.
  Descendants can survive, and a timeout cannot undo side effects or
  establish that a retry is safe.

### Collect a command after a disconnect

Give an invocation a unique name before starting it if you may need to
recover the result. The following example assumes a fresh output file.

```sh
sg --job export-42 alice@host -- tar -cf - project >project.tar
```

After an interruption, wait for 15 seconds of silence and authenticate
again with the same certified user key. Use the number of bytes already
stored locally as the next offset.

```sh
sg --recover export-42 --stdout-offset "$(wc -c <project.tar | tr -d ' ')" alice@host >>project.tar
```

`--recover` closes the original stdin and retrieves only remaining output
and status. It never runs the program again. Foreground recovery discards
queued terminal input before returning to the local shell. Use `--stderr-offset` for
a separately captured stderr stream, counting only remote bytes. An
omitted offset starts at the first unacknowledged byte, which can repeat
bytes written just before a disconnect. An offset outside the retained
window fails. Automatic rekey within one client requires no offsets.

Each listener supports one command at a time. In ordinary mode existing
PTYs must be detached. They keep running, and `sg sessions` lists only
those shells. With [Linux privsep](docs/PRIVSEP.md#linux-privsep), a listener
can launch one shell **or** one command in its lifetime. Detach
leaves the slot occupied. Resume and recovery reuse the existing job.

An incomplete argument transfer expires after 15 seconds without contact.
The server retains a launched job in memory until final acknowledgment,
cancellation, or five minutes without contact. It exits once the last
job closes. A name identifies a retained invocation only. Running the
original command again after cleanup or a daemon restart may repeat its
side effects.

## Recover one operation

The [jobs experiment](docs/JOBS.md) uses a dedicated `sgd --jobs` listener.
It accepts one operation per process. Use a separate instance from an
ordinary listener. Upgrade both ends together. This revision rejects the
first experiment's marker because stopping used to destroy output.
There is no negotiation or fallback. A jobs login to an ordinary listener
will time out.

With the usual keys and account configured, start `sgd --jobs`. In Bash
on the client, save the operation ID **before** submitting work. Save the
host and exact arguments with it if you need recovery after a client crash.
This example keeps them in the current shell.

```bash
host=alice@host
op=$(sg jobs "$host" prepare) &&
    job=$(sg jobs "$host" submit "$op" --job demo --timeout 120 -- /bin/echo hello) &&
    sg jobs "$host" start "$job" >/dev/null &&
    sg jobs "$host" recover "$job"
```

`submit` reserves and stages the exact arguments. It prints the immutable
job reference only once the command is ready. Retrying the same submission
recovers an incomplete upload or a ready plan. A different intent conflicts.
`start` reads the ready token and signs a separate request. If work has
already been dispatched, bare `start` points you to `recover` without
sending another start request. The lower-level
`reserve`, `stage JOB GENERATION -- PROGRAM ...` and `start JOB READY`
forms remain available for explicit retries.

The command starts with stdin closed. The original timeout covers staging,
execution and draining the pipes. Collect promptly. Bounded output can
stall the child even if you have yet to attach a reader. A privsep
monitor may have less than the default 24 hours left. An explicit
deadline refusal leaves the window unclaimed. Try a shorter `--timeout`
with the same operation ID while the window is open. If a reply goes
missing, look up the original operation before changing anything.

For an interactive job, use a fresh listener and the same `host` variable.
The shell starts detached. Press Ctrl-] to detach and repeat the last line
to return to the same PTY.

```sh
op=$(sg jobs "$host" prepare)
job=$(sg jobs "$host" shell "$op" work)
sg jobs "$host" attach "$job"
```

| If a reply goes missing | What to do |
| --- | --- |
| Shell launch or command reservation | Run `job=$(sg jobs "$host" lookup "$op")` and check it succeeded. Only retry the identical request with the saved ID. |
| Upload | Run `sg jobs "$host" inspect "$job"`. For `reserved GENERATION MS`, stage the same arguments using that generation. For `ready TOKEN MS`, the upload finished. |
| Start | Inspect first. An identical start can recover the decision while retained. A job reference alone says nothing about successful execution. |
| Output | Inspect the two retained ranges. Use `recover` with optional `--stdout-offset` and `--stderr-offset` as in [ordinary recovery](#collect-a-command-after-a-disconnect). Finishing releases the result. |

A new submission must arrive in the server's 60-second window. Lookup
still works after it closes while the record survives. An `unseen` request
could still arrive. An `unknown` outcome after restart may already have
run. Never generate a replacement ID automatically. The CLI saves no
journal on disk. If WireGuard rekeys during lookup, inspection or status, the
client can sign one fresh query within the same 15-second login budget.
A binding change during a launch, upload or recovery can still interrupt
it. Check the original operation or job before retrying.

### Grant status access

A jobs listener can enroll a second signing key to check the lifecycle
of one job. Give that reader the job reference separately.
The reader can see `pending`, `dispatch-possible`, `complete`, `cancelled`
or `retired`. Staging and ready both appear as `pending`. A dispatch can
have an uncertain outcome. `complete` means the command's output lengths
are final, even on error. It says nothing about exit success or cleanup.

Use a dedicated key. On the CA host, sign its public key with exactly one
principal for the target account and clear all extensions. For example,
for account `alice` run

```sh
ssh-keygen -s user_ca -I build-status -n shellguard-status:alice -O clear -V +10m reader.pub
```

Provision the reader with `reader-cert.pub` next to its private key.
Verify the owner's and reader's public key fingerprints independently
with `ssh-keygen -E sha256 -lf FILE.pub`. Set `owner` and `reader` to the
two `SHA256:...` fingerprints on the listener host. Start an ordinary jobs
listener with a five-minute grant using

```sh
sgd --jobs --job-owner "$owner" --status-reader "$reader" --status-seconds 300
```

For privsep, omit `--job-owner` and use the existing `privsep --subject`
as the owner pin. Place both reader options before `privsep`. The owner
uses `inspect` as usual. From the paired device the reader runs

```sh
sg jobs -i ./reader alice@host status "$job" --json
```

The JSON object contains `version: 1`, `result: "summary"`, `job`
and `state`. A missing job, wrong key, expired grant
or revoked reader gives the same denial. A status reader cannot look up
operations, see the ready token, read output, attach or change a job.

The grant lasts 1 to 86,400 seconds from the first successful shell claim
or command reservation. Queries and certificate renewal never reset it.
Each query also requires a valid certificate. Send `SIGUSR1` **only to a
listener configured with a status reader or an output observer**. It
revokes both grants, including access to cached replies, for the rest
of that process. The owner keeps the job.
Remove `--status-reader` and `--status-seconds` before restarting to
prevent a grant on a future job. Keep `--job-owner` or `privsep --subject`
to preserve the owner pin.

This experiment uses separate SSH keys on **one trusted paired device**.
Use them in sequence. Do not copy the device private key to another user
or put the owner's credentials in the reader's reach. A second client
can disrupt transport to an active driver. Status access does not grant access
to output. The listener still uses a single paired transport peer.

### Grant output observation

A jobs listener can also enroll a dedicated signing key to stream a
command's stdout and stderr read-only with its own independent cursor and
retention window. On the CA host, issue a certificate with exactly one
principal and no extensions:

```sh
ssh-keygen -s user_ca -I build-observer -n shellguard-observe:alice -O clear -V +10m observer.pub
```

Place `observer-cert.pub` next to the observer's private key. Verify its
public key fingerprint with `ssh-keygen -E sha256 -lf observer.pub`.
On the listener host, set `observer` to that `SHA256:...` fingerprint.
It must differ from the owner's fingerprint.

Start the jobs listener with `--job-owner "$owner"`, `--output-observer "$observer"`,
and `--observe-seconds 300`. Add `--observe-live` to latch a floor at the
observer's first successful admission. Only bytes collected by the
listener after that cutoff are available, even after rekey. Data already
written by the child can still be waiting in an OS pipe when the owner
window is full. This policy cannot enforce a cutoff by child write time.

Set `--observe-bytes` (default `65536`, range
`960..=1048576`) to bound the per-stream FIFO buffer retained for the
observer without applying backpressure to the child process or the owner.

**The owner still needs to collect longer output.** Each primary stream
holds up to 32 unacknowledged frames of at most 960 bytes each. When this
window fills, the listener stops reading that pipe. Even a fast observer
can stall at 30 KiB or less and the command deadline keeps running.
Increasing `--observe-bytes` only changes how much collected history
the observer can replay.

The protocol can carry both attachments on one connection. Separate
`sg` processes each open a connection and can displace each other on
the single paired peer. Use the CLI in sequence on the trusted device.

```sh
sg jobs -i ./observer alice@host observe "$job"
```

Pass `--stdout-offset` and `--stderr-offset` to resume at explicit byte
offsets. If retention overtakes a slow observer, the client stops accepting
new frames and drains both contiguous prefixes to the local writers. It
reports the committed positions and the first available offsets separately.
For example, a stdout gap at byte 100 and a committed stderr offset of 37
leave stderr at 37. Skipping any missing bytes requires a new subscription.
An evicted offset at login fails before either writer starts. Send `SIGUSR1` to
revoke observer and status access (including cached replies) without
affecting the owner, the running job, or primary retained output.

An observer exit code of zero means it collected both streams from the
selected offsets through EOF. The command itself may have failed. Use
the owner key to inspect its exit status.

### Stopping and collecting

| Action | Effect |
| --- | --- |
| `stop JOB` before start | Cancel the reservation. Only `cancelled` proves dispatch was prevented. |
| `stop JOB` during a command | Request termination and freeze the buffered output. The host may still be cleaning up. |
| `stop JOB` after collection has ended on the server | Preserve the original result and unread bytes, including on retries. |
| `recover JOB` | Collect the unacknowledged suffixes. A successful final receipt releases the result. Interrupting this reader releases only the attachment. |
| `discard JOB` | Give up a completed or stopped command's remaining result. Refuse a running command, a live reader or a shell. |
| `stop JOB` on a shell | Close the PTY and retire the shell. There is no separate command result. |

If a stop interrupts collection, `recover` delivers the retained prefix and
returns 255. Inspect **before** recovery to see the worker's exit report
and the reason collection ended. A command with exit code 23 and both
EOFs still returns 23 after a stop. Results expire after five minutes
without contact following completion. Inspection and repeated stops do
not renew retention. A listener restart loses all records.

### Machine-readable queries

`sg jobs HOST lookup OP --json` and `sg jobs HOST inspect JOB --json`
write one JSON object with `version: 1`. Lookup returns `operation` and
a `result` of `known` (with `job`), `unseen` or `unknown`. Inspection
returns `job` and either `result: "unknown"` or `result: "status"` with
a `state`. These are successful queries. Login and transport failures
exit nonzero without a JSON result.

For example, a command can exit before either stream has been read.

```json
{
  "version": 1, "job": "22222222222222222222222222222222",
  "result": "status", "state": "command", "input": 16, "input_closed": true,
  "stdout": {"base": 0, "sent": 0, "end": 5, "eof": 5},
  "stderr": {"base": 0, "sent": 0, "end": 6, "eof": 6},
  "exit": {"kind": "code", "value": 23}, "termination": null
}
```

For each stream, recover from `base` through `sent` inclusive. The buffer
can extend to `end` before those bytes have been sent. `eof` is the
observed final offset or null. Read offsets as unsigned 64-bit integers.
`exit` reports a worker result or confirmed launch failure. `termination`
records a local `stopped`, `timed-out` or `io-error` independently. Both
can be null. A `reserved` state carries `generation` and a `ready` state
carries `ready`. Both include `remaining_ms`.

See the [security limits](docs/DESIGN.md#one-operation-per-listener) and
[experimental encoding](docs/PROTOCOL.md#experimental-job-operations).

## Detach, resume, and expiry

An ordinary listener keeps up to four shells for its Unix account and
paired peer. A privsep listener can retain just one.
The client prints a shell number on each login. Press Ctrl-] by itself to
detach when input is acknowledged. The client retries a lost detach receipt.
If detach is unconfirmed, run `sg sessions HOST` to check whether the job
survived before starting another one.
Use `exit` to close the shell. In ordinary mode a fifth creation request
fails without evicting a job. Numbers can be reused after the corresponding
shell exits. This two-shell example uses ordinary mode.

```sh
sg -S build alice@host       # Start a job and press Ctrl-] to detach.
sg alice@host                # Start a second shell and detach again.
sg sessions alice@host       # List both shells.
sg -r -S build alice@host    # Return to the job. Type exit when done.
sg -r alice@host             # Resume the remaining detached shell.
```

Session names are case-sensitive. Use 1 to 32 ASCII letters, digits,
periods, underscores, or hyphens. Start with a letter or digit and include
at least one non-digit. All-digit selectors refer to shell numbers.
For example, `sg -r -S 1 host`
resumes shell 1. A failed resume never creates a new shell.

Only one client can be attached to a pairing at a time. Detach before
starting or resuming another shell. If a client disappears, the server
considers its shell detached for a fresh login after 15 seconds without
valid session traffic. The original client can still roam and reconnect
automatically while its attachment remains in place.

Resuming requires a valid certificate for the same account and SSH subject
key. Each attachment gets a fresh handover secret, ID, input sequence, and
full snapshot. Delayed packets from the previous client cannot write to the
new attachment. ShellGuard keeps the secret in memory for that attachment.
Restarting the client requires a fresh login.

**The idle timeout is 24 hours for both named and anonymous shells.**
Accepted keystrokes and fresh attachments reset the timer. Listing sessions,
screen pulls, resizes, repeated packets, and terminal output leave it running.
At expiry the server closes the shell if it owns the PTY foreground group.
A separate foreground group, such as a silent compiler, defers cleanup until
the shell regains the terminal. An unknown group also defers cleanup.
After **48 hours without client contact**, the server closes the PTY even
if a job is still running. The client stops waiting after 24 hours without
replies. It can authenticate again while the shell survives.

Foreground process groups are a job-control heuristic. They cannot identify
background tasks, shell builtins, or programs that share the shell's group.
The worker reports shell launch only after successful exec and reaps its
direct child on normal teardown. Independent descendants can survive.
The listener keeps a one-second final ACK window after the last active
shell closes. New logins are disabled during this window.
The limit applies per listener. There is no host-wide UID lock or recovery
after the server restarts.

### Synchronized scrollback

Start the listener with `sgd --scrollback-lines 1000` to retain the newest
1,000 primary-screen rows per PTY, including while detached. The default
is zero. The maximum is 4,096 rows. At 200 columns and 32 bytes per cell,
4,096 full rows hold 25 MiB of cell data per PTY before allocation overhead.
History can contain sensitive text that has left the live screen.

An embedded terminal opts in with `Host::scrollback_lines` and requests
the depth it needs with `Host::scrollback_depth`. Wake the driver when the
user scrolls. The `Host::scrollback` callback borrows complete plain-text
rows and their soft-wrap flags. Drop cached copies when the generation
changes or the attachment ends. See the [wire rules](docs/PROTOCOL.md#scrollback).
The interactive `sg` client continues to request live repaints only.

### Program resume hints

`sg -r` reattaches to a live shell. A separate, optional feature lets a
program suggest a restart profile to a client built with `shellguard-client`.
Start `sgd` with `--resume-allow demo` to accept the exact profile ID `demo`.
Repeat the option for more IDs. This works for ordinary PTYs, including
job shells. Pipe commands receive no token. Privsep and helper commands
reject the option.

By default the daemon ignores OSC 7577 and supplies no token. When enabled,
each new PTY gets its own `OSC7577_TOKEN`. Programs can use the
[OSC 7577 profile format](docs/PROTOCOL.md#osc-7577-resume-profiles)
to set or clear a hint. The client library reports the latest profile in
`Event::Signals`. The `sg` CLI acknowledges these updates silently.

Any shell descendant can inherit the token and suggest any allowed profile.
Treat a hint as untrusted, possibly stale data. Require separate approval
before starting a program. Look up the ID in trusted local configuration
that fixes the executable, arguments and working directory. Never paste
a restart command into a terminal.

## Login keys and user CAs

Choose the user's signing key and the CA independently. All seven algorithms
below work in both roles. The protocol tests cover all 49 issuer and user
pairs. Each composite is a single SSH algorithm with a fixed pairing.
There is no ML-DSA-65 composite in this set. Every login requires a user
certificate, including when the user key is standalone.

| SSH algorithm name | Signature | Key type |
| --- | --- | --- |
| `ssh-mldsa-44` | ML-DSA-44 | Standalone |
| `ssh-mldsa-65` | ML-DSA-65 | Standalone |
| `ssh-mldsa-87` | ML-DSA-87 | Standalone |
| `ssh-mldsa44-ed25519` | ML-DSA-44 and Ed25519 | Composite |
| `ssh-mldsa87-p384` | ML-DSA-87 and ECDSA P-384 | Composite |
| `ssh-ed25519` | Ed25519 | Classical. Not post-quantum secure. |
| `ecdsa-sha2-nistp384` | ECDSA P-384 | Classical. Not post-quantum secure. |

The client warns separately about a classical user key and a classical
certificate issuer. The listener warns about a classical CA at startup
and a classical user key after authentication. The Ed25519 demo above
intentionally triggers both warnings. The warnings do not prevent login.

Standalone public keys and signatures follow
[draft-sfluhrer-ssh-mldsa-08](https://www.ietf.org/archive/id/draft-sfluhrer-ssh-mldsa-08.html).
For the formats the draft leaves open, [`ssh-key` 0.7.1](https://docs.rs/ssh-key/0.7.1/ssh_key/)
uses AsyncSSH's OpenSSH private key record with a 32-byte seed and Go's
certificate names, such as `ssh-mldsa-65-cert-v01@golang.org`.
Expanded private keys and PKCS#8 files are unsupported.

For a [composite](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/),
`ssh-key` verifies both signatures. There is no fallback to an individual
component. Generate independent keys for different algorithms.

To choose an existing composite key and its adjacent `-cert.pub` file, run

```sh
./target/debug/sg -i ~/.ssh/id_mldsa87_p384 alice@10.0.0.42
```

Every issuer and subject pair uses the same HMAC-BLAKE2s handover in
this build. The listener holds the secret needed to produce and verify
handover proofs. Protect its memory accordingly. Even when both SSH roles
use ML-DSA, the default WireGuard handshake provides no post-quantum
confidentiality for terminal traffic or the initial exchange carrying the
secret.

## Experimental hybrid key exchange

Build both binaries from the checkout with the optional `ml-kem` feature.
Ordinary invocations still use standard WireGuard, even in an all-features
build. To require [Tailscale's hybrid handshake](https://tailscale.com/blog/pqc-key-exchange),
pass `--ml-kem` on **both** ends. With the [demo keys](#open-a-terminal-by-hand)
and the previous listener stopped, run

```sh
cargo build --locked -p shellguard -p sgd --features ml-kem
HOME="$demo/host" SHELL=/bin/sh "$sgd" --config-dir "$demo/host" --ml-kem &
listener=$!
"$sg" --config-dir "$demo/client" ping --ml-kem 127.0.0.1
"$sg" --config-dir "$demo/client" --ml-kem -i "$demo/login/id_mldsa" 127.0.0.1
wait "$listener"
```

Use the same option on each new connection, including `sg sessions --ml-kem`
and `sg jobs --ml-kem`. A mismatch times out. There is no negotiation or
fallback. The handshake adds ephemeral ML-KEM-768 to X25519 to protect
recorded traffic. Device authentication still uses X25519. SSH certificate
and user key choices are independent.

**Upgrade both ends together.** Earlier versions of `--ml-kem` sent a
single 1,348-byte initiation. ShellGuard now [splits each hybrid initiation](docs/PROTOCOL.md#fragmented-hybrid-initiations)
into two 695-byte UDP payloads, including on retry and rekey. The largest
UDP payload is the 1,196-byte response, or 1,244 bytes with UDP and
ordinary IPv6 headers. Data packets keep their usual size.

Losing either piece costs a handshake retry, typically about five seconds.
If the local UDP stack rejects either piece of the first initiation as
too large, `sg` reports its size and a path MTU hint. A silent drop
further along the route can still cause a timeout.

## Embedded Tailscale client

If your laptop already has a route to the server, ordinary `sg` works.
Otherwise, the experimental [iq-tailscale](https://crates.io/crates/iq-tailscale)
adapter can join a test tailnet from inside the client. Build from this
checkout with Rust 1.92 or newer. The feature is off by default.

```sh
cargo build --locked -p shellguard --features tailscale
```

On the server, use an existing Tailscale installation. Pair the ShellGuard
keys, issue the user certificate, and run the usual daemon on the server's
tailnet address, for example `sgd --listen 100.64.0.42:51821`. Allow the
test client to reach that UDP port in tailnet policy and the host firewall.

On the laptop, put one [Tailscale auth key](https://tailscale.com/docs/features/access-control/auth-keys)
beginning with `tskey-auth-` in `tailscale.authkey` under the [client
configuration directory](#cli). Use a regular file with mode `0600` and
the same trusted path as `private.key`. Keep the key out of arguments,
environment variables, and logs.

**Each connection enrolls a new [ephemeral node](https://tailscale.com/docs/features/ephemeral-nodes).**
The CLI checks the local device key and peer pin before enrollment.
Even a ping can consume a one-off key before ShellGuard authenticates
the server. Supply a fresh key for each command below, or restrict a
short-lived reusable key to a test identity with access only to this
destination. Anyone holding a reusable key can enroll additional nodes.
The client leaves the auth key file in place and keeps node keys in memory.

```sh
./target/debug/sg ping --tailscale 100.64.0.42
./target/debug/sg --tailscale -S build alice@app01
# Press Ctrl-] to detach before running the next command.
./target/debug/sg sessions --tailscale alice@app01
./target/debug/sg --tailscale -r -S build alice@app01
```

Use `--tailscale` before the destination for shell, pipe, and recovery
commands, or after `ping`, `sessions`, or `jobs`. The dedicated `sg network`
services require native UDP. The [hybrid handshake](#experimental-hybrid-key-exchange)
still requires `--ml-kem` on both ends.

`app01` must appear in the new node's network map. Names select the
peer's IPv4 address. You can also supply its IPv4 or IPv6 address.
At setup the address must identify that peer uniquely and the peer
must have a direct host route for it.
Setup allows 30 seconds for enrollment, lookup, and UDP binding. The
client never sends the peer name to the system resolver or retries over
native UDP. The [local firewall](docs/FIREWALL.md) restricts ShellGuard
traffic in each direction to the selected tailnet address and UDP port.
The ShellGuard peer pin authenticates the device. Login still requires
the user's SSH certificate and signature.

## Through a Tailscale bastion

For a host behind a [Tailscale subnet router](https://tailscale.com/kb/1019/subnets),
use the system route and omit `--tailscale`. The embedded client looks
up individual peers only.
[Tailscale's 1,280-byte MTU](https://tailscale.com/docs/reference/troubleshooting/network-configuration/tcp-connection-two-devices)
accommodates both hybrid handshake directions. The examples below use
classical WireGuard. To test the hybrid path, add `--ml-kem` on both ends
and run `sg ping --ml-kem HOST`. A default ping tests only the classical
path.

The laptop needs a route and permission to reach the destination UDP port.
Use the host's private address. With an example address of `10.0.0.42`,
run these commands on the host and the laptop respectively, after pairing
keys and provisioning a certificate for the server account.

```sh
./target/debug/sgd --listen 10.0.0.42:51821
```

```sh
./target/debug/sg ping 10.0.0.42
./target/debug/sg alice@10.0.0.42
```

Tailscale carries the outer hop to the bastion. The subnet router forwards
the inner WireGuard datagrams to the internal host. ShellGuard's WireGuard
keys live at the laptop and the host. No SSH login, forwarding agent, or
ShellGuard daemon is required on the bastion. There is no TUN device or
privileged network setup in `sg`. The loopback test exercises a forwarding
hop and packet loss. It does not exercise a real tailnet or its policy.

## How it works

For a worked example, [trace a keystroke, a repaint, and a lost reply](docs/TOUR.md).
The [engineering notebook](docs/NOTES.md) records why we made these choices.

1. **Transport.** [iq-sanstun](https://crates.io/crates/iq-sanstun)
   handles the WireGuard handshake, encryption, replay checks, and rekeying.
   Each application message occupies one inner IPv6 packet with experimental
   Next Header 253, fixed addresses, and up to 1,100 bytes of payload.
   Messages start with the fixed header `53 47 05`, followed by a postcard enum.
   The private packet format never enters the kernel's IP forwarding path.
2. **Login.** The server sends a fresh 32-byte challenge. Each endpoint
   reads the [Noise handshake hash](https://noiseprotocol.org/noise.html#channel-binding)
   from the exact batch carrying that challenge. The certified key signs
   the protocol marker, handshake hash, challenge, local account name,
   exact certificate,
   and requested operation with its selector. The namespace is
   `shellguard-auth@iqlusion.io`. The server validates the pinned CA, validity
   period, user certificate type, explicit principal, `permit-pty` extension,
   and signature. It rejects every critical option. Only the private
   [status query](#grant-status-access) uses a dedicated principal with
   no extensions. Proofs up to 1,050 bytes
   fit in one packet. Larger proofs use up to 32 fragments of 1,024 bytes.
   A 32-bit ACK mask identifies the fragments already received.
   The client signs once and retries missing fragments every 180 ms.
   The listener allows 15 seconds for the exchange. On a successful
   `New`, `Resume`, `Exec`, or `Recover`, it sends a fresh 32-byte handover secret inside the
   encrypted `Welcome`. A listing issues no secret. If the reply is lost,
   retrying the exact completing packet on the original attempt and
   handshake recovers the same secret while the attachment is unconfirmed,
   the certificate is valid, and the 15-second receipt is live. A rekey
   during login requires a fresh login. If the outcome is uncertain,
   use `sg sessions HOST` for shells or `sg --recover NAME HOST` for commands.
3. **Continuity.** A change of UDP address with the same handshake needs
   no proof. On a new handshake the client pauses input and display. It
   authenticates the attempt, fresh challenge, new handshake, attachment ID,
   and permitted predecessor state with a full 32-byte HMAC-BLAKE2s tag.
   The proof fits in one `MovePart`. The daemon commits the move once and
   confirms the new epoch. Every session record must match the ID, epoch,
   and authorized handshake. See [handover and recovery](docs/DESIGN.md#handover-and-recovery).
4. **Input.** Keystrokes and resize events share a sequence space. The
   client retains one record of up to 960 bytes and retries every 180 ms
   until acknowledged. A short PTY write resumes at the unwritten suffix.
   An ACK confirms the PTY accepted the record. Command execution is
   independent of this acknowledgment. An outage applies backpressure
   to the local TTY. A new session never receives
   pending input from an old one.
5. **Display.** The server feeds `iq-vt100` even while disconnected.
   The client requests an update relative to its last complete image.
   The server keeps that base and one newer image, sending the changed
   middle between their common prefix and suffix. A missing base triggers
   a full snapshot. Each pull returns up to eight chunks of 960 bytes.
   The viewer resumes at the first missing byte and abandons incomplete
   work after 800 ms without progress. It only renders complete frames.
   Each chunk goes through the reply path of the request. If the actual
   sending handshake differs, that chunk is suppressed. The next pull can
   request the missing bytes again.
   The client checks the full UTF-8 image, then generates a local repaint
   using a restricted set of cursor, color, erase, and mode operations.
   Unsupported terminal controls cause the client to reject the frame.
   Separately, `sgd` extracts bounded [terminal signals](docs/PROTOCOL.md#terminal-signals)
   from PTY output. These include status, notifications and optional
   [program resume hints](#program-resume-hints).
6. **Commands.** The signed request commits to the name, runtime limit,
   encoded argument length, and BLAKE2s digest. The server checks the
   argument vector before spawning the process. Each pipe has an independent
   32-packet window, 960-byte maximum payload per frame, and cumulative
   byte acknowledgments. A final length can arrive before its last bytes.
   The client confirms completion only after both lengths match local writes
   and it has received the exit reason.

[Mosh, section 2.3](https://mosh.org/mosh-paper.pdf) describes the state
synchronization idea. This prototype uses a simpler pull protocol with
fixed timers. It has no local echo prediction or Mosh wire compatibility.

## Limits and next steps

- An established attachment can roam or rekey while both processes
  stay alive. A restarted client must sign a fresh login. Simultaneous
  independent clients on the same WireGuard pairing are unsupported.
  Handover has a 30-second budget. It covers one further rekey during
  uncertain delivery. On failure, check `sg sessions HOST` before trying
  a fresh resume. An unconfirmed command may have reached the shell.
- Login requires an unencrypted file-based identity, a pinned user CA,
  and a proof that fits in 32 KiB. There is no SSH agent, Laissez policy
  verification, revocation list, PAM integration, or account switching.
  Certificate expiry stops attachment I/O and handovers. A valid new
  certificate for the same subject can resume a surviving shell.
- Live terminals are limited to 200 columns by 80 rows. Scrollback omits
  colors and other attributes. The live emulator reproduces cells, cursor, attributes,
  application keypad and cursor modes, and bracketed paste. Large pastes
  are limited by stop-and-wait latency and the local TTY's finite buffer.
- Interactive login suppresses echo during embedded enrollment and
  authentication. Queued input is discarded on normal terminal handoff,
  including failed enrollment, failed login, and intentional typeahead.
  `SIGHUP`, `SIGINT`, `SIGQUIT`, and `SIGTERM` request orderly cleanup in
  the viewer. Abrupt termination, suspension, and blocked writes can
  prevent restoration.
- The server retires the affected PTY on an unwinding emulator panic.
  The parser budget is cooperative.
  A single slow operation can overrun it. The worker confirms
  shell startup. The emulator and PTY master still live in the listener.
- Before deployment, give the network service its own UID, put a fixed-account
  launcher under a supervisor, specify live-access and job policies, and
  exercise real subnet routing, congestion, and long suspends.

## Development checks

See the [contributor instructions](AGENTS.md). To read the documentation
for this checkout, including the internal modules of both Unix programs,
run the following from the workspace root.

```sh
cargo doc --locked --workspace --no-deps --document-private-items
```

Open `target/doc/shellguard_protocol/index.html`. The [source map](docs/README.md#find-the-code)
pairs each chapter with the code and tests that exercise it.

Run `cargo run --locked -p sgd --example authorization` to compare the
[authorization models](docs/DESIGN.md#executable-authorization-model). The
ID-only and exposed-key counterexamples are expected. For live rekeys,
run `cargo test --locked -p shellguard --test rekey` as a non-root user.
The test runs the production client loop under a PTY against an `sgd`
process. A test callback changes the source socket, requests WireGuard
handshakes, and discards selected messages. It cannot synthesize success.
The three recovery paths cover a retry on the new handshake and a further
rekey with either the proof or the acknowledgment lost. One scenario
drops the first `Welcome` and completes handover using the retried reply.
Unit tests check rejection under a different key. See the
[handover sizes](docs/DESIGN.md#handover-sizes) for the cost of MACs and
delegated signatures under the same delivery assumptions.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo doc --workspace --all-features --locked --no-deps
typos
```

The integration tests run real `sg` and `sgd` processes on loopback with
disposable keys. By default Cargo builds the server from the workspace.
Set `SHELLGUARD_TEST_SGD` to an absolute executable path to test a prebuilt
server. On Linux, CI checks Rust 1.91 without `tailscale` and Rust 1.92
with all features.
The [terminal emulator workflow](.github/workflows/iq-vt100.yml) also checks
the library on Rust 1.85 and on bare metal with and without `embedded-io`.

The [adapter tests](shellguard/src/tokio/tailscale/embedded/tests.rs)
use in-memory UDP stacks. They exercise ShellGuard handshakes and queue
behavior without testing live enrollment, tailnet policy, NAT, or relays.

The [Kani proofs](docs/KANI.md) check authorization decisions across retries,
expiry, revocation, and worker handoff. They also check that partial PTY
writes leave the ACK unchanged and that only a matching reply can confirm
outstanding input after a handover.
Run them with `bash scripts/kani.sh` after installing Kani and jq.
See [Releasing](RELEASING.md) for package checks and the tag order.

## License

The [iq-vt100](iq-vt100/README.md#license-and-provenance) crate retains
its original [MIT license](iq-vt100/LICENSE).
The rest of the Rust code is available under the [Apache License, Version 2.0](LICENSE-APACHE)
or the [MIT License](LICENSE-MIT), at your option.

### Contribution

Unless you explicitly state otherwise, you license any contribution you
intentionally submit for inclusion in this work (as defined in the Apache-2.0
license) under both licenses above, without additional terms or conditions.
