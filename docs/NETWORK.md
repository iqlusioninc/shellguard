# One private TCP service inside WireGuard

The experimental `network` feature adds `sg network` and `sgd network`.
Both commands are off by default. A plain `cargo build` at the workspace
root gives both binaries the Tokio UDP driver and omits smoltcp and cap-std.
An explicit `--workspace` builds the service library as a member. The
commands still require the feature on their respective binaries.

Use these commands in a dedicated, unprivileged test account with disposable
keys. The [Unix adapter](../shellguard-network/src/service.rs) terminates private
TCP in smoltcp. It never creates a TUN device, installs routes, opens a PTY,
spawns a command, or accepts a remote hostname or path.

## One identity, independent permissions

Use a separate device pair and UDP port from your login listener.
WireGuard authenticates each device to its peer. The client uses its
existing [SSH identity](../README.md#login-keys-and-user-cas) to sign one
operation on this handshake. The server requires the public user CA pin
via `--user-ca` and its own WireGuard credentials. Keep the CA private
key on the issuer.

At setup the client trusts the pinned WireGuard responder to serve the
selected operation. There is no second server credential. Someone who
can impersonate that device can receive a fresh upload, supply a download,
or reach the client backend of a reverse forward the client approved.
Moving an established service also requires the existing handover secrets.

Both operators specify `--user alice` to select the expected identity.
The daemon runs as its existing Unix identity throughout.

| Request | Required certificate extension | What the server operator approves |
| --- | --- | --- |
| Local or reverse forward | `permit-port-forwarding` | Direction, loopback listener, and fixed backend |
| Unix socket forward (`--unix-local`, `--unix-remote`) | `permit-unix-forwarding@shellguard.sh` | Direction and local Unix socket path on each host (paths never cross the wire) |
| [TCP to Unix socket or Unix socket to TCP](#forward-between-tcp-and-a-unix-socket) | Both `permit-port-forwarding` and `permit-unix-forwarding@shellguard.sh` | Listening side, endpoint kinds, TCP port and the local path if the server owns the Unix socket |
| Gated SSH agent forward (`--agent`) | `permit-agent-forwarding` | Server listens in an owner-only `0700` directory with a `0600` socket; client dials its own agent socket with `SO_PEERCRED` same-UID checks |
| [Rex server (`--rex`)](#forward-to-a-rex-server) | Both `permit-pty` and `permit-rex@shellguard.sh`, on a certificate naming the account itself | Server dials its own Rex socket with same-UID checks; client listens in an owner-only `0700` directory with a `0600` socket |
| Upload | `permit-upload@shellguard.sh` | Receiving a named file of the agreed size at a local destination |
| Download | `permit-download@shellguard.sh` | Sending a named file of the agreed size from a local source |

[OpenSSH's certificate defaults](https://man.openbsd.org/ssh-keygen.1#CERTIFICATES)
include port forwarding. Start with `-O clear` and add only the intended
extensions. Each permission must have a zero-byte payload. Even with
`permit-port-forwarding`, both operators must
select the exact forward. A PTY permission grants no network
operation, and the Rex extension grants nothing without it. Upload
permission grants no download.

Each process serves one operation. Each host enforces its own lease of
1 to 86,400 seconds including setup, with a default of 90 seconds.
Certificate expiry ends access even if time remains on the lease.
For an hour-long test spanning rekeys, issue a certificate that covers
the full test and pass `--lease-seconds 3600` on both sides. The first
expiry ends that side. A silent peer may take longer to notice.

### Select an agent socket for interactive shells

An ordinary `sgd` can set `SSH_AUTH_SOCK` when it starts a shell. The
socket can appear later. For example, prepare a private directory and
start the login listener on the server with a `network` build.

```sh
mkdir -m 700 "$HOME/.sg-agent"
sgd --shell-agent-socket "$HOME/.sg-agent/git.sock"
```

In a second terminal on the server, use a separate configuration, device
pair and UDP port for the agent service. In this loopback example the
service account is `alice`.

```sh
sgd --config-dir "$HOME/.config/sg-agent-server" \
    --user-ca "$HOME/.config/sg-agent-server/ca.pub" --listen 127.0.0.1:51822 \
    network --user alice --name git --agent "$HOME/.sg-agent/git.sock"
```

On the client, use the corresponding configuration and a certificate
with `permit-agent-forwarding`. Keep the client running while using the agent.

```sh
sg --config-dir "$HOME/.config/sg-agent-client" network \
    --connect 127.0.0.1:51822 --user alice --name git --agent "$SSH_AUTH_SOCK"
```

Once both ends authorize the forward, `ssh-add -l` in an interactive
shell can query the agent. Shells started by the opted-in listener before
activation, including detached shells, already have the path. Resume keeps
the shell's current environment. No command gets typed into a running PTY.
For shells launched without this option, select the socket explicitly.

The path must be absolute, with no symlinks or parent traversal. Its
existing directory must be owned by the login UID with mode `0700`. The
leaf may be absent or an owned `0600` socket. Use a dedicated path. Each
new shell checks that the original directory is still in place. Only the
network service binds the socket and controls its lease. After a forward
ends the path remains in the shell environment, and a subsequent forward
on that path becomes available to those shells again.

**Every process with access to the socket can request signatures.** This
includes other programs sharing the UID, even if their own environments
omit `SSH_AUTH_SOCK`. Use an isolated account and a dedicated agent with
only the intended keys. The login daemon ignores its own inherited
`SSH_AUTH_SOCK`. Pipe commands never receive this setting, and the option
is incompatible with `--jobs`, `privsep` and all subcommands.

### Switch agents on resume

Use this mode to move a running shell between two trusted workspaces with
different agents. Start a separate forward for each workspace as above,
with its own service port and socket. On the ordinary login listener,
map each label to the server end of its forward.

```sh
sgd --shell-agent-workspace "blue=$HOME/.sg-agent/blue.sock" \
    --shell-agent-workspace "green=$HOME/.sg-agent/green.sock"
```

Use the same private directory and socket permissions as for
`--shell-agent-socket`. The options are mutually exclusive. Workspace
labels follow the [shell naming rules](../README.md#cli). The login
certificate selects one label. The client never sends a socket path.

On the issuer, sign the **same login public key** for both workspaces.
This example uses the account `alice` and a CA called `user_ca`.

```sh
for name in blue green; do
    cp id_ed25519.pub "$name.pub"
    ssh-keygen -s user_ca -I "$name" -n alice -V -1m:+1h \
        -O clear -O permit-pty -O "extension:agent-workspace-$name@shellguard.sh" \
        "$name.pub"
done
```

Give each workspace its own certificate. With the paired device keys and
login key configured on the client, start the shell in blue. Run
`echo "$$ $SSH_AUTH_SOCK"` and `ssh-add -l` in the shell, then press
**Ctrl-]** to detach. Resume from green and repeat the two checks.

```sh
sg --certificate blue-cert.pub -S build alice@127.0.0.1
sg --certificate green-cert.pub -r -S build alice@127.0.0.1
```

The shell PID and socket path stay the same. New connections now reach
green. An unknown label is refused. An unlabeled login in workspace mode
gets the stable path with no listener. An unavailable target cannot cause
the daemon to choose a different agent. A verified transport rekey keeps
the current route. Detach, driver replacement, certificate expiry and shell
exit revoke it and close existing streams. An already delivered signing
request cannot be recalled.

The private per-shell listener accepts up to eight simultaneous relays.
Each forward still needs its own authorization, lease and connection
budget. The workspace label does not isolate processes sharing a Unix
account. They can use a backend socket directly. Keep mutually untrusted
workspaces under different UIDs.

### Agent connection limits

Each `ssh-add -l` or new SSH client can open another connection. The
default forward stops accepting after eight. To allow up to 64 over the
same lease, append `--agent-connections 64` to **both** `sgd network`
and `sg network` in the example above. Only `--agent` accepts this
option. Both sides must select the same value from 1 through 256.
Omitting the option and specifying 8 produce the same signed request.

At most eight streams run at once. With budget remaining, a ninth can
wait in the listener queue while the first eight finish. Each authorized
accept consumes one connection even if the backend dial fails. Closing
a stream frees capacity without restoring its allowance. After the last
accept, existing streams can finish within the lease. To accept more
connections, stop the service and start a new approved forward. A
handover leaves both the remaining count and the deadline unchanged.

This limit counts connections. A single connection may carry many
requests, including signature requests. Choose a small limit and lease
appropriate for the work, and restrict the keys in the agent.

### Service-only certificates

For an upload-only credential, issue a certificate with the single
principal `shellguard-network:alice` and only `permit-upload@shellguard.sh`.
Both endpoints still use `--user alice`. Leave `alice` itself off that
certificate. Use the ordinary account principal when you intend the
certificate to serve both account and network requests, each subject to
its own authorization checks.

ShellGuard requires `permit-pty` even for a pipe command. OpenSSH treats
it as permission to allocate a terminal. An OpenSSH server that accepts
the account certificate can still allow [commands without a PTY](https://man.openbsd.org/ssh.1#T).
It can also [ignore unfamiliar extensions](https://man.openbsd.org/ssh-keygen.1#CERTIFICATES).
Removing `permit-pty` or adding an upload extension cannot enforce
service-only access on that server.

If the CA is shared, keep the network principal out of every OpenSSH
[principal mapping](https://man.openbsd.org/sshd_config.5#AuthorizedPrincipalsFile),
including principal lookup commands and [per-account CA entries](https://man.openbsd.org/sshd.8#principals).
If you cannot control those mappings, use an issuer that login servers
do not trust. A restricted certificate also leaves other credentials for
the same key intact. Give an unattended service its own key if the user's
key already has login access.

## Copy a regular file on loopback

From the checkout, build both commands and create an isolated demo.
Keep the same shell open. For this one-machine example only, generate
a disposable CA next to the two endpoints. For two machines, verify the
device and CA pins over a trusted channel and keep each private key on
its originating machine.

```sh
cargo build --locked -p shellguard -p sgd --features network
bin="$PWD/target/debug"
demo=$(mktemp -d) || exit 1
cd "$demo" || exit 1
"$bin/sg" --config-dir a init
"$bin/sgd" --config-dir b init
cp a/public.key b/peer.pub
cp b/public.key a/peer.pub
ssh-keygen -q -t ed25519 -N '' -f ca
cp ca.pub b/ca.pub
ssh-keygen -q -t ed25519 -N '' -f a/sign
ssh-keygen -q -s ca -I upload -n shellguard-network:alice -V +10m \
  -O clear -O extension:permit-upload@shellguard.sh a/sign.pub
mkdir -m 700 files
printf hello > files/in

"$bin/sgd" --config-dir b --user-ca b/ca.pub --listen 127.0.0.1:51822 \
  network --user alice --name greeting --upload files/out --bytes 5 &
receiver=$!
"$bin/sg" --config-dir a network --connect 127.0.0.1:51822 \
  --user alice -i a/sign --name greeting --upload files/in --bytes 5 &&
  wait "$receiver" && cmp files/in files/out
```

Without `-i`, the client uses `id_ed25519` in the configuration directory.
By default, it appends `-cert.pub` to the identity path, giving
`a/sign-cert.pub` in this example. Pass `--certificate` to choose another
certificate for the same key. To reverse the direction,
issue a certificate with `-O extension:permit-download@shellguard.sh`
instead of the upload extension. Use `--download files/out` on the server
and `--download files/back` on the client. The agreed name is a
local policy label for the selected file. Neither path crosses the wire.
Always use an owned directory without other writers, separate from
credentials and executable configuration. Avoid symlinks and `..`.
The sender must control the source for the whole copy.

To require the hybrid WireGuard handshake, build with `--features network,ml-kem`
and pass `--ml-kem` before `network` on `sgd` and after `network` on `sg`.
This choice is independent of the SSH key algorithms. The demo uses
classical Ed25519 keys. There is no negotiation or fallback.

## Forward a fixed loopback service

Choose a harmless backend you control. Reuse the same client key with a
certificate granting only forwarding. In the demo this replaces the
adjacent upload certificate for subsequent runs.

```sh
ssh-keygen -q -s ca -I preview -n shellguard-network:alice -V +10m \
  -O clear -O permit-port-forwarding a/sign.pub
"$bin/sgd" --config-dir b --user-ca b/ca.pub --listen 127.0.0.1:51822 \
  network --user alice --name preview -L 127.0.0.1:0:127.0.0.1:3000 &
listener=$!
"$bin/sg" --config-dir a network --connect 127.0.0.1:51822 \
  --user alice -i a/sign --name preview -L 127.0.0.1:0:127.0.0.1:3000
```

Wait for the listening process to print its bound address before
connecting from another terminal. Stop both processes after use. To
reverse the direction, replace `-L` with `-R` on **both** commands.

| Both ends specify | Host listener | Backend |
| --- | --- | --- |
| `-L 127.0.0.1:0:127.0.0.1:3000` | Client | Server on port 3000 |
| `-R 127.0.0.1:0:127.0.0.1:3000` | Server | Client on port 3000 |

The roles follow [ssh(1)](https://man.openbsd.org/ssh.1). This initial
profile requires explicit IPv4 loopback addresses and permits port zero
only for the listener. Each process separately approves the exact pair.
An ephemeral assignment is reported locally. There is no SOCKS or DNS.

**Every local process that can reach the listener can use the grant.**
The backend sees a local connection and may trust it more than it should.
A numeric port does not authenticate the process occupying that port.
Avoid backends that confer privilege by source address. Use application
authentication where the identity of either process matters.

## Forward between TCP and a Unix socket

Suppose a program on the client expects a Unix socket, and a preview
service on the server listens at `127.0.0.1:3000`. In the
[loopback demo](#copy-a-regular-file-on-loopback), stop any previous
forward and issue a certificate with both required extensions. Choose
an unused socket name in the private `files` directory.

```sh
ssh-keygen -q -s ca -I preview -n shellguard-network:alice -V +10m \
  -O clear -O permit-port-forwarding \
  -O extension:permit-unix-forwarding@shellguard.sh a/sign.pub
"$bin/sgd" --config-dir b --user-ca b/ca.pub --listen 127.0.0.1:51822 \
  network --user alice --name preview --local-unix-to-tcp 127.0.0.1:3000 &
"$bin/sg" --config-dir a network --connect 127.0.0.1:51822 \
  --user alice -i a/sign --name preview --local-unix-to-tcp 127.0.0.1:3000 \
  --unix-path files/preview.sock
```

Wait for `sg` to report the Unix listener, then connect the client program
to `files/preview.sock`. The server dials the backend for each accepted
connection. Stop both processes after use.

Both ends specify the same option and TCP address. The first socket kind
in the option names the listener. Only the host using the Unix socket
adds `--unix-path PATH`.

| Both ends specify | Listener | Backend | Host supplying `--unix-path` |
| --- | --- | --- | --- |
| `--local-tcp-to-unix 127.0.0.1:0` | Client TCP | Server Unix socket | Server |
| `--remote-tcp-to-unix 127.0.0.1:0` | Server TCP | Client Unix socket | Client |
| `--local-unix-to-tcp 127.0.0.1:3000` | Client Unix socket | Server TCP | Client |
| `--remote-unix-to-tcp 127.0.0.1:3000` | Server Unix socket | Client TCP | Server |

Only TCP listeners accept port zero. The listening process reports its
assigned port. Each mixed forward allows eight connections over its
lifetime, including failed backend dials. Use a private directory you
own for Unix sockets. The listener creates a `0600` socket and refuses
to replace an existing file. A Unix backend must already be listening
when the connector dials it.

**A TCP listener can expose a private Unix service to other local users.**
The backend sees the connector's credentials. Choose a service that
authenticates its own callers. Keep SSH agents on the
[dedicated agent forward](#select-an-agent-socket-for-interactive-shells).

## Forward to a Rex server

Rex is a terminal multiplexer whose clients talk to a server over a Unix
socket. This forward carries that socket and leaves Rex's own protocol
alone. Run it beside a Rex server that is already listening.

```sh
ssh-keygen -q -s ca -I rex -n alice -V +8h \
  -O clear -O permit-pty -O extension:permit-rex@shellguard.sh a/sign.pub
"$bin/sgd" --config-dir b --user-ca b/ca.pub --listen 127.0.0.1:51822 \
  network --user alice --name rex --lease-seconds 28800 \
  --rex "$XDG_RUNTIME_DIR/rex/server.sock" &
"$bin/sg" --config-dir a network --connect 127.0.0.1:51822 \
  --user alice -i a/sign --name rex --lease-seconds 28800 \
  --rex files/rex.sock
```

Wait for `sg` to report the listener. Then point a Rex client at it, for
example `rex -S unix://$PWD/files/rex.sock ls`. Give `files` mode `0700`.

**Treat this permission as a shell login.** Anyone who reaches a Rex server
can start programs as its account, forward ports and copy files. Require a
certificate that names the account itself. The `shellguard-network:alice`
principal never works here, even with both extensions. An OpenSSH server
that trusts the same CA can also accept this certificate for login.

**Ending access does not end programs.** Expiry, a signal or revocation
closes every stream. Programs started in Rex belong to the Rex server and
keep running. ShellGuard's idle timeout, job controls and `no_new_privs`
do not apply to them. Stop them in Rex.

ShellGuard cannot tell what listens on a socket. An operator who points
`--unix-local` or a mixed forward at a Rex socket gives the same access
to a holder of the weaker extension. Use `--rex` for Rex alone, and never
select its socket for another forward.

There is no reverse form. Only the server side can offer a Rex server.

### Rex connection limits

A Rex client keeps one control connection and opens another for each
visible terminal. Each reconnect and each `rex` command uses a new one.
Both ends must choose the same two limits, and the client signs them.

| Option | Range | Default |
| --- | --- | --- |
| `--rex-connections`, over the whole lease | 1 to 1,024 | 1,024 |
| `--rex-active`, open at once | 1 to 64, and at most the total | 32, or the total if that is lower |

Closing a stream frees its place among the active ones and never restores
the total. When the total is spent, open terminals keep working and new
connections are refused. Start a new approved forward to continue. Rekeys
and roaming change neither the counts nor the deadline.

Pass `--lease-seconds` on both hosts. The ordinary 90-second default would
cut off an interactive session, so `--rex` has no default.

## How the service waits

The [host library](../shellguard/README.md#embed-a-client) and the
Unix services use the same [Tokio UDP adapter](../shellguard-network/src/udp.rs).
Tokio manages Mio on Unix. The host supplies its runtime for a library
link. Each standalone service creates a current-thread runtime after
checking its Unix identity. One task owns the transport and the grant.

Consider a client writing to a local forward. Tokio wakes the owner when
the host socket becomes readable. The [relay](../shellguard-network/src/forward.rs)
copies only as much as the private TCP send buffer can hold. If that
buffer fills, Tokio retains readiness until a read reports `WouldBlock`.
An ACK carried by WireGuard can free space and restart the copy without
another host notification.

Inside the tunnel [smoltcp](../shellguard-network/src/stack.rs) runs
entirely in memory. The owner supplies authenticated IP packets and the
current time, polls the stack, then takes outbound packets and the next
poll deadline. TCP owns retransmission, flow control, and half-close.
Forwarded connections disable Nagle's algorithm so that a small write
does not wait for the peer's delayed ACK. File transfers keep it.
The kernel has no interface or route for this network.

The owner waits for UDP or host readiness, a file completion, cancellation,
or the earliest transport, TCP, operation, or policy deadline. SIGINT and
SIGTERM set the stop flag and wake the owner through a local socket pair.
Each turn processes at most 32 datagrams, one accept, and one read and
write per relay. A full burst schedules another turn.

Only readiness waits compete with other wakeups. A listener wake leaves
the connection queued until the owner can accept under a live grant.
A handover runs to completion or ends the service. No disk result or
host wake can cancel an unfinished handover or renew the lease.

## File operations

The [host selector](../shellguard-network/src/transfer/select.rs) opens
the approved directory. It passes that handle, a single filename and the
agreed length to [cap-async](../cap-async/README.md). The library has no
ShellGuard dependencies. Each file keeps its original policy check across
all later operations, even if the caller drops its handle to the pool.

The [file adapter](../cap-async/src/lib.rs) moves an open file and one reusable 16 KiB buffer through Tokio's
blocking pool. The runtime permits one blocking worker. Waiting for
each block before requesting another bounds memory and lets TCP apply
backpressure. A forward issues no file work.

The [driver](../shellguard-network/src/transfer/driver.rs) keeps one file
future pinned across wakeups. It pumps the network and checks the stream
and grant before issuing work and before using a result. The worker
rechecks the certificate bounds, elapsed-time budget, and stop flag when
it starts. The connection owner checks the binding, rejects a premature
receipt before queuing more file data, and refuses excess data or a
premature FIN while waiting for a write.

The local operator chooses a path. After admission, the adapter checks
each component relative to an open directory with `cap-std`. It refuses
symlinks even if they stay inside the parent. Once opened, a source
stays bound to that file. The destination stays bound to an open parent
and one leaf name. Replacing an ancestor cannot redirect later blocks.
Changing the source in place can still change the bytes read. Keep the
parent private throughout the transfer. A process with the same UID or
other write access could substitute the temporary directory entry.

| Step | Authority held during the step |
| --- | --- |
| Read | `Source` reads the selected regular file and checks the agreed size and EOF. |
| Select | `Target` can stage one private file in the checked parent. |
| Write | `Staged` keeps the cleanup guard with the owner. The blocking write receives only the staging file and buffer. |
| Publish | `Publication` installs one no-replace hard link. Only the connection owner can spend it, after exact length, flush, sender FIN, and a fresh grant check. |

Cancellation stops the owner from accepting an outstanding result. A
running filesystem call can still finish. In particular, a late write
can finish on an unlinked inode. No background task commits a transfer.
The final parent check, hard link, and best-effort unlink are synchronous
and can delay the owner. A stop that races publication cannot undo the link.
Only the existing publication reply and orderly close confirm success
to the sender. Check the destination after an uncertain result.

## Private wire profile

1. A V0.1 Ping/Pong confirms the WireGuard return path. Only an explicit
   [network receive](../shellguard-protocol/src/transport.rs) can deliver
   private IP to the adapter. The 1,152-byte inner budget preserves the
   existing 1,184-byte data datagram limit. Require an IPv4 header of 20
   bytes, TTL 1, TCP, no fragmentation, and 0 to 15 zero padding bytes
   outside Total Length. The [stack](../shellguard-network/src/stack.rs)
   checks both IP endpoints, TCP ports, and checksums. Client and server are
   `10.0.0.1` and `10.0.0.2`. No default gateway or host route exists.
2. Only client port 49151 to server port 9000 and its replies are admitted
   during setup. The server writes a fresh 32-byte challenge and its random
   16-byte attachment ID. The client replies with its own random 16-byte
   ID, a big-endian u32 proof length in 1 to 32,768, and the proof.
   The IDs must differ. The proof is one SSH string containing the binary
   user certificate followed by one binary SSHSIG with SHA-512, an
   empty reserved field, and namespace `shellguard-network@iqlusion.io`.
   Reject trailing bytes.

   The [signed transcript](../shellguard-protocol/src/auth/service.rs)
   starts with the 32-byte handshake binding, challenge, client ID, and
   server ID in that order. Append three SSH strings containing the UTF-8
   account (1 to 255 bytes, excluding NUL and colon), the exact binary
   certificate, and the service selection. SSH strings use a big-endian
   u32 byte length. The selection starts with one ASCII tag. L and R take
   the listener and backend ports as big-endian u16s. U and D take the
   byte count as a big-endian u64. X and Y select local and remote Unix
   forwarding. T and t select TCP listeners with Unix backends. S and s
   select Unix listeners with TCP backends. For these four mixed tags
   uppercase selects a client listener and lowercase a server listener.
   Each takes one big-endian u16 TCP port. Zero is valid only for T and t.
   A selects SSH agent forwarding with exactly eight connections.
   B selects SSH agent forwarding with a big-endian u16 count in 1 to 256
   excluding 8. M selects a Rex forward with a big-endian u16 total in
   1 to 1,024 and then a u8 active count in 1 to 64 that is no larger than
   the total. The client listens for M. X, Y and A have no numeric field.
   The remaining 1 to 128
   bytes are the UTF-8 service name. Paths stay local.

   The following selection vectors omit the enclosing SSH string length.

   | Service | Selection bytes in hex |
   | --- | --- |
   | Reverse forward from 8080 to 3000 named `sample` | `52 1f 90 0b b8 73 61 6d 70 6c 65` |
   | Local Unix forward named `sock` | `58 73 6f 63 6b` |
   | Remote Unix forward named `sock` | `59 73 6f 63 6b` |
   | Client TCP listener on 8080 to server Unix socket, `sock` | `54 1f 90 73 6f 63 6b` |
   | Server TCP listener on 8080 to client Unix socket, `sock` | `74 1f 90 73 6f 63 6b` |
   | Client Unix listener to server TCP port 8080, `sock` | `53 1f 90 73 6f 63 6b` |
   | Server Unix listener to client TCP port 8080, `sock` | `73 1f 90 73 6f 63 6b` |
   | Agent `sock`, 8 connections | `41 73 6f 63 6b` |
   | Agent `sock`, 1 connection | `42 00 01 73 6f 63 6b` |
   | Agent `sock`, 16 connections | `42 00 10 73 6f 63 6b` |
   | Agent `sock`, 256 connections | `42 01 00 73 6f 63 6b` |
   | Rex `sock`, 1 connection, 1 active | `4d 00 01 01 73 6f 63 6b` |
   | Rex `sock`, 1,024 connections, 32 active | `4d 04 00 20 73 6f 63 6b` |
   | Rex `sock`, 1,024 connections, 64 active | `4d 04 00 40 73 6f 63 6b` |

   Both endpoints construct this selection locally. The server verifies
   the proof against its own selection and checks the required empty
   certificate extensions. For T, t, S and s require both
   `permit-port-forwarding` and `permit-unix-forwarding@shellguard.sh`.
   For M require `permit-pty`, `permit-rex@shellguard.sh` and the account
   itself as a principal. The network principal does not satisfy M.
   The server returns the exact selection on success.
   The client compares the expected number of bytes before enrollment.
   Its trust in this response comes from the pinned WireGuard responder.
   The server has no SSH signing key. Keep both the original certificate
   interval and the elapsed-time limit in force during enrollment,
   ordinary delivery, and every handover.
3. After authorization, each side independently generates
   a fresh 32-byte handover key. Send a V0.1 `Welcome` datagram on the
   original binding with the other side's ID as attempt, our
   ID as attachment, slot zero, and our key. Retry after 180 ms within
   15 seconds. Each side accepts the first matching welcome and writes
   one byte `01` to the setup TCP stream to acknowledge receipt. Require
   that byte from the peer before dispatch. Keys stay out of TCP buffers.
   A rekey before completing this exchange aborts setup.
4. For a [forward](../shellguard-network/src/forward.rs) each end sends
   the five bytes `ready` on the setup socket. A TCP listener reserves its
   host port before sending and starts listening after checking the peer's
   readiness. A Unix listener binds its local socket after that check.
   An early private SYN can be lost and retried. Each host
   accept uses a fresh private source port to connect to port 9001. Allocate
   ports in order from 49152 through 49151 + N. N is eight for all forwards
   except B and M, which use their signed count or total. Spend each source port before
   attempting the backend dial, even on refusal. Never reuse a source port.
   The connector can receive these ports out of order.

   Keep at most eight host relays active, or the signed active count for
   M. When N exceeds that number, drop a
   duplicate SYN or a new SYN with no free slot and allow TCP to retry.
   Keep closing sockets for final acknowledgments or resets. There is a
   five-second limit on a pending host connect, two 16 KiB buffers per
   private socket (at most N service sockets including those closing,
   and for M also at most twice the active count),
   and at most 32 queued packets per direction. TCP owns retransmission,
   congestion control, and half-close. A reset requests an abortive host
   close if the write half is still open. Listener readiness gives no
   guarantee that a future backend dial will succeed.
5. A [copy](../shellguard-network/src/transfer.rs) reuses the authenticated
   setup socket. Require the agreed byte count and an orderly sender FIN.
   The receiver stages mode 0600 in a checked directory opened component
   by component. It rechecks the grant and uses `linkat` within that
   descriptor to publish without replacing an existing name. The filesystem
   must support hard links. The reply is exactly `published` plus LF and
   an orderly FIN. Missing or malformed confirmation leaves an unknown
   outcome. Inspect the destination before retrying. A receipt is the
   peer's assertion of publication. There is no durable result cache,
   crash durability, snapshot, or cryptographic proof of file contents.
   A crash can leave a staging file.
6. Check the authenticated receiving binding at ingress and the actual
   sending batch before encryption. The forwarding setup stream must
   remain live. TCP uses three-second keepalives and a 60-second timeout.
   SIGINT, SIGTERM, or expiry ends the grant. Replacing a key file does
   not revoke an existing grant. Stop the process. Clock and cancellation
   checks are cooperative. A blocking filesystem call can delay teardown
   and data already given to the kernel cannot be recalled.

## Roaming and rekey

An authenticated UDP port or address change under the same keys needs
no service action. Temporary loss of a route counts as packet loss.
The remote endpoint must still be reachable. The commands do not discover
a peer after both public addresses change or switch UDP address families.

A new handshake changes the binding covered by the signed request. Each
endpoint is both a [prover](../shellguard-client/src/continuity.rs) and
a [verifier](../shellguard-server/src/handover.rs). The two directions
have independent IDs, keys, epochs, and receipts. Anyone holding a
verification key can create a proof for that direction. Both endpoints
are trusted with these secrets for this operation alone.

1. Pause the relay or file transfer on a changed or missing send binding.
   Discard queued IP packets in both directions. Keep the same interface,
   TCP sockets and buffers, host sockets, dial ledger, partial file, and
   original deadline. A listening kernel can still queue connections.
   The application performs no new accept, backend dial, or publication
   while paused.
2. Run the existing [handover](PROTOCOL.md#handover) in both directions
   over V0.1 datagrams. Private IP stays paused throughout. Each side
   proves continuity with the key it received, and verifies the peer
   with its own issued key. Record the move before returning `Moved`.
   Reject an acknowledgment alone. The device peer can echo a nonce
   without holding a service secret.
3. [Resume](../shellguard-network/src/continuity.rs) only after verifying
   the peer's move and receiving a matching receipt for our proof on the
   actual sending binding. TCP retransmits outstanding bytes. An exact
   proof retry can recover a lost receipt even after local resumption.
   A second rekey can use the existing two-predecessor rule independently
   in each direction. Epochs need not agree across directions.
4. A pause has a single 30-second budget across retargets and cannot
   extend the local lease or certificate validity. Excess ambiguity,
   timeout, or cancellation ends the run. The host application and TCP
   timeouts still apply. There is no reconnect, backend redial, or
   automatic repeat of a file operation.

## Verification and limits

```sh
cargo test --locked -p shellguard --no-default-features --features tokio --test tokio
cargo test --locked -p shellguard-network
cargo test --locked -p shellguard --all-features --test loopback network::
cargo test --locked -p shellguard-protocol --features network network::proofs
cargo test --locked -p shellguard-protocol --features network auth::service
```

The following slower tests rebind a UDP proxy, wait for a real periodic
rekey, then send fresh bytes both ways on the original host sockets. The
backend must see no second dial. Allow about two minutes.

```sh
cargo test --locked -p shellguard --all-features --test loopback \
  survives_roaming_and_periodic_rekey -- --ignored
```

The [Kani checks](KANI.md#private-tcp-services) cover the decisions used
by the adapter. Tests inject loss, reorder segments, drop a FIN, and deliver
a V0.1 input datagram on the same peer. They also exercise both real
binaries, lose welcomes and move receipts, rekey after either an
unconfirmed proof or a lost acknowledgment, and withhold one side's proof.
A file test rekeys after the first 16 KiB reach disk and checks the final
contents. The [async tests](../shellguard-network/src/transfer/tests.rs)
exercise a lost handover receipt, a write finishing on an unlinked inode,
lease expiry without a file wake, an early publication reply, and
replacement of path names after selection.
There is no live PTY sharing this service listener.

Use one trusted authority domain per peer. A paired device can consume
setup resources before service authorization. The process owns its keys
and host sockets. Keep untrusted shells under a different UID. This mode
does not implement privilege-separated dispatch, interactive scheduling,
or tailnet identity. See the
[forwarding proposal](FORWARDING.md) for those deployment decisions.
