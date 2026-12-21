# Exercise Linux privilege separation in a disposable VM

The [Rust test driver](../examples/privsep/vm.rs) runs the
[Linux privsep implementation](../../docs/PRIVSEP.md#linux-privsep)
against the real `sg` and `sgd` binaries on loopback. It mounts two devpts
instances, starts transient system services, stops processes and kills
one listener. **Use a fresh, isolated guest and discard it afterwards.**
Never run this fixture on a workstation or a deployed host. It leaves
test accounts and keys in the VM. Only the fixture and system manager
need root. Every ShellGuard process runs under an unprivileged UID.

## Run it

Build the binaries as an unprivileged user in the source checkout.

```sh
cargo build --release --workspace --bins --example privsep --locked
```

Copy `target/release/sg`, `target/release/sgd` and `target/release/examples/privsep`
to a root-controlled staging directory in the guest. Use binaries built
for the guest's architecture and libc. The tested guest used Linux 6.12,
systemd 257 as PID 1, cgroup v2, procfs, `setpriv`, Bash, OpenSSH's
`ssh-keygen`, `mount`, `stty`, and local account tools. The guest needs
loopback, a working clock, and `/dev/ptmx` pointing to `pts/ptmx`. Leave
UDP ports 51701 and 51702 free. Start with no `sglab-*` accounts or units.

In that guest, run this once as root from the staging directory.

```bash
set -euo pipefail
install -o root -g root -m 0755 sg sgd privsep /usr/local/bin/
for u in sglab-client sglab-guard-a sglab-guard-b sglab-job-a sglab-job-b \
         sglab-timer-a sglab-timer-b; do
    groupadd "$u"
    useradd -m -g "$u" -s /bin/bash "$u"
done
for u in a b; do groupadd "sglab-tty-$u"; done
/usr/local/bin/privsep vm
```

Check the driver's exit status and the final report that the first
account resumed its shell and that staged results survived worker teardown.
The test deliberately mismatches the
listener and worker policy in both directions, kills one listener and
triggers a monitor watchdog failure.
Systemd reports failures for these units. Start the driver with
`no_new_privs` unset so it can test both policies. The driver refuses
to reuse an existing `/run/sglab`.

## What the fixture provisions

For each account the driver creates a separate client configuration, CA,
device pair, subject key, listener UID, login UID, monitor UID, private
devpts mount and dedicated supplementary group. It starts three units via
`systemd-run`. **These commands require two preconnected socket pairs.**
Running them in a terminal will fail. The manager invokes the helper
commands directly. Only `privsep` appears in the listener's public help.

```sh
sgd --config-dir "$keys" --listen "$addr" privsep \
    --login "$job" --subject "$subject" --tty-gid "$gid" --monitor "$timer"
sgd slot-monitor --listener "$guard" --max-seconds 145
sgd slot-worker --listener "$guard" --tty-gid "$gid"
```

* The first unit runs as `$guard`. Its private directory contains the
  server key, peer pin and user CA. The subject is the SHA256 fingerprint
  of the certified **user public key**, as printed by
  `ssh-keygen -lf id_ed25519.pub`. The monitor runs as `$timer` and the
  worker as `$job`. All primary groups are private. Only the listener
  and worker share `$gid` and a private devpts mount with slave mode `0600`.
* The listener's stdin connects to worker stdin. Its stdout connects
  to monitor stdin. The listener takes both sockets and replaces the
  standard FDs with `/dev/null`. Enable `SO_PASSCRED` at both ends of
  both `AF_UNIX` `SOCK_SEQPACKET` pairs before any send. All three units
  share the host PID, user and time namespaces. The listener completes
  both registrations before opening its UDP socket.
* Use `BindsTo=` and `After=` on the worker for **both** the listener and
  monitor. Bind and order the monitor after the listener. Set
  `WatchdogSec=4s`, `WatchdogSignal=SIGKILL` and `NotifyAccess=main`
  on the monitor. Keep the manager's stop authority outside all three
  units. The fixture uses `RuntimeMaxSec=150s`, `TimeoutStopSec=1s` and
  `KillMode=control-group`. Do not enable restart or cgroup delegation.
* By default all units get `NoNewPrivileges=yes` and an empty capability
  bounding set. For the opt-out test, the listener and worker get
  `--no-new-privs=false`. Only the worker unit gets `NoNewPrivileges=no`.
  The listener and monitor must retain the bit. The fixture checks every
  role and never runs an elevated job.
* The default 24-hour timeout exceeds the fixture's 145-second lifetime.
  The listener refuses that reservation before `Welcome`, leaving the
  worker available for a shorter command such as
  `sg host --timeout 30 -- true`. After validating the arguments the
  listener spends the slot before arming the timer. The acknowledgment
  and worker launch share a two-second budget, further limited by the
  absolute deadline. A lost launch response can mean the command ran.
  Never replay it automatically. A fresh slot requires manager action.

## What to check

1. A different key certified by the test CA cannot list sessions, before
   or after a shell exists. A detached shell still occupies the only slot.
   A second shell request should suggest listing and resuming shells.
2. Both accounts can own a shell named `lab` on their own `/dev/pts/0`.
   Check slave owner, group and mode, device and inode on reopen, job
   control, resize and retained shell state. Check the shell's own
   `NoNewPrivs` before detach and after resume under both policies.
   A fresh challenge and response traverse the reopened FD in both
   directions. The second account must be denied access to the first
   slave. Jobs cannot open either service key.
3. Request the default timeout. Require an explicit refusal and run a
   shorter command on the same listener. Check the expected UID, standard
   FDs, empty capabilities and `NoNewPrivs: 1`. Check stdin, stdout,
   stderr and exit code 23. Repeat with the opt-out and require bit zero.
   On a fresh slot, require a nonexistent program to return 127.
   In ordinary mode, check the listener, the shell itself and the final
   command after private helper execs. Require an inherited restriction
   to defeat an opt-out on the ordinary listener and both worker paths.
4. Stop the second worker, command and descendant, then kill only their
   listener. Require the worker cgroup to disappear or report
   `populated 0`. Retain the original invocation ID and open
   cgroup directory through the check.
5. Repeat with a seven-second command timeout and a healthy listener.
   Require the timer to fire, the original worker group to empty and the
   same listener to answer an authenticated inventory request. Repeat
   with the listener stopped too, resuming it only after teardown. In
   both cases let the old attachment go quiet, recover at stdout offset
   five and require exit 124 without repeating the `ready` prefix.
6. Stop the monitor and the worker group during a 50-second command.
   Require a manager watchdog failure and early cleanup while the
   listener remains healthy. Resume the first shell and read its variable.
7. Run two fresh listeners with `--jobs` before `privsep`. Refuse the
   default timeout with guidance to shorten it and reuse the unclaimed
   operation for a short command. Enroll a status reader on each listener.
   It must see `pending` before start and `complete` after collection ends,
   but cannot prepare, inspect or discard.
   Check an explicit launch failure on one listener and stop a running job
   with unread output on the other. Wait for the original worker cgroup to
   empty before repeating Start and recovering the result. Expect 127 for
   the missing executable and 255 with the retained prefix for the stop.

This fixture tests one manager configuration. It gives the client the
disposable CA and uses service-owned test keys. Neither arrangement is
deployment guidance. The test driver verifies cleanup. Reconciliation
inside a long-lived service, policy invalidation and parser isolation remain
[open design work](../../docs/PRIVSEP.md#linux-privsep).

## Smaller experiments

Run these as an ordinary user. Only the last needs a service manager.

```sh
cargo run --locked -p sgd --example privsep -- accounts
cargo test --locked -p sgd --example privsep
cargo test --locked -p shellguard --test loopback independent_listeners_keep_named_jobs_separate
cargo run --locked -p sgd --example privsep -- supervision
```

* The account model tests all 15 mixed enrollments, pending retries,
  stale generations, dispatch, startup loss, access and job deadlines,
  coordinated revocation and restart. It assumes authenticated channels,
  synchronous registration and trusted manager evidence. It models one
  pending exchange and `New` per account. It omits the wire proof,
  post-commit receipt cache and rekey state.
* The loopback regression uses two real V0.1 listeners on one UID.
  It checks issuer rejection and concurrent commands with the same name.
* The supervision experiment requires a Linux systemd user manager
  and readable cgroup v2. It checks two sleeping process pairs in units
  with five- and thirty-second runtime limits. The original invocation
  must time out and its pinned cgroup must retire while the sibling
  stays active. This measures same-UID manager behavior in isolation.
