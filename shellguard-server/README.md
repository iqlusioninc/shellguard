# shellguard-server

A `no_std` server for [ShellGuard Protocol V0.1](https://github.com/iqlusioninc/shellguard/blob/main/PROTOCOL.md).
The state machines use `alloc` and re-export `shellguard-protocol` as
[`protocol`]. The [`sgd` daemon](https://crates.io/crates/sgd) supplies
sockets, clocks, randomness, certificate checks, account policy, and workers.

## Driving a server

Use one [`login::Login`] and [`handover::Handover`] per paired peer. Carry the
authenticated binding with each received datagram and through any deferred
work. Use a fixed monotonic origin for elapsed time and a separate Unix
clock for certificate validity.

1. Expire stale exchanges, then pass the original payload and its parsed
   message to [`login::Login::receive`]. Record a challenge only after
   transmission on the receiving binding succeeds.
2. On [`login::Action::Verify`], verify the complete certificate and proof for
   that account, request, and binding. Complete the pending decision with
   [`login::Login::finish`]. Recheck current authorization and the reply
   binding before dispatch. Resolve a repeated welcome against the live
   attachment before sending it.
3. Check the attachment ID, epoch, and approved transport binding before
   routing job traffic. Commit a move only after verification against the
   current attachment. A move preserves the job and stream offsets.

## Commands without a terminal

Disable default features to omit terminal synchronization. Implement
[`pipe::Process`] with nonblocking reads, writes, EOF, exit reporting, and
cancellation on drop. The process can be an application-owned operation.
[`pipe::Job`] checks the argument bytes against the authorized command before
invoking the launch callback. Dropping a running job must stop its work.
See the [in-memory client and server test](https://github.com/iqlusioninc/shellguard/blob/main/shellguard-server/tests/streams.rs)
for short writes, retransmission, and completion.

The default `terminal` feature adds session selection, ordered input, idle
expiry, and final screen handling. The host provides the PTY and emulator.
In `sgd`, that emulator is `vt100`.

Licensed under Apache-2.0 or MIT, at your option.
