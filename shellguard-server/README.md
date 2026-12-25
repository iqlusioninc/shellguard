# shellguard-server

Build a server for [ShellGuard Protocol V0.1](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md)
with `no_std` and `alloc`. Call these state machines from your own event
loop. The [`sgd` daemon](https://github.com/iqlusioninc/shellguard/tree/main/sgd/src)
shows how to supply sockets, clocks, randomness, certificate checks, account
policy, and workers on Unix. The wire types are available under [`protocol`].

## What survives a disconnect?

Suppose a laptop moves from Wi-Fi to a phone hotspot during a build.
The shell can keep running on the server even if the laptop has to log in
again. Keep these pieces of state separate.

| State | What the listener remembers | When it changes |
| --- | --- | --- |
| Transport binding | Which WireGuard handshake carried this message | A new handshake changes the binding. A new address alone need not. |
| Login | A challenge, proof in progress, and short-lived decisions | Each signed operation has its own attempt. A retry can recover a lost reply. |
| Attachment | The viewer's grant, ID, handover key, binding, and epoch | A verified handover updates the binding and epoch. A fresh resume issues a new attachment. |
| Work | A running shell and screen, or a command and its byte streams | The host can retain work after the viewer leaves, subject to deadlines and cleanup. |

The listener checks the user's grant on each operation. Device pairing
gets a packet to this point. A job name only selects which work to ask for.

## Drive one turn of the listener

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
   binding before dispatch. Cache the result with [`login::Login::record`]
   before replying. [`login`] walks through a lost challenge.
3. Check the attachment ID, epoch, and approved transport binding before
   routing job traffic. Commit a move only after verification against the
   current attachment. [`handover`] follows a move whose acknowledgement
   goes missing.
4. Poll workers and timers even on a quiet network. Keep reading terminal
   output, collecting any bytes left in a pipe after the child exits, and
   checking deadlines.

## Commands without a terminal

Disable default features to omit terminal synchronization. Implement
[`pipe::Process`] with nonblocking reads, writes, EOF, exit reporting, and
cancellation on drop. The process can be an application-owned operation.
[`pipe::Job`] checks the argument bytes against the authorized command before
invoking the launch callback. Dropping a running job must initiate cancellation.
See the [in-memory client and server test](https://github.com/iqlusioninc/shellguard/blob/main/shellguard-server/tests/streams.rs)
for short writes, retransmission, and completion.

## Interactive shells

The default `terminal` feature adds session selection, ordered input, idle
expiry, and final screen handling. The host provides a pseudo-terminal
(PTY) for each shell and an emulator to track the screen. In `sgd`, that
emulator is [iq-vt100](https://github.com/iqlusioninc/shellguard/tree/main/iq-vt100). See the
[session example](https://github.com/iqlusioninc/shellguard/blob/main/shellguard-server/src/session.rs)
for what happens if the PTY accepts just two bytes of a three-byte command.

## Experimental jobs

Use [`jobs::Window`] on a dedicated jobs listener to remember one submission
even after its result is gone. The [`jobs`] example retries a shell request
without creating a second shell. Commands have an extra step. A signed
reservation and a complete upload still need a separately signed start.
An optional reader can use [`jobs::Window::status`] to ask for a summary
without receiving output or an attachment.

Licensed under Apache-2.0 or MIT, at your option.
