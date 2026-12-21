# shellguard-client

Drive a [ShellGuard Protocol V0.1](https://github.com/iqlusioninc/shellguard/blob/main/PROTOCOL.md)
client from your own event loop. This `no_std` library requires `alloc`.
It re-exports `shellguard-protocol` as [`protocol`]. The
[`sg` executable](https://crates.io/crates/shellguard) supplies UDP, a
clock, randomness, SSH credentials, a terminal, and local file descriptors.

## Starting a command

Disable default features for a pipes-only client. Keep the encoded argv
prefix until login succeeds. Only the digest, size, job name, and deadline
budget travel in the signed command request.

```rust
use core::time::Duration;
use shellguard_client::{
    login::Login, pipe::Streams,
    protocol::{Id, SessionRequest, pipe::Command},
};

fn prepare(attempt: Id, now: Duration) -> anyhow::Result<(Login, Streams)> {
    let id = "build".parse().unwrap();
    let (command, header) = Command::encode_bytes(id, &[b"cat"], 60)?;
    let request = SessionRequest::Exec(command);
    let login = Login::new(attempt, (0, 0), request, now)?;
    Ok((login, Streams::new(request, header)?))
}
# prepare([1; 16], Duration::ZERO)?;
# Ok::<(), anyhow::Error>(())
```

1. Supply a fresh random attempt ID and elapsed time since a fixed monotonic
   origin. Drive [`login::Login::transmit`] on every turn. Pass each outgoing
   message and its requested binding to [`protocol::Peer::transmit`].
2. Pass each parsed reply and its actual receive binding to
   [`login::Login::accept`]. The signer supplies the certificate and SSHSIG
   over [`protocol::proof::message`]. Keep the welcome key with its attachment.
3. After admission, use [`pipe::Streams::pump`] to send input and polls.
   Check both the binding and attachment scope before passing a reply to
   [`pipe::Streams::receive`]. Report completed local writes with
   [`pipe::Streams::written`]. A queued write cannot advance an acknowledgment.
4. Suspend application traffic during a rekey. Drive [`continuity::Handover`]
   until it confirms the new binding and epoch, then resend outstanding
   bytes from the same streams.

The default `terminal` feature also supplies terminal input, repaint, and
detach state. The application handles local rendering and terminal modes.

Licensed under Apache-2.0 or MIT, at your option.
