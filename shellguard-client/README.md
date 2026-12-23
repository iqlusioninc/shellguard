# shellguard-client

Drive a [ShellGuard Protocol V0.1](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md)
client from your own event loop. This `no_std` library requires `alloc`.
It re-exports `shellguard-protocol` as [`protocol`]. The
[`sg` executable](https://crates.io/crates/shellguard) supplies UDP, a
clock, randomness, SSH credentials, a terminal, and local file descriptors.

## Monitoring activity

Use [`activity::Activity`] to display terminal signals, owner inspections,
and restricted reader summaries. A program can ask for input through
its terminal. Only the owner inspection reports a job's exit and whether
collection finished normally. A summary marked complete cannot tell you
whether the job succeeded.

Keep a [`workflow::Run`] per sequential run. Feed it explicit step results
and byte offsets from the executor. Here a failed compile leaves the
counter at step two and skips packaging.

```rust
use shellguard_client::{
    protocol::pipe::{Exit, Output},
    workflow::{Completion, Phase, Run},
};

let mut run = Run::start("Firmware", &["Check", "Compile", "Package"], 512)?;
run.finish(1, Completion::collected(Exit::Code(0), [0; 2]))?;
run.append(2, Output::Stderr, 0, b"compile failed\n")?;
run.finish(2, Completion::collected(Exit::Code(1), [0, 15]))?;
assert_eq!(run.current().number, 2);
assert_eq!(run.steps().last().unwrap().phase, Phase::Skipped);
assert_eq!(run.log(2, Output::Stderr)?.bytes(), b"compile failed\n");
# Ok::<(), anyhow::Error>(())
```

When consuming a remote command, pass the complete, authenticated owner
inspection to [`workflow::Completion::from_owner`]. A process may exit
zero before a pipe fails. The interruption becomes the final outcome and
the observed exit stays available for diagnostics. A confirmed launch
refusal is final even though no child pipes were created. A real exit 127
can still be draining.

Reserve [`workflow::Completion::collected`] for a trusted local executor
that knows the final lengths. Associate results and logs with the correct
run, step and attempt before handing them to the model. A repeated result
must agree on the outcome and both lengths. Late bytes can fill the
reported intervals. They cannot extend them, even with zero retention.

The model retains bounded in-memory tails. It neither starts commands
nor sends a workflow to a server. Use [`protocol::workflow::Plan`] to
encode an ordered plan locally.

## Starting a command

Disable default features for a pipes-only client. Suppose you want to
pipe some bytes through `cat`. Keep the encoded arguments (`cat` followed
by a NUL byte) until login succeeds. The signed command request includes
their digest, size, job name, and deadline budget. The four argument bytes
themselves travel later, at the start of the input stream.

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

// Use a fixed attempt ID only for this offline exercise.
let (_login, _streams) = prepare([1; 16], Duration::ZERO).unwrap();
```

## Driving one turn of the event loop

Start the handshake once with [`protocol::Peer::connect`]. Drive the loop
when a datagram arrives, local I/O becomes ready, or a timer fires.
Use a fresh random attempt ID in a real login. Give each state machine
elapsed time from a fixed monotonic origin. Separately, [`protocol::Peer::tick`]
takes a nondecreasing UTC timestamp for WireGuard.

1. **Advance the transport.** Call `tick`, then [`protocol::Peer::receive`]
   for each incoming datagram. A handshake packet can produce a reply
   without any application message. For plaintext, retain its *binding*,
   the handshake hash identifying the channel that authenticated it.
2. **Drive login.** Decode replies with [`protocol::parse`] and give
   [`login::Login::accept`] each reply and its binding. The signer supplies
   a certificate and SSHSIG over [`protocol::proof::message`]. Call
   [`login::Login::transmit`] on every turn until you get a decision
   ([`login::Admission`]), including turns without arrivals.
3. **Drive the command.** On a command welcome, keep the key with the
   attachment and begin polling with [`pipe::Streams::pump`]. The first
   four bytes tell the server to run `cat`. Once [`pipe::Streams::can_read`]
   is true, read stdin. Its first byte goes at input offset 4. The first
   byte echoed on stdout has output offset 0. Follow the worked example
   in [`pipe`] to see how to acknowledge a short local write.
4. **Check the channel again.** For each incoming pipe message check its
   [`protocol::Scope`], its receive binding, and the current sending
   binding against the approved attachment before calling [`pipe::Streams::receive`].
   If a new sending handshake takes over, pause application traffic.
   Move the attachment with [`continuity::Handover`] before resuming the
   same streams.

On every send, let [`protocol::Peer::transmit`] check the required binding
against the batch that will encrypt the message. Here is the login side
of that interface. Supply a callback that sends one UDP datagram to the
given endpoint and reports whether it was sent.

```rust
use core::{net::SocketAddr, time::Duration};
use shellguard_client::{login::Login, protocol::Peer};

fn send_due(
    login: &mut Login,
    peer: &mut Peer,
    now: Duration,
    mut send_udp: impl FnMut(&[u8], SocketAddr) -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    login.transmit(now, |binding, message| {
        peer.transmit(&message, binding, &mut send_udp)
    })
}
```

## Other clients

- For a shell, the default `terminal` feature supplies `terminal::Terminal`.
  Your host validates complete repaints, writes them to the display, and
  restores terminal modes on exit.
- For the experimental [`jobs`] protocol, use [`protocol::parse_jobs`]
  and [`login::Login::refresh_query`] before accepting a query reply.
  Staging and starting a job are separate signed operations.

Licensed under Apache-2.0 or MIT, at your option.
