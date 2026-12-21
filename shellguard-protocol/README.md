# shellguard-protocol

[![Crates.io](https://img.shields.io/crates/v/shellguard-protocol.svg)](https://crates.io/crates/shellguard-protocol)
[![Documentation](https://docs.rs/shellguard-protocol/badge.svg)](https://docs.rs/shellguard-protocol)
[![CI](https://github.com/iqlusioninc/shellguard/actions/workflows/shellguard-protocol.yml/badge.svg?branch=main)](https://github.com/iqlusioninc/shellguard/actions/workflows/shellguard-protocol.yml)
[![MSRV](https://img.shields.io/crates/msrv/shellguard-protocol.svg)](https://github.com/iqlusioninc/shellguard/blob/main/Cargo.toml)
[![License](https://img.shields.io/crates/l/shellguard-protocol.svg)](https://github.com/iqlusioninc/shellguard#license)

The shared Rust library for the [ShellGuard client](https://crates.io/crates/shellguard)
and [daemon](https://crates.io/crates/sgd). Both endpoints use it to exchange
WireGuard datagrams, authenticate a user with an OpenSSH certificate, and
synchronize a terminal across network changes.

This crate wraps [iq-sanstun](https://crates.io/crates/iq-sanstun) and
provides the message codec, login transcript, proof fragmentation,
handover, and ordered byte streams. The
[client](https://docs.rs/shellguard-client) and
[server](https://docs.rs/shellguard-server) libraries drive these operations.

Start with [one shell on two networks](https://github.com/iqlusioninc/shellguard/blob/main/docs/TOUR.md)
for the story behind the protocol. In rustdoc, open [`Peer`] to run
both ends of a handshake and a ping with no sockets. Then follow one
request through these types.

| Question | Read |
| --- | --- |
| Which handshake carried these bytes? | [`Peer::receive`], [`Packet`], and [`Peer::transmit`] |
| How do the bytes become a request? | [`parse`], [`Msg`], and [`SessionRequest`] |
| How can a login proof span many packets? | [`proof`] |
| Can this attachment continue after a rekey? | [`Scope`] and [`handover`] |
| Which state can a returning viewer skip? | [`Request`] and [`Chunk`] |
| Which bytes must a program keep? | [`pipe`] |
| What if the submitting client disappears? | [`jobs`] and the [one-operation design](https://github.com/iqlusioninc/shellguard/blob/main/docs/JOBS.md) |

## Feature selection

The default features are `std` and `terminal`. With both disabled, the
protocol uses `core` and `alloc`. The V0.1 message layout stays the same in
every build.

- `std` adds the Unix UDP adapter, filesystem key handling, OpenSSH
  certificate verification and signing, and local account lookup.
- `terminal` adds the screen history and viewer. It works without `std`.
- `ml-kem` enables the experimental X25519 + ML-KEM-768 handshake with
  or without `std`. Pass `HandshakeProtocol::TailscaleHybrid` to
  [`Peer::new_with_protocol`] or `Link::new_with_protocol` on both ends.
  [`Peer::new`] and `Link::new` always select standard WireGuard.
  ShellGuard sends each hybrid initiation in two 695-byte UDP payloads.
  Queue each emit callback as a separate datagram. The receiver retains
  at most four incomplete initiations for up to two seconds each.
  Both peers must support this framing.

Size UDP buffers for [`MAX_DATAGRAM`], 1,196 bytes with `ml-kem` and 1,184
without it. If the socket API silently truncates, receive into
`MAX_DATAGRAM + 1` bytes and drop oversized packets. The application
payload limit stays unchanged.

## Driving WireGuard

Use [`Peer`] for a single paired device. Supply static keys, an independent
random seed, and the current [`Timestamp`]. Call [`Peer::connect`] on the
client. Advance the transport with [`Peer::tick`] before processing traffic
and on the next [`Peer::deadline`], even during silence. The emit callback
receives a UDP datagram and its destination. Copy the datagram before
returning if the network stack needs it later.

Pass a complete UDP datagram to [`Peer::receive`]. Keep its returned binding
with the plaintext through [`parse`] and any deferred work. Use that exact
binding for [`Peer::transmit`] when replying. A binding change requires a new
login or a confirmed handover, depending on the operation. The Unix
`Link` adapter drives the same transport with a nonblocking UDP socket.

## Selecting a session

Starting a new shell and resuming one are distinct requests. A name selects
the shell. The login signature covers both the operation and the selection.

```rust
use shellguard_protocol::{Selector, SessionName, SessionRequest};

let name: SessionName = "build".parse().unwrap();
let start = SessionRequest::New(Some(name));
let resume = SessionRequest::Resume(Some(Selector::Name(name)));

assert_ne!(start, resume);
assert!("42".parse::<SessionName>().is_err());
assert!(matches!("42".parse::<Selector>(), Ok(Selector::Number(_))));
```

## Command streams

The `pipe` module provides the argument encoding and bounded retransmission
and reassembly queues for stdin, stdout, and stderr. `SessionRequest::Exec`
binds the argument digest and runtime budget to the login. A separate
`SessionRequest::Recover` selects retained output by job name and byte
offset. It cannot start a new process.

## Compatibility

This experimental API implements [ShellGuard Protocol V0.1](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md).
Use matching builds at both ends. The `test-driver` feature is for the workspace's
loopback tests. Leave it disabled in applications.

See the [protocol overview](https://github.com/iqlusioninc/shellguard#how-it-works)
and [design notes](https://github.com/iqlusioninc/shellguard/blob/main/docs/DESIGN.md)
for the packet format, trust boundaries, and deployment limits.

Licensed under Apache-2.0 or MIT, at your option.
