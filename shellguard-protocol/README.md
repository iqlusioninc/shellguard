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
provides the message codec, proof fragmentation, acknowledged screen
state, and ordered byte streams. Each binary owns its I/O and session policy.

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

This experimental API implements [ShellGuard Protocol V0.1](https://github.com/iqlusioninc/shellguard/blob/main/PROTOCOL.md).
Use matching builds at both ends. The `test-driver` feature is for the workspace's
loopback tests. Leave it disabled in applications.

See the [protocol overview](https://github.com/iqlusioninc/shellguard#how-it-works)
and [design notes](https://github.com/iqlusioninc/shellguard/blob/main/DESIGN.md)
for the packet format, trust boundaries, and deployment limits.

Licensed under Apache-2.0 or MIT, at your option.
