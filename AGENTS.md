# ShellGuard

## CLI conventions

- Align the syntax and behavior of shared options with OpenSSH wherever practical.
  Check the OpenSSH ssh(1) manual before assigning a short option. Cover the
  behavior in clap tests and describe intentional differences in the README.
- Use `sg [options] [user@]host` for interactive login. Keep `-i` for an identity
  file, `-p` for the port, and the default `-cert.pub` certificate lookup.
- Start a new shell by default. Follow GNU Screen's convention for `-S`
  (`--session`) and `-r` (`--resume`). OpenSSH uses `-S` for a control socket.
  ShellGuard uses it to name a new shell or select a detached one with `-r`.
  Reserve `-x` for future shared attachments.
- Never replace a live attachment or silently create a shell on a failed
  resume. If `sg -r` matches multiple shells, show the choices and fail.
  Keep `sg sessions` authenticated and usable without a terminal.
- Apply the same 24-hour idle timeout to named and anonymous shells.

## Workspace

- Keep the Unix login adapters in `shellguard` (binary `sg`) and `sgd`
  (binary `sgd`). Only the daemon creates login PTYs. Share the optional
  Unix service adapter in `shellguard-network`. Keep the endpoint state
  machines in `shellguard-client` and `shellguard-server`, and sanstun and
  common wire types in `shellguard-protocol`. Windows counterparts live in
  `windows.rs` files beside them.
- Keep every Win32 call in `shellguard-winpal`, the only crate that allows
  `unsafe`. Expose safe functions, with a safety comment on each block.
- Keep Tokio in host adapters. Use the same `shellguard::tokio` drivers in
  `sg` and embedded clients. Keep local approval, credentials and device I/O
  with the host. Race readiness hints only. Recheck the binding and scope
  before input or disclosure. Never race an effect against a wakeup.
  Share datagram handling through `shellguard-network`. Check the library
  without CLI or service features. Keep both endpoint state machines
  runtime-free.
- Prefer readiness notifications and explicit deadlines over periodic polling.
  Sleep until something can make progress. Reschedule unfinished work
  immediately when a processing budget is exhausted.
- Keep one listener in charge of the peer, grants, jobs and outgoing
  replies. Exercise local progress with a silent network, backpressure,
  and cancellation of a pending wait. A transport adapter only handles
  opaque datagrams.
- Keep ambient file selection in the host. Pass `cap-async` one open
  directory, one literal leaf and the original worker check. Keep final
  publication and the live binding check together on the owner thread.
- Keep the protocol and both endpoint libraries usable with `no_std` and
  `alloc`. Accept time, entropy, and I/O from the host. Test the pipes-only
  build and the `terminal` feature on a bare-metal target without the Unix
  binaries.
- Read [PROTOCOL.md](docs/PROTOCOL.md) before changing the wire format or session
  state machines. Update the specification and its test vectors alongside
  changes to encodings, authentication, delivery, or recovery.
- Call the protocol **ShellGuard Protocol V0.1**. Keep the fixed header
  and transcript encodings in [PROTOCOL.md](docs/PROTOCOL.md) distinct from
  the name. Describe alternatives by their design and tradeoffs. Preserve
  grant checks, epoch transitions, retries, and recovery tests when
  comparing proofs. Do not add negotiation or fallback.
- Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
  --all-features --locked -- -D warnings`, `cargo test --workspace --locked`,
  and `typos`. Run interactive tests as an unprivileged user with ssh-keygen.
- Pin external actions by commit hash. Use Linux for the MSRV. If macOS CI
  returns, keep all native checks in one stable job per pull request.
- Read [NOTES.md](docs/NOTES.md) for the deployment and protocol rationale.
  Keep shipped behavior in [README.md](README.md) and proposed security
  boundaries in [DESIGN.md](docs/DESIGN.md) distinct.

## Use the network inside WireGuard

- Design ShellGuard to terminate Tailscale connections and act as an
  access control proxy. Authenticate the caller and authorize the specific
  service before opening a backend connection. Keep access to one service
  independent of shell access and general network reachability.
- Use the network inside WireGuard to multiplex connections. SSH-style
  channels are an antipattern for ShellGuard because they duplicate work
  the network stack already does. Keep OpenSSH's familiar command-line
  interface and let TCP and UDP carry the traffic.
- At layer 3, carry IP packets. Let TCP manage connection state, flow
  control, retransmission, and half-close. Keep service authorization,
  expiry, and revocation in ShellGuard. Addresses and ports select a
  service. They never grant access to it.
- Drive the Unix network adapter from descriptor readiness and the earliest
  protocol or policy deadline. Wake the selector on cancellation. Preserve
  readiness across backpressure and handover, and reschedule unfinished
  work after each bounded turn. Avoid fixed sleep intervals in the I/O loop.
- Race readiness waits only. Once handover begins, finish it or end the
  service. Keep publication and network authority with the owner. Test
  cancellation while a blocking write is still running.
- Start with `-L` and `-R` by exchanging which end listens and which
  connects. Use `-D` as the design test. Adding a SOCKS service should
  require no changes to packet delivery. A single file needs one TCP
  connection and a result confirming publication.
- See [Forwarding](docs/FORWARDING.md) for the proposal. Preserve ordinary
  V0.1 wire behavior and the existing terminal, pipe, and job recovery
  semantics.

## Authenticate the user and authorize each operation

**Callers mediate delegation. ShellGuard enforces the grant.**

A caller proposes one operation. Narrow it to what both endpoints allow
under the verified credentials and local policy. Each host chooses its
own resources. A peer approved to upload a file cannot choose the
destination path. A caller that promises a narrower choice must bind it
before handing off the operation. Keep open capabilities out of mutable
CLI options. Test that changing the request cannot redirect a selection
or extend its lifetime.

- On a fresh network connection the client authenticates the server solely
  through the pinned WireGuard responder key. The server checks the client's
  signed request and certificate against its user CA pin and local policy.
  Reuse the existing SSH identity and CA verifier. Leave connection state,
  flow control, and retransmission to TCP.
- Extend the existing [object-capability design](docs/AUTHORITY.md#network-service-admission)
  with a verifier for each operation. Avoid a general authorization framework.
  Return typed evidence binding the operation, account, certificate, fresh
  challenge, attachment IDs, and actual handshake. Verifying the same proof
  twice can produce two evidence values. Neither can perform I/O.
- Only the adapter that owns the live connection may turn that evidence
  into a local capability. Check the binding and deadline, then narrow the
  approved operation to this host's role. Keep the connection, local action,
  and any local path together. Consume the capability at dispatch without
  accepting replacement arguments. Test that callers cannot construct,
  redirect, clone, or reuse it.
- Preserve independent checks for shell access, jobs, forwarding, upload,
  and download. A service-only certificate must work without a PTY and
  must confer no shell, command, or job authority. Test both directions
  of separation. Never infer permission to transfer files from forwarding.
- For service-only credentials, issue exactly one principal such as
  `shellguard-network:alice` and only the required extensions. Reserve
  scoped principals across all login services that trust the CA. OpenSSH
  can run commands without a PTY. See [deployment guidance](docs/NETWORK.md#service-only-certificates).
- Require explicit server approval of the direction and numeric endpoints
  even with `permit-port-forwarding`. OpenSSH commonly issues this extension
  by default. Require local consent on the client for reverse forwards.
  Each operator selects local file paths. A peer cannot choose a path.
- Keep any future [packet filter](docs/FORWARDING.md#future-packet-filters)
  subordinate to the service grant. A filter may drop admitted packets.
  It cannot authorize a destination or extend the grant.
- On rekey, use the existing `HandoverKey`, client continuity prover, and
  server handover verifier. Pause service effects until both directions
  confirm the current sending binding. Carry the original operation, socket
  state, dial history, certificate validity, lease, and revocation state
  through the pause. A handover never renews authority.
- Keep network services opt-in at build time and invocation time. Verify
  default builds and feature-enabled builds independently.

## Preserve terminal authority through the last effect

**Authority follows object identity. Resolve names at admission, retain
authority on the selected object, and make destruction revoke outstanding
access. Reusing a name must never resurrect authority.**

- Keep the PTY, driver, pending input and screen state under the
  [terminal owner](sgd/src/server/terminals.rs). Pass a new handler only
  the operation it needs. Never recover a terminal from a saved name,
  number, vector index or file descriptor number.
- Use the same ordered input queue for every writer. Check the driver at
  each write and the viewer at each release. Only verified handover can
  carry a pending suffix to another binding. A fresh driver starts empty.
- Add [compile checks](sgd/tests/authority.sh) and an effect test. Suspend
  after approval, retire the object, reuse its labels, then deliver the
  old work. Check the actual write and reply boundaries with the same
  subject and a different one. Keep a successful control.
- When changing the [lifetime rule](docs/AUTHORITY.md#terminal-lifetimes),
  review the independent Shikaku policy, its Kani comparison and the
  reachable covers in `scripts/kani.sh` together.

## Write Shikaku policies in the high-level syntax

Use only Shikaku's named syntax for new or revised policies. Start with
[the terminal policy](shellguard-server/tests/shikaku/terminal.shk).
A reviewer should be able to read the decision before looking at the
Rust harness. Write `require current.generation == approved.generation;`
and keep VM slot numbers in `entry`. Use distinct types for quantities
that must never be compared.

Keep the policy independent of the implementation. If a rule cannot be
expressed directly, extend Shikaku first. Never move the decision into
a Boolean supplied by the code under test.

Keep source in `.shk` and compiler output in `.shkc`. Rebuild with the
pinned compiler and compare the bytes before updating CI hashes. A
syntax-only change must preserve the program, slot mapping, and budget.

## Security boundaries

- Use [DESIGN.md](docs/DESIGN.md) when changing authentication, session policy, PTY
  handling, or the privilege model. Document any change to the trust model.
- Consult [PRIVSEP.md](docs/PRIVSEP.md) for the proposed fixed-UID services,
  OpenSSH policy sources, and revocation rules. Keep proposed deployment
  requirements separate from the wire protocol and shipped behavior.
- Require an authorized operation before allocating a PTY or exposing session
  metadata. Treat successful login receipts and attachment IDs as sensitive.
  Keep the authenticated reply path with each operation through dispatch,
  verification, caching, and teardown. Test overlap, retries, and rekey.
- Test PTY and terminal changes with untrusted output and resize sequences.
  Bound parser work and contain errors to the affected session. Test PTY
  handoff in both directions, including input left in the local TTY queue.
- Exercise issuer and subject algorithms independently. Keep the full
  file-based matrix, the external OpenSSH signature fixture, and real
  client/server login tests. Warn separately for classical issuers and
  subjects. Do not retry a composite as one of its components.
- Treat [iq-vt100](iq-vt100/README.md) as part of the daemon's trusted
  computing base. Keep the parser usable with `no_std` and `alloc`. Keep
  history generations, access decisions, and wire encoding in ShellGuard.
  Document grid and cursor invariants where they change. Test boundary
  cases with split input, resizing, and scrollback at capacity.
- Check parser changes against the daemon's history and per-session failure
  tests and the client's repaint grammar. Preserve the exact bytes of
  terminal recordings. Keep panic unwinding enabled while the daemon
  relies on it for parser containment.
- Keep the listener unprivileged. Review credential storage, child credentials,
  inherited descriptors, and job teardown together. Every copy of a PTY
  master grants access until it closes.
- Default Linux jobs to `no_new_privs`. Only explicit local service policy
  may opt out. Test both settings through PTY and pipe exec, including
  mismatched privsep units. Never let remote input or a retry set policy.
- In Linux `sgd privsep` the manager assigns the UID and the listener supplies
  the job descriptors. Reject an impossible `Exec` deadline before `Welcome`
  without spending the slot. Recheck the original deadline at dispatch.
  Never fall back to local spawn, retry an uncertain launch, or signal a
  PID reported by the worker. Exercise the
  [two-account test](sgd/tests/privsep.md) in a disposable VM when changing
  that boundary.

## Review rules learned from the spike

For each change, identify who authorized the operation, which channel may
carry the result, what proves success, and when the authority ends. The
examples below are failures from the original spike. [DESIGN.md](docs/DESIGN.md)
distinguishes fixes in this tree from proposed deployment requirements.

### 1. Keep the authorization context with the operation

- **A viewer's frame was encrypted for a different handshake.** Never infer
  authorization from a UDP address, a paired key, or whichever handshake
  happens to be current. Keep the receive path with deferred work and check
  the actual outgoing batch before encrypting every reply, including chunks.
  A shared router IP alone does not mean both clients receive a packet.
- **An attachment ID alone once allowed a PTY resize.** Require
  a live certificate, matching attachment ID, epoch, and approved
  binding before any session effect. Keep identifiers out of logs. Only
  a verified handover can change the binding. Preserve the granted role.
  A name or slot only selects a job. Test that a device key and control
  of the route alone confer no shell or inventory access.
- Run `cargo run --locked -p sgd --example authorization` when changing
  continuity. Keep the negative control. Give the other handshake the ID
  and the device key. Check both rejection there and progress for the
  original client after its old channel disappears. Track the local
  handshake, incoming binding, and actual send batch separately.
- Exercise `cargo test --locked -p shellguard --test rekey` as a non-root
  user. Cover same-binding roaming, a retry on the new binding, and
  both outcomes of an uncertain move followed by another rekey. Check
  the PTY witness and new screen as well as the epoch and ACK. Use unit
  tests with synthetic keys and bindings to check mismatches.
- Give each successful `New`, `Resume`, `Exec`, or `Recover` an independent
  random handover secret. Issue none for `List`. The ID and handshake hash
  are public context. Never derive the secret from them or reuse a tunnel key.
  Verify the full HMAC-BLAKE2s tag over the V0.1 handover transcript,
  including the purpose, marker, attempt, challenge, locally observed
  target, and claim header. Reject split handover proofs. Keep login
  fragmentation independent.
- Anyone who can read the MAC verification key can also create proofs.
  Review changes to that set as changes to authorization policy. Keep
  the secret out of copyable receipts, logs, debug output, test traces,
  and disk. Keep plaintext buffers short-lived and zeroize them on drop.
  An untrusted frontend's report of a handshake hash cannot substitute
  for trusted evidence of the actual transport batch.
- Recheck the certificate interval when applying a deferred grant. Test
  both endpoints with an injected clock. A monotonic attempt deadline
  cannot replace this check or a live authorization lease.

### 2. Review reliability changes as authorization changes

- **A fragment recovered a result from another login.** Never key assembly
  by attempt ID alone or a receipt by packet bytes alone. Require the
  attempt and binding throughout, plus exact completing bytes on retry.
  Cover loss, duplicates, reordering, roaming, and rekey separately.
- **A denial displaced a valid welcome.** Preserve the unconfirmed result
  separately. Never repeat a launch to resolve a lost ACK. Test a dropped
  welcome, an unrelated decision, and a successful retry with one PTY.
  Send the same secret from the unconfirmed attachment only on the
  original exchange within both the receipt and certificate lifetimes.
  Never regenerate it on retry or deliver it on a successor channel.
  Check the final input ACK after a lost close. Keep every cache bounded.
- **A launch failure decoded as a name collision.** A skipped variant
  mixed local receipt metadata into the postcard enum and shifted the
  decoder's variant numbers. Keep the local decision and wire messages
  separate. Round-trip every result, including failures, and check
  that the real client reports the right reason when launch fails.
- **Queued paste reached the invoking shell.** Backpressure leaves input
  outside application buffers. Restore the original terminal settings and
  discard unread input together. Exercise exit, detach, errors, and supported
  termination signals on a private PTY.
  Include refusal, timeout, and interruption before the welcome.
- Lose the proof and the ACK in separate runs, then rekey again before
  recovery. Preserve the exact outstanding operation across a move. A
  stale ACK must never release input on a third channel. Verify that a
  lost detach receipt cannot be mistaken for proof of job exit.

### 3. Give each kind of state its own lifetime

- Keep job dispatch, reader lifetime and result retention separate in
  jobs mode. A stop can leave unread output. Test a late stop after exit,
  a reader's local write failure, and a stale cancellation after recovery.
  Count handoffs at the worker boundary, including uncertain replies.
- **A detached session still had a recoverable welcome.** Retire the
  receipt on confirmation, detach, replacement, close, or timeout.
  Confirmation includes the first accepted session record or committed
  move. Keep the handover key through moves and retire it with the
  attachment. A surviving job gets a new key on resume. Test a late
  packet in the same receive batch as teardown. It must leave the next
  viewer, its sequence numbers, and its screen untouched.
- **An attachment kept working after certificate expiry.** A login-time
  check cannot enforce a live lease. Specify creation, expiry, revocation,
  and recovery for attempts, grants, transports, attachments, retained
  jobs, and process trees. Preserve the distinction between a 15-second
  quiet period, a 24-hour idle clock, and authorization to view or type.
- **Logout left descendants running.** Reaping a direct child says nothing
  about jobs that outlive it. Verify supervisor teardown separately from
  protocol close, including restart and explicit revocation.

### 4. Separate authority and contain failures

- **The shell could read the listener's key.** Filtering the environment
  cannot separate processes with the same UID. Keep network credentials
  outside the shell account. Audit inherited descriptors and every copy
  of a PTY master. Require distinct identities before wider deployment.
- **A failed exec still got a welcome.** A child handle proves allocation
  only. Require positive confirmation of the actual shell launch. Test a
  missing interpreter, an empty inventory afterward, and successful reuse
  of the same name on the same listener.
- **One parser failure closed unrelated shells.** Contain failure to the
  affected job. Check the sibling stays usable and cleanup timers progress.
  A panic guard cannot enforce a CPU budget or contain process aborts.
- Stop a worker during teardown. Check that other jobs and timers still
  progress. A startup timeout cannot bound a blocking wait in `Drop`.
  Stop the command's own worker too. Check the direct child independently
  after cancellation, deadline expiry, and worker death. A client result
  or an empty reaper queue cannot establish that the command stopped.
- Keep child waits under one owner. An error from `try_wait` cannot
  authorize a numeric signal. Test inherited `SIGCHLD` ignore and lost
  wait ownership. Interrupt startup while a short-lived child exits.
- Changing the spawn path can enable an implicit shell. Keep the
  executable text fixture without a shebang and require a launch failure.
  Check exact argv, independent EOFs and control descriptor isolation.

### 5. Validate data even after authenticating its source

- **Ordinary Unicode output crashed the emulator.** Test narrow and normal
  screens, wrapping, and resize. Budget work inside each read. Validate the
  whole repaint before writing to the local TTY. Reject unexpected terminal
  controls even when the pinned server supplied them.
- **Status printed a private key stored as a public pin.** A filename and
  valid base64 cannot establish key role. Check the opened file and compare
  decoded bytes before formatting. Test copies and links with both `status`
  and `show`, including diagnostics on stderr.
- **A paired peer could occupy the verifier.** Bound bytes, concurrency,
  and verification rate. Use unverified fields only for early rejection.
  Verify the signature on login and the MAC on handover. Recheck the
  grant before applying either decision.

Record what was measured, which build it covered, and what remains an
inference. Keep routing, confidentiality, integrity, and availability results
separate. Use small deterministic Rust transition tests for these rules.
