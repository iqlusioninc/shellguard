# RFC 0002: ShellGuard Protocol V0.2 Core Abstraction

> [!WARNING]
> **Draft Proposal — Not Implemented.** This RFC specifies a proposed wire
> protocol (**ShellGuard Protocol V0.2**, header `53 47 06`, marker `BE32(6)`).
> It does **not** alter shipped **ShellGuard Protocol V0.1** (`53 47 05`,
> marker `BE32(5)`) in [PROTOCOL.md](../../PROTOCOL.md). There is **no
> protocol negotiation or silent downgrade** between V0.1 and V0.2, or between
> different `AppKind` profile versions.

**Companion RFCs:**
[RFC 0001 (Session Kernel Architecture)](0001-session-kernel-architecture.md) ·
[RFC 0003 (Delegation, Sandboxes & Governance)](0003-delegation-and-sandboxes.md)

---

## 1. The Core Problem

Shipped ShellGuard V0.1 (`53 47 05`,
[shellguard-protocol/src/protocol.rs](../../shellguard-protocol/src/protocol.rs))
was engineered for a single user viewing one `200×80` text shell or one piped
command. Four concrete wire-level bottlenecks prevent it from carrying
GPU-accelerated surfaces or multi-attachment agent fleets:

1. **Hardcoded terminal framing & mutable selectors.** `Msg::Hello` carries
   `cols, rows`, PTY operations (`Input`, `Resize`, `Pull`, `Frame`, `Current`)
   occupy top-level `Msg`, and `Resume`/`Recover` select by name or slot number
   — which can silently alias a replacement job if a slot is reused between
   `List` and the next login.
2. **Single-attachment confinement.** A job admits only one live `Scope` at a
   time. A human cannot attach read-only (`-x`) to observe an agent's running
   job, nor take over interactively without tearing down sibling viewers.
3. **Throughput ceiling & single-class delivery.**
   [transport.rs](../../shellguard-protocol/src/transport.rs) encrypts one
   datagram per `sanstun` batch (`NonZeroUsize::MIN`) at a fixed
   `MAX_PAYLOAD = 1100` with no pacing;
   [display.rs](../../shellguard-protocol/src/display.rs) caps each pull at
   `8 × 960 B` (~7.6 KB/RTT, roughly 1.5 Mbps at 40 ms RTT); and PTY input is
   stop-and-wait (one record in flight). Simply lifting those caps without
   priority scheduling or binding checks would starve control/handover packets
   or risk encrypting queued bursts under a stale Noise handshake during rekey.
4. **Stateless input assumption.** PTY byte streams carry no persistent held
   state. Dropping Wi-Fi mid-chord on a GUI surface leaves modifiers, mouse
   buttons, or drags stuck down indefinitely.

---

## 2. Strategy: How V0.2 Flows From the Wire Constraints

Because V0.1 has no negotiation or fallback, V0.2 uses a disjoint header
(`53 47 06`) and transcript marker (`BE32(6)`). Every wire primitive below
flows directly from one of the four bottlenecks in Section 1:

| Wire Bottleneck | Design Decision | Resulting Protocol Mechanism |
| --- | --- | --- |
| **Hardcoded PTY framing & slot-reuse aliasing** | Separate control plane from app payloads and make job identity immutable | App-agnostic `Msg` with `Msg::Lane(Scope, LaneFrame)`, `OpenSpec`/`AppParams`, and `JobRef { id, gen }` ([Sections 3–4](#3-wire-framing-and-core-message-set)) |
| **Single-attachment confinement** | Freeze job limits at creation; isolate every viewer's `Scope` and `HandoverKey` | `JobCeiling` intersection, `Role` (`Driver`, `Observer`, `Controller`), atomic `Takeover`, and independent per-attachment handover ([Section 5](#5-multi-attachment-scope-roles-and-handover)) |
| **One-class stop-and-wait & 7.6 KB/RTT cap** | Multiplex four delivery semantics over one pacing, batched transport | `ReliableOrdered`, `StateSync`, `RealtimeFrame`, and `ByteStream` lanes ([Section 6](#6-multiplexed-delivery-lanes-inside-a-scope)); strict P0–P4 scheduler, congestion control, binding-checked `sanstun` batching, and DPLPMTUD ([Section 7](#7-transport-scheduler-congestion-control-batching-and-mtu)) |
| **Stuck GUI modifiers & drags on disconnect** | Track held input state explicitly and bound silence | `input_epoch`, held-state bitmap on handover, server-side deadman release, and client uncapturable escape chord ([Section 8](#8-profile-instantiations-and-stateful-input-safety)) |
| **New concurrency & batching failure modes** | Prove invariants before writing production wire code | Executable `model.rs` extensions and targeted regression matrix ([Section 9](#9-model-checking-and-verification-plan)) |

---

## 3. Wire Framing and Core Message Set

To eliminate V0.1's hardcoded PTY fields and prevent silent downgrade, V0.2
fixes a disjoint magic prefix and funnels every application payload through
`Msg::Lane(Scope, LaneFrame)`:

- **Application datagram magic:** `53 47 06` (ASCII `SG` followed by marker
  byte `0x06`).
- **Transcript marker:** `BE32(6)` in login, handover, delegation, approval,
  and peer-transfer transcripts.
- **Inner IPv6 framing:** Unchanged from V0.1 — version 6, Next Header `253`,
  Hop Limit `1`, fixed addresses `fd00::1` (client) and `fd00::2` (server),
  zero-padded to a 16-byte WireGuard boundary.
- **Baseline payload limit:** `1,100` bytes (fits the 1,280-byte IPv6 minimum
  MTU), with optional probed growth via DPLPMTUD (Section 7).
- **Serialization:** Exactly one postcard message follows the 3-byte magic.
  Senders MUST use shortest varint encodings; decoders MUST reject trailing
  bytes, invalid markers, and non-canonical lengths.

Any endpoint receiving `53 47 05` on a V0.2 listener (or `53 47 06` on a V0.1
listener) MUST silently discard the packet.

### 3.1 Top-Level `Msg` Table

In the table below, `C` denotes client, `S` denotes server, and `Id` is
`[u8; 16]`, `Hash` is `[u8; 32]`.

| Tag | Sender | Message and Fields in Wire Order |
| ---: | :---: | --- |
| 0 | C | `Ping(id: Id)` |
| 1 | S | `Pong(id: Id)` |
| 2 | C | `Hello(attempt: Id, route_hint: RouteHint?, request: SessionRequest)` |
| 3 | S | `Challenge(attempt: Id, nonce: Hash)` |
| 4 | C | `Proof(attempt: Id, data: Bytes)` |
| 5 | C | `ProofPart(attempt: Id, total: u16, index: u8, data: Bytes)` |
| 6 | S | `ProofAck(attempt: Id, mask: u32)` |
| 7 | S | `Login(attempt: Id, result: LoginReply)` |
| 8 | S | `Welcome(attempt: Id, attachment: Id, job: JobRef, role: Role, key: Bytes)` |
| 9 | S | `PendingApproval(attempt: Id, job: JobRef, approval_digest: Hash, expires_at: u64)` |
| 10 | C | `MoveHello(attempt: Id, route_hint: RouteHint?)` |
| 11 | S | `MoveChallenge(attempt: Id, nonce: Hash)` |
| 12 | C | `MovePart(attempt: Id, total: u16, index: u8, data: Bytes)` |
| 13 | S | `Moved(attempt: Id, nonce: Hash, epoch: u64)` |
| 14 | C | `Detach(scope: Scope)` |
| 15 | S | `Detached(scope: Scope)` |
| 16 | C | `Close(scope: Scope)` |
| 17 | S | `Closed(scope: Scope, final_seq: u64)` |
| 18 | S | `Unavailable(scope: Scope)` |
| 19 | Both | `Lane(scope: Scope, frame: LaneFrame)` |

> [!NOTE]
> `Welcome.key` MUST be exactly 32 bytes (with its postcard length prefix) when
> using default HMAC-BLAKE2s handover. When using an optional delegated handover
> public key pinned during login (Section 4.3), `Welcome.key` is zero bytes.
> The login mode determines the required length; decoders MUST reject any
> mismatch.

### 3.2 Core Types (Rust Sketch)

```rust
pub type Id = [u8; 16];
pub type Hash = [u8; 32];
pub type JobId = Id;
pub type JobGen = u64;
pub type AttachmentId = Id;
pub type LaneId = u16;

/// Immutable selector for one job instance. Never confers authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JobRef {
    pub id: JobId,
    pub gen: JobGen,
}

/// Identifies one live attachment generation and handover epoch.
/// Authorization also requires the approved WireGuard binding and live lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    pub attachment: AttachmentId,
    pub epoch: u64,
}

/// Untrusted routing hint for shared multi-account endpoints (PRIVSEP.md).
/// Never substitutes for enrollment, account reconstruction, or authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteHint(pub [u8; 16]); // opaque account/service routing tag

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Role {
    /// Interactive input, control, resize, and full profile interaction.
    Driver,
    /// Read-only viewing / observation (`-x`). No input mutation.
    Observer,
    /// Lifecycle / approval / inspection control without data-plane I/O.
    Controller,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AppKind {
    PtyV1,      // "pty.v1"
    TerminalV2, // "terminal.v2"
    PipeV1,     // "pipe.v1"
    SceneV1,    // "scene.v1"
    SurfaceV1,  // "surface.v1"
    ActorV1,    // "actor.v1"
    CasV1,      // "cas.v1"
}
```

### 3.3 `RouteHint` Rules for Shared Endpoints

Addressing [PRIVSEP.md — Routing a handover](../../PRIVSEP.md#routing-a-handover):
when a single UDP port fronts multiple accounts under one device key, a fresh
handshake has no established route on `Hello` or `MoveHello`.

- `RouteHint` is a bounded 16-byte opaque tag scoped to the device's enrolled
  set.
- It is treated **strictly as an untrusted routing hint**. Each authorizer
  reconstructs the canonical account from its own configuration and binds it
  inside the login signature.
- Unknown and disallowed hints MUST produce indistinguishable responses and
  work limits. `MoveChallenge` MUST NOT reveal whether any matching job exists.

### 3.4 `SessionRequest` and `LoginReply`

| Tag | `SessionRequest` | Meaning |
| ---: | --- | --- |
| 0 | `Open(OpenSpec)` | Reserve and launch a new `Job` of a specific `AppKind` and bounded `AppParams`. |
| 1 | `Attach(AttachSpec)` | Attach to an existing `JobRef` with a requested `Role` and optional `takeover: bool`. |
| 2 | `List(ListFilter)` | Enumerate jobs visible to this principal, filtered by optional `AppKind` and label. |
| 3 | `Inspect(JobRef)` | Query Job Journal state, exit status, and `Slot Monitor` teardown evidence without attaching or launching. |
| 4 | `ApproveJob(ApprovalSpec)` | Submit a signed human step-up approval bound to a `PendingApproval` reservation (RFC 0003). |
| 5 | `PeerTransfer(TransferSpec)` | Authorize a single-use, digest-pinned `cas.v1` transfer directly between two hosts (RFC 0003). |

`OpenSpec` carries `(label: Name?, kind: AppKind, params: AppParams, max_seconds: u32, role: Role, isolation: IsolationTierHint?, idempotency_key: Id?)`.
`AppParams` is a tagged enum bounded per `AppKind`:

- `PtyV1 { cols: u16, rows: u16 }` (max `200×80`)
- `TerminalV2 { cols: u16, rows: u16, scrollback_lines: u32, tile_cap: u32 }`
- `PipeV1 { digest: Hash, length: u32 }` (exact `BLAKE2s(argv)` and byte length)
- `SceneV1 { width: u32, height: u32, scale_q8: u16, max_nodes: u32, asset_budget: u64 }`
- `SurfaceV1 { width: u32, height: u32, fps_max: u8, lens: SurfaceLens, codec: VideoCodec }`
  where `SurfaceLens` is `Human` (video + dirty tiles + cursor) or `Agent`
  (accessibility/DOM + low-FPS frame + discrete input)
- `ActorV1 { digest: Hash, length: u32, protocol_id: Name }`
- `CasV1 { root_digest: Hash, max_bytes: u64, mode: ReadOnly | ReadWrite }`

| Tag | `LoginReply` | Meaning |
| ---: | --- | --- |
| 0 | `Jobs(Vec<JobSummary>)` | Bounded inventory of permitted jobs (`JobRef`, `AppKind`, label, journal state, driver/observer counts). |
| 1 | `JobStatus(JobInspection)` | Response to `Inspect(JobRef)`: journal state, exit reason, output offsets, monitor teardown flag. |
| 2 | `Denied` | Authentication, delegation, or authorization failed. |
| 3 | `Full` | No worker slot available in the requested isolation tier. |
| 4 | `Unavailable` | Job missing, generation mismatch, deadline exceeds monitor ceiling, or offsets invalid. |
| 5 | `Exists` | Duplicate label or idempotency key already bound to another job. |
| 6 | `Busy` | Conflicting `Driver` occupies the job and `takeover` was not authorized. |
| 7 | `UnsupportedApp` | Exact `AppKind` or `AppParams` profile is unsupported or disabled by policy. |
| 8 | `Approved` | Step-up approval accepted (or peer transfer grant registered). |

---

## 4. Login Transcript, Proofs, and Handover Keys

Because V0.2 adds `DelegationChain`s, immutable `JobRef`s, and multi-account
`service_id` routing, the login transcript commits to every one of those fields
up front so no intermediary can swap a credential, profile, or target account.

### 4.1 Signed Message Encoding

Let `BE32` / `BE64` be big-endian integers and `string(x)` be RFC 4251
`BE32(len(x)) || x`. Using shortest-varint postcard encoding for `request`:

```text
M = BE32(6)
    || binding                     // 32-byte Noise handshake hash of Challenge batch
    || nonce                       // 32-byte fresh Challenge nonce
    || string(service_id)          // canonical service ID
    || string(account)             // canonical server account name
    || u8(credential_kind)         // 1 = UserCert, 2 = DelegationChain
    || string(credential_bytes)    // exact binary cert or full DelegationChain
    || string(request)             // canonical postcard SessionRequest
    || string(delegated_move_pk)   // empty for HMAC-BLAKE2s; SSH pubkey bytes if delegated
```

Sign `M` with SSHSIG version 1, namespace **`shellguard-auth-v02@iqlusion.io`**,
and hash algorithm **`sha512`**. The proof is
`u8(credential_kind) || string(credential_bytes) || SSHSIG(M)`.

### 4.2 Proof Delivery & Lost-Reply Receipts

Proof delivery preserves V0.1's exact design (`Proof` up to 1,050 bytes;
`ProofPart` / `ProofAck` with 1,024-byte fragments and a 32-bit ACK mask up to
`32,768` bytes total):

- Retry missing fragments every 180 ms within the 15-second login budget.
- Keep all fragments, ACKs, and decisions on the original `Challenge` binding.
- Keep the **unconfirmed `Welcome` receipt** separate from the **latest
  non-welcome decision**. Never copy `HandoverKey` into the receipt cache;
  borrow it from the live, unconfirmed attachment at `epoch == 0` only when the
  exact completing datagram arrives on the original attempt and binding within
  both the 15-second receipt window and the live grant interval.
- The first valid scoped `LaneFrame` or committed handover confirms the
  attachment and retires the welcome receipt.

### 4.3 Handover Authenticators: HMAC-BLAKE2s vs. Delegated Keys

V0.2 defaults to **per-attachment HMAC-BLAKE2s** for handover (single datagram,
89 or 121 bytes, zero fragmentation even for ML-DSA logins):

```text
domain = "shellguard-handover-v02@iqlusion.io" || 0x00
claim  = attachment_id || BE64(e) || A || (0x00 | 0x01 || B)
tag    = HMAC(K, domain || BE32(6) || attempt || nonce || T || claim)
proof  = claim || tag
```

When an architecture separates an untrusted or read-exposed verifier from the
`Job Guard` ([DESIGN.md](../../DESIGN.md#comparing-handover-proofs)), a profile
may explicitly configure **delegated handover public keys** pinned in `M` via
`delegated_move_pk`. Neither mode negotiates or falls back to the other; the
server's enrollment rule fixes which mode is accepted.

---

## 5. Multi-Attachment `Scope`, Roles, and Handover

Solving V0.1's single-viewer confinement requires separating a job's permanent
permission ceiling from each viewer's transient `Attachment`, so adding,
rekeying, or revoking an `Observer` cannot disturb the `Driver` or widen access.

### 5.1 `JobCeiling` and Effective Permissions

When a `Job` is created, the guard freezes an immutable `JobCeiling` derived
from the creator's grant and host policy. Every subsequent attachment computes:

```text
effective_permissions = attachment_grant ∩ job_ceiling ∩ current_policy
```

- **At most one `Driver`** per job by default. A profile may declare
  multi-writer semantics only in a future versioned `AppKind`.
- **Bounded concurrent `Observer`s (`-x`).** Each observer gets an independent
  `AttachmentId`, `HandoverKey`, `epoch`, and `Scope`. An observer's loss,
  rekey, stall, or revocation MUST NOT disrupt the `Driver` or sibling
  observers.
- **Explicit `Takeover`.** An `Attach` with `role: Driver, takeover: true`
  requires explicit takeover permission in the caller's grant (e.g., a human
  stepping into an agent's job). The guard atomically retires (or demotes to
  `Observer`, if requested and allowed) the previous `Driver`, discards its
  unwritten input, reconciles held input state (Section 8), and issues a fresh
  `Scope` to the new `Driver`. Sibling `Observer`s continue uninterrupted.

### 5.2 Independent Handover Per Attachment

Handover preserves V0.1's exact 1-or-2 predecessor rule (`A` at `e`, plus
optional locally-authorized alternate `B` at `e + 1` when an earlier move's ACK
was lost), scoped strictly to one `AttachmentId`:

- A move MUST NEVER widen `Role` or `effective_permissions`.
- A move MUST NEVER extend certificate validity or lease deadline.
- A move of Attachment 1 leaves Attachment 2's `epoch`, binding, and lane
  cursors completely untouched.

---

## 6. Multiplexed Delivery Lanes Inside a `Scope`

No single delivery guarantee fits both 120 Hz video and exact `stdin` byte
streams. Every `Msg::Lane(Scope, LaneFrame)` therefore selects one of four
purpose-built lane classes inside the enclosing authenticated `Scope`:

```rust
pub struct LaneFrame<'a> {
    pub lane: LaneId,
    pub class: LaneClass,
    pub body: LaneBody<'a>,
}

pub enum LaneClass {
    ReliableOrdered = 0,
    StateSync       = 1,
    RealtimeFrame   = 2,
    ByteStream      = 3,
}
```

### 6.1 Class 0 — `ReliableOrdered` (Discrete Events & Control)

Replaces V0.1's stop-and-wait input with a sliding window so 120 Hz discrete
GUI events (key down/up, clicks, focus, resize, RPC requests) never stall on a
single RTT.

- **Messages:** `Event { seq: u64, data: Bytes }`,
  `EventAck { ack: u64, sack_mask: u32 }` (cumulative ack + 32-bit selective ack
  bitmap).
- **Invariants:** Ordered in-sequence delivery to the job; window cap of 32
  outstanding records; zero head-of-line blocking against other lanes;
  handover preserves `seq` and resends unacknowledged records unchanged.

### 6.2 Class 1 — `StateSync` (Coalesced Latest-State)

Generalizes [display.rs](../../shellguard-protocol/src/display.rs) from ANSI
screen bytes to any bounded, versioned state snapshot (typed terminal grids,
retained scene trees, cursor sprites, pointer coordinates, accessibility trees).

- **Messages:**
  - `StatePull { seen_id: u64, partial_id: u64, offset: u32 }`
  - `StateChunk { id: u64, base_id: u64, patch_kind: u8, prefix: u32, suffix: u32, length: u32, offset: u32, data: Bytes }`
  - `StateCurrent { id: u64 }`
- **`patch_kind`:** `0 = PrefixSuffix` (V0.1 byte-splice delta) or
  `1 = StructuredDiff` (app-defined typed delta decoder with strict size
  bounds).
- **Invariants:** Intermediate states may be skipped freely; server retains at
  most `base` and `latest`; client validates the full reconstructed image before
  publishing to the renderer; stalls beyond 800 ms abandon the partial ID and
  pull fresh with `seen_id` intact.

### 6.3 Class 2 — `RealtimeFrame` (Deadline-Stamped Push Media)

Used for hardware-encoded video slices (`surface.v1` human lens) and optional
audio. **Never retransmits expired frames.**

- **Messages:**
  - `MediaSlice { frame_id: u64, slice_idx: u16, slice_count: u16, fec_k: u16, fec_n: u16, flags: u8, capture_us: u64, deadline_ms: u16, data: Bytes }`
    (`flags`: bit 0 = keyframe, bit 1 = intra-refresh, bit 2 = parity/FEC slice)
  - `MediaFeedback { highest_frame: u64, loss_q8: u8, min_rtt_us: u32, est_rx_bps: u32, pli_request: bool }`
- **Invariants:** Sender drops queued slices past `deadline_ms`; receiver uses
  optional forward error correction (`fec_k`/`fec_n`) to repair isolated loss
  within one frame budget; irrecoverable loss triggers `pli_request` for a new
  keyframe or intra-refresh wave rather than freezing on ARQ.

### 6.4 Class 3 — `ByteStream` (Reliable Backpressured Bulk)

Generalizes [pipe.rs](../../shellguard-protocol/src/pipe.rs) for command I/O,
content-addressed asset fetches (`cas.v1`), clipboard blobs, and large
streaming `actor.v1` payloads.

- **Messages:**
  - `StreamData { offset: u64, data: Bytes }`
  - `StreamAck { ack: u64, window: u32, fin: u64? }`
  - `StreamReset { reason: u8 }`
- **Invariants:** Zero-based absolute byte offsets; immutable frame boundaries
  until acknowledged; out-of-order overlap rejection; receiver advertises
  explicit flow-control `window`; handover preserves every byte position.

---

## 7. Transport Scheduler, Congestion Control, Batching, and MTU

The four lane classes in Section 6 only work under load if the sender paces
bursts, prioritizes control/input ahead of bulk bytes, and keeps V0.1's
mandatory Noise binding check intact when encrypting multi-packet batches.

### 7.1 Concrete V0.1 Bottlenecks

In shipped V0.1:

- [transport.rs](../../shellguard-protocol/src/transport.rs) fixes
  `MAX_PAYLOAD = 1100` and encrypts a single datagram per
  `batch.finish(NonZeroUsize::MIN)`.
- [display.rs](../../shellguard-protocol/src/display.rs) caps each pull reply
  at `BURST = 8` chunks (~7.6 KB/RTT) with no pacing or congestion control.

That works well for text shells, but cannot sustain 60–120 fps remote desktop
video or bulk `cas.v1` artifact transfers.

### 7.2 Strict Priority Scheduler & Congestion Control

Each attachment runs one sender-side delay/loss congestion controller
(GCC/BBR-style congestion window + token-bucket pacer) feeding a strict
priority queue:

1. **P0 — Control & Handover:** `Move*`, `Detach`, `Close`, `Ack`/`EventAck`,
   `MediaFeedback` (always bypasses bulk queues).
2. **P1 — Interactive Input & Cursor:** `ReliableOrdered` input events and
   `surface.v1` cursor plane.
3. **P2 — Realtime Media:** `RealtimeFrame` slices within deadline.
4. **P3 — State Sync:** `StateSync` deltas for `terminal.v2`, `scene.v1`, and
   `surface.v1` dirty text tiles.
5. **P4 — Bulk Streams:** `ByteStream` (`pipe.v1`, `cas.v1`, clipboard, file
   transfer).

### 7.3 Multi-Packet Batching Without Weakening Binding Checks

The sender may encrypt multiple queued datagrams in a single `sanstun` batch
and emit them with `sendmmsg` (receiving with `recvmmsg`).

> [!IMPORTANT]
> **Mandatory binding invariant:** Every packet in a `sanstun` send batch MUST
> belong to the **same** approved `TransportBinding`. Before finishing a batch,
> check the actual outbound handshake hash. If it differs from the queued
> packets' expected binding, **abort the entire batch and suppress every
> packet in it**. Never mix packets for two attachments with different approved
> bindings inside one unverified batch.

### 7.4 Safe DPLPMTUD

- **Baseline:** Always start at `MAX_PAYLOAD = 1,100` bytes (safe for 1,280-byte
  IPv6 minimum MTU including WireGuard headers and padding).
- **Probing:** Optionally send padded `Ping`/`Pong` probes up to `1,350` bytes
  (fitting 1,500-byte Ethernet paths after WireGuard and Tailscale/UDP
  overhead).
- **Fallback:** Any `EMSGSIZE` error or consecutive probe loss immediately
  drops back to `1,100` bytes without tearing down the attachment.

---

## 8. Profile Instantiations and Stateful Input Safety

Each `AppKind` instantiates only the lane classes its workload requires — and
GUI profiles add explicit held-input reconciliation so a lost link cannot leave
modifiers or drags stuck on the remote seat.

### 8.1 Standard Lane Assignments

| `AppKind` | Lane 0 | Lane 1 | Lane 2 | Lane 3 | Lane 4+ |
| --- | --- | --- | --- | --- | --- |
| **`pty.v1`** | `ReliableOrdered` (input/resize) | `StateSync` (ANSI screen) | — | — | — |
| **`terminal.v2`** | `ReliableOrdered` (input/resize/selection) | `StateSync` (typed cell grid) | `ByteStream` (glyph/image tiles) | `ByteStream` (scrollback windows) | `ByteStream` (clipboard, policy-gated) |
| **`pipe.v1`** | `ByteStream` (`stdin` + argv prefix) | `ByteStream` (`stdout`) | `ByteStream` (`stderr`) | `ReliableOrdered` (status/cancel/finish) | — |
| **`scene.v1`** | `ReliableOrdered` (typed UI events/focus) | `StateSync` (retained scene tree) | `ByteStream` (BLAKE2s assets) | `ReliableOrdered` (control/telemetry) | — |
| **`surface.v1` (Human)** | `ReliableOrdered` (keys/buttons/IME) | `StateSync` (cursor sprite/pos) | `RealtimeFrame` (video slices) | `StateSync` (lossless dirty text tiles) | `ByteStream` (clipboard/files, gated) |
| **`surface.v1` (Agent)** | `ReliableOrdered` (discrete actions) | `StateSync` (a11y/DOM tree) | `StateSync` (low-FPS frame snapshot) | `ReliableOrdered` (action receipts) | — |
| **`actor.v1`** | `ReliableOrdered` (RPC req/resp) | `ByteStream` (input stream) | `ByteStream` (output stream) | `ReliableOrdered` (events/health) | — |
| **`cas.v1`** | `ReliableOrdered` (manifest/want/have) | `ByteStream` (chunk transfer) | — | — | — |

### 8.2 Stateful Input Safety Across Disconnects, Handover & Takeover

Unlike a PTY byte stream, GUI applications hold **persistent input state**
(modifier keys, mouse buttons, drags, pointer locks). If a laptop suspends
mid-`Ctrl+Click`, a naive remote seat leaves `Ctrl` and button 1 stuck down.

1. **Input state epoch:** Every `ReliableOrdered` input event carries a
   monotonic `input_epoch` advanced on `Attach`, `Takeover`, and deadman
   release.
2. **Held-state bitmap:** The client maintains a compact bitmap of pressed
   modifiers and mouse buttons and sends it on handover confirmation.
3. **Server-side deadman release:** If no valid input/heartbeat arrives from the
   active `Driver` within the configured deadman window (default **500 ms**,
   configurable `250 ms`–`1,000 ms` per profile), the virtual input seat
   synthesizes clean key-up and button-up releases and advances `input_epoch`.
4. **Client escape & flush:** Pressing the uncapturable local escape chord
   immediately drops pointer/keyboard grabs, flushes pending local input
   buffers, and sends an explicit release-all event before detaching.

---

## 9. Model-Checking and Verification Plan

Each new concurrency and batching mechanism introduces failure modes that cannot
be tested reliably by hand. Before implementing V0.2 wire code, extend the
executable state machine in
[sgd/examples/authorization/model.rs](../../sgd/examples/authorization/model.rs)
and add targeted wire tests covering:

| Verification Case | Required Assertion |
| --- | --- |
| **V0.1 / V0.2 cross-marker rejection** | `53 47 05` frames are silently dropped by V0.2 listeners and vice versa; no fallback or negotiation. |
| **Multi-attachment role isolation** | An `Observer` cannot inject `Lane 0` input or `Close`/`Takeover`. Revoking or losing one `Observer` leaves the `Driver` and sibling `Observer`s intact. |
| **Single-attachment handover isolation** | Moving Attachment 1 from `A` to `B` (including lost-proof and lost-ACK second rekeys to `C`) changes neither Attachment 2's `epoch` nor its binding. |
| **Batched-send binding suppression** | Switching the active WireGuard handshake while a multi-packet send batch is queued aborts the batch and delivers zero stale packets. |
| **`JobRef` generation mismatch** | Reusing a slot or label after `List` causes a stale `Attach(JobRef { id, gen })` to return `Unavailable`, never attaching to the replacement job. |
| **Lane priority non-starvation** | Saturating P4 `ByteStream` or P2 `RealtimeFrame` never stalls P0 handover/acks or P1 input/cursor beyond configured pacing bounds. |
| **Stateful input deadman release** | Dropping a `Driver`'s link mid-drag triggers synthetic key-up/button-up within the deadman window; `Takeover` always resets held state cleanly. |
| **DPLPMTUD black-hole fallback** | Losing oversized probes or receiving `EMSGSIZE` falls back immediately to `1,100` bytes without dropping the attachment. |
