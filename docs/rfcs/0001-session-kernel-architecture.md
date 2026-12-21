# RFC 0001: Session Kernel, Application Profiles, GPU Surfaces, and Agent Compute Fabric

> [!WARNING]
> **Draft Proposal — Not Implemented.** This RFC proposes an architectural
> evolution beyond **ShellGuard Protocol V0.1** (marker `0x05`). It does **not**
> modify shipped V0.1 behavior in [README.md](../../README.md),
> [PROTOCOL.md](../../PROTOCOL.md), [DESIGN.md](../../DESIGN.md), or
> [PRIVSEP.md](../../PRIVSEP.md). There is **no protocol negotiation or silent
> downgrade** between V0.1 (`0x05`) and proposed V0.2 (`0x06`).

**Companion RFCs:**
[RFC 0002 (Protocol V0.2 Core)](0002-protocol-v02-core.md) ·
[RFC 0003 (Delegation, Sandboxes & Governance)](0003-delegation-and-sandboxes.md)

---

## 1. The Core Problem

ShellGuard V0.1 already contains two distinct workloads riding on the same
roaming, channel-bound WireGuard substrate:

1. **Interactive shells (`pty`)** — ordered input records paired with
   state-synchronized terminal screen snapshots (`display.rs`).
2. **Piped commands (`pipe`)** — signed `BLAKE2s(argv)` execution paired with
   three reliable, backpressured byte streams (`pipe.rs`).

Yet V0.1's PTY abstraction **conflates execution, authorization, and
presentation into a single-viewer stream**: `cols, rows` are hardcoded on
`Msg::Hello`, PTY messages occupy top-level `Msg`, one paired device gets one
active attachment, and `permit-pty` acts as the universal login grant.

That conflation breaks down in both directions we need next:

- **Rich human surfaces break inside a PTY.** GPU-accelerated terminals,
  retained vector UIs, and remote desktops cannot live inside an ANSI byte
  stream without losing responsiveness or re-introducing terminal/parser
  attacks. Bolting on VNC, RDP, or raw Waypipe discards ShellGuard's roaming,
  channel binding, and untrusted-output discipline.
- **Autonomous multi-host agent compute breaks inside a 1:1 shell.** Agents
  cannot share a single-attachment shell model without inheriting ambient
  account authority, running invisibly with no live human observation or
  takeover, and triggering blind retry hazards whenever a packet drops.

The core thesis of this RFC is that those are not two different systems — they
are **two halves of one Session Kernel**:

> **Separate *transport*, *authorization and delegation*, *supervised isolated
> compute*, and *client-side presentation* — so PTYs, GPU-accelerated remote
> desktops and canvases, and autonomous distributed agent workloads are all
> typed `AppKind` profiles over one verifiable session kernel.**

---

## 2. Strategy: How the Architecture Flows From the Problem

Every architectural component in this document exists to break one specific
coupling identified in Section 1:

| Problem Constraint | Design Decision | Resulting Implementation Detail |
| --- | --- | --- |
| **Conflated identity & lifecycle** (reused slots, tied viewer/job lifetimes) | Give transport, identity, job, attachment, and stream independent lifecycles | Six distinct domain objects with explicit owners, proofs, and termination rules ([Section 3](#3-domain-model-and-object-lifetimes)) |
| **Untrusted remote output vs. complex GPU drivers** | Treat every server frame as untrusted data; keep shaders and OS drivers under client control | Versioned `AppKind` profiles favoring typed grids, declarative scenes, and isolated video decode over raw Vulkan/GL forwarding ([Section 4](#4-application-profile-taxonomy-appkind)) |
| **Expanded client attack surface** (decoders, rasterizers, third-party apps) | Mirror `sgd privsep` on the client so parsers never touch credentials or outer UI | Three-process client split: `Client Session Broker`, `Trusted Local Chrome`, and per-attachment sandboxed renderers ([Section 5](#5-client-side-privilege-separation-mirroring-sgd-privsep)) |
| **Heterogeneous workloads without X11 or server GPUs** | Generalize `Job Guard` beyond PTY masters and 3-pipe commands | Native `SHELLGUARD_APP_FD` socketpair, per-job isolated parser/encoder helpers, and multi-attachment dispatch ([Section 6](#6-server-side-architecture-extending-sgd-privsep)) |
| **Multi-host fan-out, data hair-pinning & ambiguous retries** | Address jobs immutably, push bytes peer-to-peer, and journal state separately from worker claims | N:M fleet topology, digest-pinned `cas.v1` peer transfers, and a guard-owned Job Journal distinguishing pre-exec failure from post-enqueue uncertainty ([Section 7](#7-distributed-agent-fleet-topology-and-honest-failure-semantics)) |

---

## 3. Domain Model and Object Lifetimes

Because V0.1's failure modes in
[AGENTS.md](../../AGENTS.md#review-rules-learned-from-the-spike) came from
conflating routes, handshakes, IDs, and jobs, every object below has a distinct
identity, authority boundary, and termination rule.

| Object | Identity | Created by | Authorized by | Channel / Binding Rule | What Proves Success | Ends / Invalidated by | Recovery |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`Route`** | Outer UDP socket address and port | OS networking / bastion NAT / relay | Routing policy only (no job authority) | May change freely while `TransportBinding` is unchanged | Datagram reaches paired peer | Route drop or NAT expiry | Roaming; zero application state change |
| **`TransportBinding`** | 32-byte final Noise handshake hash (`h`) | WireGuard handshake with pinned static peer key | Device identity pairing | Attached to every inbound packet and checked before every outbound batch | AEAD + replay check passed on that exact batch | Key rotation, WireGuard expiry, or session close | Fresh handshake; active attachments must perform handover |
| **`Principal` / `DelegationChain`** | Verified root CA + user certificate + optional attenuated `DelegationChain` | Human CA issuance and optional sub-agent attenuation | Pinned CA, enrollment rule, revocation state, and current `policy_generation` | Bound inside `shellguard-auth-v02@iqlusion.io` login signature | Authorizer consumes proof and issues one-use decision to `Job Guard` | Expiry (`valid_before`), lease deadline, or revocation of any link | Re-authenticate under current policy; cannot revive revoked jobs |
| **`Job`** | Immutable `JobRef { id: JobId, gen: JobGen }` (plus optional human label) | `Job Guard` consuming an `Open` decision | Signed `Open` grant + `JobCeiling` + `Slot Monitor` arm | Independent of any single client binding; lives inside one isolated worker slot | `Slot Monitor` arm ack + positive worker launch report (kept separate from `Welcome`) | Exit, deadline expiry, explicit close, revocation with `KillOnRevoke`, or monitor loss | Fresh `Attach` (if retained and permitted) or `Inspect` of the Job Journal |
| **`Attachment`** | Random 128-bit `AttachmentId` + monotonic `epoch` + independent 32-byte `HandoverKey` | `Job Guard` on `Open` or `Attach` | Consumed decision intersected with `JobCeiling` and current policy | Every record carries `Scope { attachment, epoch }` and matches the approved `TransportBinding` | First valid scoped lane traffic or committed `MovePart` confirms it | `Detach`, `Close`, `Takeover`, expiry, lease end, revocation, or job exit | Handover (`Move*`) preserves attachment across rekeys; otherwise fresh `Attach` |
| **`Lane`** | `LaneId` (`u16`) + fixed `LaneClass` inside one `Scope` | Profile definition of the job's `AppKind` | Inherits enclosing `Attachment`'s `Scope`, `Role`, and `CapabilityMask` | Never addressed outside its enclosing `Scope` and binding | Class-specific ack (`seq`, `state_id`, `frame_id` feedback, or byte `offset`) | Attachment retirement or explicit stream `Reset` | Class-specific retry, state pull, deadline drop, or byte-offset resume |

---

## 4. Application Profile Taxonomy (`AppKind`)

To keep terminal semantics out of the core protocol while constraining how
untrusted server data reaches the client GPU, each workload is a versioned,
non-negotiable `AppKind` profile. Endpoints agree on exact profile strings
(e.g. `scene.v1`) or fail closed with `UnsupportedApp`.

| `AppKind` | Primary Audience | Server-Side Backend | Wire Profile Summary | Server GPU Needed? |
| --- | --- | --- | --- | --- |
| **`pty.v1`** | Human / legacy CLI | PTY master FD in `Job Guard` | Compatibility profile matching V0.1 semantics (ordered input + sanitized screen sync) | No |
| **`terminal.v2`** | Human (GPU client) | PTY master FD + isolated cell-state parser | Typed cell/attribute grid deltas + inline image tiles + scrollback windows; zero ANSI repaint strings on the wire | No |
| **`pipe.v1`** | Agent / automation | Three pipe FDs (`stdin`, `stdout`, `stderr`) | Exact `BLAKE2s(argv)` execution with `execv`, hard monotonic deadline, and recoverable byte offsets | No |
| **`scene.v1`** | Human + Agent | Native app inheriting `SHELLGUARD_APP_FD` Unix socketpair | Retained 2D/vector scene-graph deltas + content-addressed BLAKE2s assets (fonts, icons, textures) + typed input events | No |
| **`surface.v1`** | Human + Agent (dual-lens) | Headless Wayland compositor in isolated slot | **Human lens:** HW-encoded video slices + lossless dirty text tiles + low-latency cursor plane. **Agent lens:** structured accessibility/DOM tree + low-FPS frame snapshot + discrete input | Optional (helps encoding & 3D apps) |
| **`actor.v1`** | Agent / distributed fabric | Long-lived worker process inheriting `SHELLGUARD_APP_FD` | Multiplexed typed RPC request/response + streaming events without process-spawn overhead per call | Optional (GPU compute workers) |
| **`cas.v1`** | Agent / peer transfer / UI assets | Content-addressed blob/tree store adapter | Digest-pinned (`BLAKE2s-256`) immutable blob and directory-tree streams with resume by offset | No |

### 4.1 The Four Client-GPU Rendering Archetypes

"Runs GPU-accelerated on the client" covers four distinct points in the design
space. Their tradeoffs directly determine which profiles belong in ShellGuard:

| Archetype | What Crosses the Wire | What Runs on the Client GPU | Roaming & Latency Fit | Security Boundary |
| --- | --- | --- | --- | --- |
| **A. Typed Terminal Surface (`terminal.v2`)** | Typed cell/attribute diffs, cursor state, content-addressed glyph/image tiles, scrollback chunks | `wgpu` / Metal / Vulkan text and tile renderer (120 Hz, ligatures, HiDPI) | Immediate fit; identical Mosh-style state sync | **Strongest.** Eliminates V0.1's ANSI repaint grammar (`DESIGN.md`); zero escape-sequence injection. |
| **B. Retained Scene / Vector Canvas (`scene.v1`)** | Declarative 2D/UI/vector scene-graph deltas (paths, text runs, transforms, layout) + BLAKE2s assets | Client runs vector rasterizer/compositor (`wgpu` + Vello/Skia). Pan, zoom, scroll, hover, and HiDPI run locally at 120 Hz | Best fit for native apps, dashboards, IDE panels, profilers, and agent DAG views | **Strong.** Client owns all shaders; remote server supplies bounded declarative data only. |
| **C. Remote Desktop / Headless Wayland (`surface.v1`)** | Hardware-encoded video slices (AV1/HEVC/H.264) for motion + lossless dirty tiles for crisp text + separate cursor sprite/position plane | Hardware video decode (VideoToolbox / VA-API / Vulkan Video) + GPU shader compositing + local cursor overlay | Good with pacing, congestion control, and deadline-drop frames (RFC 0002) | **Medium.** Video decoders are large attack surfaces; client must isolate decoder processes per attachment. |
| **D. Raw GPU API Forwarding (Waypipe / Vulkan / WebGPU)** | Serialized GPU command buffers, shader IR, buffer uploads | Client executes remote GPU commands directly, optionally as seamless OS windows | Poor under loss; high state complexity across handover | **Weakest (deferred).** Raw Vulkan/GL drivers and untrusted shaders violate ShellGuard's "treat remote output as untrusted" rule. Any future profile must be boxed inside a validated WebGPU (`wgpu`/`naga`) sandbox with strict memory and draw-call budgets. |

Archetypes **A**, **B**, and **C** compose cleanly inside one native client
window: a GPU terminal, a retained vector scene driven by an agent, and a
headless Wayland surface can render side by side under separate sandboxed
attachments.

---

## 5. Client-Side Privilege Separation (Mirroring `sgd privsep`)

Because ShellGuard treats output from even an authenticated, pinned server as
untrusted ([PROTOCOL.md](../../PROTOCOL.md#security-considerations)), hardware
video decoders, vector rasterizers, and external local apps cannot share a
process with keys or outer window chrome. The client mirrors `sgd privsep` by
splitting authority into three components:

```mermaid
flowchart TD
    NET["WireGuard Transport (Remote Hosts)"] <-->|"Bound datagrams"| BRK["Client Session Broker"]
    KEY["Signing Key / Agent / Enclave"] -.->|"Login & approval signatures"| BRK
    BRK <-->|"Metadata, scope badges, escape & approval RPC"| CHR["Trusted Local Chrome / Policy Mediator"]
    BRK <-->|"Single-Scope validated lane IPC"| R1["Sandboxed Renderer A (terminal.v2)"]
    BRK <-->|"Single-Scope validated lane IPC"| R2["Sandboxed Renderer B (scene.v1)"]
    BRK <-->|"Single-Scope validated lane IPC"| R3["Sandboxed Decoder C (surface.v1)"]
    BRK <-->|"Single-Scope validated lane IPC"| APP["Local App Runner (External App)"]
    R1 -->|"Composited texture / handle"| CHR
    R2 -->|"Composited texture / handle"| CHR
    R3 -->|"Composited texture / handle"| CHR
    CHR -->|"Display"| GPU["Host OS Window Server / GPU"]
```

### Responsibilities and Limits

1. **Client Session Broker**
   - Owns the device's WireGuard static key, Noise channel bindings, live
     `HandoverKey`s, lease clocks, multi-host multiplexing, and congestion
     control.
   - Mediates access to the user's signing key or SSH/enclave signer. Keys
     never cross into renderers or local apps.
   - Routes each authenticated `Scope` exclusively to its bound local renderer
     endpoint. Enforces revocation and certificate expiry immediately by
     closing the local IPC channel and flushing queued input.

2. **Trusted Local Chrome / Policy Mediator**
   - Renders **unforgeable outer chrome** outside the remote surface's pixels:
     authenticated host identity, account name, `AppKind`, `Role` (`Driver` vs
     `Observer`), active `DelegationChain` badge, and connection/lease state.
   - Provides the GUI equivalent of V0.1's `Ctrl-]` + `TCSAFLUSH`: an
     **uncapturable local escape chord** that immediately releases pointer and
     keyboard grabs, discards queued local input, and triggers detach.
   - Mediates explicit user consent for clipboard transfer, file transfer, and
     cryptographic **step-up approval gates** (RFC 0003). An agent's `scene.v1`
     or `surface.v1` pixels can never spoof an approval prompt.

3. **Sandboxed Per-Attachment Surface / App Runner**
   - Runs one OS-sandboxed process per `Attachment` (restricted filesystem, no
     network access, no access to broker memory or sibling renderers).
   - Holds **only** the local IPC socket for its assigned `Scope` and bounded
     GPU/decode resources (max VRAM, max surface dimensions, max scene node
     count, frame-time budget).
   - Allows third-party or custom local applications ("applications of our
     kinds") to attach to a ShellGuard `Job` via the broker's local IPC
     contract without ever touching WireGuard, SSH certificates, or handover
     secrets.

---

## 6. Server-Side Architecture (Extending `sgd privsep`)

To host heterogeneous `AppKind` backends and multiple concurrent viewers on one
job without pushing untrusted parsing into the control plane, the server
extends [PRIVSEP.md](../../PRIVSEP.md#processes-and-authority) as follows:

```mermaid
flowchart TD
    T["WireGuard Transport (Multi-Peer / Batch)"] <-->|"Login & revocation barrier"| A["Authorizer"]
    A <-->|"Bounded lookup"| R["Policy Reader / Revocation Feed"]
    A <-->|"One-use decisions & invalidations"| G["Job Guard (Multi-Attachment & Job Journal)"]
    T <-->|"Bound LaneFrames & replies"| G
    G <-->|"Arm, stop, confirm cleanup"| M["Slot Monitor (Independent UID)"]
    M -->|"Supervise cgroup / VMM"| W["Worker / Sandbox Slot (Tier 1-3)"]
    G <-->|"PTY master FD"| W
    G <-->|"Pipe FDs"| W
    G <-->|"Headless Wayland IPC"| W
    G <-->|"SHELLGUARD_APP_FD"| W
    G <-->|"Bounded state / encode"| ENC["Per-Job Parser / Encoder"]
```

### Key Extensions Over `PRIVSEP.md`

- **Single `Job Guard`, multiple `Attachment`s:** The guard maintains the
  immutable `JobRef { id, gen }`, the `JobCeiling`, the Job Journal, and a map
  of live `Attachment`s for each job. It routes inbound lane frames strictly by
  `Scope { attachment, epoch }`, `TransportBinding`, `Role`, and live lease.
- **Native app descriptor (`SHELLGUARD_APP_FD`):** Just as a shell worker
  receives a PTY slave FD and a command worker receives three pipe FDs, a
  `scene.v1` or `actor.v1` worker inherits a single private Unix `SOCK_SEQPACKET`
  or `SOCK_STREAM` descriptor (`SHELLGUARD_APP_FD`) to speak its typed profile
  directly to the `Job Guard`. It requires no X11, Wayland, or server GPU and
  survives client detach, sleep, roaming, and rekey automatically.
- **Isolated per-job parser / encoder:** Terminal parsing (`terminal.v2`),
  video encoding (`surface.v1`), and scene diffing (`scene.v1`) run in
  per-job isolated helpers with memory, FD, and CPU limits. A crash, OOM, or
  malformed frame terminates or degrades only that job; sibling jobs and timers
  keep progressing.
- **Three worker isolation tiers:** The same `Slot Monitor` supervises Tier 1
  (Fixed-UID Persistent Account), Tier 2 (Ephemeral UID + Linux Namespaces), and
  Tier 3 (MicroVM) slots. Details are specified in
  [RFC 0003](0003-delegation-and-sandboxes.md#4-ephemeral-sandbox-slots-and-three-tier-isolation).

---

## 7. Distributed Agent Fleet Topology and Honest Failure Semantics

Moving from a 1:1 pairing to an agent-driven fleet creates two concrete
problems — hair-pinning bulk data through an orchestrator and ambiguous retry
semantics after crashes — which drive the topology and Job Journal below:

```mermaid
flowchart LR
    H["Human GPU Client"] <-->|"Observe / Takeover / Approve"| HA["Host A (sgd)"]
    H <-->|"terminal.v2 / scene.v1 / surface.v1"| HB["Host B (sgd)"]
    O["Agent Orchestrator"] <-->|"Delegated Open / Inspect (pipe.v1, actor.v1)"| HA
    O <-->|"Delegated Open / Inspect (pipe.v1, surface.v1)"| HB
    O <-->|"Delegated Open / Inspect (actor.v1)"| HC["Host C (sgd)"]
    HA -->|"Digest-pinned cas.v1 PeerTransfer"| HB
    HB -->|"Digest-pinned cas.v1 PeerTransfer"| HC
```

### Topology Shifts

1. **N:M concurrency:** One orchestrator or human client multiplexes concurrent
   sessions across many `sgd` hosts, and each `sgd` manages a bounded pool of
   worker slots across its configured isolation tiers (rather than V0.1's hard
   cap of 4 PTYs and 1 command).
2. **Host-to-host `cas.v1` peer transfer:** Multi-gigabyte build artifacts,
   datasets, or checkpoints flow directly from Host A to Host B under a
   single-use, digest-pinned `PeerTransfer` grant (RFC 0003). The orchestrator
   coordinates metadata and digests without hair-pinning payload bytes or
   granting Host A general execution rights on Host B.
3. **Immutable `JobRef` selectors:** Every `Open` returns a fresh
   `JobRef { id, gen }` that never collides across slot reuse, eliminating
   V0.1's ambiguity when a name or slot number is reused between `List` and
   `Resume`.

### Honest Failure Semantics (Job Journal)

Autonomous agents retry aggressively unless the protocol distinguishes
"definitely did not run" from "outcome unknown." Each `Job Guard` maintains a
bounded **Job Journal** recording authoritative state transitions:

```text
Reserved ──► PendingApproval ──► Launching ──► Running ──► Exited / TimedOut / Killed ──► Reaped
    │               │                │
    ▼               ▼                ▼
 Cancelled       Denied        LaunchFailed (pre-exec only)
                               LaunchUncertain (post-enqueue; never auto-retried)
```

- **Pre-exec failures** (`Denied`, `Full`, `UnsupportedApp`, verified
  `LaunchFailed` before exec) prove the workload never executed and may be
  retried safely on another host or slot.
- **Post-enqueue uncertainty** (`LaunchUncertain`, lost reply after sending
  launch descriptors, worker death before report) **never** triggers automatic
  re-execution. Agents query `Inspect(JobRef)` and reconcile explicitly.
- **Two independent witnesses:** Worker exit status is account-local and
  untrusted. Only the `Slot Monitor` / host service manager can attest that a
  slot's cgroup or microVM stopped and its subtree is empty (`populated 0`).

---

## 8. Threat Matrix and Explicit Non-Goals

Every mitigation below traces directly to the trust boundaries and failure
modes established in Sections 1–7:

| Threat / Actor | Capability | Architectural Mitigation |
| --- | --- | --- |
| **Compromised bastion / UDP relay** | Drops, delays, replays, or reroutes ciphertext | Cannot decrypt traffic, forge bindings, or obtain session metadata. Per-batch Noise binding checks block cross-handshake injection. |
| **Prompt-injected sub-agent** | Possesses a live leaf delegation key; attempts lateral movement, privilege escalation, or runaway loops | Bounded by attenuated `DelegationChain`, ephemeral Tier 2/3 sandbox, hard `CLOCK_BOOTTIME` ceiling, cgroup/network limits, and `RequireApproval` gates. |
| **Malicious / compromised server** | Emits malformed video, oversized scene graphs, or spoofed UI prompts | Client isolates one renderer/decoder per `Scope`, bounds memory/geometry/VRAM, and draws host/principal badges and approval dialogs in trusted local chrome. |
| **Compromised client GPU decoder** | Code execution inside a `surface.v1` decoder process | Cannot read WireGuard keys, SSH keys, `HandoverKey`s, or sibling attachments; OS sandbox blocks filesystem and network exfiltration. |
| **Sibling job interference** | One untrusted job tries to inspect, signal, or starve another on the same host | Tier 2/3 isolation separates UIDs/namespaces/guest kernels; per-job cgroups and isolated parsers contain resource exhaustion and crashes. |
| **Delayed / replayed datagram across rekey** | Old ciphertext arrives on handshake `A` after handover to `B` | Every packet carries its receive binding; every reply and batched send verifies the active approved binding before encrypting. |

### Explicit Non-Goals

- **No negotiation or downgrade** between V0.1 and proposed V0.2, or between
  different `AppKind` versions.
- **No raw X11, GL, or unsandboxed Vulkan forwarding.** Any future raw GPU API
  profile requires a validated sandbox design (e.g., WebGPU/Naga) in a separate
  RFC.
- **No implicit shell parsing** for `pipe.v1` or `actor.v1` launches.
- **No ambient SSH agent forwarding** into remote jobs or agent sandboxes.
- **No automatic re-execution** of uncertain or failed launches without explicit
  caller intent.
- **No claim of post-quantum confidentiality** from classical WireGuard alone.
  Quantum-resistant key exchange remains separate transport work as outlined in
  [PROTOCOL.md](../../PROTOCOL.md#future-work-on-post-quantum-key-exchange).
