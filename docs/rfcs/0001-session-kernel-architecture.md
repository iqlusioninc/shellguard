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

## Overview: Goals and Strategy

**Goals**
- Demote PTY from a hardcoded wire assumption to one versioned `AppKind`
  profile alongside other remote workloads.
- Unlock native, GPU-accelerated human surfaces (`terminal.v2`, `scene.v1`,
  `surface.v1`) with local responsiveness and zero trust in server output.
- Enable N:M distributed agent fleets (`pipe.v1`, `actor.v1`, `cas.v1`) with
  real-time human observation, step-up approval, and interactive takeover.

**Strategy**
- Unify human surfaces and autonomous agent compute on one `Job` +
  multi-`Attachment` Session Kernel instead of maintaining separate remote
  desktop and RPC protocols.
- Mirror `sgd privsep` on the client (`Client Session Broker`, `Trusted Local
  Chrome`, and sandboxed per-attachment renderers) so video decoders and
  external local apps never touch keys or sibling attachments.
- Favor bounded declarative and media rendering over unsandboxed raw GPU API
  forwarding, and enforce honest failure reporting via a guard-owned Job
  Journal kept strictly separate from worker exit reports.

## 1. Status & Scope

ShellGuard V0.1 already contains two distinct application models riding on the
same roaming, channel-bound WireGuard substrate:

1. **Interactive shells (`pty`)** — ordered input records paired with
   state-synchronized terminal screen snapshots (`display.rs`).
2. **Piped commands (`pipe`)** — signed `BLAKE2s(argv)` execution paired with
   three reliable, backpressured byte streams (`pipe.rs`).

Yet V0.1 still hardcodes `cols, rows` on `Msg::Hello`, mixes PTY messages into
top-level `Msg`, binds one paired device to one active attachment, and treats
`permit-pty` as the universal login grant.

This RFC generalizes V0.1's implicit split into an explicit **Session Kernel**
supporting versioned **application profiles (`AppKind`)**. It addresses two
seemingly separate ambitions simultaneously:

1. **GPU-accelerated client surfaces** — typed terminals, retained 2D/vector
   scenes, and remote desktop / headless Wayland surfaces rendered natively on
   the client GPU.
2. **Agent-driven distributed compute** — fleets of supervised, attenuated,
   recoverable remote jobs orchestrated by autonomous agents with cryptographic
   human-in-the-loop oversight.

---

## 2. Unifying Thesis: One Session Kernel, Two Workloads

Human-operated GPU surfaces and autonomous distributed agent compute are not
competing directions. They are **two halves of the same session kernel**:

> **ShellGuard separates *transport*, *authorization and delegation*,
> *supervised isolated compute*, and *client-side presentation* — so PTYs,
> GPU-accelerated remote desktops and canvases, and autonomous distributed
> agent workloads are all typed `AppKind` profiles over one verifiable session
> kernel.**

Once every remote workload is a supervised **`Job`** of a typed **`AppKind`**,
and every human or agent accesses it through a capability-scoped
**`Attachment`** with its own `Scope { attachment, epoch }` and `HandoverKey`,
the two workloads reinforce each other naturally:

- **Agents drive distributed compute** across many hosts using programmatic
  profiles (`pipe.v1`, `actor.v1`, `cas.v1`) and headless GUI automation
  (`surface.v1` agent lens).
- **Humans operate a GPU-accelerated mission control** using visual profiles
  (`terminal.v2`, `scene.v1`, `surface.v1` human lens).
- **Multi-attachment jobs unify both in real time:**
  - A human opens a live, GPU-accelerated **`Observer`** (`-x`) attachment to an
    agent's running build, debugger terminal, or headless browser surface — then
    performs an explicit **step-up takeover** to `Driver` with their own human
    credential when intervention is needed, and detaches back to the agent.
  - An agent opens an **`Observer`** attachment to a human's job (logs, terminal
    state, or scene tree) to diagnose failures without gaining input authority.
  - Agents emit **retained GPU scenes (`scene.v1`)** — execution DAGs, flame
    graphs, structured diffs, and visual context — rendered natively at 120 Hz
    on the human's GPU instead of streaming walls of text into a PTY.

---

## 3. Domain Model & Object Lifetimes

Every object below has a distinct identity, authority boundary, and termination
rule. Conflating any two objects reproduces the failure modes documented in
[AGENTS.md](../../AGENTS.md#review-rules-learned-from-the-spike).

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

Rather than encoding terminal semantics in the core protocol, ShellGuard V0.2
defines versioned, non-negotiable `AppKind` profiles. Endpoints agree on exact
profile strings (e.g. `scene.v1`) or fail closed with `UnsupportedApp`.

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

ShellGuard treats output from even an authenticated, pinned server as untrusted
([PROTOCOL.md](../../PROTOCOL.md#security-considerations)). Adding hardware
video decoders, vector rasterizers, and external local apps dramatically
expands the client attack surface.

The proposed client architecture mirrors `sgd privsep` by splitting authority
into three distinct components:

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

The server extends the fixed-UID topology in
[PRIVSEP.md](../../PRIVSEP.md#processes-and-authority) to support multiple
`AppKind` backends and multiple concurrent attachments per job.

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
  [RFC 0003](0003-delegation-and-sandboxes.md#3-ephemeral-sandbox-slots-and-three-tier-isolation).

---

## 7. Distributed Agent Fleet Topology & Honest Failure Semantics

Moving from V0.1's 1:1 pairing to an agent-driven distributed computing fabric
introduces N:M fan-out and direct host-to-host data transfer:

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

## 8. Threat Matrix & Explicit Non-Goals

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
