# ShellGuard Architecture & Protocol RFCs

> [!WARNING]
> Every document in `docs/rfcs/` is a **draft proposal**. None of them alter
> shipped **ShellGuard Protocol V0.1** (marker `0x05`) or the current `sg`,
> `sgd`, and `shellguard-protocol` crates. There is **no protocol negotiation
> or silent downgrade** between V0.1 (`0x05`) and proposed V0.2 (`0x06`).

This directory separates forward-looking design work from the shipped V0.1
documentation at the repository root:

- **Shipped V0.1 (current code):**
  [README](../../README.md), [PROTOCOL.md](../../PROTOCOL.md),
  [DESIGN.md](../../DESIGN.md), [PRIVSEP.md](../../PRIVSEP.md), and
  [NOTES.md](../../NOTES.md).
- **Proposed V0.2+ (this directory):** architecture, wire abstractions, and
  delegation/sandbox specifications for generalizing ShellGuard beyond
  single-user PTYs and pipes.

## The Core Problem and Strategy

**The Core Problem**

Remote computing currently forces an artificial split between two workflows:

1. **Human remote UI** is trapped between 1970s character streams (PTYs) and
   pixel/GPU forwarders (VNC, RDP, Waypipe) that abandon roaming, per-batch
   channel binding, and strict distrust of remote output.
2. **Autonomous distributed compute** is bolted onto static SSH keys, agent
   forwarding, and bearer-token RPCs — brittle across disconnects, dangerous
   under prompt injection, and opaque to human oversight.

Both fail for the same reason: **there is no zero-trust, roaming, lease-bound
session substrate that separates *transport*, *authorization*, *isolated
compute*, and *client presentation*.**

**How These Three RFCs Flow From That Problem**

Rather than patching V0.1 (`0x05`) piecemeal or building parallel stacks, V0.2
(`0x06`) reuses ShellGuard's proven core (`iq-sanstun` WireGuard, per-batch
Noise binding, the seven allowed classical/post-quantum SSH algorithms, and
`sgd privsep`) and resolves the three distinct problems that appear once you
generalize past single-user PTYs:

| Problem Layer | RFC | Why It Must Be Solved Here |
| --- | --- | --- |
| **Architecture & trust boundaries** | [RFC 0001](0001-session-kernel-architecture.md) | Decouples `Job`, `Attachment`, `AppKind`, and client/server privilege separation so rich GPU surfaces and agent fleets share one kernel without exposing client keys or server hosts. |
| **Wire framing & transport physics** | [RFC 0002](0002-protocol-v02-core.md) | Replaces V0.1's hardcoded PTY framing, mutable selectors, stop-and-wait input, and 7.6 KB/RTT burst cap with immutable `JobRef`, multi-attachment `Scope`, four multiplexed lane classes, and binding-checked batching. |
| **Untrusted callers & governance** | [RFC 0003](0003-delegation-and-sandboxes.md) | Inverts V0.1's "trusted human cert" assumption for prompt-injectable agents via monotonic `DelegationChain`s, three-tier sandbox isolation, digest-pinned peer transfers, human `ApproveJob` gates, and fleet-wide revocation. |

## Reading Order

| RFC | Title | Summary |
| --- | --- | --- |
| [RFC 0001](0001-session-kernel-architecture.md) | Session Kernel, Application Profiles, GPU Surfaces, and Agent Compute Fabric | Unifies GPU-accelerated human remote surfaces (`terminal.v2`, `scene.v1`, `surface.v1`) and agent-driven distributed compute (`pipe.v1`, `actor.v1`, `cas.v1`) on one roaming, lease-bound session kernel with mirrored client and server privilege separation. |
| [RFC 0002](0002-protocol-v02-core.md) | ShellGuard Protocol V0.2 Core Abstraction | Defines the proposed `53 47 06` (`BE32(6)`) wire framing, immutable `JobRef`, multi-attachment `Scope` and roles (`Driver`, `Observer`, `Controller`), four multiplexed delivery lane classes, congestion control and multi-packet batching, DPLPMTUD, and stateful input safety. |
| [RFC 0003](0003-delegation-and-sandboxes.md) | Delegation, Ephemeral Sandboxes, and Human-in-the-Loop Governance | Specifies attenuated human-to-agent delegation chains (`max_depth = 4`), three worker isolation tiers (Fixed-UID, Ephemeral UID + namespaces, MicroVM), digest-pinned host-to-host peer transfers, step-up approval gates, fleet-wide revocation barriers, and provenance audit records. |

## Cross-RFC Invariants

Every RFC in this series preserves the security invariants established in V0.1
and answers the four review questions: *who authorized the operation, which
channel may carry the result, what proves success, and when the authority
ends*.

| Invariant | Proposed V0.2+ Rule |
| --- | --- |
| **Transport binding** | Every message, reply, chunk, and batched send carries and verifies the exact Noise handshake hash of the authenticated WireGuard batch. A binding change suppresses queued replies; it never falls back to a UDP address or "latest handshake". |
| **Explicit grant** | Possession of a device key, `JobRef`, `AttachmentId`, or route confers zero authority. Every operation requires a verified credential (certificate or attenuated `DelegationChain`), matching `policy_generation`, live validity bounds, and explicit capability intersection. |
| **Job vs. attachment lifetime** | A `Job` (supervised compute or surface) and an `Attachment` (one viewer/driver session with its own `Scope` and `HandoverKey`) have independent lifetimes. Handover moves an attachment without widening its role or extending its lease. |
| **Untrusted remote output** | Server output, video slices, scene display lists, accessibility trees, and worker status reports are untrusted data. Client renderers and decoders are sandboxed per attachment and bounded in memory, geometry, and frame time. |
| **Honest failure semantics** | A reservation or lost launch reply never triggers blind re-execution. Pre-exec failure is distinct from post-exec uncertainty; `Slot Monitor` teardown evidence is distinct from worker exit reports. |
| **No negotiation or downgrade** | V0.1 (`53 47 05`, `BE32(5)`) and proposed V0.2 (`53 47 06`, `BE32(6)`) use disjoint headers and signing domains. Endpoints require exact version and `AppKind` agreement and fail closed on mismatch. |

## Proposed Domains & Markers

For quick cross-reference, all proposed V0.2+ constants are consolidated here:

- **Datagram magic:** `53 47 06` (marker byte `0x06`, transcript `BE32(6)`)
- **Login signature namespace:** `shellguard-auth-v02@iqlusion.io`
- **Handover MAC domain:** `shellguard-handover-v02@iqlusion.io\0`
- **Delegation attenuation domain:** `shellguard-delegate-v02@iqlusion.io`
- **Step-up approval domain:** `shellguard-approval-v02@iqlusion.io`
- **Peer transfer grant domain:** `shellguard-transfer-v02@iqlusion.io`
- **Versioned `AppKind` profiles:** `pty.v1`, `terminal.v2`, `pipe.v1`,
  `scene.v1`, `surface.v1`, `actor.v1`, `cas.v1`
