# RFC 0003: Delegation, Ephemeral Sandboxes, and Human-in-the-Loop Governance

> [!WARNING]
> **Draft Proposal — Not Implemented.** This RFC builds on the proposed
> privilege-separated architecture in [PRIVSEP.md](../../PRIVSEP.md) and
> [RFC 0001](0001-session-kernel-architecture.md) using the proposed wire
> primitives of [RFC 0002](0002-protocol-v02-core.md). It does **not** alter
> shipped **ShellGuard Protocol V0.1** (marker `0x05`). There is **no protocol
> negotiation or silent downgrade**.

**Companion RFCs:**
[RFC 0001 (Session Kernel Architecture)](0001-session-kernel-architecture.md) ·
[RFC 0002 (Protocol V0.2 Core)](0002-protocol-v02-core.md)

---

## Overview: Goals and Strategy

**Goals**
- Contain prompt-injected agents and untrusted remote workloads to minimal
  blast radius across hosts, binaries, networks, and compute resources.
- Eliminate ambient human credentials from automated agent fleets while keeping
  post-quantum and classical algorithm support consistent with V0.1.
- Allow direct host-to-host artifact transfers without granting cross-host
  execution authority.
- Put cryptographic human oversight and fleet-wide kill-switches directly in
  the execution path.

**Strategy**
- Build strictly monotonic, depth-bounded `DelegationChain`s over ShellGuard's
  existing seven SSH algorithms, fitting inside the 32 KiB proof limit.
- Extend `PRIVSEP.md`'s out-of-tree `Slot Monitor` across three isolation tiers
  (Fixed-UID -> Ephemeral UID + namespaces -> MicroVM) with mandatory
  manager-verified cleanup and quarantine on uncertainty.
- Gate sensitive actions with digest-pinned `PeerTransfer` grants and
  trusted-chrome human `ApproveJob` signatures bound to exact parameters and
  `policy_generation`.
- Default autonomous agent tiers to short offline leases, fail-closed stale
  revocation feeds, and `KillOnRevoke` teardown.

## 1. Status & Threat Model

In V0.1, any valid user certificate containing `permit-pty` grants the full
privileges of the target Unix account ([DESIGN.md](../../DESIGN.md#prototype-trust-model)).
That model is unsuitable for autonomous agent fleets, where a **prompt-injected
agent** may attempt to pivot across hosts, execute unexpected binaries, open
unbounded egress connections, or retry destructive commands.

### 1.1 Threats Addressed

- **Prompt-injected sub-agent:** Holds a valid delegated leaf key; tries to
  widen its capabilities, reach unauthorized hosts, escape its workspace, or
  loop indefinitely.
- **Compromised worker / sandbox:** Arbitrary code execution inside a job;
  tries to access sibling jobs, host keys, service sockets, or forge exit
  success to trigger premature slot reuse.
- **Compromised orchestrator:** Holds an intermediate delegation key; must not
  exceed its own grant or bypass human step-up approvals.
- **Duplicate / racing retries:** Network drops cause an orchestrator to retry
  non-idempotent launches concurrently.
- **Stale revocation / restart rollback:** A revoked delegation key attempts to
  open a new job after a daemon restart or network partition.

### 1.2 The Four Review Questions for Delegated Compute

| Question | Answer in This RFC |
| --- | --- |
| **Who authorized the operation?** | Root CA -> enrolled human/service certificate -> strictly attenuated `DelegationChain` -> optional human `ApproveJob` signature. |
| **Which channel may carry the result?** | The exact authenticated `TransportBinding` and `Scope` of the requesting attachment (RFC 0002). |
| **What proves success?** | For execution: `Job Guard`'s Job Journal + exit status. For containment/cleanup: independent `Slot Monitor` / host service manager evidence (`populated 0` or VMM stop). Never a worker report alone. |
| **When does authority end?** | At the earliest of: any link's `valid_before`, local `CLOCK_BOOTTIME` lease deadline, `policy_generation` bump, or revocation of the CA, root subject, any intermediate key, leaf key, or `delegation_id`. |

---

## 2. Attenuated Delegation Credentials (`Human -> Orchestrator -> Sub-Agent`)

V0.2 introduces a two-layer credential reusing ShellGuard's exact seven allowed
SSH algorithms (`ssh-ed25519`, `ecdsa-sha2-nistp384`, `ssh-mldsa-44`,
`ssh-mldsa-65`, `ssh-mldsa-87`, `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`).
There is **no** algorithm fallback and **no** retry of a composite signature as
one of its components.

1. **Root Grant:** An OpenSSH user certificate signed by a pinned CA with a
   ShellGuard-specific audience/enrollment binding.
2. **Attenuation Chain (`DelegationChain`):** Zero to four signed
   `AttenuationBlock`s chained from the root certificate's subject key to the
   leaf agent's key (`max_depth = 4`, bounded by the 32 KiB proof limit).

### 2.1 `AttenuationBlock` and `CapabilityMask` (Rust Sketch)

```rust
pub const MAX_DELEGATION_DEPTH: usize = 4;

/// Signed by the parent key under domain "shellguard-delegate-v02@iqlusion.io".
pub struct AttenuationBlock {
    /// BLAKE2s-256 of the parent (root certificate bytes or previous block).
    pub parent_hash: Hash,
    /// Stable identifier for targeted revocation and provenance logs.
    pub delegation_id: Id,
    /// Public key authorized to act or delegate further (SSH wire encoding).
    pub delegate_pubkey: Vec<u8>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub caps: CapabilityMask,
}

pub struct CapabilityMask {
    pub services: AllowSet<ServiceId>,          // hosts/services permitted
    pub app_kinds: AllowSet<AppKind>,           // e.g. { PipeV1, CasV1 }
    pub roles: AllowSet<Role>,                  // e.g. { Driver, Observer }
    pub operations: AllowSet<OperationKind>,    // Open, Attach, List, Inspect, ...
    pub exec_policy: ExecPolicy,                // allowed binary/argv digests or paths
    pub no_new_privs: bool,                     // mandatory true unless policy opts out
    pub egress: EgressPolicy,                   // None | Allowlist(prefixes) | AccountDefault
    pub max_job_seconds: u32,                   // CLOCK_BOOTTIME ceiling per job
    pub max_concurrent_slots: u16,              // concurrent jobs on this service
    pub resources: ResourceLimits,              // cpu_ms_per_s, mem_bytes, pids, gpu_vram
    pub termination: TerminationPolicy,         // RetainOnExpiry | KillOnRevoke | KillOnDetach
}
```

### 2.2 Signature Domain & Strict Monotonicity Rules

Each `AttenuationBlock` is signed using SSHSIG version 1, namespace
**`shellguard-delegate-v02@iqlusion.io`**, hash algorithm **`sha512`**, over
`BE32(6) || canonical_encode(block)`.

The `Authorizer` MUST enforce all of the following before issuing a decision:

1. **Pre-crypto bounds:** Check `blocks.len() <= MAX_DELEGATION_DEPTH` and
   total proof length `<= 32,768` bytes before verifying any signature.
2. **Chain continuity:** Verify root certificate against the pinned CA and
   enrollment rule; verify `block[i].parent_hash` matches the preceding bytes;
   verify each `block[i]` signature with the preceding subject/delegate key;
   verify the final login SSHSIG with `blocks.last().delegate_pubkey`.
3. **Monotonic attenuation:** For every link `i`, enforce:
   - `block[i].valid_after >= prev.valid_after`
   - `block[i].valid_before <= prev.valid_before`
   - `block[i].caps ⊆ prev.caps` (every set is a subset, every numeric limit
     is `<=`, `no_new_privs` can only transition `false -> true`, and `egress`
     can only narrow — never widen).
4. **Policy intersection:** Compute
   `effective = enrollment_rule ∩ leaf.caps ∩ current_policy`. Fail closed on
   any unknown capability or restriction field.
5. **Multi-link revocation check:** Check revocations for the issuer CA, root
   subject, **every** intermediate delegate key, the leaf key, and **every**
   `delegation_id` in the chain.

### 2.3 Proof-Size Budget (32 KiB Limit)

Because V0.2 retains the 32 KiB fragmented proof limit (`ProofPart` / `ProofAck`
with a 32-bit mask), deep post-quantum delegation chains hit the proof budget
sooner than classical chains:

| Algorithm | Approx. Pubkey + Sig per Link | Typical Depth Fitting in 32 KiB (incl. Root Cert + Login Sig) |
| --- | ---: | ---: |
| `ssh-ed25519` | ~0.2 KB | Depth 4 (comfortably under 2 KB) |
| `ecdsa-sha2-nistp384` | ~0.3 KB | Depth 4 (comfortably under 3 KB) |
| `ssh-mldsa-44` | ~3.9 KB | Depth 4 (~20 KB total) |
| `ssh-mldsa-65` | ~5.4 KB | Depth 3 (~22–28 KB total); Depth 4 can exceed 32 KiB |
| `ssh-mldsa-87` | ~7.4 KB | Depth 2 (~22–30 KB total); deeper chains exceed 32 KiB |
| `ssh-mldsa87-p384` | ~7.6 KB | Depth 2 (~23–31 KB total) |

Deployments using ML-DSA-65/87 or composites MUST enforce shorter chain depths
or delegate using a smaller supported algorithm. A chain exceeding 32 KiB is
rejected cleanly before signature verification; **never** raise the proof limit
silently or drop intermediate links.

---

## 3. Ephemeral Sandbox Slots and Three-Tier Isolation

As noted in [PRIVSEP.md](../../PRIVSEP.md#security-boundary), two jobs sharing
a Unix UID can signal or inspect each other. For untrusted agent workloads,
ShellGuard generalizes the single-use worker slot in `PRIVSEP.md` into three
isolation tiers — all supervised by the **same** out-of-tree `Slot Monitor` and
host service manager.

| Property | Tier 1: Fixed-UID Persistent Account | Tier 2: Ephemeral UID + Namespaces | Tier 3: MicroVM Slot |
| --- | --- | --- | --- |
| **Typical Workload** | Human interactive shells (`pty.v1`, `terminal.v2`), trusted account commands | Fast agent `pipe.v1`, `actor.v1`, `scene.v1`, deterministic builds | Prompt-injected browser/desktop agents (`surface.v1`), untrusted code execution |
| **Identity & Kernel Boundary** | Dedicated persistent non-root Unix UID; private devpts; shared host kernel | Ephemeral UID from manager-owned pool; mount, PID, IPC, UTS, net, and user namespaces | Dedicated guest kernel (Firecracker / Cloud Hypervisor / Kata) |
| **Filesystem** | Account home directory | Read-only CAS input mounts + ephemeral tmpfs/overlay scratch (wiped on reconcile) | Minimal immutable rootfs + read-only CAS virtio-fs/block + ephemeral scratch disk |
| **Privileges & Syscalls** | `no_new_privs` default, empty cap bounding set | `no_new_privs` mandatory, empty caps, seccomp-bpf allowlist | Unprivileged VMM process on host, `no_new_privs`, seccomp-bpf on host VMM |
| **Network Egress** | Account default | Configurable `netns`: `None` (loopback only) or strict allowlist | No host network; explicit egress proxy/filter or none |
| **IPC to `Job Guard`** | Inherited `SOCK_SEQPACKET` + PTY/pipe FDs | Inherited `SOCK_SEQPACKET` + `SHELLGUARD_APP_FD` / pipe FDs | Host-side vsock / virtio-serial bridged into `Job Guard` |
| **Independent Kill Proof** | `cgroup.kill` + `cgroup.events` `populated 0` | `cgroup.kill` + `populated 0` + ephemeral UID/IPC/overlay sweep | Host kills VMM cgroup + `populated 0` + disk/vsock teardown |

### 3.1 Slot State Machine & Quarantine Rules

```text
Idle ──► Reserved ──► Armed ──► Dispatched ──► Running ──► Draining ──► Reconciling ──► Clean (new slot_gen)
                                                                             │
                                                                             ▼ (on failure / timeout)
                                                                        Quarantined
```

- **Irreversible dispatch:** Once the guard enqueues launch authority onto the
  slot's channel, the slot is spent. Never redeliver a launch to another slot
  after a timeout.
- **Manager-verified cleanup checklist** before transitioning `Reconciling -> Clean`:
  1. Disable restart and new placement into the old slot.
  2. Issue `cgroup.kill` and verify `populated 0` in `cgroup.events` (for
     Tier 3, confirm the host VMM process exited and its cgroup is empty).
  3. For Tier 2, verify zero remaining processes, POSIX/SysV IPC objects, or
     open descriptors for the ephemeral UID, and discard the writable overlay.
  4. Close all guard-side descriptors from the old slot and allocate fresh
     kernel channels with an incremented `slot_generation`.
- **Quarantine on uncertainty:** Any slot whose cleanup cannot be verified
  enters `Quarantined`, still counts against host capacity, and never returns
  to `Idle` until an operator or manager reconciliation clears it.

---

## 4. Authorized Host-to-Host Peer Transfer (`cas.v1`)

To move large artifacts, build caches, or model checkpoints between Host A and
Host B without routing bytes through the orchestrator:

1. **Mint grant:** The orchestrator signs a single-use `TransferGrant` under
   domain **`shellguard-transfer-v02@iqlusion.io`**:
   `BE32(6) || transfer_id || source_service || dest_service || target_job_ref || blake2s_digest || max_bytes || valid_before`.
2. **Register on destination:** The orchestrator submits `PeerTransfer(grant)`
   to Host B (authorized by the orchestrator's `DelegationChain`). Host B
   verifies the grant and exposes a bounded, single-use receiver slot keyed by
   `transfer_id`.
3. **Direct push:** Host A opens a WireGuard-authenticated `cas.v1` transfer
   channel to Host B's transfer endpoint and streams bytes up to `max_bytes`.
4. **Verify before exposing:** Host B computes the streaming `BLAKE2s-256`
   digest of received bytes. **Only** when the final digest exactly matches
   `blake2s_digest` does Host B commit the immutable blob/tree and mount it
   read-only into `target_job_ref`.

**Security invariant:** Possessing a `TransferGrant` gives Host A **zero**
`Open`, `Attach`, `Exec`, `List`, or shell authority on Host B. A tampered or
oversized stream is discarded and never becomes visible to the target job.

---

## 5. Human-in-the-Loop Step-Up Approval Gates

Host policy classifies sensitive operations into three outcomes:

- **`Allow`** — execute immediately within the caller's `CapabilityMask`.
- **`Deny`** — reject immediately with `Denied`.
- **`RequireApproval { approver_group, min_approvals, max_wait }`** — pause
  launch until the required human signature(s) arrive.

```mermaid
sequenceDiagram
    participant Ag as Agent (Delegated Key)
    participant Au as Authorizer (Host)
    participant JG as Job Guard (Host)
    participant Hu as Human GPU Client (Trusted Chrome)

    Ag->>Au: Open(OpenSpec) + DelegationChain
    Au->>JG: Reserve job (no slot armed, no exec)
    JG-->>Ag: PendingApproval(job_ref, approval_digest, expires_at)
    Note over Ag,Hu: Orchestrator forwards approval_digest to Human Client
    Hu->>Hu: Fetch & render canonical request in Trusted Local Chrome
    Hu->>Au: ApproveJob(job_ref, policy_gen, approval_digest, agent_chain_digest) + Human Sig
    Au->>Au: Verify human grant, agent grant, unchanged policy_gen & deadline
    Au->>JG: One-use LaunchDecision
    JG->>JG: Arm Slot Monitor & dispatch worker
    JG-->>Ag: Welcome(job_ref, Scope)
```

### Approval Binding & Safety Rules

- **Signature domain:** SSHSIG version 1, namespace
  **`shellguard-approval-v02@iqlusion.io`**, hash algorithm **`sha512`**, over
  `BE32(6) || service_id || account || job_ref || policy_generation || approval_digest || agent_chain_digest`.
- **`approval_digest`** commits to the exact canonical `OpenSpec`, `AppParams`
  (including `BLAKE2s(argv)` for `pipe.v1`/`actor.v1`), isolation tier, and
  `ResourceLimits`. Mutating any argument, timeout, or egress rule invalidates
  the approval.
- **No slot armed while pending:** A `PendingApproval` reservation holds only a
  bounded journal entry. It consumes no worker slot and cannot execute.
- **Trusted local chrome:** The human client displays the canonical approval
  fields (host, account, `AppKind`, command/digest, egress, resources, agent
  delegation chain) inside **outer OS/client chrome** — never inside pixels
  rendered by an agent's `scene.v1` or `surface.v1`.
- **Single-use & expiry:** An approval expires at `expires_at` and is consumed
  atomically on first use. Revocation or a `policy_generation` bump before
  consumption cancels the pending reservation.
- **Approval vs. Takeover:** `ApproveJob` authorizes one specific launch and
  grants the agent no extra rights. When interactive human intervention is
  needed on a running job, the human instead uses `Attach(job_ref, Role::Driver,
  takeover: true)` (RFC 0002), keeping the human's signing key completely
  isolated from the agent.

---

## 6. Fleet-Wide Revocation, Kill-Switch & Provenance Audit

### 6.1 Extending the 4-Step Revocation Barrier Across N Hosts

Extending [PRIVSEP.md — Expiry, revocation, and teardown](../../PRIVSEP.md#expiry-revocation-and-teardown):

1. **Publish immutable revocation:** Increment `policy_generation` and/or add
   the compromised `delegation_id` or subject key fingerprint to the
   authoritative revocation store (durably committed before reporting success).
2. **Fence every host's Transport & Job Guard:** Each host's `Authorizer`
   distributes the new generation and revoked IDs over trusted control
   channels, discarding pending exchanges, attachments, handover keys, queued
   lane batches, and receipts tied to revoked chains.
3. **Confirm access stopped:** Require each host's `Transport` and `Job Guard`
   to acknowledge the fence — or independent host manager confirmation that
   the instance stopped. Report fleet revocation as `Pending` until every
   affected host satisfies this rule.
4. **Apply `TerminationPolicy`:** For jobs marked `KillOnRevoke` (default for
   all autonomous Tier 2 and Tier 3 agent jobs), immediately signal the
   `Slot Monitor` to tear down the cgroup / microVM and reconcile the slot.

### 6.2 Short Leases & Fail-Closed Stale Feeds

- Autonomous agent delegation chains SHOULD use short offline leases (minutes,
  never 24 hours).
- If a host's revocation feed becomes stale past its configured freshness
  deadline, the `Authorizer` MUST fail closed: stop admitting new agent
  logins and retire active `KillOnRevoke` attachments at lease expiry.

### 6.3 Secret-Free Provenance Audit Record

Every significant lifecycle transition emits a structured, access-controlled
audit record. Audit logs MUST **never** contain private keys, proofs, handover
secrets, raw argv secrets, environment variables, clipboard data, or
terminal/surface contents.

| Field | Example / Meaning |
| --- | --- |
| `timestamp_utc` / `boot_ns` | Wall clock and `CLOCK_BOOTTIME` timestamps |
| `service_id` / `policy_generation` | Host service instance and active policy snapshot |
| `job_ref` / `slot_tier` / `slot_generation` | Immutable `JobRef { id, gen }` and isolated slot identity |
| `event` | `Open`, `PendingApproval`, `ApproveJob`, `Attach`, `Takeover`, `Handover`, `PeerTransfer`, `Revoke`, `Exit`, `MonitorReaped` |
| `root_issuer_fp` / `root_subject_fp` | SHA-256 fingerprints of CA and root certificate key |
| `delegation_ids` / `leaf_subject_fp` | Ordered chain of `delegation_id`s and leaf key fingerprint |
| `approver_fps` | SHA-256 fingerprint(s) of any step-up human approvers |
| `app_kind` / `argv_digest` / `cas_digests` | Exact profile, `BLAKE2s(argv)`, and input/output content digests |
| `outcome` / `cleanup_evidence` | Separate status for protocol result vs. `Slot Monitor` teardown (`populated 0`, `quarantined`) |

---

## 7. Adversarial Acceptance Test Matrix

Mirroring [PRIVSEP.md — Acceptance tests](../../PRIVSEP.md#acceptance-tests),
the following deterministic and VM tests gate deployment of these proposals:

| Test Scenario | Required Observation |
| --- | --- |
| **Delegation widening** | An intermediate block attempts to add a host, `AppKind`, role, egress permission, `no_new_privs=false`, or later `valid_before` than its parent. Rejected before any slot lookup. |
| **Depth & 32 KiB overflow** | Chain of depth 5, or ML-DSA-65/87 chain exceeding 32,768 bytes, is rejected cleanly before signature verification; no partial link acceptance. |
| **Intermediate link revocation** | Revoke `delegation_id` at depth 1 while root and leaf keys remain valid. All active attachments on that branch terminate; sibling branches continue unaffected. |
| **Tier 2 ephemeral UID escape** | Job tries to signal a sibling slot, read another UID's `/proc`, attach to host sockets, or leave a process/IPC object behind. Blocked by namespaces/seccomp; cleanup sweep leaves zero residue. |
| **Tier 3 MicroVM monitor stall** | Freeze guest kernel and stall the `Slot Monitor` watchdog. Host service manager kills the VMM cgroup (`populated 0`), closes host vsock, and quarantines the slot until reconciled. |
| **Peer-transfer digest tamper** | Flip one bit in a `cas.v1` stream or exceed `max_bytes`. Host B discards the stream; target job never sees partial/tampered data; Host A gains no exec authority. |
| **Step-up approval replay / mutation** | Reuse a consumed `ApproveJob`, or mutate one byte of `argv`, timeout, or egress after approval. Rejected; no slot armed. |
| **Approval during policy bump** | Bump `policy_generation` between `PendingApproval` and `ApproveJob`. Reservation is cancelled; fresh request and approval required. |
| **Stale revocation feed** | Pause revocation feed past freshness threshold. New agent logins fail closed; active `KillOnRevoke` leases stop at expiry. |
| **Dirty slot quarantine** | Simulate a failed `cgroup.events` cleanup check. Slot stays `Quarantined` and counts against capacity; never re-assigned to a new job. |
| **Human takeover isolation** | Human attaches with `Role::Driver, takeover: true` to an agent's running `surface.v1` job. Agent loses input rights immediately; agent never sees human signing keys, handover secret, or human-typed bytes after takeover. |
