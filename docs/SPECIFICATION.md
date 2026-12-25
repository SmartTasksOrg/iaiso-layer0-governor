# IAIso Layer 0 — specification

Version 0.1 · status: reference implementation · license: Apache-2.0

## 1. Purpose and scope

IAIso Layer 0 is an **out-of-process control plane** that enforces resource- and provenance-based
governance on sandboxed workloads (VMs, containers, Wasm) from *outside* the workload, at the
host/hypervisor boundary. It is the hardware/hypervisor **anchor** the IAIso SDK defers to the
operator: the SDK bounds a *cooperating* agent inside its process; Layer 0 bounds a *non-cooperating*
one from outside, where arbitrary code in the workload cannot reach the decision.

Scope: admission, resource budgeting, pressure-based throttling and quarantine, lifecycle and
assignment integrity, consent-gated authorization, and tamper-evident audit — across a pluggable set
of runtimes. Out of scope: the guest OS, the application inside the sandbox, and the VMM's internals
(the governor orchestrates a VMM; it does not modify one).

## 2. Design principles

1. **The governor is the sole authority over the resources it manages, and sits outside the tenant's
   reach.** A workload may *request*; only the governor *decides*.
2. **Decisions read host-measured ground truth** (PSI, cgroup counters) — never values a workload
   reports about itself.
3. **Fail closed.** When the system cannot establish that an action is safe, it denies.
4. **Every lifecycle path passes the same admission gate** (new, restart, restore, re-admit) — no
   back door around the checks.
5. **An identifier is never an authenticator.** Naming an environment or a session does not grant
   access to it; a principal-bound capability does.
6. **Authority is attributable and tamper-evident.** Every decision is recorded in a hash-chained log.

## 3. Architecture

```
workload (guest VM / container / wasm)      — may request; may NOT decide
        │ request / heartbeat / release
        ▼
┌──────────────────────── Governor (control plane) ──────────────────────────┐
│ consent verify → admission gate → provenance → fenced lease                 │
│ heartbeat: host deltas → pressure engine → quarantine on escalation         │
│ plugins (on_admit / pressure / lifecycle / event)                           │
│ hash-chained audit  +  IAIso AuditEvent → SIEM                              │
└───────────────┬────────────────────────────────────────────────────────────┘
                ▼ adapter (thin: approved lifecycle ops + host caps)
   Firecracker | Cloud Hypervisor | libvirt(QEMU/Xen/LXC) | Docker | Podman |
   Kata | gVisor | Wasmtime | WasmEdge | systemd-nspawn | LXC
```

All authority logic lives in the policy engine. Adapters only execute approved operations and apply
the host-side caps (cgroups / fuel limits) that back the budgets.

## 4. Controls (normative)

A conforming deployment MUST provide these, each independently configurable:

| # | Control | Guarantee |
|---|---|---|
| C1 | Global / per-principal / per-domain resource budgets | bounded resource use |
| C2 | Atomic admission (compare-and-set) | no concurrent over-claim of the budget |
| C3 | Admission rate window | burst control |
| C4 | Fail-closed under host pressure (PSI limits) | deny, not degrade, under load |
| C5 | Pressure-based escalation → quarantine | runaway caught out-of-process |
| C6 | Pool partition by trust domain | no environment served across domains |
| C7 | Reimage-on-assign from a trusted base | no residual / implant carried across uses |
| C8 | Consumer-side attestation | provenance verified before trust |
| C9 | Lease fencing (monotonic epoch + token) | superseded holders rejected |
| C10 | Verified teardown + scrub | no residual state, no stale control |
| C11 | Consent (capability) binding | an identifier is not an authenticator |
| C12 | Hash-chained audit | tamper-evident attribution |

Each control maps to a validated simulation result (see [MATHEMATICS.md](MATHEMATICS.md),
[BENCHMARKS.md](BENCHMARKS.md)) and is asserted by `python -m governor selftest`.

## 5. Interfaces

### 5.1 Governor API

```
request_environment(principal, domain, consent_token=None, required_scope="env.acquire") -> Lease | Denied
heartbeat(env_id, token, epoch, cpu_ms=0, io_bytes=0, nesting=0) -> {ok, outcome|reason, pressure}
release(env_id, token=None, epoch=None) -> bool
quarantine(env_id, reason) -> None
status() -> dict          # iaiso version, adapter, active counts, pressure, plugins, audit_intact
```

`Lease = {env_id, principal, domain, epoch, token, expires_at}`. `Denied(reason)` carries a stable
reason string (`global_budget`, `principal_quota`, `domain_budget`, `rate_limited`, `pressure:<r>`,
`consent_invalid`, `cross_domain`, `attestation_failed`, `plugin:<reason>`).

### 5.2 Adapter contract

```
provision(env_id, domain, limits) -> env_meta{id,last_domain,dirty,attested,...}
reimage(env_id)                    -> rebuild from trusted base
start(env_id)
destroy(env_id, scrub)             -> terminate; if scrub, verify wiped
attest(env_id) -> bool             -> provenance verifies
```

A runtime is added by implementing these five methods plus applying host caps (helper:
`cgroup_v2_caps`). Nothing else in the system changes.

### 5.3 Plugin hooks (third-party integrations)

A plugin is a module under `integrations/<name>/` exposing `register(registry)`:

```
on_admit(principal, domain, env_id, ctx) -> str|None   # str = deny reason (veto)
add_pressure(env_id, host) -> float                     # extra pressure signal
on_lifecycle(event, env_id, info)                       # grant|release|quarantine
on_event(kind, data)                                    # every audit event
```

Hooks are optional and isolated (an exception is logged and skipped, never fatal).

### 5.4 Configuration

`config.yaml` selects `runtime`, `dry_run`, `strict`, the `limits` (C1–C12 thresholds), `iaiso`
(audit sink, consent secret), and per-adapter settings. See the shipped file for the schema.

## 6. Supported runtimes & hardware

| Class | Runtimes | Host requirement |
|---|---|---|
| microVM | firecracker, cloudhypervisor | Linux + KVM; x86_64 / aarch64; cgroup v2; PSI (kernel ≥4.20) |
| general VM | libvirt (QEMU/KVM; Xen, LXC via `uri`) | Linux + KVM; cgroup v2 |
| OCI sandbox | kata, gvisor | Linux; Kata needs KVM, gVisor does not; cgroup v2 |
| container | docker, podman | Linux; cgroup v2 |
| wasm | wasmtime, wasmedge | arch-neutral; fuel/gas + memory-page limits |
| OS sandbox | nspawn, lxc | Linux; cgroup v2 |

Language: Python ≥3.10 (IAIso SDK 0.4.x supports 3.10–3.12). The pure-Python governance runs on any
OS for development/testing; hardware-backed caps require Linux.

## 7. Conformance

A deployment conforms if: (a) all of C1–C12 are present and enforced from outside the workload; (b)
`python -m governor selftest` passes (10/10); (c) pressure inputs are host-measured; (d) the audit
chain verifies. The selftest is the executable conformance suite.

## 8. Security posture & limitations

- This is a **reference** control plane, not a hardened production daemon. Production hardening:
  run under a dedicated service identity; use the jailer per VM; sign base images and implement real
  attestation; calibrate IAIso's pressure thresholds before `strict`; ship the audit off-host.
- The governor orchestrates a VMM; it is not itself an isolation boundary — it depends on the
  underlying runtime (Firecracker, etc.) for guest/host isolation and on the host for cgroup
  enforcement.
- See [THREAT-MODEL.md](THREAT-MODEL.md) for the abuse classes addressed and the trust boundaries.
