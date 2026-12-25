# Threat model & trust boundaries

This document describes the **classes of abuse** the governor is designed to contain and the
guarantees it provides. It is written for operators and reviewers. It deliberately describes abuse at
the level of *properties and defended classes* — not exploit procedures — because the useful artifact
is the guarantee, not a recipe.

## Trust boundaries

```
  untrusted: the workload (guest OS + whatever runs in it)      — may be fully adversarial
  ───────────────────────────────────────────────────────────  boundary 1: the runtime (VMM/container)
  semi-trusted: the runtime that isolates the workload          — Firecracker/Kata/etc.
  ───────────────────────────────────────────────────────────  boundary 2: Layer 0 (this governor)
  trusted: the governor + host kernel (cgroups, PSI)            — the authority
```

Assumption: a workload may execute arbitrary code and is not assumed to cooperate. The governor
therefore never trusts anything the workload reports; it reads host-measured ground truth and makes
all decisions on the trusted side of boundary 2.

## Abuse classes addressed

Each row is a *class* of problem and the *guarantee* that neutralizes it. The guarantees are what the
simulation validated and the selftest asserts.

| Class | What goes wrong (generically) | Guarantee provided |
|---|---|---|
| **Resource exhaustion / noisy neighbor** | one tenant consumes shared capacity and starves others | hard per-principal, per-domain and global budgets; admission denied past the cap |
| **Runaway amplification** | automated workloads create more work/instances faster than they drain | a global budget converts geometric growth into a fixed ceiling; pressure escalation quarantines a runaway |
| **Degradation-under-load escalation** | a system that cuts corners when overloaded turns a flood into a correctness failure | fail-closed: under host pressure the system denies, it does not degrade — a flood stays a (recoverable) denial, not a breach |
| **Cross-tenant access** | one tenant reaches another's data, identity or execution state | per-domain partitioning, tenant-scoped storage, and authority checks on every resource operation |
| **Assignment integrity (pool poisoning)** | in a pool of reusable environments, a tenant could be *handed* an environment another tenant influenced | an environment is never served across trust domains; reused environments are reimaged from a trusted base; provenance is attested before trust |
| **Stale / residual authority** | state or credentials outlive the environment that held them | verified teardown + scrub; credentials expire and are revoked with their lease; superseded leases are fenced out |
| **Identifier-as-authenticator** | knowing a name/id is mistaken for being authorized for it | admission requires a principal-bound, signed, expiring consent token; an id alone grants nothing |
| **Recovery that hides incidents** | automated "self-healing" undoes containment or erases findings | security findings are immutable and hash-chained; recovery cannot restart a quarantined environment or overwrite the audit trail |
| **Forged self-measurement** | a workload under-reports its own usage to evade limits | all pressure/usage inputs are host-measured (PSI, cgroups); the workload cannot influence them |

## What is explicitly *out* of scope

- **Guest/host isolation itself.** The governor depends on the underlying runtime (Firecracker, Kata,
  …) for the VM/sandbox boundary. If that boundary is broken, Layer 0 does not claim to stop it; it
  reduces the *reasons* a workload would be in a position to try (least privilege, bounded resources,
  no cross-tenant reach).
- **The application inside the sandbox.** Correctness of the tenant's own code is the tenant's concern.
- **Physical / firmware attacks and side channels.** These belong to the hardware and the cloud
  provider's own controls (confidential computing, memory encryption).

## Blast-radius reasoning (why the layers matter)

- A resource flood, by itself, is a **denial-of-service** — it removes capacity from others; it does
  not grant the attacker new capability. It escalates into a breach only if a *second* control is
  missing (degradation-under-load, a non-atomic claim, unscrubbed reuse). Fail-closed + atomic
  admission + scrub keep a flood confined to denial.
- A pool-integrity failure is bounded to **cross-tenant** scope (a tenant's environment or a victim's
  session) — not the host or control plane, which are a separate boundary the pool does not touch
  unless control-plane isolation also fails.
- Reaching the **host/control plane** requires crossing boundary 1 (the runtime) or compromising the
  governor's own identity — distinct, additional failures, each with its own controls (jailer,
  separate service identity, off-host audit).

## Responsible-disclosure note

This repository documents **defensive properties and guarantees**, not attack procedures. If you find
a way the implementation fails to provide one of the guarantees above, report it privately to the
maintainers rather than filing a public issue with a working exploit.
