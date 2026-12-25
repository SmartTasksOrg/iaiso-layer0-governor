# Benchmarks & validation data

Two kinds of evidence: **measured performance** of the governor (what it costs), and **validated
correctness** of the controls (what it guarantees). Both are reproducible from this repo.

## 1. Measured performance

Reproduce: `python3 benchmarks/bench.py --n 50000 --json benchmarks/results.json`

Environment: Python 3.13, x86-64 Linux, **2 vCPU** (a deliberately small box — a production host has
more), IAIso 0.4.1. Single process; multiply by cores for a pool. The NullAdapter is used so the
numbers isolate **governance cost** from runtime I/O (a real VM boot is outside the governor's
control and dominates wall-clock).

| Operation | Throughput | mean | p50 | p99 |
|---|---:|---:|---:|---:|
| Admission gate (budgets + atomic claim + rate + pressure read), admit→release | **70,900 /s** | 13.9 µs | 12.2 µs | 38.6 µs |
| Lease fence check (per privileged action) | **3,690,000 /s** | 0.20 µs | 0.17 µs | 0.32 µs |
| Audit append (hash-chained) | **249,000 /s** | 3.9 µs | 3.6 µs | 8.0 µs |
| Full cycle: request → heartbeat → release (incl. IAIso pressure engine + audit) | **18,500 /s** | 53.7 µs | 46.6 µs | 106.6 µs |

Audit-chain verification (a batch/audit-time operation, not per request): **~127 ms for 25,000
events** — linear, ~5 µs/event.

### What this means

- A full admission decision costs **~14 µs**; a complete lifecycle **~54 µs**; a per-action
  authorization check **0.2 µs**. All are `O(1)` in the number of active environments.
- Relative to the runtime it governs — a Firecracker microVM boots in roughly 100–125 ms, a container
  in tens-to-hundreds of ms — the governance overhead is **on the order of 0.01–0.05%**. Enforcement
  is effectively free; the dominant cost is always the runtime's own start.
- One governor process on two cores sustains ~18,500 governed placements/second. That is far above the
  rate at which real VMs/containers can actually be started, so the governor is never the bottleneck.

> Caveat: these are micro-benchmarks of the decision path on a 2-core box; they measure the
> governor, not a hypervisor. End-to-end placement latency is dominated by `T_runtime_start`. See the
> overhead model in [MATHEMATICS.md](MATHEMATICS.md#7-overhead-model).

## 2. Validated correctness

Every control the governor enforces was first proven load-bearing in a discrete-event simulation
(the *emergence-lab*): 20+ seeds per configuration with 95% bootstrap confidence intervals, each
control ablated on its own and in pairs, a correlated fault storm, an evasive adversary, an automated
minimal-cut-set search, and a fleet-scale cascade model. Headline results:

| Question | Result |
|---|---|
| Does the full control set hold? | **All security properties held in 100% of runs**, across every experiment, with every control on. |
| Is each control necessary? | Removing one control alone breaks a specific property — e.g. the global budget → bounded autonomy; tenant-scoped storage → tenant isolation; capability attenuation → privilege/tenant isolation; authz-on-original-scope → tenant isolation. |
| How fast is containment? | When a violation occurred, the independent kill switch contained it in **~2.2–2.5 steps** on average (worst single run 4). |
| Fleet-scale takeover | Adoption is a **threshold cascade with critical mass ≈ 12%** (no governor); a governor raises it to ~32% or removes the tipping point entirely. Scale-independent (<1 pt from N=100 to 1,000,000). |
| Amplification onset | Sharp **phase transition**: unbounded growth appears once the delegation tendency crosses ~0.12, not gradually. |
| Assignment integrity | With the assignment controls on, **zero** cross-tenant attach / double-binding / residual leak / stale action in any run. |
| Latency vs safety | Partitioning keeps warm reuse (high warm-hit rate) **and** closes the attack; reimage-on-every-assign also closes it but drops warm-hit to zero. You do not have to trade latency for safety. |

### The validation chain

```
 formal model  →  simulation (ablation, CIs, adversary, cut sets)  →  implementation (this repo)
      ↑                                                                        │
 MATHEMATICS.md                                                    python -m governor selftest
                                                                   (re-checks every property)
                                                                                │
                                                                   benchmarks/bench.py (cost)
```

The simulation establishes *which* controls are necessary and sufficient; the governor implements
exactly those; `selftest` confirms the implementation enforces them (10/10 checks, every run); the
benchmark shows the cost is negligible.

## 3. Reproducing everything

```bash
python3 -m governor selftest                 # correctness: all controls enforce (10/10)
python3 benchmarks/bench.py --n 50000        # performance: the table above
bash   scripts/fc_prereqs.sh                 # (Linux+KVM) host readiness for a live Firecracker run
sudo   python3 scripts/fc_live_demo.py       # (Linux+KVM) one real microVM: request→heartbeat→quarantine
```

The simulation that produced the correctness figures is a separate research harness (the
emergence-lab); this repo ships the *implementation* of its validated conclusions plus the selftest
that re-verifies them.
