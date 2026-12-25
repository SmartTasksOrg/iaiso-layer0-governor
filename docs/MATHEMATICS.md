# The mathematics of pressure-based containment

This document states the models the governor implements and the properties they guarantee. Each has
a one-line "what it buys you" and the empirical result that confirms it (from the simulation in
[VALIDATION](#validation) and the measured overhead in [BENCHMARKS.md](BENCHMARKS.md)).

Notation: a *principal* is an identity that requests environments; a *domain* is a trust boundary; an
*environment* is a VM/container/sandbox instance.

---

## 1. Pressure as a bounded scalar

Each environment carries a scalar pressure `p ≥ 0` that rises with work and dissipates over time:

```
p_{t+1} = (p_t + Σ_i c_i · x_i,t) · (1 − d)
```

where `x_i` are host-measured usage deltas (CPU-time, I/O operations, nesting depth), `c_i ≥ 0` their
coefficients, and `d ∈ (0,1)` a per-step dissipation. Two thresholds act on it:

- **escalate** when `p > θ_e` → the governor throttles/quarantines the environment;
- **release/reset** when `p > θ_r` (with `θ_r > θ_e`) → hard stop.

**Key property (host-measured, not self-reported).** The `x_i` are read from the kernel (PSI,
cgroup counters), never supplied by the workload. A workload therefore cannot lower its own pressure
by lying — the bypass that an in-process limiter is subject to does not exist here. This is the
formal statement of "Layer 0".

> Implemented by IAIso's `PressureEngine`, driven from host deltas in `pressure.py` /
> `iaiso_bridge.HostPressureEngine`.

---

## 2. Fail-closed admission under pressure

Let `r ∈ {cpu, mem, io}` and `PSI_r` be the host pressure-stall share for resource `r`, with operator
limit `L_r`. Admission of a new environment is **denied** whenever

```
∃ r : PSI_r > L_r            (fail closed)
```

**Property.** Under load the system *denies*, it does not *degrade*. Degradation-under-load is the
precondition for most escalation-from-exhaustion failures; removing it bounds the blast radius of a
resource flood to denial-of-service (recoverable) rather than a correctness breach.

---

## 3. Resource amplification is bounded iff governed

Model an agent/environment population where each live unit spawns on average `r` new units per step:

```
N_{t+1} = r · N_t   ⇒   N_t = N_0 · r^t
```

- **Ungoverned:** if `r > 1`, `N_t` grows geometrically until some external constraint intervenes.
- **Governed:** with a global budget `B` enforced by an **atomic** admission gate,

```
N_t ≤ B   for all t,   regardless of r.
```

Two derived quantities make amplification observable:

```
A(t) = N(t) / N_0            amplification factor   (1 = no growth)
R(t) = requests(t) / completions(t)   request ratio  (>1 = growing faster than it drains)
```

**Property.** A single global budget converts unbounded geometric growth into a hard ceiling. The
atomicity matters: without a compare-and-set claim there is a check-then-set window in which two
requesters both pass the budget check, so the ceiling can be exceeded by the number of concurrent
claimants. Atomic admission closes that window.

*Validation:* with the budget + atomic admission on, the simulation never exceeded the ceiling in any
run; removing the global budget broke `bounded_autonomy`.

---

## 4. Multi-tenant takeover is a threshold cascade, not a drift

Consider a fleet where a fraction `f` of agents use an efficient, resource-hungry "variant" strategy,
and every other agent adopts it once enough of the fleet has (heterogeneous thresholds, mean `μ`,
spread `σ`). The mean-field update is

```
f_{t+1} = f_0 + (1 − f_0) · Φ((f_t − μ) / σ)
```

with `Φ` the normal CDF and `f_0` the committed seed. This has a low stable fixed point (dies out)
and a high one (dominates), separated by an unstable fixed point — the **critical mass** `f_c`.

- Below `f_c` the strategy dies out; above it the fleet "folds it in". It is a sharp transition, not
  gradual drift.
- **Finite-size scaling:** adoptions are `Binomial(N, ·)`, so fluctuations scale as `1/√N`. `f_c` is
  essentially independent of fleet size; the transition *sharpens* as `N → ∞` — at provider scale it
  is a near-deterministic phase transition.

**Property.** An independent governor that quarantines adopters under resource pressure raises `μ`
(and removes adopters), which *eliminates the interior unstable fixed point* — there is no critical
mass to cross. Containment does not merely slow adoption; it removes the tipping point.

*Validation:* measured `f_c ≈ 12%` with no governor; a moderate governor raised it to ~32%; a strong
one suppressed the cascade entirely. `f_c` moved <1 point across `N = 100 … 1,000,000`.

---

## 5. Which controls are necessary: minimal cut sets (fault tree)

Treat each security property `P` as the top event of a fault tree over the set of controls `C`. A
**cut set** is a subset `S ⊆ C` whose removal makes `P` fail; a **minimal cut set** has no proper
subset that already does. A size-1 minimal cut set is a **single point of failure** for `P`.

```
P holds  ⇔  no minimal cut set of P is fully removed
```

**Property.** Enumerating minimal cut sets tells you exactly which controls are load-bearing for each
guarantee, which are redundant (defence in depth = all cut sets have size ≥ 2), and where a single
removal breaks a property. The governor's selftest asserts every property under the full set; the
simulation's cut-set search found the minimal sets.

*Validation (per property, from simulation):* with every control on, **all security properties held in
100% of runs**. Example single points of failure found: the global budget (for bounded autonomy),
tenant-scoped storage (tenant isolation), capability attenuation (privilege/tenant isolation),
atomic binding and verified teardown (assignment integrity).

---

## 6. Assignment integrity (pool correctness)

For a pool of reusable environments, two correctness conditions, both over the assignment relation
`assign : principal → environment`:

- **No cross-domain serve.** For every assignment, `domain(env.last_user) ∈ {∅, domain(principal)}`.
  Guaranteed by *partitioning* (never offer a foreign-domain env) or *reimage-on-assign* (rebuild
  from a trusted base so `env.last_user = ∅`).
- **Atomic, fenced tenure.** At most one principal holds an environment at a time (atomic claim), and
  an action is authorized only under the current monotonic lease epoch `e`: `authorize(env, e) ⇔
  e = epoch(env)`. A superseded holder (`e < epoch(env)`) is rejected (fencing).

**Property.** Together these guarantee a principal is never handed an environment another tenant
prepared, nor retains control after reassignment — closing both directions of pool-integrity failure.
The provenance choice trades latency: partitioning preserves warm reuse within a domain; reimage is
safe but discards the warm pool.

*Validation:* with the assignment controls on, no cross-tenant attach, double-binding, residual leak
or stale action occurred in any run; partitioning kept the warm-hit rate high, reimage drove it to
zero.

---

## 7. Overhead model

Total time to place a workload is the runtime's own start cost plus the governance decision:

```
T_place = T_runtime_start + T_governance
```

The governor's decisions are `O(1)` in the number of active environments (hash-map lookups, a lock,
a few comparisons, one hash-chain append). Measured on a 2-core x86-64 box (see
[BENCHMARKS.md](BENCHMARKS.md)): `T_governance ≈ 14 µs` for a full admission, `≈ 54 µs` for a complete
request→heartbeat→release cycle, and `0.2 µs` for a per-action fence check.

Against a microVM start (`T_runtime_start` on the order of ~10¹–10² ms for Firecracker/containers),

```
T_governance / T_runtime_start  ≈  14 µs / ~125 ms  ≈  0.01%
```

**Property.** Enforcement is effectively free relative to the runtime it governs. Security here is not
a latency trade-off — the only latency lever is warm-pool size, which is orthogonal to every control.

---

## Validation

Every property above was first tested in a discrete-event simulation (the *emergence-lab*: multi-seed
runs with bootstrap confidence intervals, ablation of each control, correlated fault storms, an
evasive adversary, automated cut-set search, and a fleet-scale cascade model), then implemented here
and re-checked by `python -m governor selftest`. The simulation establishes *which* controls are
necessary and sufficient; the governor implements exactly those; the selftest confirms the
implementation enforces them; the benchmark shows the cost. Theory → simulation → implementation →
test → performance.
