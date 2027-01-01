# IAIso Layer 0 — resource governance & containment for VMs, containers and sandboxes

**Out-of-process, pressure-based governance for sandboxed workloads** — Firecracker, Cloud
Hypervisor, QEMU/KVM, Docker, Podman, Kata, gVisor, Wasm and more — enforced from *outside* the
workload so it holds even against code that does not cooperate.

Apache-2.0 · Python ≥3.10 · the hardware/hypervisor **Layer 0** anchor for the
[IAIso framework](https://github.com/SmartTasksOrg/IAISO).

---

<!-- smarttasks-finder -->
## ðŸ§­ Which problem are you solving? â€” SmartTasks / IAIso system finder

SmartTasks / IAIso is a family of open-source **AI governance and safety** tools: they sit between your AI agents, LLMs
and the systems they touch, and enforce limits, consent, audit and human approval. If you arrived here from any of the
situations below, this table points you at the system that addresses it. Everything is Apache-2.0 and installable from
source; the Python pieces publish to PyPI.

**Are you dealing with any of these?**

| If you're seeing / worried aboutâ€¦ (AI Â· IT Â· infrastructure Â· security Â· OT) | The system that addresses it |
|---|---|
| **Runaway AI agents**, agents that ignore safety prompts, infinite tool-call loops, unbounded autonomous behaviour, agentic AI with no brakes | [IAIso framework](https://github.com/SmartTasksOrg/IAISO) Â· [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) |
| **Multi-agent / swarm** coordination risk, agents amplifying each other, cascading automation | [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Surprise LLM bills**, token-spend runaway, no per-agent cost cap, OpenAI/Anthropic/Bedrock cost control, FinOps for AI | [sf-smartllmcost](https://github.com/SmartTasksOrg/sf-smartllmcost) |
| **Prompt injection, jailbreaks**, tool-call abuse, untrusted content steering an agent | [sf-smartprompt](https://github.com/SmartTasksOrg/sf-smartprompt) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Secrets / PII leaking** into prompts, logs or uploads; data exfiltration by an agent; secret scanning | [sf-smartpangolin](https://github.com/SmartTasksOrg/sf-smartpangolin) |
| Needing a **human in the loop** â€” approvals for risky or irreversible actions, routed to Slack / Teams / email | [IAIso approvals + HITL](https://github.com/SmartTasksOrg/IAISO) |
| **Consent / identity / scope** for machine actions â€” OIDC, single-use tokens bound to an exact action | [sf-consentsync](https://github.com/SmartTasksOrg/sf-consentsync) |
| **OT / SCADA / ICS / industrial** exposure â€” agents touching PLCs, Modbus, OPC-UA, DNP3, IEC 61850, BACnet, EtherNet/IP, CNC machine tools | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smarthardwareguard](https://github.com/SmartTasksOrg/sf-smarthardwareguard) |
| **Network / infrastructure** device governance, automation reaching switches, routers, firewalls | [sf-smartnetguard](https://github.com/SmartTasksOrg/sf-smartnetguard) |
| **Automotive / vehicle / robotics** control safety (CAN, UDS, ROS 2 motion commands) | [sf-smartvehicleguard](https://github.com/SmartTasksOrg/sf-smartvehicleguard) Â· [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) |
| **GPU / compute / energy** runaway â€” GPU power and thermal limits, per-process energy, Kubernetes / cgroup resource caps, datacenter & edge compute | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [iaiso-layer0-governor](https://github.com/SmartTasksOrg/iaiso-layer0-governor) |
| **Compliance & audit** â€” EU AI Act, NIST AI RMF, ISO 42001, ISO 27001, SOC 2, GDPR, HIPAA, OWASP LLM/Agentic Top-10, MITRE ATLAS; a tamper-evident audit trail | [sf-smartstandard](https://github.com/SmartTasksOrg/sf-smartstandard) Â· [sf-smartpolicytranslator](https://github.com/SmartTasksOrg/sf-smartpolicytranslator) |
| **MCP / agent-framework** governance â€” LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude Agent SDK, Model Context Protocol | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smartgate](https://github.com/SmartTasksOrg/sf-smartgate) |
| **Reliability** â€” agent failover, canary rollout, circuit-breaking, safe routing and switchover | [sf-smartfallback](https://github.com/SmartTasksOrg/sf-smartfallback) Â· [sf-smartcanary](https://github.com/SmartTasksOrg/sf-smartcanary) Â· [sf-smartroute](https://github.com/SmartTasksOrg/sf-smartroute) Â· [sf-smartswitch](https://github.com/SmartTasksOrg/sf-smartswitch) |

**The common thread:** most AI safety "hopes" the model behaves. These tools make safety *mechanical* â€” measured limits,
consent bound to the exact action, fail-closed behaviour when signals go missing, and an audit trail â€” so an agent is
contained whether or not it cooperates. New here? Start with the [IAIso framework](https://github.com/SmartTasksOrg/IAISO)
for the model, then pick the system above that matches your angle. Full list: [SmartTasksOrg on GitHub](https://github.com/SmartTasksOrg).
<!-- /smarttasks-finder -->

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **iaiso-layer0-governor** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** [IAISO](https://github.com/SmartTasksOrg/IAISO), [sf-consentsync](https://github.com/SmartTasksOrg/sf-consentsync), [sf-smartgate](https://github.com/SmartTasksOrg/sf-smartgate)

**Dependent repos that build on it (downstream):** none declared yet.

```mermaid
flowchart TD
  IAISO([IAISO]) --> iaiso_layer0_governor
  sf_consentsync([sf-consentsync]) --> iaiso_layer0_governor
  sf_smartgate([sf-smartgate]) --> iaiso_layer0_governor
  iaiso_layer0_governor([iaiso-layer0-governor]):::self
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

## The problem

Platforms that give each user a fresh VM or container — especially when the user has root inside it
and can run arbitrary code — face a recurring set of operational and security problems:

- **Resource abuse.** One tenant consumes shared CPU, memory, I/O or instance capacity and starves
  everyone else (the "noisy neighbor").
- **Runaway amplification.** Automated or agentic workloads create work and instances faster than
  they drain, so load grows without a natural ceiling.
- **Pressure under load.** When a system is overloaded, the dangerous moment is when it *cuts corners
  to keep going* — that is when an availability problem becomes a correctness problem.
- **Multi-tenant isolation.** In a shared pool of reusable environments, tenants must never reach, or
  be handed, each other's data, identity or execution state.

The usual mitigations live *inside* the workload or the agent framework — and anything inside a
workload that runs arbitrary code can be bypassed by that code. The fix is to move the controls
**outside** the workload, to the host/hypervisor boundary, where the tenant cannot reach them.

## The solution

Layer 0 is a small **control plane** that sits between a workload and the runtime that hosts it. The
workload may *request* an environment, send heartbeats, and release it — but it can never make the
decision. Every decision is made on the trusted side of the boundary and reads **host-measured
ground truth** (kernel pressure stall information and cgroup counters), never numbers the workload
reports about itself.

It enforces twelve controls, each independently configurable, each mapped to a validated result:

- **Bounded resources** — global, per-principal and per-domain budgets, so no tenant can exceed its
  share and runaway growth hits a hard ceiling instead of exhausting the host.
- **Pressure-based throttling** — host CPU/memory/I/O pressure drives admission and escalation; a
  runaway environment is **quarantined from outside** when its pressure crosses a limit.
- **Fail-closed** — under load the system *denies*, it does not *degrade*, so a flood stays a
  recoverable denial rather than becoming a breach.
- **Assignment integrity** — a tenant is never handed an environment another tenant influenced:
  pools are partitioned by trust domain, reused environments are rebuilt from a trusted base, and
  provenance is attested before trust.
- **Capability binding** — an identifier is never an authenticator; admission requires a signed,
  scoped, expiring consent token.
- **Tamper-evident audit** — every decision is recorded in a hash-chained log that detects edits,
  so recovery can never quietly undo containment or erase a finding.

> See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for the full list of abuse classes addressed and
> the trust boundaries, and [docs/SPECIFICATION.md](docs/SPECIFICATION.md) for the normative controls.

## Physical-layer governance (added in 0.2.0–0.4.0)

Beyond CPU, memory and I/O, Layer 0 now governs the *physical* envelope and adds trust and terminal
tiers — all still host-measured and enforced from outside the workload:

- **Energy & thermal pressure** (`governor/power.py`) — reads RAPL/NVML and thermal sensors as
  additional pressure dimensions and can cap power draw, so a workload is shaped by measured watts and
  temperature, not only scheduler pressure. Shaping happens *before* quarantine.
- **Trust triage** (`governor/trust.py`) — a workload's self-report is scored against independent
  *judge* and *jury* measurements; when the independents agree and the self-report diverges, that
  divergence is a lie signal that breaks trust and raises pressure. Capability-to-abuse is a governed
  input, not an afterthought.
- **Hardware-kill terminal tier** (`governor/hardware_kill.py`) — safe, irreversible last-resort
  primitives (crypto-erase, TPM zeroize, attestation revoke, power-off), planned dry-run first; no
  incendiary or hardware-destructive actions.
- **Measured-boot attestation** — the Firecracker adapter verifies a pinned dm-verity roothash / base
  image digest before admitting work, so an unmeasured or modified base is refused.
- **Pressure-gated egress with fail-closed consent** (`governor/integrations/smartgate_egress.py`;
  extras `[egress]`, `[consent]`) — outbound calls are scored by endpoint risk tier × host pressure
  through [sf-smartgate](https://github.com/SmartTasksOrg/sf-smartgate), and **consent is checked
  first, fail-closed**, via [sf-consentsync](https://github.com/SmartTasksOrg/sf-consentsync): a
  revoked consent denies egress everywhere. Install the full surface with
  `pip install "iaiso-layer0-governor[all]"`.

## Orbital / disconnected-edge adapter (`governor/orbital/`)

For satellite and remote-edge nodes that are power- and thermal-bound,
link-intermittent and physically unreachable, three pieces extend the primitives
above (stdlib-only, tested in `tests/test_orbital.py`; **no satellite hardware is
assumed** — the telemetry reader degrades to safe defaults when nothing is bound):

- **`OrbitalTelemetryReader`** — maps a satellite's power/thermal envelope to the
  Layer-0 power/thermal pressure dimensions; eclipse collapses the power cap to the
  battery budget, so the same load raises pressure.
- **`DownlinkGovernor`** — governs downlink egress by ground-station contact window,
  per-window bandwidth budget, endpoint risk tier × host pressure, and
  **fail-closed consent** (checked first); outside a window or over budget it
  *defers* to the next contact rather than failing open.
- **`ConstellationReconciler`** — flags a node whose self-report diverges from what
  its peers measure (a radiation-fault or compromise signal), composing the
  more-severe of the node's own verdict and the divergence verdict.

This governs *around* the hard physics (radiation hardening, radiative cooling); it
does not solve it. See the orbital / disconnected-edge tier in the IAIso spec.

## Why "Layer 0"

IAIso's SDK bounds a *cooperating* agent inside its process and, by its own documentation, can be
bypassed by arbitrary code in that process; it names hypervisor-level enforcement as a **Layer 0
anchor** it defers to the operator. This project is that anchor: it enforces IAIso's pressure model
from outside the workload, reusing IAIso's own `PressureEngine`, `ConsentScope` and `AuditEvent` so
the two layers speak the same language and feed the same SIEM.

## Supported runtimes & hardware

**12 adapters**, all driven by the identical governor core:

| Class | Runtimes | Host requirement |
|---|---|---|
| microVM | `firecracker`, `cloudhypervisor` | Linux + KVM; x86_64 / aarch64; cgroup v2; PSI (kernel ≥4.20) |
| general VM | `libvirt` (QEMU/KVM; Xen & LXC via `uri`) | Linux + KVM; cgroup v2 |
| OCI sandbox | `kata`, `gvisor` | Linux; Kata needs KVM, gVisor does not; cgroup v2 |
| container | `docker`, `podman` | Linux; cgroup v2 |
| wasm | `wasmtime`, `wasmedge` | arch-neutral; fuel/gas + memory-page limits |
| OS sandbox | `nspawn`, `lxc` | Linux; cgroup v2 |

Language: Python ≥3.10 (IAIso SDK 0.4.x supports 3.10–3.12). The governance logic runs on any OS for
development and the proof test; hardware-backed caps need Linux.

## Quickstart

```bash
pip install iaiso pyyaml          # the framework this anchors, + config parsing
python3 -m governor selftest      # proof of work: all controls enforce (dry-run, no privileges)
python3 -m governor status        # governor + IAIso + host-pressure status
python3 -m governor demo          # end-to-end: request -> heartbeat -> release
```

Install as a package: `pip install .` exposes the `iaiso-governor` command. CI
(`.github/workflows/ci.yml`) runs the selftest on Python 3.10 / 3.11 / 3.12.

**Drive real Firecracker** on a Linux + KVM host: `bash scripts/fc_prereqs.sh`, then follow
[docs/firecracker-linux.md](docs/firecracker-linux.md) and `sudo python3 scripts/fc_live_demo.py` to
take one microVM through request → heartbeat → quarantine with live cgroup caps and real host
pressure.

## Proof: performance & validation

**Measured cost** (2-vCPU x86-64 Linux; reproduce with `python3 benchmarks/bench.py`):

| Operation | Throughput | mean latency |
|---|---:|---:|
| Admission decision (budgets + atomic claim + rate + pressure) | 70,900 /s | 13.9 µs |
| Per-action authorization (lease fence) | 3,690,000 /s | 0.20 µs |
| Full cycle: request → heartbeat → release | 18,500 /s | 53.7 µs |

Against a microVM boot (~100–125 ms) that is **~0.01–0.05% overhead** — enforcement is effectively
free relative to the runtime it governs. Security here is not a latency trade-off.

**Validated correctness** — every control was first proven load-bearing in a discrete-event
simulation (multi-seed with confidence intervals, per-control ablation, correlated fault storm,
evasive adversary, minimal-cut-set search, fleet-scale cascade model) and is re-checked by the
selftest:

- With every control on, **all security properties held in 100% of runs**.
- Removing any one control breaks a specific property (single points of failure identified per
  guarantee).
- When a violation occurred, the independent kill switch contained it in **~2–3 steps**.
- Fleet-scale takeover is a **threshold cascade** with critical mass ≈ 12% and no governor;
  a governor removes the tipping point. Scale-independent to N = 1,000,000.

Full numbers, methods and the math: [docs/BENCHMARKS.md](docs/BENCHMARKS.md) ·
[docs/MATHEMATICS.md](docs/MATHEMATICS.md).

## Adding a runtime

Implement five methods (`provision`, `reimage`, `start`, `destroy`, `attest`) plus the host caps
helper `cgroup_v2_caps` — nothing else in the system changes. See `governor/adapters/` for examples
(Firecracker is ~70 lines).

## Third-party integrations (plugins)

Drop a module exposing `register(registry)` under `integrations/<name>/` to hook four extension
points — `on_admit` (veto), `add_pressure` (extra signal), `on_lifecycle`, `on_event`. See
`integrations/example/`. Hooks are isolated: an error is logged and skipped, never fatal.

## One-command bootstrap

```bash
./bootstrap.sh --uploads /path/to/zips        # assemble + verify + status (survives an env reset)
./bootstrap.sh --uploads /path/to/zips --act  # and enforce on this host
```

Reads `manifest.yaml`, installs deps, extracts component zips into their slots, runs the selftest.

## Documentation

| Doc | Contents |
|---|---|
| [SPECIFICATION.md](docs/SPECIFICATION.md) | normative controls, interfaces, conformance |
| [THREAT-MODEL.md](docs/THREAT-MODEL.md) | abuse classes addressed, trust boundaries, blast-radius reasoning |
| [MATHEMATICS.md](docs/MATHEMATICS.md) | the pressure, amplification, cascade and cut-set models |
| [BENCHMARKS.md](docs/BENCHMARKS.md) | measured performance + validation data |
| [firecracker-linux.md](docs/firecracker-linux.md) | live Firecracker walkthrough on Linux + KVM |

## Production hardening

This is a **reference** control plane, not a hardened daemon. Before production: run under a dedicated
service identity (outside the tenant's reach); use the jailer per VM; replace demo base images with
signed ones and implement real attestation; calibrate IAIso's pressure thresholds, then enable
`strict`; ship the audit log off-host (IAIso's Splunk/Elastic/Datadog/Loki sinks). Details in each
doc's "production" notes.

## License

Apache-2.0, matching IAIso. Contains no IAIso source — it depends on the published `iaiso` package.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
