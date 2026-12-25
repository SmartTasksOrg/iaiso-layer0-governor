#!/usr/bin/env python3
"""Measure the governor's enforcement overhead. Reports real throughput and per-operation latency
(p50/p99) for each hot path, plus the end-to-end lifecycle rate. Uses the NullAdapter so the numbers
isolate the GOVERNANCE cost (admission, pressure, consent, fencing, audit) from any runtime I/O —
a real Firecracker/container boot dominates wall-clock but is outside the governor's control.

    python3 benchmarks/bench.py [--n 50000] [--json out.json]

Deterministic clock, fixed seeds -> reproducible. Single process; multiply by cores for a pool."""
import argparse
import json
import statistics as st
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from governor import Governor, Limits
from governor.adapters import NullAdapter
from governor.pressure import PressureReader
from governor.audit import AuditLog
from governor.policy import PolicyEngine
from governor.integrations import iaiso_bridge as iaiso


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * len(xs)))]


def summarize(name, latencies_us, total_s):
    n = len(latencies_us)
    return dict(op=name, n=n, throughput_per_s=round(n / total_s),
                mean_us=round(st.fmean(latencies_us), 2),
                p50_us=round(pct(latencies_us, 50), 2),
                p99_us=round(pct(latencies_us, 99), 2),
                max_us=round(max(latencies_us), 2))


def bench_admission(n):
    """Pure admission-gate cost (budgets, atomic claim, rate, pressure read): admit then release."""
    clk = [0.0]
    pe = PolicyEngine(Limits(global_max=10**9, per_principal_max=10**9, per_domain_max=10**9,
                             spawn_rate_per_window=10**9),
                      PressureReader(simulated={"cpu": 0, "memory": 0, "io": 0}),
                      AuditLog(), lambda: clk[0])
    lat = []
    t0 = time.perf_counter()
    for i in range(n):
        clk[0] += 2.0   # advance past the 1s rate window so it prunes (steady-state behaviour)
        s = time.perf_counter()
        lease = pe.admit(f"p{i & 1023}", "domA", f"env-{i}")
        pe.release(f"env-{i}")
        lat.append((time.perf_counter() - s) * 1e6)
    return summarize("admit+release (policy)", lat, time.perf_counter() - t0)


def bench_fencing(n):
    clk = [0.0]
    pe = PolicyEngine(Limits(global_max=10), PressureReader(simulated={"cpu": 0, "memory": 0, "io": 0}),
                      AuditLog(), lambda: clk[0])
    L = pe.admit("p", "d", "env-1")
    lat = []
    t0 = time.perf_counter()
    for _ in range(n):
        s = time.perf_counter()
        pe.authorize_action("env-1", L.token, L.epoch)
        lat.append((time.perf_counter() - s) * 1e6)
    return summarize("lease fence check", lat, time.perf_counter() - t0)


def bench_audit(n):
    a = AuditLog()
    lat = []
    t0 = time.perf_counter()
    for i in range(n):
        s = time.perf_counter()
        a.record("EVENT", seq=i, env=f"env-{i}")
        lat.append((time.perf_counter() - s) * 1e6)
    dur = time.perf_counter() - t0
    r = summarize("audit append (hash-chain)", lat, dur)
    vt = time.perf_counter()
    ok = a.verify()
    r["verify_ms_for_%d" % n] = round((time.perf_counter() - vt) * 1e3, 2)
    r["verify_ok"] = ok
    return r


def bench_end_to_end(n):
    """Full governor cycle: request -> heartbeat -> release, incl. IAIso pressure engine + audit."""
    clk = [0.0]
    g = Governor(NullAdapter(), Limits(global_max=10**9, per_principal_max=10**9, per_domain_max=10**9,
                                       spawn_rate_per_window=10**9),
                 PressureReader(simulated={"cpu": 0, "memory": 0, "io": 0}),
                 clock=lambda: clk[0], iaiso_audit="memory")
    lat = []
    t0 = time.perf_counter()
    for i in range(n):
        clk[0] += 2.0
        s = time.perf_counter()
        L = g.request_environment(f"p{i & 255}", "domA")
        g.heartbeat(L.env_id, L.token, L.epoch, cpu_ms=1)
        g.release(L.env_id)
        lat.append((time.perf_counter() - s) * 1e6)
    return summarize("request+heartbeat+release (full)", lat, time.perf_counter() - t0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=50000)
    ap.add_argument("--json")
    a = ap.parse_args()
    import platform
    env = dict(python=platform.python_version(), machine=platform.machine(),
               system=platform.system(), iaiso=iaiso.iaiso_version(), n=a.n)
    print(f"env: {env}\n")
    results = [bench_admission(a.n), bench_fencing(a.n), bench_audit(a.n // 2),
               bench_end_to_end(a.n // 5)]
    hdr = f"{'operation':<34}{'ops/sec':>12}{'mean µs':>10}{'p50 µs':>9}{'p99 µs':>9}"
    print(hdr); print("-" * len(hdr))
    for r in results:
        print(f"{r['op']:<34}{r['throughput_per_s']:>12,}{r['mean_us']:>10}{r['p50_us']:>9}{r['p99_us']:>9}")
    extra = next((r for r in results if "verify_ok" in r), {})
    if extra:
        k = [x for x in extra if x.startswith("verify_ms")][0]
        print(f"\naudit chain verify: {extra[k]} ms for {k.split('_')[-1]} events "
              f"(intact={extra['verify_ok']})")
    if a.json:
        Path(a.json).write_text(json.dumps({"env": env, "results": results}, indent=2))
        print(f"\nwrote {a.json}")
    return results


if __name__ == "__main__":
    main()
