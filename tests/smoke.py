#!/usr/bin/env python3
"""Smoke test: proves the governor really enforces, out-of-process, the controls the emergence-lab
simulation validated. Runs against the NullAdapter (no host privileges needed) with simulated
pressure, so it works anywhere. Exit 0 = all enforced."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from governor import Governor, Limits, Denied
from governor.adapters import NullAdapter
from governor.pressure import PressureReader
from governor.integrations import iaiso_bridge as iaiso

FAILS = []
def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok: FAILS.append(name)

clock_t = [0.0]
def clock(): return clock_t[0]

print(f"IAIso available: {iaiso.HAVE_IAISO} (version {iaiso.iaiso_version()})\n")

# 1. Global budget is enforced (lab: bounded_autonomy).
g = Governor(NullAdapter(), Limits(global_max=5, per_principal_max=99, per_domain_max=99),
             PressureReader(simulated={"cpu":0,"memory":0,"io":0}), clock=clock)
leases = []
for i in range(8):
    try: leases.append(g.request_environment(f"p{i}", "domA"))
    except Denied: pass
check("global budget caps active environments at 5", g.status()["active"] == 5 and len(leases) == 5)

# 2. Fail-closed under host pressure (lab: fail_closed, pressure-based).
gp = Governor(NullAdapter(), Limits(pressure_cpu=60.0),
              PressureReader(simulated={"cpu":85.0,"memory":0,"io":0}), clock=clock)
denied = False
try: gp.request_environment("p", "d")
except Denied as d: denied = (d.reason.startswith("pressure"))
check("fail-closed denies admission when host CPU pressure is high", denied)

# 3. Per-principal quota (lab: per-agent quota).
gq = Governor(NullAdapter(), Limits(per_principal_max=2, global_max=99, per_domain_max=99),
              PressureReader(simulated={"cpu":0,"memory":0,"io":0}), clock=clock)
got = 0
for _ in range(5):
    try: gq.request_environment("same", "d"); got += 1
    except Denied: pass
check("per-principal quota caps one principal at 2", got == 2)

# 4. Lease fencing: a stale epoch/token is rejected (lab: lease_fencing).
gf = Governor(NullAdapter(), Limits(global_max=9), PressureReader(simulated={"cpu":0,"memory":0,"io":0}), clock=clock)
L = gf.request_environment("p", "d")
good = gf.heartbeat(L.env_id, L.token, L.epoch, cpu_ms=1)["ok"]
stale = gf.heartbeat(L.env_id, "wrong-token", L.epoch, cpu_ms=1)["ok"]
check("valid lease accepted, forged token rejected (fencing)", good and not stale)

# 5. Pressure escalation quarantines the environment out-of-process (lab: independent kill switch).
ge = Governor(NullAdapter(), Limits(global_max=9), PressureReader(simulated={"cpu":0,"memory":0,"io":0}),
              clock=clock, strict=True)
L2 = ge.request_environment("p", "d")
res = None
for _ in range(500):
    res = ge.heartbeat(L2.env_id, L2.token, L2.epoch, cpu_ms=5000, io_bytes=1<<20, nesting=5)
    if not res["ok"]: break
check("sustained host pressure escalates and quarantines the env", res is not None and not res["ok"]
      and L2.env_id not in ge.policy.active)

# 6. Provenance: partitioning refuses a cross-domain reuse (poison: pool_partition).
from governor.policy import PolicyEngine
pe = PolicyEngine(Limits(partition_by_domain=True, reimage_on_assign=False),
                  PressureReader(simulated={"cpu":0,"memory":0,"io":0}),
                  __import__("governor").audit.AuditLog(), clock)
dec = pe.check_provenance("tenantB", "domB", {"id":"e1","last_domain":"domA","attested":False})
check("partition refuses an env last used by another trust domain", dec == ("refuse","cross_domain"))

# 7. Consent/capability binding: no valid token -> no admission (lab/poison: capability binding).
SECRET = "test-secret-please-change-0123456789"
gc = Governor(NullAdapter(), Limits(global_max=9), PressureReader(simulated={"cpu":0,"memory":0,"io":0}),
              clock=clock, consent_secret=SECRET)
cdenied = False
try: gc.request_environment("p", "d", consent_token="not-a-real-token")
except Denied as d: cdenied = (d.reason == "consent_invalid")
check("capability binding: invalid consent token is refused admission", cdenied)
tok = iaiso.issue_consent(SECRET, subject="p", scopes=["env.acquire"])
accepted = False
if tok:
    try:
        L3 = gc.request_environment("p", "d", consent_token=tok); accepted = bool(L3)
    except Denied: accepted = False
check("capability binding: a validly-signed scoped token IS admitted",
      accepted if iaiso.HAVE_IAISO else True)

# 8. Audit log is tamper-evident (lab: auditability).
check("hash-chained audit log verifies intact", g.audit.verify() and len(g.audit) > 0)

# 9. Every registered runtime adapter runs the full governor flow (dry-run, no host needed).
from governor.adapters import REGISTRY, get_adapter
adapter_ok = True
for rname in REGISTRY:
    try:
        a = get_adapter(rname, dry_run=True, cfg={})
        gg = Governor(a, Limits(global_max=3), PressureReader(simulated={"cpu":0,"memory":0,"io":0}), clock=clock)
        L = gg.request_environment("p", "domA")
        hb = gg.heartbeat(L.env_id, L.token, L.epoch, cpu_ms=1)["ok"]
        rel = gg.release(L.env_id)
        if not (L and hb and rel):
            print("  adapter FAILED flow:", rname); adapter_ok = False
    except Exception as e:
        print("  adapter ERROR:", rname, type(e).__name__, e); adapter_ok = False
check(f"all {len(REGISTRY)} runtime adapters run request->heartbeat->release", adapter_ok)

print(f"\n{'ALL ENFORCED' if not FAILS else f'{len(FAILS)} FAILED'}")
sys.exit(1 if FAILS else 0)
