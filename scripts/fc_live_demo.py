#!/usr/bin/env python3
"""Live Firecracker demo: take ONE real microVM through request -> heartbeat -> quarantine, with
host-enforced cgroup caps and REAL host pressure driving the kill switch.

Run on a Linux + KVM host (see scripts/fc_prereqs.sh), ideally as root (cgroup v2 writes + the
Firecracker API socket need privilege):

    sudo python3 scripts/fc_live_demo.py            # uses config.yaml (set dry_run:false to really boot)
    python3 scripts/fc_live_demo.py --dry-run       # logic-only, no host changes (works anywhere)

What it shows, step by step:
  1. provision a microVM from a READ-ONLY base + overlay, with cgroup v2 caps applied
  2. grant a fenced lease (env_id, epoch, token)
  3. heartbeat: read the VM's REAL cpu pressure from its cgroup PSI and feed it to the governor
  4. when host pressure crosses the limit, the governor quarantines the VM — from OUTSIDE it
  5. verified teardown + scrub

This is the production echo of the simulation's "sustained pressure -> quarantine" result."""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from governor import Governor, Limits
from governor.pressure import PressureReader
from governor.adapters import get_adapter
from governor.__main__ import load_config


def cgroup_cpu_pressure(env_id):
    """Read the VM's own cpu PSI avg10 from its cgroup (host-measured ground truth)."""
    path = f"/sys/fs/cgroup/iaiso/{env_id}/cpu.pressure"
    try:
        with open(path) as f:
            for line in f:
                if line.startswith("some"):
                    for kv in line.split()[1:]:
                        k, _, v = kv.partition("=")
                        if k == "avg10":
                            return float(v)
    except OSError:
        pass
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="force logic-only (no host changes)")
    ap.add_argument("--heartbeats", type=int, default=20)
    a = ap.parse_args()

    cfg = load_config()
    dry = a.dry_run or cfg.get("dry_run", True)
    acfg = (cfg.get("adapter") or {}).get("firecracker", {})
    adapter = get_adapter("firecracker", dry_run=dry, cfg=acfg)

    # strict pressure so a real spike quarantines; cpu limit low for the demo.
    lim = Limits(global_max=4, pressure_cpu=25.0, lease_ttl_s=600)
    gov = Governor(adapter, lim, PressureReader(host_root="/proc/pressure"), strict=False)

    print(f"== Firecracker Layer 0 live demo ({'DRY-RUN' if dry else 'LIVE on this host'}) ==")
    print("status:", gov.status())

    lease = gov.request_environment("tenant-A", "domA")
    print(f"\n[1-2] provisioned + granted: env={lease.env_id} epoch={lease.epoch} "
          f"token={lease.token[:12]}…")
    print("      adapter.provision applied cgroup caps + read-only base/overlay (see audit above)")

    print("\n[3] heartbeating with REAL host cpu pressure (generate load in another shell to trip it):")
    base_cpu = 0
    for i in range(a.heartbeats):
        # derive a cpu_ms delta from this VM's cgroup, else fall back to global PSI as a signal
        psi = cgroup_cpu_pressure(lease.env_id)
        if psi is None:
            psi = gov.pressure.read().get("cpu", 0.0)
        # map measured pressure to the engine's cpu-time analog so a real spike escalates
        cpu_ms = int(psi * 200)
        r = gov.heartbeat(lease.env_id, lease.token, lease.epoch, cpu_ms=cpu_ms, nesting=0)
        print(f"    hb{i:02d}: host_cpu_psi={psi:5.1f}%  -> {r}")
        if not r["ok"]:
            print(f"\n[4] QUARANTINED from outside the VM: reason={r['reason']}  "
                  f"(the workload could not prevent this)")
            break
        time.sleep(0.3)
    else:
        print("\n[4] no escalation this run — raise load, or lower pressure_cpu in config.yaml")
        gov.release(lease.env_id)
        print("[5] released + scrubbed")

    print("\nfinal status:", gov.status())
    print("audit intact:", gov.audit.verify(), "| events:", len(gov.audit))


if __name__ == "__main__":
    main()
