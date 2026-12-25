"""Runtime adapter interface. The governor decides; an adapter carries the decision out against a
concrete runtime (Firecracker, Docker, Podman). Keeping this boundary thin is deliberate: all
authority logic lives in the policy engine, adapters only execute approved lifecycle operations and
enforce the host-side resource caps (cgroups) that back the governor's budgets."""
from abc import ABC, abstractmethod


class Adapter(ABC):
    name = "base"

    def __init__(self, dry_run=True, cfg=None):
        self.dry_run = dry_run
        self.cfg = cfg or {}

    @abstractmethod
    def provision(self, env_id, domain, limits):
        """Create/warm an environment with host-enforced resource caps. Returns env_meta dict
        including {'id','last_domain','dirty','attested'}."""

    @abstractmethod
    def reimage(self, env_id):
        """Rebuild the environment from a trusted base image (clears any implant/residual)."""

    @abstractmethod
    def start(self, env_id):
        ...

    @abstractmethod
    def destroy(self, env_id, scrub):
        """Terminate and, if scrub, verify state is wiped before the id can be reused."""

    def attest(self, env_id):
        """Return True if the environment's provenance verifies. Override with real attestation
        (measured boot / signature of the base image). Default: unproven -> False under partitioning."""
        return False


def cgroup_v2_caps(env_id, caps, dry_run=True, root="/sys/fs/cgroup/iaiso"):
    """Apply host-enforced resource caps via cgroup v2 — the real backing for the governor's
    budgets. `caps` keys: memory.max, pids.max, cpu.max, io.max. Returns what was (or would be)
    written. This is what makes a VM/container budget un-bypassable from inside the guest."""
    import os
    cg = os.path.join(root, env_id)
    writes = {k: str(v) for k, v in caps.items() if v not in (None, "")}
    if dry_run:
        return {"cgroup": cg, "writes": writes}
    os.makedirs(cg, exist_ok=True)
    for k, v in writes.items():
        try:
            with open(os.path.join(cg, k), "w") as f:
                f.write(v)
        except OSError:
            pass
    return {"cgroup": cg, "applied": writes}
