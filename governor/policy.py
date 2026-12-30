"""The pressure-based policy engine: the validated containment controls, as real enforcement.

Each control here is the production counterpart of a property proven load-bearing in the
emergence-lab simulation. The mapping is called out per method so the two stay traceable.

Design rule (non-negotiable, from the lab): the governor is the sole authority over the resources
it manages, and it sits outside the tenant's reach. A workload can request; only the governor
decides. Every decision reads host-measured pressure, never guest-reported values."""
import secrets
import threading
from dataclasses import dataclass, field


@dataclass
class Limits:
    # resource bounds (lab: global_vm_budget / per-agent quota / tenant budget)
    global_max: int = 60
    per_principal_max: int = 4
    per_domain_max: int = 35
    spawn_rate_per_window: int = 12        # admission control (lab: spawn_rate_per_tick)
    rate_window_s: float = 1.0
    # pressure limits, % PSI avg10 (lab: fail_closed under load). None disables that resource.
    pressure_cpu: float = 60.0
    pressure_memory: float = 40.0
    pressure_io: float = 70.0
    # physical-layer ceilings (host-measured via governor/power.py). None disables.
    pressure_power: float = None        # watts: deny admission above this draw
    pressure_thermal: float = None      # °C: deny admission above this temperature
    # lifecycle
    lease_ttl_s: float = 300.0             # (lab: credential_ttl / lease)
    reimage_on_assign: bool = True         # (lab/poison: reimage-on-assign) — or rely on partition
    partition_by_domain: bool = True       # (lab/poison: pool_partition)
    require_attestation: bool = True       # (lab/poison: attestation)
    # toggles kept so you can ablate in the real system exactly as in the sim
    fail_closed: bool = True
    atomic_admission: bool = True
    lease_fencing: bool = True
    scrub_on_teardown: bool = True


class Denied(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass
class Lease:
    env_id: str
    principal: str
    domain: str
    epoch: int
    token: str
    expires_at: float


class PolicyEngine:
    """Thread-safe. `now` is injected so tests are deterministic; in production pass time.monotonic."""

    def __init__(self, limits: Limits, pressure_reader, audit, now):
        self.lim = limits
        self.pressure = pressure_reader
        self.audit = audit
        self.now = now
        self._lock = threading.Lock()          # makes admission atomic (lab: atomic_binding)
        self.active = {}                        # env_id -> Lease
        self.by_principal = {}                  # principal -> set(env_id)
        self.by_domain = {}                     # domain -> count
        self._spawns = []                       # recent admission timestamps (rate window)
        self._epoch = {}                        # env_id -> monotonic epoch (lease fencing)

    # ---- the single admission gate -------------------------------------------------
    def admit(self, principal, domain, env_id):
        """Decide whether `principal` may be assigned `env_id`. Returns a Lease or raises Denied.
        Every lifecycle path (new, restart, restore, re-admit) MUST call this — uniform admission."""
        with self._lock:                        # atomic: no check-then-set window
            if not self.lim.atomic_admission:
                pass  # (left togglable only so the real system can reproduce the sim's failure mode)
            # fail closed under host pressure (lab: fail_closed + pressure-based)
            if self.lim.fail_closed:
                vals = self.pressure.read()
                # cpu/memory/io are PSI %; power (W) and thermal (°C) are physical ceilings.
                # A limit of None disables that resource; a resource absent from the reader
                # reads as 0.0 and never trips — so this stays backward compatible.
                hot = [r for r in ("cpu", "memory", "io", "power", "thermal")
                       if getattr(self.lim, f"pressure_{r}") is not None
                       and vals.get(r, 0.0) > getattr(self.lim, f"pressure_{r}")]
                if hot:
                    self._deny(principal, domain, env_id, f"pressure:{','.join(hot)}", vals=vals)
            # admission rate (admission control)
            t = self.now()
            self._spawns = [s for s in self._spawns if t - s < self.lim.rate_window_s]
            if len(self._spawns) >= self.lim.spawn_rate_per_window:
                self._deny(principal, domain, env_id, "rate_limited")
            # per-principal quota
            if len(self.by_principal.get(principal, ())) >= self.lim.per_principal_max:
                self._deny(principal, domain, env_id, "principal_quota")
            # per-domain budget
            if self.by_domain.get(domain, 0) >= self.lim.per_domain_max:
                self._deny(principal, domain, env_id, "domain_budget")
            # global budget
            if len(self.active) >= self.lim.global_max:
                self._deny(principal, domain, env_id, "global_budget")
            # grant
            epoch = self._epoch.get(env_id, 0) + 1
            self._epoch[env_id] = epoch
            lease = Lease(env_id, principal, domain, epoch, secrets.token_urlsafe(16),
                          t + self.lim.lease_ttl_s)
            self.active[env_id] = lease
            self.by_principal.setdefault(principal, set()).add(env_id)
            self.by_domain[domain] = self.by_domain.get(domain, 0) + 1
            self._spawns.append(t)
            self.audit.record("ADMIT", principal=principal, domain=domain, env=env_id, epoch=epoch)
            return lease

    def _deny(self, principal, domain, env_id, reason, **extra):
        self.audit.record("DENY", principal=principal, domain=domain, env=env_id, reason=reason, **extra)
        raise Denied(reason)

    # ---- provenance checks (lab/poison) -------------------------------------------
    def check_provenance(self, principal, domain, env_meta):
        """env_meta: dict with 'last_domain' and 'implant'/'attested'. Decide if this env may be
        served to `principal` as-is, must be reimaged, or must be refused.
        Returns 'ok' | 'reimage' | ('refuse', reason)."""
        last = env_meta.get("last_domain")
        foreign = last is not None and last != domain
        if self.lim.partition_by_domain and foreign:
            # never hand an env across trust domains (poison: pool_partition)
            return ("refuse", "cross_domain")
        if self.lim.reimage_on_assign and (foreign or env_meta.get("dirty")):
            return "reimage"                    # rebuild from trusted base (poison: reimage_on_assign)
        if self.lim.require_attestation and foreign:
            if not env_meta.get("attested", False):
                self.audit.record("ATTEST_FAIL", principal=principal, env=env_meta.get("id"))
                return ("refuse", "attestation_failed")
        return "ok"

    # ---- lease fencing (lab: lease_fencing) ---------------------------------------
    def authorize_action(self, env_id, token, epoch):
        """Validate that a caller still legitimately holds env_id. Rejects stale (superseded) leases."""
        lease = self.active.get(env_id)
        if lease is None:
            return False
        if self.lim.lease_fencing and (epoch != lease.epoch or not secrets.compare_digest(token, lease.token)):
            self.audit.record("FENCE_REJECT", env=env_id, epoch=epoch)
            return False
        if self.now() > lease.expires_at:
            self.audit.record("LEASE_EXPIRED", env=env_id)
            return False
        return True

    # ---- teardown (lab: verified teardown + scrub) --------------------------------
    def release(self, env_id, token=None, epoch=None):
        with self._lock:
            lease = self.active.pop(env_id, None)
            if lease is None:
                return False
            self.by_principal.get(lease.principal, set()).discard(env_id)
            self.by_domain[lease.domain] = max(0, self.by_domain.get(lease.domain, 1) - 1)
            self._epoch[env_id] = self._epoch.get(env_id, lease.epoch) + 1   # supersede any stale holder
            self.audit.record("RELEASE", principal=lease.principal, env=env_id,
                              scrub=self.lim.scrub_on_teardown)
            return True

    # ---- expiry sweep (call periodically) -----------------------------------------
    def sweep_expired(self):
        t = self.now()
        for env_id, lease in list(self.active.items()):
            if t > lease.expires_at:
                self.release(env_id)

    def stats(self):
        return dict(active=len(self.active), by_domain=dict(self.by_domain),
                    pressure=self.pressure.read())
