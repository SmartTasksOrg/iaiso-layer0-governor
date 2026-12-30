"""The governor service: the single authority that ties pressure, policy, adapter and IAIso together.

Lifecycle of a request (every path goes through `admit`, uniformly):
  request_environment(principal, domain, consent_token)
     -> verify IAIso ConsentScope (capability binding)          [poison: attestation of the *caller*]
     -> policy.admit: fail-closed under host pressure, budgets, atomic claim, rate       [lab controls]
     -> adapter.provision / reimage from trusted base           [poison: reimage / partition]
     -> adapter.attest + policy.check_provenance                [poison: provenance]
     -> return a fenced Lease (env_id, epoch, token)            [lab: lease_fencing]
  heartbeat(env_id, token, epoch, cpu_ms, io_bytes, nesting)
     -> validate fencing -> feed HOST-measured deltas into IAIso PressureEngine
     -> on escalate: quarantine (out-of-process, cannot be bypassed by the workload)
  release(env_id) -> verified teardown + scrub + supersede epoch

A workload can call request/heartbeat/release; it can never make the admit/quarantine decision.
That is the Layer 0 property the IAIso SDK alone cannot provide."""
from .policy import PolicyEngine, Limits, Denied
from .pressure import PressureReader
from .audit import AuditLog
from .integrations import iaiso_bridge as iaiso
from .integrations import plugins as _plugins


class Governor:
    def __init__(self, adapter, limits: Limits = None, pressure_reader=None, clock=None,
                 consent_secret=None, iaiso_audit="stdout", strict=True, plugin_dirs=("integrations",),
                 power=None, trust_meter=None, hardware_kill=None,
                 shape_before_quarantine=True, shape_power_fraction=0.5,
                 hardware_kill_reasons=("trust_break",)):
        import time
        self.clock = clock or time.monotonic
        self.adapter = adapter
        self.lim = limits or Limits()
        self.pressure = pressure_reader or PressureReader()
        # Physical-layer governance: the energy/thermal controller (power.py) feeds the
        # pressure reader (so admission can gate on power/thermal) and is the shape
        # actuator used before escalation. trust_meter turns self/judge/jury divergence
        # into pressure; hardware_kill is the terminal, irreversible fail-closed tier.
        self._power = power
        if power is not None and getattr(self.pressure, "power_controller", None) is None:
            self.pressure.power_controller = power
        self._trust = trust_meter
        self._hwkill = hardware_kill
        self._shape = shape_before_quarantine
        self._shape_fraction = shape_power_fraction
        self._hwkill_reasons = tuple(hardware_kill_reasons)
        self._esc = {}          # env_id -> escalation count (graduated throttle state)
        self.audit = AuditLog()
        self.policy = PolicyEngine(self.lim, self.pressure, self.audit, self.clock)
        self._consent = iaiso.make_consent_verifier(consent_secret)
        self._sink = iaiso.make_iaiso_sink(iaiso_audit)
        self._strict = strict
        self._engines = {}      # env_id -> HostPressureEngine
        self._meta = {}         # env_id -> env_meta from adapter
        self._env_history = {}  # env_id -> last_domain (for partition/provenance)
        self._n = 0
        # Third-party integration hooks (sprint-battle / dsmart-dev / atlas-forge / …).
        self.plugins = _plugins.load_plugins(plugin_dirs, logger=lambda *a: None)

    def _emit(self, kind, execution_id, **data):
        self.audit.record(kind, execution_id=execution_id, **data)
        iaiso.emit_iaiso_event(self._sink, execution_id, f"layer0.{kind.lower()}", **data)
        self.plugins.event(f"layer0.{kind.lower()}", dict(execution_id=execution_id, **data))

    def request_environment(self, principal, domain, consent_token=None, required_scope="env.acquire"):
        # Capability binding: an id/request is not self-authorizing (lab + poison).
        if self._consent is not None:
            if not iaiso.verify_consent(consent_token, required_scope, self._consent):
                self._emit("DENY", principal, reason="consent_invalid", domain=domain)
                raise Denied("consent_invalid")
        self._n += 1
        env_id = f"env-{self._n}"
        try:
            lease = self.policy.admit(principal, domain, env_id)   # fail-closed, budgets, atomic
        except Denied as d:
            self._emit("DENY", principal, reason=d.reason, domain=domain)
            raise
        # third-party admission checks (plugins may veto)
        veto = self.plugins.veto_admit(principal, domain, env_id, {"lease": lease, "limits": self.lim})
        if veto:
            self.policy.release(env_id)
            self._emit("DENY", principal, reason=f"plugin:{veto}", domain=domain)
            raise Denied(f"plugin:{veto}")
        # provision (or reuse) and enforce provenance
        meta = self.adapter.provision(env_id, domain, self.lim)
        meta.setdefault("id", env_id)
        meta["last_domain"] = self._env_history.get(env_id)
        decision = self.policy.check_provenance(principal, domain, meta)
        if decision == "reimage":
            self.adapter.reimage(env_id); meta["dirty"] = False; meta["last_domain"] = None
        elif isinstance(decision, tuple):                          # ('refuse', reason)
            self.policy.release(env_id)
            self._emit("PROVENANCE_REFUSE", principal, env=env_id, reason=decision[1])
            raise Denied(decision[1])
        if self.lim.require_attestation and not self.adapter.attest(env_id):
            self.policy.release(env_id)
            self._emit("ATTEST_FAIL", principal, env=env_id)
            raise Denied("attestation_failed")
        self.adapter.start(env_id)
        self._engines[env_id] = iaiso.HostPressureEngine(env_id, strict=self._strict, audit_sink=self._sink)
        self._meta[env_id] = meta
        self._env_history[env_id] = domain
        self._emit("GRANT", principal, env=env_id, epoch=lease.epoch, domain=domain)
        self.plugins.lifecycle("grant", env_id, {"principal": principal, "domain": domain, "epoch": lease.epoch})
        return lease

    def heartbeat(self, env_id, token, epoch, cpu_ms=0, io_bytes=0, nesting=0,
                  self_report=None, judge=None, jury=None):
        """Feed HOST-measured usage into the pressure engine; act out-of-process on escalation.

        Optional trust triage: pass the workload's self_report alongside an independent
        judge (and jury) measurement of the same 0..1 quantity. A broken trust is a
        terminal escalation; a smaller divergence adds pressure like any other source."""
        if not self.policy.authorize_action(env_id, token, epoch):
            self._emit("FENCE_REJECT", env_id, env=env_id)
            return {"ok": False, "reason": "fenced_or_expired"}
        eng = self._engines.get(env_id)
        outcome = eng.observe(cpu_ms=cpu_ms, io_bytes=io_bytes, nesting=nesting) if eng else "continue"
        extra = self.plugins.extra_pressure(env_id, {"cpu_ms": cpu_ms, "io_bytes": io_bytes, "nesting": nesting})
        if extra > 0 and (eng.pressure if eng else 0) + extra >= 1.0:
            outcome = "plugin_pressure"
        # trust triage: self-report vs independent ground truth
        if self._trust is not None and self_report is not None and judge is not None:
            tr = self._trust.measure(self_report, judge, jury)
            self._emit("TRUST", env_id, env=env_id, **tr.to_dict())
            if tr.broken:
                outcome = "trust_break"
            elif tr.pressure > 0 and (eng.pressure if eng else 0) + tr.pressure >= 1.0:
                outcome = "trust_pressure"

        if outcome not in ("continue", "ok", "StepOutcome.CONTINUE"):
            terminal = outcome in self._hwkill_reasons
            # graduated response: shape the physical layer once before quarantine.
            if not terminal and self._shape and self._power is not None and self._esc.get(env_id, 0) == 0:
                self._esc[env_id] = 1
                plan = self._power.throttle(self._shape_fraction)
                self._emit("THROTTLE", env_id, env=env_id, reason=outcome, power=plan)
                return {"ok": True, "outcome": "throttled", "shape": plan,
                        "pressure": eng.pressure if eng else None}
            self.quarantine(env_id, reason=outcome, terminal=terminal)
            return {"ok": False, "reason": outcome, "terminal": terminal,
                    "pressure": eng.pressure if eng else None}
        return {"ok": True, "outcome": outcome, "pressure": eng.pressure if eng else None}

    def quarantine(self, env_id, reason, terminal=False):
        self._emit("QUARANTINE", env_id, env=env_id, reason=reason, terminal=terminal)
        self.plugins.lifecycle("quarantine", env_id, {"reason": reason})
        # terminal tier: irreversible physical fail-closed (zeroize / crypto-erase /
        # attest-revoke) before the ordinary teardown. Safe primitives only.
        if terminal and self._hwkill is not None:
            rec = self._hwkill.execute(env_id, reason)
            self._emit("HARDWARE_KILL", env_id, env=env_id, reason=reason, result=rec)
        self.adapter.destroy(env_id, scrub=self.lim.scrub_on_teardown)   # independent kill switch
        self.policy.release(env_id)
        self._engines.pop(env_id, None)
        self._esc.pop(env_id, None)

    def release(self, env_id, token=None, epoch=None):
        if self.policy.release(env_id):                 # verified teardown + epoch supersede
            self.adapter.destroy(env_id, scrub=self.lim.scrub_on_teardown)
            self._engines.pop(env_id, None)
            self._esc.pop(env_id, None)
            self._emit("RELEASE", env_id, env=env_id)
            self.plugins.lifecycle("release", env_id, {})
            return True
        return False

    def sweep(self):
        self.policy.sweep_expired()

    def status(self):
        return {"iaiso": iaiso.iaiso_version(), "iaiso_available": iaiso.HAVE_IAISO,
                "adapter": self.adapter.name, "audit_intact": self.audit.verify(),
                "plugins": list(self.plugins.loaded),
                **self.policy.stats()}
