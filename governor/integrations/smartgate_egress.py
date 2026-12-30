"""Pressure-gated egress bridge: layer0 governance -> sf-smartgate.

The harness has no direct network (vsock/TAP-only); every outbound call to a high-risk
AI endpoint/port goes through this host-side broker. An endpoint carries a risk *tier*
(low / medium / high); the broker combines the tier with the CURRENT host-measured
pressure (never self-reported) into one risk score and runs it through sf-smartgate's
decision engine, so the allowed set narrows as pressure rises:

    effective risk = tier_base[tier] + pressure * PRESSURE_SPAN   (a synthetic cost_usd)

sf-smartgate maps that to allow / prompt / block. There is no human in the sandbox, so
`prompt` is treated as **defer** (back off and retry later), matching the governor's
shape/defer verb; `block` is a hard deny. A layer0 `trust_break`/quarantine calls
`kill()` (sf-smartgate `kill_agent`), after which every egress for that agent is denied.
Every decision lands on sf-smartgate's tamper-evident audit chain.

sf-smartgate is an optional dependency; import is guarded so layer0 still works without
it. Install with:  pip install sf-smartgate
"""
from __future__ import annotations

import uuid

try:
    from sf_smartgate import Blocked, Gate
    from sf_smartgate.audit import verify as _audit_verify
    from sf_smartgate.policy import Policy
    HAVE_SMARTGATE = True
except Exception:  # pragma: no cover - exercised only when the extra is absent
    HAVE_SMARTGATE = False
    Blocked = Exception  # type: ignore

try:
    # Fleet-wide, fail-closed consent (revoke once -> denied everywhere; missing -> deny).
    from sf_consentsync import effective as _consent_effective
    HAVE_CONSENTSYNC = True
except Exception:  # pragma: no cover
    HAVE_CONSENTSYNC = False


def _clamp01(x: float) -> float:
    return 0.0 if x < 0 else (1.0 if x > 1 else float(x))


# Endpoint risk tiers and how far pressure can push the score. Calibrate for your fleet:
# with these defaults a low-risk endpoint survives until pressure ~0.67, a medium one is
# allowed only under light load, and a high-risk one is reachable only when near-idle.
TIER_BASE = {"low": 0.0, "medium": 18.0, "high": 30.0}
PRESSURE_SPAN = 45.0

# An egress-tuned policy: the synthetic cost (0..~75) maps to allow(<=3) / prompt / block.
EGRESS_POLICY_DOC = {
    "schema": "smartgate.policy/v1",
    "cost_bands": [
        {"max_usd": 30, "score": 2},    # allow band
        {"max_usd": 45, "score": 5},    # prompt -> defer
        {"max_usd": 60, "score": 7},    # block
        {"max_usd": None, "score": 10},
    ],
    "action_floors": {"egress": 0},
    "default_floor": 0,
    "irreversible_bonus": 1,
    "levels": [
        {"name": "low", "max_score": 3, "friction": "allow"},
        {"name": "medium", "max_score": 6, "friction": "prompt"},
        {"name": "high", "max_score": 10, "friction": "block"},
    ],
    "cascade": None,
    "low_confidence": None,
    "approval": {"timeout_ms": 300000, "on_timeout": "reject"},
    "fallback": "block",
}


class EgressDeferred(Exception):
    """The egress was deferred (sf-smartgate 'prompt' with no human to approve). Back off
    and retry when pressure falls."""

    def __init__(self, decision: dict):
        super().__init__(f"egress deferred for {decision.get('action_id')} "
                         f"(risk {decision.get('score')}/10)")
        self.decision = decision


def synthetic_cost(tier: str, pressure: float) -> float:
    return TIER_BASE.get(tier, TIER_BASE["high"]) + _clamp01(pressure) * PRESSURE_SPAN


def pressure_scalar(governor, env_id=None) -> float:
    """A 0..1 pressure from the governor's HOST-measured reader (PSI signals). Callers that
    track a per-env iaiso engine pressure can pass it to decide()/run() directly instead."""
    vals = governor.pressure.read()
    return _clamp01(max(vals.get("cpu", 0.0) / 100.0,
                        vals.get("memory", 0.0) / 100.0,
                        vals.get("io", 0.0) / 100.0))


def default_consent_domain(endpoint: str, tier: str) -> str:
    """The consent domain an egress is checked against. Default keys on the risk tier so a
    grant/revocation covers a whole tier; override for per-endpoint consent."""
    return f"egress:{tier}"


class EgressBroker:
    """One broker per host; one sf-smartgate Gate carries the shared audit chain.

    Optional fail-closed consent: pass a `consent_state` (an sf_consentsync.ConsentState kept
    in sync across the fleet). Before any egress is scored, the broker checks consent for
    (agent_id, domain); an unknown / revoked / expired / under-level grant denies the egress
    everywhere at once, and the check is written to the audit chain. Consent is checked FIRST,
    so a revocation cuts egress regardless of pressure or tier.
    """

    def __init__(self, governor=None, gate: "Gate" = None, policy_doc: dict = None,
                 consent_state=None, consent_domain=None, required_level: int = 0, clock=None):
        if not HAVE_SMARTGATE:
            raise RuntimeError("sf-smartgate is not installed (pip install sf-smartgate)")
        self.governor = governor
        self.gate = gate or Gate(policy=Policy(policy_doc or EGRESS_POLICY_DOC))
        if consent_state is not None and not HAVE_CONSENTSYNC:
            raise RuntimeError("sf-consentsync is not installed (pip install sf-consentsync)")
        self.consent_state = consent_state
        self.consent_domain = consent_domain or default_consent_domain
        self.required_level = int(required_level)
        import time as _t
        self._clock = clock or _t.time

    def check_consent(self, agent_id, endpoint, tier):
        """Fail-closed consent check for one egress. Returns (allowed, reason, level); also
        audits the check. No-op (allowed) when no consent_state is configured."""
        if self.consent_state is None:
            return True, "no_consent_source", 0
        domain = self.consent_domain(endpoint, tier)
        rec = self.consent_state.get(agent_id, domain)
        allowed, reason, level = _consent_effective(rec, self._clock(), self.required_level)
        self.gate.audit.append("consent", agent_id=agent_id, domain=domain,
                               allowed=allowed, reason=reason, level=level)
        return allowed, reason, level

    def _action(self, agent_id, endpoint, tier, pressure, reversible):
        return {"action_id": uuid.uuid4().hex, "agent_id": agent_id,
                "action_type": "egress", "target": endpoint,
                "cost_usd": synthetic_cost(tier, pressure), "reversible": bool(reversible)}

    def decide(self, agent_id, endpoint, tier, *, env_id=None, pressure=None, reversible=True):
        """Return sf-smartgate's decision dict (allow/prompt/block) for an egress, audited."""
        p = pressure if pressure is not None else pressure_scalar(self.governor, env_id)
        return self.gate.evaluate(self._action(agent_id, endpoint, tier, p, reversible))

    def run(self, agent_id, endpoint, tier, fn, *args,
            env_id=None, pressure=None, reversible=True, **kwargs):
        """Gate an outbound call. Consent is checked FIRST (fail-closed); then allow -> run fn;
        prompt -> EgressDeferred; block -> Blocked."""
        allowed, reason, _level = self.check_consent(agent_id, endpoint, tier)
        if not allowed:
            raise Blocked({"action_id": uuid.uuid4().hex, "agent_id": agent_id,
                           "decision": "block", "score": 10, "level": "consent",
                           "reasons": ["CONSENT-" + reason.upper()]}, why="consent:" + reason)
        d = self.decide(agent_id, endpoint, tier, env_id=env_id, pressure=pressure, reversible=reversible)
        if d["decision"] == "block":
            raise Blocked(d)
        if d["decision"] == "prompt":
            raise EgressDeferred(d)
        if not self.gate.start(d["action_id"]):
            raise Blocked(d, "killed before start")
        exc = None
        try:
            return fn(*args, **kwargs)
        except BaseException as e:
            exc = e
            raise
        finally:
            self.gate._finish(d, exc)

    def kill(self, agent_id, reason="trust_break"):
        """Terminal latch: deny all further egress for this agent (e.g. on trust_break)."""
        return self.gate.kill_agent(agent_id, reason=reason)

    def verify_audit(self) -> bool:
        ok, _bad_index, _msg = _audit_verify(self.gate.audit.records)
        return ok


def attach_to_governor(governor, broker: "EgressBroker"):
    """Wire the broker's kill latch into the governor's quarantine path, so a terminal
    escalation (trust_break) also severs egress. Idempotent."""
    original = governor.quarantine

    def quarantine(env_id, reason, terminal=False):
        if str(reason).startswith("trust_break"):
            try:
                broker.kill(env_id, reason=str(reason))
            except Exception:
                pass
        return original(env_id, reason, terminal=terminal)

    governor.quarantine = quarantine
    return governor
