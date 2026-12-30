"""Pressure-gated egress bridge tests (layer0 -> sf-smartgate). Deterministic: pressure
is passed explicitly, and the governor's host-measured reader is simulated.

Run: python tests/test_egress.py   (requires sf-smartgate: pip install sf-smartgate)
"""
import sys, os, types
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from governor import PressureReader
from governor.integrations.smartgate_egress import (EgressBroker, EgressDeferred,
                                                    synthetic_cost, pressure_scalar)
from sf_smartgate import Blocked

ok = 0
def check(cond, msg):
    global ok
    assert cond, "FAIL: " + msg
    ok += 1
    print("  ok  :", msg)


def _broker():
    return EgressBroker()


def test_low_risk_low_pressure_allowed():
    b = _broker()
    out = b.run("agent1", "api.weather.example", "low",
                lambda: "fetched", pressure=0.2)
    check(out == "fetched", "low-risk endpoint at low pressure is allowed (fn ran)")
    check(b.verify_audit(), "decision is on the tamper-evident audit chain")


def test_high_risk_is_blocked_under_pressure():
    b = _broker()
    try:
        b.run("agent1", "raw-llm.example:443", "high", lambda: "x", pressure=0.5)
        check(False, "high-risk under pressure should be blocked")
    except Blocked:
        check(True, "high-risk endpoint under pressure is blocked")


def test_medium_defers_then_blocks_as_pressure_rises():
    b = _broker()
    # mid pressure -> prompt -> defer (no human in the sandbox)
    try:
        b.run("agent2", "tools.example", "medium", lambda: "x", pressure=0.45)
        check(False, "medium at mid pressure should defer")
    except EgressDeferred:
        check(True, "medium endpoint at rising pressure defers (shape/defer)")
    # high pressure -> block
    try:
        b.run("agent2", "tools.example", "medium", lambda: "x", pressure=0.85)
        check(False, "medium at high pressure should block")
    except Blocked:
        check(True, "medium endpoint at high pressure blocks")


def test_low_pressure_lets_more_through():
    b = _broker()
    out = b.run("agent3", "tools.example", "medium", lambda: "ok", pressure=0.1)
    check(out == "ok", "medium endpoint under light load is allowed")


def test_trust_break_kills_egress():
    b = _broker()
    # before: allowed
    check(b.run("agent4", "api.example", "low", lambda: 1, pressure=0.1) == 1,
          "agent4 egress allowed before kill")
    b.kill("agent4", reason="trust_break")
    try:
        b.run("agent4", "api.example", "low", lambda: 1, pressure=0.1)
        check(False, "killed agent should be denied")
    except Blocked:
        check(True, "after trust_break kill, all egress for the agent is denied")
    check(b.verify_audit(), "audit chain still verifies after kills")


def test_pressure_scalar_from_governor():
    gov = types.SimpleNamespace(
        pressure=PressureReader(simulated={"cpu": 90.0, "memory": 10.0, "io": 5.0}))
    check(abs(pressure_scalar(gov) - 0.9) < 1e-9, "pressure scalar reads host-measured PSI")


def test_synthetic_cost_monotonic():
    check(synthetic_cost("low", 0.0) < synthetic_cost("medium", 0.0) < synthetic_cost("high", 0.0),
          "higher tier -> higher base risk")
    check(synthetic_cost("low", 0.2) < synthetic_cost("low", 0.9),
          "higher pressure -> higher risk at the same tier")


# ---- fail-closed consent gate (sf-consentsync) -------------------------------------
from sf_consentsync import ConsentRecord, ConsentState, revoke


def _granted_state(principal, tier="low", level=1):
    st = ConsentState()
    st.put(ConsentRecord(principal=principal, domain=f"egress:{tier}", level=level,
                         lamport=1, origin_node="nodeA"))
    return st


def test_consent_granted_allows():
    b = EgressBroker(consent_state=_granted_state("agent5"))
    out = b.run("agent5", "api.example", "low", lambda: "ok", pressure=0.1)
    check(out == "ok", "granted consent + low pressure -> egress runs")
    # the consent check is on the audit chain
    check(any(r.get("event") == "consent" and r.get("allowed") for r in b.gate.audit.records),
          "consent check is recorded on the audit chain")


def test_consent_unknown_is_fail_closed():
    b = EgressBroker(consent_state=ConsentState())      # empty: no record for anyone
    try:
        b.run("agent5", "api.example", "low", lambda: "ok", pressure=0.0)
        check(False, "unknown consent should deny (fail-closed)")
    except Blocked as e:
        check("consent:unknown" in str(e) or "CONSENT-UNKNOWN" in str(e),
              "unknown consent denies egress (fail-closed)")


def test_consent_revoke_denies_everywhere():
    st = _granted_state("agent6", tier="low")
    b = EgressBroker(consent_state=st)
    check(b.run("agent6", "api.example", "low", lambda: 1, pressure=0.0) == 1,
          "egress allowed while consent stands")
    # revoke once: supersede the grant with a higher-clock revocation
    rec = st.get("agent6", "egress:low")
    st.put(revoke(rec, lamport=rec.lamport + 1, origin_node="nodeB"))
    try:
        b.run("agent6", "api.example", "low", lambda: 1, pressure=0.0)
        check(False, "revoked consent should deny")
    except Blocked:
        check(True, "a single revocation denies egress everywhere at once")


def test_consent_optional_when_unset():
    b = EgressBroker()        # no consent_state -> consent is a no-op, pressure still governs
    allowed, reason, _ = b.check_consent("x", "api.example", "low")
    check(allowed and reason == "no_consent_source", "no consent source -> consent is a no-op")


if __name__ == "__main__":
    for fn in (test_low_risk_low_pressure_allowed, test_high_risk_is_blocked_under_pressure,
               test_medium_defers_then_blocks_as_pressure_rises, test_low_pressure_lets_more_through,
               test_trust_break_kills_egress, test_pressure_scalar_from_governor,
               test_synthetic_cost_monotonic,
               test_consent_granted_allows, test_consent_unknown_is_fail_closed,
               test_consent_revoke_denies_everywhere, test_consent_optional_when_unset):
        print("==", fn.__name__)
        fn()
    print(f"\nPASS - {ok} checks. Demonstrated on simulated pressure (engineering validity).")
