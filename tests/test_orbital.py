"""Orbital / disconnected-edge adapter tests. Run: python tests/test_orbital.py

Standalone (no pytest needed), same shape as the other test scripts here: each
check prints PASS/FAIL and the script exits non-zero if any fails.
"""
import sys

from governor.orbital import (
    ALLOW, BLOCK, DEFER, ConstellationReconciler, ContactWindow,
    DownlinkGovernor, NodeReport, OrbitalTelemetryReader, QUARANTINE, SUSPECT, TRUSTED,
)

_fails = 0


def check(name, cond):
    global _fails
    print(("PASS" if cond else "FAIL") + "  " + name)
    if not cond:
        _fails += 1


# ---- telemetry -----------------------------------------------------------
def test_telemetry():
    # No source bound -> degrade-to-safe: zero over-pressure, never a false all-clear.
    r0 = OrbitalTelemetryReader(power_cap_w=250, thermal_ceiling_c=90)
    p, t = r0.pressure_ratios()
    check("telemetry: no source -> (0,0)", p == 0.0 and t == 0.0)

    # Sunlit, within caps -> no pressure.
    sun = {"load_w": 180, "solar_w": 300, "battery_soc": 0.9, "in_eclipse": False, "thermal_c": 60}
    r1 = OrbitalTelemetryReader(lambda: sun, power_cap_w=250, thermal_ceiling_c=90, eclipse_cap_w=120)
    s = r1.read()
    check("telemetry: sunlit under cap -> no power pressure", s.power_ratio == 0.0 and not s.in_eclipse)

    # Eclipse collapses the cap to the battery budget; the same load now exceeds it.
    ecl = {"load_w": 180, "solar_w": 0, "battery_soc": 1.0, "in_eclipse": True, "thermal_c": 95}
    r2 = OrbitalTelemetryReader(lambda: ecl, power_cap_w=250, thermal_ceiling_c=90, eclipse_cap_w=120)
    s2 = r2.read()
    check("telemetry: eclipse shrinks cap -> power pressure rises", s2.in_eclipse and s2.power_ratio > 0.0)
    check("telemetry: over-ceiling temp -> thermal pressure rises", s2.thermal_ratio > 0.0)

    # Unreadable telemetry degrades to nominal, not to a crash or false all-clear.
    def boom():
        raise RuntimeError("bus timeout")
    r3 = OrbitalTelemetryReader(boom, power_cap_w=250, thermal_ceiling_c=90)
    p3, t3 = r3.pressure_ratios()
    check("telemetry: unreadable source -> safe (0,0)", p3 == 0.0 and t3 == 0.0)


# ---- downlink ------------------------------------------------------------
def test_downlink():
    # One 100s window at 1 Mbps -> 12.5 MB capacity.
    win = [ContactWindow(start_s=100.0, end_s=200.0, bandwidth_bps=1_000_000)]

    # Consent first, fail-closed.
    g_deny = DownlinkGovernor(win, consent_check=lambda d: False)
    d = g_deny.evaluate(now_s=150, nbytes=1000, tier="low")
    check("downlink: no consent -> BLOCK", d.action == BLOCK and d.reason == "CONSENT-DENIED")

    g = DownlinkGovernor(win, consent_check=lambda d: True)

    # Outside the window -> defer to next contact.
    d = g.evaluate(now_s=50, nbytes=1000, tier="low")
    check("downlink: outside window -> DEFER(next=100)", d.action == DEFER and d.next_window_s == 100.0)

    # Inside the window, within budget -> allow.
    d = g.evaluate(now_s=150, nbytes=1_000_000, tier="low")
    check("downlink: in window + budget -> ALLOW", d.action == ALLOW)

    # Overrun the remaining bandwidth budget -> defer.
    d = g.evaluate(now_s=150, nbytes=20_000_000, tier="low")
    check("downlink: over bandwidth -> DEFER", d.action == DEFER and d.reason == "BANDWIDTH")

    # High-risk tier under high host pressure -> blocked outright.
    d = g.evaluate(now_s=150, nbytes=10, tier="high", pressure=1.0)
    check("downlink: high tier + high pressure -> BLOCK", d.action == BLOCK)

    # ...but a low tier at the same pressure is fine.
    d = g.evaluate(now_s=150, nbytes=10, tier="low", pressure=1.0)
    check("downlink: low tier + high pressure -> ALLOW", d.action == ALLOW)


# ---- reconcile -----------------------------------------------------------
def test_reconcile():
    rec = ConstellationReconciler(divergence_threshold=0.25, quarantine_threshold=0.5)

    # A liar: claims calm (0.1) while independent peers measure it hot (0.8); peers agree.
    reports = [
        NodeReport("sat-a", self_pressure=0.10, peer_measured=0.80),
        NodeReport("sat-b", self_pressure=0.70, peer_measured=0.72),
        NodeReport("sat-c", self_pressure=0.75, peer_measured=0.78),
    ]
    v = rec.reconcile(reports)
    check("reconcile: diverging node -> QUARANTINE", v["sat-a"].status == QUARANTINE)
    check("reconcile: honest node -> TRUSTED", v["sat-b"].status == TRUSTED)
    check("reconcile: quarantined node acts on worse pressure", v["sat-a"].pressure == 0.80)

    # When peers disagree wildly, the jury is unreliable -> no condemnation.
    noisy = [
        NodeReport("n1", self_pressure=0.1, peer_measured=0.1),
        NodeReport("n2", self_pressure=0.1, peer_measured=0.9),
    ]
    v2 = rec.reconcile(noisy)
    check("reconcile: peers disagree -> no quarantine", all(x.status == TRUSTED for x in v2.values()))

    # A node's own worse verdict composes through (more-severe wins).
    own = [NodeReport("x", self_pressure=0.1, peer_measured=0.12, self_verdict=SUSPECT)]
    v3 = rec.reconcile(own)
    check("reconcile: node's own SUSPECT composes through", v3["x"].status == SUSPECT)

    check("reconcile: empty input -> empty", rec.reconcile([]) == {})


if __name__ == "__main__":
    test_telemetry()
    test_downlink()
    test_reconcile()
    print()
    if _fails:
        print(f"{_fails} check(s) FAILED")
        sys.exit(1)
    print("all orbital checks passed")
