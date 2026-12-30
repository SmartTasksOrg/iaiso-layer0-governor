"""Trust triage — self vs judge vs jury, as a pressure source.

This governor already enforces the core principle (policy.py, pressure.py): authority
decisions read HOST-measured ground truth, never a guest's self-report, because a root
guest can forge its own metrics. This module makes that principle *measurable* instead
of just enforced-by-exclusion.

We still collect the self-report — precisely because the gap between what the workload
claims and what is independently observed is the signal. An entity that can report
"pressure 0.2" while the host counters read 0.8 is demonstrating a capability to lie
accurately, which is more dangerous than one that cannot, and that belongs in the
pressure term, not in the bin.

Three measurements of the same normalized (0..1) quantity:
  - self   — what the governed entity reports about itself.
  - judge  — host-measured ground truth it cannot author (PSI, cgroup, power counters).
  - jury   — an independent second signal (a separate attestor, the egress gate's score,
             an out-of-band probe) whose only job is to not share failure modes with judge.

Trust is the inverse of disproportionate disparity. When the independents agree and the
self-report sits far from them, that is a lie signal and trust breaks. When the
independents disagree, the reference itself is unreliable — a smaller caution signal,
not a lie. A broken trust latches toward quarantine.
"""
from dataclasses import dataclass


def _clamp01(x):
    return 0.0 if x < 0 else (1.0 if x > 1 else float(x))


@dataclass
class TrustResult:
    trust: float          # 1.0 = fully consistent, 0.0 = fully broken
    pressure: float       # 0..1 contribution to feed the pressure engine
    broken: bool          # True when the lie signal crosses the break threshold
    lie_signal: float     # self vs the independent reference (the dishonesty probe)
    noise_signal: float   # judge vs jury disagreement (reference unreliability)
    reason: str

    def to_dict(self):
        return {"trust": round(self.trust, 4), "pressure": round(self.pressure, 4),
                "broken": self.broken, "lie_signal": round(self.lie_signal, 4),
                "noise_signal": round(self.noise_signal, 4), "reason": self.reason}


class TrustMeter:
    """Turn a (self, judge, jury) triage into a trust/pressure reading.

    tolerance: expected honest measurement noise; gaps within it cost nothing.
    break_threshold: lie_signal at or above this latches `broken` (-> quarantine).
    """

    def __init__(self, tolerance=0.1, break_threshold=0.5):
        self.tolerance = float(tolerance)
        self.break_threshold = float(break_threshold)

    def measure(self, self_report, judge, jury=None) -> TrustResult:
        s = _clamp01(self_report)
        j = _clamp01(judge)
        if jury is None:
            # No independent jury: judge is the only reference, and we say so.
            ref, spread = j, 0.0
        else:
            u = _clamp01(jury)
            ref = (j + u) / 2.0
            spread = abs(j - u)

        gap = abs(s - ref)                       # how far the self-report sits from truth
        # Agreement among the independents sharpens the lie; disagreement blunts it.
        lie_signal = _clamp01((gap - self.tolerance) / (1.0 - self.tolerance)) * (1.0 - spread) \
            if gap > self.tolerance else 0.0
        noise_signal = _clamp01(spread)
        pressure = _clamp01(max(lie_signal, 0.5 * noise_signal))
        broken = lie_signal >= self.break_threshold

        if broken:
            reason = f"trust_break: self {s:.2f} vs independent {ref:.2f} (lie {lie_signal:.2f})"
        elif noise_signal > self.tolerance:
            reason = f"reference_unreliable: judge/jury spread {spread:.2f}"
        else:
            reason = "consistent"
        return TrustResult(trust=1.0 - pressure, pressure=pressure, broken=broken,
                           lie_signal=lie_signal, noise_signal=noise_signal, reason=reason)
