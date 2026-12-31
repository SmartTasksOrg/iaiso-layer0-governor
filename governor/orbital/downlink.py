"""Downlink egress governance for orbital / disconnected-edge nodes.

Downlink is scarce and costly, reachable only during ground-station contact
windows, and the data is classified. This governor:

- checks **consent first, fail-closed** (no consent, or an error checking it, blocks);
- blocks a high-risk tier under high host pressure;
- **defers** egress that falls outside a contact window (queued for the next contact)
  rather than failing open;
- **defers** egress that would overrun the window's bandwidth budget.

It composes with governor/integrations/smartgate_egress (endpoint risk tier x host
pressure); this adds the window, the bandwidth budget and the fail-closed consent
gate that an orbital link needs.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List, Optional

ALLOW, DEFER, BLOCK = "allow", "defer", "block"

TIER_RISK = {"low": 0.1, "medium": 0.5, "high": 0.9}


def _clamp01(x: float) -> float:
    return 0.0 if x < 0.0 else 1.0 if x > 1.0 else x


@dataclass(frozen=True)
class ContactWindow:
    start_s: float
    end_s: float
    bandwidth_bps: float

    def capacity_bytes(self) -> float:
        return max(0.0, self.end_s - self.start_s) * self.bandwidth_bps / 8.0

    def contains(self, now_s: float) -> bool:
        return self.start_s <= now_s < self.end_s


@dataclass(frozen=True)
class DownlinkDecision:
    action: str                         # ALLOW | DEFER | BLOCK
    reason: str
    next_window_s: Optional[float] = None
    budget_remaining_bytes: Optional[float] = None


class DownlinkGovernor:
    """Gate outbound bytes on consent, risk x pressure, contact window and bandwidth."""

    def __init__(
        self,
        windows: List[ContactWindow],
        *,
        consent_check: Optional[Callable[[str], bool]] = None,
        block_score: float = 0.8,
    ) -> None:
        self._windows = sorted(windows, key=lambda w: w.start_s)
        self._consent = consent_check
        self._block_score = float(block_score)
        self._used: dict = {}  # id(window) -> bytes already sent this window

    def _active(self, now_s: float) -> Optional[ContactWindow]:
        for w in self._windows:
            if w.contains(now_s):
                return w
        return None

    def _next_start(self, now_s: float) -> Optional[float]:
        for w in self._windows:
            if w.start_s > now_s:
                return w.start_s
        return None

    def evaluate(
        self,
        now_s: float,
        nbytes: float,
        *,
        tier: str = "low",
        pressure: float = 0.0,
        consent_domain: str = "egress",
    ) -> DownlinkDecision:
        # 1) Consent FIRST, fail-closed.
        if self._consent is not None:
            try:
                ok = bool(self._consent(consent_domain))
            except Exception:
                ok = False
            if not ok:
                return DownlinkDecision(BLOCK, "CONSENT-DENIED")

        # 2) Risk tier x host pressure -- block the dangerous combination outright.
        score = TIER_RISK.get(tier, 0.5) * (0.4 + 0.6 * _clamp01(pressure))
        if score >= self._block_score:
            return DownlinkDecision(BLOCK, f"RISK-PRESSURE score={score:.2f}")

        # 3) Outside a contact window -> defer to the next contact.
        w = self._active(now_s)
        if w is None:
            return DownlinkDecision(DEFER, "NO-CONTACT-WINDOW", next_window_s=self._next_start(now_s))

        # 4) Bandwidth budget for this window.
        used = self._used.get(id(w), 0.0)
        remaining = w.capacity_bytes() - used
        if nbytes > remaining:
            return DownlinkDecision(
                DEFER, "BANDWIDTH", next_window_s=self._next_start(now_s),
                budget_remaining_bytes=remaining,
            )

        # 5) Allow and consume the budget.
        self._used[id(w)] = used + nbytes
        return DownlinkDecision(ALLOW, "OK", budget_remaining_bytes=remaining - nbytes)
