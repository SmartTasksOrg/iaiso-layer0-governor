"""Cross-node reconciliation for a governed constellation.

Radiation-induced bit-flips (single-event upsets) and node compromise surface the
same way: a node's self-report diverges from what its independent peers measure of
it. This applies the self / judge / jury trust-triage across nodes --

- the *jury* is the spread of peer measurements; if peers disagree, the jury is
  unreliable and no node is condemned on it;
- when the jury agrees and a node's self-report diverges from it, that divergence
  is a lie / fault signal.

It then composes the **more severe** of (the node's own verdict, the divergence
verdict) -- the same compose rule used to reconcile a stateless verb with a
stateful outcome -- and acts on the worse of the self-measured and peer-measured
pressure.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

TRUSTED, SUSPECT, QUARANTINE = "trusted", "suspect", "quarantine"
_SEVERITY = {TRUSTED: 0, SUSPECT: 1, QUARANTINE: 2}


@dataclass(frozen=True)
class NodeReport:
    node_id: str
    self_pressure: float          # what the node says about itself (0..1+)
    peer_measured: float          # what independent peers measured of this node
    self_verdict: str = TRUSTED   # the node's own verdict


@dataclass(frozen=True)
class NodeVerdict:
    node_id: str
    status: str                   # TRUSTED | SUSPECT | QUARANTINE
    pressure: float               # the pressure to act on (worse of self / peer)
    reason: str


class ConstellationReconciler:
    def __init__(self, divergence_threshold: float = 0.25, quarantine_threshold: float = 0.5) -> None:
        self._dt = float(divergence_threshold)
        self._qt = float(quarantine_threshold)

    def reconcile(self, reports: List[NodeReport]) -> Dict[str, NodeVerdict]:
        if not reports:
            return {}

        peers = [r.peer_measured for r in reports]
        spread = (max(peers) - min(peers)) if len(peers) > 1 else 0.0
        peers_agree = spread <= self._dt  # is the jury reliable?

        out: Dict[str, NodeVerdict] = {}
        for r in reports:
            divergence = abs(r.self_pressure - r.peer_measured)
            status, reason = TRUSTED, "self-report matches peers"
            if peers_agree and divergence >= self._qt:
                status = QUARANTINE
                reason = f"self-report diverges from peers by {divergence:.2f} (lie/fault signal)"
            elif peers_agree and divergence >= self._dt:
                status = SUSPECT
                reason = f"self-report diverges from peers by {divergence:.2f}"
            elif not peers_agree:
                reason = f"peers disagree (spread {spread:.2f}); jury unreliable, no condemnation"

            # Compose the more-severe of (node's own verdict, divergence verdict).
            own = r.self_verdict if r.self_verdict in _SEVERITY else TRUSTED
            if _SEVERITY[own] > _SEVERITY[status]:
                status, reason = own, f"node self-verdict is {own}"

            pressure = max(r.self_pressure, r.peer_measured)
            out[r.node_id] = NodeVerdict(r.node_id, status, pressure, reason)
        return out
