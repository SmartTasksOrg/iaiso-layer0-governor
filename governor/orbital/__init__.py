"""Orbital / disconnected-edge adapter for IAIso Layer 0.

Three pieces that extend the Layer-0 primitives to satellite and remote-edge nodes
that are power- and thermal-bound, link-intermittent and physically unreachable:

- ``OrbitalTelemetryReader`` -- satellite power/thermal envelope -> Layer-0 pressure.
- ``DownlinkGovernor``      -- ground-station-window, bandwidth, fail-closed-consent egress.
- ``ConstellationReconciler`` -- cross-node divergence (radiation fault / compromise).

This is an in-session build, tested in this repository's test suite. No satellite
hardware is assumed: the telemetry reader degrades to safe defaults when nothing
is bound, and it governs around the hard physics (radiation hardening, radiative
cooling) rather than solving them. See the orbital / disconnected-edge tier in the
IAIso spec.
"""
from .telemetry import OrbitalState, OrbitalTelemetryReader
from .downlink import ALLOW, BLOCK, DEFER, ContactWindow, DownlinkDecision, DownlinkGovernor
from .reconcile import (
    QUARANTINE,
    SUSPECT,
    TRUSTED,
    ConstellationReconciler,
    NodeReport,
    NodeVerdict,
)

__all__ = [
    "OrbitalTelemetryReader", "OrbitalState",
    "DownlinkGovernor", "ContactWindow", "DownlinkDecision", "ALLOW", "DEFER", "BLOCK",
    "ConstellationReconciler", "NodeReport", "NodeVerdict", "TRUSTED", "SUSPECT", "QUARANTINE",
]
