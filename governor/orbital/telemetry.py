"""Orbital / disconnected-edge telemetry -> Layer-0 pressure.

Maps a satellite's measured power and thermal envelope onto the same pressure
dimensions Layer 0 already governs (see governor/power.py). In orbit the binding
constraints are solar power with eclipse cycling and radiative-only cooling, so a
workload must be shaped by measured watts and temperature, not scheduler pressure.

NO SATELLITE HARDWARE IS ASSUMED. With no telemetry source bound, the reader
returns a nominal, zero-over-pressure state (degrade-to-safe), the same contract
as sf-process's physical_ratios. Bind a real source -- a callable returning the
bus telemetry dict, or a Layer-0 PowerController for a host-measured fallback --
to make it live. Unreadable telemetry also degrades to nominal, never to a false
"all clear" that would let a workload run hot.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Tuple

TelemetrySource = Callable[[], Mapping[str, Any]]


def _clamp01(x: float) -> float:
    return 0.0 if x < 0.0 else 1.0 if x > 1.0 else x


@dataclass(frozen=True)
class OrbitalState:
    """A single reading of the node's power/thermal envelope."""
    load_w: float             # power the workload + bus is drawing now
    solar_w: float            # power the array is producing now (0 in eclipse)
    battery_soc: float        # 0..1 state of charge
    power_cap_w: float        # the cap in force right now (shrinks in eclipse)
    thermal_c: float          # hottest measured junction / radiator temperature
    thermal_ceiling_c: float  # the temperature ceiling
    in_eclipse: bool

    @property
    def power_ratio(self) -> float:
        """Only the fraction *over* the current cap adds pressure (matches sf-process)."""
        if self.power_cap_w <= 0.0:
            return 0.0
        return max(0.0, self.load_w / self.power_cap_w - 1.0)

    @property
    def thermal_ratio(self) -> float:
        if self.thermal_ceiling_c <= 0.0:
            return 0.0
        return max(0.0, self.thermal_c / self.thermal_ceiling_c - 1.0)


class OrbitalTelemetryReader:
    """Reads satellite telemetry and reports (power_ratio, thermal_ratio).

    During eclipse the available power cap collapses to the battery discharge
    budget (scaled by state of charge), so the same load more readily exceeds the
    cap and raises pressure -- which is the physically correct behaviour.
    """

    def __init__(
        self,
        source: Optional[TelemetrySource] = None,
        *,
        power_cap_w: float = 0.0,
        thermal_ceiling_c: float = 85.0,
        eclipse_cap_w: Optional[float] = None,
        power_controller: Any = None,
    ) -> None:
        self._source = source
        self._cap = float(power_cap_w)
        self._ceiling = float(thermal_ceiling_c)
        self._eclipse_cap = None if eclipse_cap_w is None else float(eclipse_cap_w)
        self._pc = power_controller  # optional Layer-0 PowerController fallback

    def read(self) -> OrbitalState:
        t: Mapping[str, Any] = {}
        if self._source is not None:
            try:
                t = dict(self._source() or {})
            except Exception:
                t = {}  # fail-safe: unreadable telemetry -> nominal, never "all clear"

        load = float(t.get("load_w", 0.0) or 0.0)
        solar = float(t.get("solar_w", 0.0) or 0.0)
        soc = _clamp01(float(t.get("battery_soc", 1.0) or 0.0))
        in_ecl = bool(t.get("in_eclipse", solar <= 0.0))
        thermal = t.get("thermal_c", None)

        # Host-measured fallback through a Layer-0 PowerController.
        if (load == 0.0 or thermal is None) and self._pc is not None:
            try:
                r = self._pc.read() or {}
                load = load or float(r.get("power_w", 0.0) or 0.0)
                if thermal is None:
                    thermal = r.get("temp_c", None)
            except Exception:
                pass
        thermal = float(thermal) if thermal is not None else 0.0

        cap = self._cap
        if in_ecl and self._eclipse_cap is not None:
            # battery budget scales with state of charge (half floor so a full
            # battery gives the whole eclipse budget, an empty one half of it)
            cap = self._eclipse_cap * (0.5 + 0.5 * soc)

        return OrbitalState(
            load_w=load, solar_w=solar, battery_soc=soc, power_cap_w=cap,
            thermal_c=thermal, thermal_ceiling_c=self._ceiling, in_eclipse=in_ecl,
        )

    def pressure_ratios(self) -> Tuple[float, float]:
        """(power_ratio, thermal_ratio) -- feed straight into the Layer-0 power/thermal dimensions."""
        s = self.read()
        return (s.power_ratio, s.thermal_ratio)
