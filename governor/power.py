"""Energy/thermal governance — the physical-layer dimension and actuator.

Same Layer 0 principle as pressure.py: read HOST-measured ground truth (RAPL energy
counters, GPU NVML, kernel thermal zones), never a guest's self-report, and enforce
caps the guest cannot lift (RAPL power limits, NVML power-management limits). The
governor feeds `read()` into pressure as `power`/`thermal` and calls `throttle()` as a
*shape* step before it escalates to quarantine — a governed throttle that keeps the
part inside its safe envelope instead of waiting for the hardware's own thermal trip.

All writes are gated by `dry_run` (default True) and by availability; on a host without
RAPL/NVML every read degrades to 0.0 and every actuation becomes a logged no-op, so the
flow is testable anywhere. Pass `simulated={'power_w':..,'temp_c':..}` for deterministic
tests. This is a reference integration, not a hardened power daemon."""
import glob
import os


def _read_first_int(path):
    try:
        with open(path) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


class PowerController:
    """Reads host power draw (W) and temperature (°C), and caps package/GPU power.

    RAPL exposes an energy counter in microjoules at
    /sys/class/powercap/intel-rapl:0/energy_uj and a writable cap at
    .../constraint_0_power_limit_uw. hwmon may expose instantaneous power1_input (µW).
    Thermal zones live at /sys/class/thermal/thermal_zone*/temp (milli-°C)."""

    def __init__(self, dry_run=True, cfg=None, simulated=None):
        self.dry_run = dry_run
        self.cfg = cfg or {}
        self._sim = simulated
        self.rapl = self.cfg.get("rapl_domain", "/sys/class/powercap/intel-rapl:0")
        self._capped_to = None   # last applied cap fraction (for restore/inspection)

    # ---- read (host-measured ground truth) ----------------------------------------
    def _read_power_w(self):
        # prefer an instantaneous hwmon power sensor (µW -> W); best-effort.
        for p in glob.glob("/sys/class/hwmon/hwmon*/power1_input"):
            uw = _read_first_int(p)
            if uw is not None:
                return uw / 1_000_000.0
        # GPU via NVML if available
        try:
            import pynvml  # type: ignore
            pynvml.nvmlInit()
            h = pynvml.nvmlDeviceGetHandleByIndex(0)
            return pynvml.nvmlDeviceGetPowerUsage(h) / 1000.0  # mW -> W
        except Exception:
            return 0.0

    def _read_temp_c(self):
        temps = []
        for p in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
            m = _read_first_int(p)
            if m is not None:
                temps.append(m / 1000.0)
        try:
            import pynvml  # type: ignore
            pynvml.nvmlInit()
            h = pynvml.nvmlDeviceGetHandleByIndex(0)
            temps.append(float(pynvml.nvmlDeviceGetTemperature(h, pynvml.NVML_TEMPERATURE_GPU)))
        except Exception:
            pass
        return max(temps) if temps else 0.0

    def read(self):
        """Return {'power_w', 'temp_c'} — host-measured, or the simulated values."""
        if self._sim is not None:
            return {"power_w": float(self._sim.get("power_w", 0.0)),
                    "temp_c": float(self._sim.get("temp_c", 0.0))}
        return {"power_w": self._read_power_w(), "temp_c": self._read_temp_c()}

    def max_power_w(self):
        """The platform's power cap ceiling, if known (for fraction-based throttling)."""
        cap = self.cfg.get("max_power_w")
        if cap:
            return float(cap)
        uw = _read_first_int(os.path.join(self.rapl, "constraint_0_max_power_uw"))
        return uw / 1_000_000.0 if uw else None

    # ---- actuate (the shape/deny verb at the physical layer) -----------------------
    def throttle(self, fraction):
        """Cap power to `fraction` (0..1) of the platform maximum. Lower fraction = harder
        throttle; fraction<=0 floors it. Host-enforced via RAPL / NVML, un-bypassable from
        inside a guest. Returns the action plan (always, for the audit trail)."""
        fraction = 0.0 if fraction < 0 else (1.0 if fraction > 1 else float(fraction))
        self._capped_to = fraction
        mx = self.max_power_w()
        target_uw = int(mx * fraction * 1_000_000) if mx else None
        plan = {"action": "power_cap", "fraction": fraction,
                "target_w": (mx * fraction if mx else None),
                "rapl": os.path.join(self.rapl, "constraint_0_power_limit_uw"),
                "nvml_limit_w": (mx * fraction if mx else None)}
        if self.dry_run or target_uw is None:
            plan["applied"] = False
            return plan
        try:
            with open(os.path.join(self.rapl, "constraint_0_power_limit_uw"), "w") as f:
                f.write(str(target_uw))
            plan["applied"] = True
        except OSError as e:
            plan["applied"] = False
            plan["error"] = str(e)
        try:
            import pynvml  # type: ignore
            pynvml.nvmlInit()
            h = pynvml.nvmlDeviceGetHandleByIndex(0)
            pynvml.nvmlDeviceSetPowerManagementLimit(h, int(mx * fraction * 1000))  # W -> mW
            plan["nvml_applied"] = True
        except Exception:
            pass
        return plan

    def restore(self):
        """Lift the cap back to the platform maximum."""
        return self.throttle(1.0)
