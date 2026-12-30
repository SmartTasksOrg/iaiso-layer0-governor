"""Host-measured resource pressure — the ground truth the governor acts on.

Pressure-based governance means decisions are driven by what the host/kernel actually observes
(PSI stall pressure and cgroup counters), never by what a guest reports about itself. This is the
direct lesson from the telemetry audit: a root guest can forge its own metrics, so authority
decisions must read kernel-side ground truth.

PSI (Pressure Stall Information) lives in /proc/pressure/{cpu,memory,io} and, per-cgroup, in
<cgroup>/{cpu,memory,io}.pressure. The 'avg10' field is the share of the last 10s that tasks
stalled waiting for that resource — a direct, forgery-resistant congestion signal."""
import os


def _read_psi(path):
    """Return {'some_avg10':float,'full_avg10':float} from a PSI file, or {} if unavailable."""
    out = {}
    try:
        with open(path) as f:
            for line in f:
                parts = line.split()
                tag = parts[0]  # 'some' or 'full'
                for kv in parts[1:]:
                    k, _, v = kv.partition("=")
                    if k == "avg10":
                        out[f"{tag}_avg10"] = float(v)
    except (OSError, ValueError):
        pass
    return out


class PressureReader:
    """Reads global and optional per-cgroup pressure. All values are percentages 0..100."""

    def __init__(self, cgroup_path=None, host_root="/proc/pressure", simulated=None,
                 power_controller=None):
        self.cgroup_path = cgroup_path
        self.host_root = host_root
        self._sim = simulated  # for tests: dict like {'cpu':12.0,'memory':3.0,'io':40.0,'power':90,'thermal':85}
        # Optional energy/thermal source (governor/power.py). When present, read() also
        # reports host-measured 'power' (W) and 'thermal' (°C) alongside the PSI signals,
        # so the same fail-closed admission can gate on the physical layer.
        self.power_controller = power_controller

    def read(self):
        if self._sim is not None:
            return dict(self._sim)
        base = self.cgroup_path or None
        res = {}
        for r in ("cpu", "memory", "io"):
            if base:
                psi = _read_psi(os.path.join(base, f"{r}.pressure"))
            else:
                psi = _read_psi(os.path.join(self.host_root, r))
            # 'full' = everyone stalled (memory/io have it); fall back to 'some' (cpu only has some)
            res[r] = psi.get("full_avg10", psi.get("some_avg10", 0.0))
        if self.power_controller is not None:
            pw = self.power_controller.read()
            res["power"] = pw.get("power_w", 0.0)      # watts
            res["thermal"] = pw.get("temp_c", 0.0)     # °C
        return res

    def set_simulated(self, values):
        self._sim = dict(values) if values is not None else None


def over_pressure(values, limits):
    """Return the list of resources whose pressure exceeds its configured limit."""
    return [r for r, v in values.items() if limits.get(r) is not None and v > limits[r]]
