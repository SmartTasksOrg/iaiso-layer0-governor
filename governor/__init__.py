"""IAIso Layer 0 — out-of-process pressure-based resource governance for Firecracker and containers.

Also governs the physical layer: energy/thermal as a host-measured pressure dimension and a
throttle actuator (power.py), self/judge/jury trust triage as a pressure source (trust.py), and
an irreversible fail-closed terminal tier (hardware_kill.py)."""
from .governor import Governor
from .policy import Limits, Denied, Lease
from .pressure import PressureReader
from .power import PowerController
from .trust import TrustMeter, TrustResult
from .hardware_kill import HardwareKill
__all__ = ["Governor", "Limits", "Denied", "Lease", "PressureReader",
           "PowerController", "TrustMeter", "TrustResult", "HardwareKill"]
from ._version import __version__
