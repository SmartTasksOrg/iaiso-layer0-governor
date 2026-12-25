"""Bridge to the IAIso framework (pip install iaiso  ·  github.com/SmartTasksOrg/IAISO).

This governor is the **IAIso Layer 0 (hardware/hypervisor) anchor** that IAIso's own README defers
to the operator:

    "Hardware-level enforcement. BIOS kill-switches, cryptographic attestation, and hypervisor-level
     compute caps are specified in the framework as Layer 0 anchors. The SDK integrates with those
     anchors through configuration ... rather than implementing them in Python."
    "The SDK runs inside the agent process and bounds a *cooperating* agent. An agent that executes
     arbitrary code in that process can bypass any check in this library."

The IAIso Python SDK runs *inside* the workload and bounds a cooperating agent. This governor runs
*outside* it — in the control plane, backed by Firecracker/cgroups — so it also bounds a
non-cooperating one. It reuses IAIso's own primitives so the two layers speak the same language:

  - PressureEngine / StepInput / PressureConfig  — the pressure signal and thresholds, but fed from
    HOST-measured deltas (PSI, cgroup counters) instead of agent-reported ones, so the bypass closes.
  - ConsentScope                                  — signed, scoped, expiring tokens gate admission and
    privileged lifecycle actions at the control-plane boundary.
  - AuditEvent / AuditSink                        — every Layer 0 decision emits an IAIso audit event,
    so it flows into the same SIEM sinks (Splunk, Elastic, Datadog, Loki, …).

If `iaiso` is not installed, every function degrades to a self-contained fallback so the governor
still runs; install `iaiso` to get full interop. Supported: IAIso SDK 0.4.x, Python 3.10–3.12."""
from __future__ import annotations

try:
    from iaiso.core import PressureEngine, PressureConfig, StepInput, ENFORCEMENT_STRICT
    from iaiso.audit import AuditEvent, StdoutSink, JsonlFileSink, MemorySink
    from iaiso.consent import ConsentScope, ConsentIssuer, ConsentVerifier
    HAVE_IAISO = True
except Exception:                      # SDK absent or incompatible — run standalone
    HAVE_IAISO = False
    PressureEngine = PressureConfig = StepInput = ConsentScope = ConsentIssuer = ConsentVerifier = None
    AuditEvent = None
    ENFORCEMENT_STRICT = "strict"


def _demo_config():
    """A bounded, self-consistent PressureConfig so the engine boots in permissive mode without
    IAIso's uncalibrated-defaults warning. NOT production values — calibrate against your workload
    (IAIso docs/calibration.md). Thresholds chosen so light host usage passes and sustained heavy
    host usage escalates."""
    if not HAVE_IAISO:
        return None
    return PressureConfig(
        escalation_threshold=0.6, release_threshold=0.9,
        token_coefficient=0.0002, tool_coefficient=0.002, depth_coefficient=0.05,
        dissipation_per_step=0.1, max_total_tokens=50_000_000,
        max_total_tool_calls=5_000_000, max_total_steps=1_000_000,
    )


def iaiso_version():
    if not HAVE_IAISO:
        return None
    try:
        import iaiso
        return getattr(iaiso, "__version__", "unknown")
    except Exception:
        return "unknown"


# --------------------------------------------------------------------------- pressure
class HostPressureEngine:
    """Drive an IAIso PressureEngine from HOST-measured resource deltas. The agent never supplies
    the StepInput — the control plane derives it from cgroup/PSI ground truth, which is the whole
    point of a Layer 0 anchor. Returns the IAIso StepOutcome name ('continue'/'escalate'/'reset'
    or similar) so the governor can act (throttle, quarantine, deny) out of process."""

    def __init__(self, execution_id, config=None, strict=False, audit_sink=None):
        self.execution_id = execution_id
        self._engine = None
        self._p = 0.0
        if HAVE_IAISO:
            cfg = config or _demo_config()
            # IAIso refuses STRICT mode without a calibration artifact (a deliberate safety guard).
            # Production MUST calibrate (see IAIso docs/calibration.md) and may then pass strict=True.
            mode = ENFORCEMENT_STRICT if strict else "permissive"
            try:
                self._engine = PressureEngine(cfg, execution_id, audit_sink=audit_sink,
                                              enforcement_mode=mode)
            except Exception:
                try:
                    self._engine = PressureEngine(cfg, execution_id, audit_sink=audit_sink,
                                                  enforcement_mode="permissive")
                except Exception:
                    self._engine = None   # fall back to the standalone accumulator below

    def observe(self, cpu_ms=0, io_bytes=0, nesting=0, tag="host"):
        """Map host-measured usage onto IAIso's (tokens, tool_calls, depth) pressure inputs."""
        tokens = int(cpu_ms)                 # cpu time as the token-analog
        tool_calls = int(io_bytes // 4096)   # io operations as the tool-call-analog
        depth = int(nesting)
        if HAVE_IAISO:
            out = self._engine.step(StepInput(tokens=tokens, tool_calls=tool_calls,
                                              depth=depth, tag=tag))
            return str(getattr(out, "value", out))
        # fallback: simple accumulation
        self._p += 0.001 * tokens + 0.01 * tool_calls + 0.05 * depth
        self._p *= 0.95
        return "escalate" if self._p > 1.0 else "continue"

    @property
    def pressure(self):
        return self._engine.pressure if HAVE_IAISO else self._p


# --------------------------------------------------------------------------- consent
def verify_consent(token, required_scope, verifier=None, execution_id=None):
    """Return True iff `token` is a valid IAIso consent token granting `required_scope`.
    `verifier` is a configured ConsentVerifier. Fail closed: no token / bad token / missing scope
    -> False -> no admission."""
    if not token or not (HAVE_IAISO and verifier is not None):
        return False
    try:
        scope = verifier.verify(token, execution_id=execution_id)   # raises on invalid/expired/revoked
        return scope.grants(required_scope)
    except Exception:
        return False


LAYER0_AUD = "iaiso-layer0"


def make_consent_verifier(secret=None, algorithm="HS256", issuer="iaiso", audience=LAYER0_AUD):
    """Build a ConsentVerifier. Reference posture keeps audience/execution binding optional so a
    plain scoped HS256 token verifies; tighten both in production."""
    if not (HAVE_IAISO and secret):
        return None
    try:
        return ConsentVerifier(verification_key=secret, algorithm=algorithm, issuer=issuer,
                               audience=audience, require_audience=False,
                               require_execution_binding=False)
    except Exception:
        return None


def issue_consent(secret, subject, scopes, algorithm="HS256", issuer="iaiso",
                  audience=LAYER0_AUD, ttl_seconds=3600):
    """Mint a consent token (for tests/demos and for callers that front the governor)."""
    if not (HAVE_IAISO and secret):
        return None
    try:
        iss = ConsentIssuer(signing_key=secret, algorithm=algorithm, issuer=issuer,
                            audience=audience, default_ttl_seconds=ttl_seconds)
        scope = iss.issue(subject=subject, scopes=list(scopes), ttl_seconds=ttl_seconds)
        return getattr(scope, "token", None)
    except Exception:
        return None


# --------------------------------------------------------------------------- audit interop
def make_iaiso_sink(kind="stdout", path=None):
    """Return an IAIso AuditSink so Layer 0 events land in the same pipeline as SDK events."""
    if not HAVE_IAISO:
        return None
    if kind == "jsonl" and path:
        return JsonlFileSink(path)
    if kind == "memory":
        return MemorySink()
    return StdoutSink()


def emit_iaiso_event(sink, execution_id, kind, **data):
    if HAVE_IAISO and sink is not None and AuditEvent is not None:
        import time
        try:
            sink.emit(AuditEvent(execution_id=execution_id, kind=kind, timestamp=time.time(), data=data))
            return True
        except Exception:
            return False
    return False
