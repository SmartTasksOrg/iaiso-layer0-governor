"""CLI: `python -m governor <command>`.

  selftest             run the enforcement smoke test
  status               print governor + IAIso + host-pressure status
  demo                 run a short end-to-end demo against the configured adapter (dry-run safe)
  mint SUBJECT SCOPE   mint an IAIso consent token (needs iaiso.consent_secret in config)

Config is read from $IAISO_CONFIG or ./config.yaml."""
import json
import os
import sys

from .policy import Limits
from .pressure import PressureReader
from .governor import Governor
from .adapters import get_adapter, NullAdapter
from .integrations import iaiso_bridge as iaiso


def load_config(path=None):
    path = path or os.environ.get("IAISO_CONFIG", "config.yaml")
    cfg = {}
    if os.path.exists(path):
        try:
            import yaml
            cfg = yaml.safe_load(open(path)) or {}
        except Exception:
            cfg = _mini_yaml(open(path).read())
    return cfg


def _mini_yaml(text):
    # Tiny fallback so bootstrap works before PyYAML is installed (flat top-level keys only).
    out = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].rstrip()
        if ":" in line and not line.startswith(" "):
            k, _, v = line.partition(":")
            v = v.strip()
            if v:
                out[k.strip()] = {"true": True, "false": False}.get(v, v)
    return out


def build(cfg):
    lim = Limits(**{k: v for k, v in (cfg.get("limits") or {}).items() if k in Limits.__dataclass_fields__})
    runtime = cfg.get("runtime", "null")
    dry = cfg.get("dry_run", True)
    acfg = (cfg.get("adapter") or {}).get(runtime, {})
    adapter = NullAdapter() if runtime == "null" else get_adapter(runtime, dry_run=dry, cfg=acfg)
    iacfg = cfg.get("iaiso") or {}
    return Governor(adapter, lim, PressureReader(cgroup_path=None),
                    consent_secret=iacfg.get("consent_secret") or None,
                    iaiso_audit=iacfg.get("audit_sink", "stdout"),
                    strict=cfg.get("strict", False))


def main(argv=None):
    argv = argv or sys.argv[1:]
    cmd = argv[0] if argv else "status"
    cfg = load_config()
    if cmd == "selftest":
        import subprocess
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return subprocess.call([sys.executable, os.path.join(here, "tests", "smoke.py")])
    if cmd == "mint":
        secret = (cfg.get("iaiso") or {}).get("consent_secret")
        if not secret:
            print("set iaiso.consent_secret in config.yaml first"); return 1
        tok = iaiso.issue_consent(secret, subject=argv[1], scopes=[argv[2]])
        print(tok or "iaiso not available"); return 0
    g = build(cfg)
    if cmd == "status":
        print(json.dumps(g.status(), indent=2)); return 0
    if cmd == "demo":
        secret = (cfg.get("iaiso") or {}).get("consent_secret")
        tok = iaiso.issue_consent(secret, "demo", ["env.acquire"]) if secret else None
        try:
            lease = g.request_environment("demo", "domA", consent_token=tok)
            print("granted:", lease.env_id, "epoch", lease.epoch)
            print("heartbeat:", g.heartbeat(lease.env_id, lease.token, lease.epoch, cpu_ms=10))
            g.release(lease.env_id)
            print("released. status:", json.dumps(g.status()))
        except Exception as e:
            print("demo denied:", type(e).__name__, e)
        return 0
    print(__doc__); return 1


if __name__ == "__main__":
    sys.exit(main())
