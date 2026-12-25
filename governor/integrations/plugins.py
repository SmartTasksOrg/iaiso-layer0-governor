"""Plugin system for third-party integrations (sprint-battle, dsmart-dev, atlas-forge, …).

A plugin is any Python module, placed under one of the search dirs (default: ./integrations/<name>/),
that exposes a top-level `register(registry)` function. It calls the registry to add hooks at the
four extension points the governor exposes:

    def register(reg):
        reg.on_admit(my_admit_check)        # veto admission: return a reason string to deny, or None
        reg.add_pressure(my_pressure)       # contribute extra pressure per heartbeat (float)
        reg.on_lifecycle(my_lifecycle)      # observe grant / release / quarantine
        reg.on_event(my_event)              # receive every audit event (kind, data)

Hook signatures:
    on_admit(principal, domain, env_id, ctx)  -> str|None   # str = deny reason
    add_pressure(env_id, host)                -> float       # extra pressure (host = dict of deltas)
    on_lifecycle(event, env_id, info)         -> None        # event in {grant,release,quarantine}
    on_event(kind, data)                      -> None

Plugins are optional and isolated: an import error or a hook exception is logged and skipped, never
fatal. Drop a component's zip into its integrations/<name>/ slot (bootstrap.sh does this) and expose
`register` — no core changes needed. To wire sprint-battle / dsmart-dev / atlas-forge, give each a
small `register()` that maps its own API onto these hooks (see integrations/example/)."""
import importlib
import importlib.util
import os
import sys
import traceback


class PluginRegistry:
    def __init__(self, logger=None):
        self._admit = []
        self._pressure = []
        self._lifecycle = []
        self._event = []
        self.loaded = []
        self._log = logger or (lambda *a: None)

    # registration API (called by a plugin's register())
    def on_admit(self, fn): self._admit.append(fn)
    def add_pressure(self, fn): self._pressure.append(fn)
    def on_lifecycle(self, fn): self._lifecycle.append(fn)
    def on_event(self, fn): self._event.append(fn)

    # invocation API (called by the governor)
    def veto_admit(self, principal, domain, env_id, ctx):
        for fn in self._admit:
            try:
                reason = fn(principal, domain, env_id, ctx)
                if reason:
                    return str(reason)
            except Exception as e:
                self._log("plugin on_admit error", repr(e))
        return None

    def extra_pressure(self, env_id, host):
        total = 0.0
        for fn in self._pressure:
            try:
                total += float(fn(env_id, host) or 0.0)
            except Exception as e:
                self._log("plugin pressure error", repr(e))
        return total

    def lifecycle(self, event, env_id, info):
        for fn in self._lifecycle:
            try:
                fn(event, env_id, info)
            except Exception as e:
                self._log("plugin lifecycle error", repr(e))

    def event(self, kind, data):
        for fn in self._event:
            try:
                fn(kind, data)
            except Exception as e:
                self._log("plugin event error", repr(e))


def load_plugins(search_dirs=("integrations",), module_names=("iaiso_layer0_plugin", "plugin"),
                 logger=None):
    """Discover and register plugins. Looks in each <search_dir>/<name>/ for a module named in
    `module_names` (or a top-level <name>.py) that defines register(registry)."""
    reg = PluginRegistry(logger)
    log = logger or (lambda *a: None)
    for base in search_dirs:
        if not os.path.isdir(base):
            continue
        for entry in sorted(os.listdir(base)):
            path = os.path.join(base, entry)
            mod = None
            if os.path.isdir(path):
                if path not in sys.path:
                    sys.path.insert(0, path)
                for name in module_names:
                    if os.path.exists(os.path.join(path, name + ".py")) or \
                       os.path.isdir(os.path.join(path, name)):
                        mod = _safe_import(name, log)
                        if mod:
                            break
            elif entry.endswith(".py") and entry != "__init__.py":
                mod = _safe_import_path(path, log)
            if mod and hasattr(mod, "register"):
                try:
                    mod.register(reg)
                    reg.loaded.append(entry)
                    log("plugin loaded", entry)
                except Exception:
                    log("plugin register failed", entry, traceback.format_exc().splitlines()[-1])
    return reg


def _safe_import(name, log):
    try:
        return importlib.import_module(name)
    except Exception:
        log("plugin import failed", name)
        return None


def _safe_import_path(path, log):
    try:
        spec = importlib.util.spec_from_file_location(os.path.basename(path)[:-3], path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        log("plugin import failed", path)
        return None
