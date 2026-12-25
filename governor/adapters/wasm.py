"""WASM and lightweight-sandbox adapters.

WebAssembly runtimes bound work with fuel/gas and memory-page limits instead of cgroups — the
pressure analogy is exact: fuel is a hard ceiling on execution "pressure". systemd-nspawn and LXC
are OS-level sandboxes with cgroup v2 caps and a read-only base rootfs + ephemeral overlay.

Reference command shapes — flags vary by version; verify against your runtime."""
import os
import subprocess
from .base import Adapter, cgroup_v2_caps


class _CLIAdapter(Adapter):
    def _run(self, *args):
        if self.dry_run:
            return {"dry_run": True, "cmd": list(args)}
        p = subprocess.run(list(args), capture_output=True, text=True)
        return {"rc": p.returncode, "out": p.stdout.strip()[:400], "err": p.stderr.strip()[:400]}


class WasmtimeAdapter(_CLIAdapter):
    name = "wasmtime"

    def provision(self, env_id, domain, limits):
        self._module = self.cfg.get("module", "/var/lib/iaiso/app.wasm")
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True, "module": self._module}

    def reimage(self, env_id):
        return {"reimaged": env_id, "note": "wasm instances are fresh per run"}

    def start(self, env_id):
        # fuel = hard execution-pressure ceiling; memory bounded by max pages.
        return self._run("wasmtime", "run", "--fuel", str(self.cfg.get("fuel", 100_000_000)),
                         "-W", f"max-memory-size={self.cfg.get('max_memory_bytes', 256*1024*1024)}",
                         self.cfg.get("module", "/var/lib/iaiso/app.wasm"))

    def destroy(self, env_id, scrub):
        return {"destroyed": env_id, "scrub": scrub}   # nothing persists between runs

    def attest(self, env_id):
        return True   # reference: verify the module's signature / digest before running


class WasmEdgeAdapter(_CLIAdapter):
    name = "wasmedge"

    def provision(self, env_id, domain, limits):
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True}

    def reimage(self, env_id):
        return {"reimaged": env_id}

    def start(self, env_id):
        return self._run("wasmedge", f"--time-limit={self.cfg.get('time_limit_ms', 10000)}",
                         f"--gas-limit={self.cfg.get('gas_limit', 100_000_000)}",
                         f"--memory-page-limit={self.cfg.get('mem_pages', 4096)}",
                         self.cfg.get("module", "/var/lib/iaiso/app.wasm"))

    def destroy(self, env_id, scrub):
        return {"destroyed": env_id, "scrub": scrub}

    def attest(self, env_id):
        return True


class NspawnAdapter(_CLIAdapter):
    name = "nspawn"

    def __init__(self, dry_run=True, cfg=None):
        super().__init__(dry_run, cfg)
        self.base = self.cfg.get("base_rootfs", "/var/lib/iaiso/base.rootfs")

    def provision(self, env_id, domain, limits):
        caps = cgroup_v2_caps(env_id, {"memory.max": self.cfg.get("mem_bytes", 512*1024*1024),
                                       "pids.max": self.cfg.get("pids", 256),
                                       "cpu.max": self.cfg.get("cpu_max", "50000 100000")}, self.dry_run)
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True, "cgroup": caps}

    def reimage(self, env_id):
        return {"reimaged": env_id, "note": "--ephemeral gives a throwaway copy of the read-only base"}

    def start(self, env_id):
        # --ephemeral = run on a throwaway snapshot of the base (reimage by construction);
        # systemd scope properties apply the host caps.
        return self._run("systemd-nspawn", "--ephemeral", "-M", env_id, "-D", self.base,
                         f"--property=MemoryMax={self.cfg.get('mem_bytes', 512*1024*1024)}",
                         f"--property=CPUQuota={self.cfg.get('cpu_quota_pct', 50)}%",
                         f"--property=TasksMax={self.cfg.get('pids', 256)}",
                         "--boot")

    def destroy(self, env_id, scrub):
        return self._run("machinectl", "terminate", env_id)

    def attest(self, env_id):
        return True   # reference: verify the base rootfs digest


class LxcAdapter(_CLIAdapter):
    name = "lxc"

    def provision(self, env_id, domain, limits):
        r = self._run("lxc-create", "-n", env_id, "-t", self.cfg.get("template", "download"))
        caps = cgroup_v2_caps(env_id, {"memory.max": self.cfg.get("mem_bytes", 512*1024*1024),
                                       "pids.max": self.cfg.get("pids", 256),
                                       "cpu.max": self.cfg.get("cpu_max", "50000 100000")}, self.dry_run)
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True,
                "create": r, "cgroup": caps}

    def reimage(self, env_id):
        self._run("lxc-destroy", "-n", env_id, "-f")
        return self.provision(env_id, None, None)

    def start(self, env_id):
        return self._run("lxc-start", "-n", env_id, "-d")

    def destroy(self, env_id, scrub):
        return self._run("lxc-destroy", "-n", env_id, "-f")

    def attest(self, env_id):
        return True
