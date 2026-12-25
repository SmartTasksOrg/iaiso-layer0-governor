"""Docker & Podman adapters. Same governance, container runtimes. Resource budgets map to
--memory/--cpus/--pids-limit; reimage maps to recreating from a trusted image tag; scrub maps to
--rm plus removing any named volume. Podman is Docker-CLI-compatible here, so it subclasses."""
import subprocess
from .base import Adapter


class DockerAdapter(Adapter):
    name = "docker"
    cli = "docker"

    def __init__(self, dry_run=True, cfg=None):
        super().__init__(dry_run, cfg)
        self.image = self.cfg.get("image", "iaiso/base:trusted")

    def _run(self, *args):
        cmd = [self.cli, *args]
        if self.dry_run:
            return {"dry_run": True, "cmd": cmd}
        p = subprocess.run(cmd, capture_output=True, text=True)
        return {"rc": p.returncode, "out": p.stdout.strip(), "err": p.stderr.strip()}

    def provision(self, env_id, domain, limits):
        res = self._run(
            "create", "--name", env_id,
            "--memory", self.cfg.get("memory", "512m"),
            "--cpus", str(self.cfg.get("cpus", 0.5)),
            "--pids-limit", str(self.cfg.get("pids", 256)),
            "--read-only",                                   # root fs read-only (reimage-friendly)
            "--tmpfs", "/tmp",
            "--security-opt", "no-new-privileges",
            "--cap-drop", "ALL",
            self.image, "sleep", "infinity",
        )
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True, "create": res}

    def reimage(self, env_id):
        self._run("rm", "-f", env_id)
        return self.provision(env_id, None, None)

    def start(self, env_id):
        return self._run("start", env_id)

    def destroy(self, env_id, scrub):
        r = self._run("rm", "-f", env_id)
        if scrub:
            self._run("volume", "rm", "-f", f"{env_id}-data")
        return {"destroyed": env_id, "scrub": scrub, "rm": r}

    def attest(self, env_id):
        # Reference: verify the image digest matches a pinned, signed digest (docker trust / cosign).
        return True


class PodmanAdapter(DockerAdapter):
    name = "podman"
    cli = "podman"
