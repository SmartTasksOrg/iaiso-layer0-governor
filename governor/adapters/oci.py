"""OCI sandbox-runtime adapters: Kata Containers (microVM-backed) and gVisor (runsc).

Both are OCI runtimes selected with the container engine's `--runtime` flag, so they reuse the same
resource caps and lifecycle as the Docker/Podman adapters — only the isolation boundary differs
(Kata = a real microVM per container; gVisor = a user-space kernel). This gives VM-grade isolation
through the familiar container path. Verify the runtime name registered on your host."""
from .docker import DockerAdapter


class OCIRuntimeAdapter(DockerAdapter):
    """Docker/Podman with a pluggable OCI runtime. `engine` = docker|podman, `runtime` = the
    registered runtime name."""
    name = "oci"
    runtime = None

    def __init__(self, dry_run=True, cfg=None):
        super().__init__(dry_run, cfg)
        self.cli = self.cfg.get("engine", "docker")
        self.runtime = self.cfg.get("runtime", self.runtime)

    def provision(self, env_id, domain, limits):
        args = [
            "create", "--name", env_id,
            "--memory", self.cfg.get("memory", "512m"),
            "--cpus", str(self.cfg.get("cpus", 0.5)),
            "--pids-limit", str(self.cfg.get("pids", 256)),
            "--read-only", "--tmpfs", "/tmp",
            "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
        ]
        if self.runtime:
            args += ["--runtime", self.runtime]
        args += [self.image, "sleep", "infinity"]
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True,
                "runtime": self.runtime, "create": self._run(*args)}


class KataAdapter(OCIRuntimeAdapter):
    name = "kata"
    runtime = "kata-runtime"   # or "io.containerd.kata.v2" under containerd


class GvisorAdapter(OCIRuntimeAdapter):
    name = "gvisor"
    runtime = "runsc"
