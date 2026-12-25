"""Cloud Hypervisor adapter — the closest sibling to Firecracker.

A Rust KVM microVM with an HTTP REST API over a per-VM Unix socket. Governance maps the same way:
resource caps via cgroup v2, lifecycle via the REST API, reimage via a read-only trusted base disk
plus a throwaway overlay. Real calls when dry_run=False on Linux+KVM (x86_64/aarch64); otherwise
every action is logged. Reference shapes — verify endpoints against your Cloud Hypervisor version."""
import json
import os
import socket
from .base import Adapter, cgroup_v2_caps


class CloudHypervisorAdapter(Adapter):
    name = "cloudhypervisor"

    def __init__(self, dry_run=True, cfg=None):
        super().__init__(dry_run, cfg)
        self.base_disk = self.cfg.get("base_disk", "/var/lib/iaiso/base.raw")
        self.kernel = self.cfg.get("kernel", "/var/lib/iaiso/vmlinux")
        self.run_dir = self.cfg.get("run_dir", "/run/iaiso-ch")

    def _caps(self, env_id):
        return cgroup_v2_caps(env_id, {
            "memory.max": self.cfg.get("mem_bytes", 512 * 1024 * 1024),
            "pids.max": self.cfg.get("pids_max", 256),
            "cpu.max": self.cfg.get("cpu_max", "50000 100000"),
            "io.max": self.cfg.get("io_max", ""),
        }, self.dry_run)

    def _api(self, env_id, method, path, body=None):
        sock = os.path.join(self.run_dir, f"{env_id}.sock")
        if self.dry_run:
            return {"dry_run": True, "method": method, "path": path, "body": body}
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sock)
        payload = json.dumps(body or {})
        req = (f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
               f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n{payload}")
        s.sendall(req.encode()); resp = s.recv(65536); s.close()
        return {"raw": resp.decode(errors="replace")}

    def provision(self, env_id, domain, limits):
        overlay = os.path.join(self.run_dir, f"{env_id}.overlay.raw")
        vm = self._api(env_id, "PUT", "/api/v1/vm.create", {
            "cpus": {"boot_vcpus": self.cfg.get("vcpu", 1), "max_vcpus": self.cfg.get("vcpu", 1)},
            "memory": {"size": self.cfg.get("mem_bytes", 512 * 1024 * 1024)},
            "payload": {"kernel": self.kernel, "cmdline": "console=ttyS0 reboot=k panic=1"},
            "disks": [{"path": self.base_disk, "readonly": True},
                      {"path": overlay, "readonly": False}],
        })
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True,
                "cgroup": self._caps(env_id), "overlay": overlay, "create": vm}

    def reimage(self, env_id):
        overlay = os.path.join(self.run_dir, f"{env_id}.overlay.raw")
        if not self.dry_run and os.path.exists(overlay):
            os.remove(overlay); open(overlay, "wb").close()
        return {"reimaged": env_id, "overlay_reset": overlay}

    def start(self, env_id):
        return self._api(env_id, "PUT", "/api/v1/vm.boot")

    def destroy(self, env_id, scrub):
        self._api(env_id, "PUT", "/api/v1/vm.shutdown")
        r = self._api(env_id, "PUT", "/api/v1/vm.delete")
        overlay = os.path.join(self.run_dir, f"{env_id}.overlay.raw")
        if scrub and not self.dry_run and os.path.exists(overlay):
            os.remove(overlay)
        return {"destroyed": env_id, "scrub": scrub, "delete": r}

    def attest(self, env_id):
        # Reference: trust via a read-only, signed base disk. Verify the signature/measurement here.
        return True
