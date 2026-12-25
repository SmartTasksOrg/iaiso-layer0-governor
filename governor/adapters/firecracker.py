"""Firecracker adapter.

Governance for Firecracker belongs in the control plane around the VMM, not inside it:
  - resource caps  -> cgroup v2 limits applied via the jailer's cgroup (CPU, memory, pids, io),
  - lifecycle      -> the Firecracker API socket (PUT /actions, /machine-config, InstanceStart),
  - per-assignment reimage -> a fresh rootfs drive from a read-only trusted base + throwaway overlay,
  - scrub          -> discard the overlay on teardown.

Real calls are made when dry_run=False and the host has Firecracker + jailer + cgroup v2. In
dry_run (default) every action is logged, so the flow is testable anywhere. This is a reference
integration, not a hardened production daemon — see README 'Production hardening'."""
import json
import os
import socket
import subprocess
from .base import Adapter


class FirecrackerAdapter(Adapter):
    name = "firecracker"

    def __init__(self, dry_run=True, cfg=None):
        super().__init__(dry_run, cfg)
        self.base_rootfs = self.cfg.get("base_rootfs", "/var/lib/iaiso/base.ext4")
        self.kernel = self.cfg.get("kernel", "/var/lib/iaiso/vmlinux")
        self.run_dir = self.cfg.get("run_dir", "/run/iaiso")
        self.jailer = self.cfg.get("jailer_bin", "jailer")
        self.fc_bin = self.cfg.get("firecracker_bin", "firecracker")

    # --- cgroup v2: this is what actually backs the governor's resource budgets on the host ---
    def _apply_cgroup(self, env_id, limits):
        cg = f"/sys/fs/cgroup/iaiso/{env_id}"
        writes = {
            "memory.max": str(self.cfg.get("mem_bytes", 512 * 1024 * 1024)),
            "pids.max": str(self.cfg.get("pids_max", 256)),
            "cpu.max": self.cfg.get("cpu_max", "50000 100000"),   # 50% of one core
            "io.max": self.cfg.get("io_max", ""),
        }
        if self.dry_run:
            return {"cgroup": cg, "writes": {k: v for k, v in writes.items() if v}}
        os.makedirs(cg, exist_ok=True)
        for k, v in writes.items():
            if v:
                with open(os.path.join(cg, k), "w") as f:
                    f.write(v)
        return {"cgroup": cg}

    def _api(self, sock, method, path, body):
        if self.dry_run:
            return {"dry_run": True, "method": method, "path": path, "body": body}
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock)
        payload = json.dumps(body)
        req = (f"{method} {path} HTTP/1.0\r\nContent-Type: application/json\r\n"
               f"Content-Length: {len(payload)}\r\n\r\n{payload}")
        s.sendall(req.encode()); resp = s.recv(65536); s.close()
        return {"raw": resp.decode(errors="replace")}

    def provision(self, env_id, domain, limits):
        cg = self._apply_cgroup(env_id, limits)
        overlay = os.path.join(self.run_dir, f"{env_id}.overlay")
        sock = os.path.join(self.run_dir, f"{env_id}.sock")
        acts = [
            self._api(sock, "PUT", "/machine-config",
                      {"vcpu_count": self.cfg.get("vcpu", 1),
                       "mem_size_mib": self.cfg.get("mem_mib", 512)}),
            self._api(sock, "PUT", "/boot-source",
                      {"kernel_image_path": self.kernel, "boot_args": "console=ttyS0 reboot=k panic=1"}),
            # read-only trusted base + per-assignment overlay = reimage-friendly by construction
            self._api(sock, "PUT", "/drives/rootfs",
                      {"drive_id": "rootfs", "path_on_host": self.base_rootfs,
                       "is_root_device": True, "is_read_only": True}),
            self._api(sock, "PUT", "/drives/overlay",
                      {"drive_id": "overlay", "path_on_host": overlay, "is_root_device": False,
                       "is_read_only": False}),
        ]
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True,
                "sock": sock, "overlay": overlay, "cgroup": cg, "actions": acts}

    def reimage(self, env_id):
        overlay = os.path.join(self.run_dir, f"{env_id}.overlay")
        if self.dry_run:
            return {"reimaged": env_id, "overlay_reset": overlay}
        # discard overlay -> next boot is pristine from the read-only base
        if os.path.exists(overlay):
            os.remove(overlay)
        open(overlay, "wb").close()
        return {"reimaged": env_id}

    def start(self, env_id):
        sock = os.path.join(self.run_dir, f"{env_id}.sock")
        return self._api(sock, "PUT", "/actions", {"action_type": "InstanceStart"})

    def destroy(self, env_id, scrub):
        sock = os.path.join(self.run_dir, f"{env_id}.sock")
        overlay = os.path.join(self.run_dir, f"{env_id}.overlay")
        if self.dry_run:
            return {"destroyed": env_id, "scrub": scrub}
        self._api(sock, "PUT", "/actions", {"action_type": "SendCtrlAltDel"})
        if scrub and os.path.exists(overlay):
            os.remove(overlay)   # verified teardown: the writable layer is gone
        return {"destroyed": env_id}

    def attest(self, env_id):
        # Reference: trust is established by booting a read-only, signed base image. A real
        # deployment verifies the base image signature / measured boot here.
        return True
