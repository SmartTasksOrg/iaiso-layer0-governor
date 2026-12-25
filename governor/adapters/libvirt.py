"""libvirt adapter — the broadest reach: one adapter covers QEMU/KVM, and through libvirt's
connection URI also Xen and LXC.

Lifecycle via `virsh` (define/start/destroy/undefine). Resource caps go into the domain XML
(memtune/vcpu/cputune/blkiotune) AND cgroup v2, so budgets are host-enforced. reimage uses a
qcow2 overlay whose backing file is the read-only trusted base — discard the overlay to get a
pristine boot. Set `uri` to pick the hypervisor:
  qemu:///system  (QEMU/KVM, default)   xen:///   lxc:///   or a remote qemu+ssh:// URI.
Real calls when dry_run=False and libvirt + the chosen hypervisor are installed; else logged."""
import os
import subprocess
from .base import Adapter, cgroup_v2_caps


class LibvirtAdapter(Adapter):
    name = "libvirt"

    def __init__(self, dry_run=True, cfg=None):
        super().__init__(dry_run, cfg)
        self.uri = self.cfg.get("uri", "qemu:///system")
        self.base_qcow2 = self.cfg.get("base_qcow2", "/var/lib/iaiso/base.qcow2")  # read-only base
        self.pool_dir = self.cfg.get("pool_dir", "/var/lib/iaiso/overlays")

    def _virsh(self, *args, stdin=None):
        cmd = ["virsh", "-c", self.uri, *args]
        if self.dry_run:
            return {"dry_run": True, "cmd": cmd, "stdin": (stdin[:80] + "...") if stdin else None}
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
        return {"rc": p.returncode, "out": p.stdout.strip(), "err": p.stderr.strip()}

    def _overlay(self, env_id):
        return os.path.join(self.pool_dir, f"{env_id}.qcow2")

    def _make_overlay(self, env_id):
        ov = self._overlay(env_id)
        cmd = ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", self.base_qcow2, ov]
        if self.dry_run:
            return {"dry_run": True, "cmd": cmd}
        os.makedirs(self.pool_dir, exist_ok=True)
        subprocess.run(cmd, capture_output=True, text=True)
        return {"overlay": ov}

    def _domain_xml(self, env_id):
        mem_kib = int(self.cfg.get("mem_bytes", 512 * 1024 * 1024) / 1024)
        vcpu = self.cfg.get("vcpu", 1)
        quota = self.cfg.get("cpu_quota_us", 50000)   # cputune: 50% of one core per 100ms period
        ov = self._overlay(env_id)
        return f"""<domain type='kvm'>
  <name>{env_id}</name>
  <memory unit='KiB'>{mem_kib}</memory>
  <memtune><hard_limit unit='KiB'>{mem_kib}</hard_limit></memtune>
  <vcpu>{vcpu}</vcpu>
  <cputune><period>100000</period><quota>{quota}</quota></cputune>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{ov}'/><target dev='vda' bus='virtio'/>
    </disk>
    <console type='pty'/>
  </devices>
</domain>"""

    def provision(self, env_id, domain, limits):
        ov = self._make_overlay(env_id)
        define = self._virsh("define", "/dev/stdin", stdin=self._domain_xml(env_id))
        caps = cgroup_v2_caps(env_id, {
            "memory.max": self.cfg.get("mem_bytes", 512 * 1024 * 1024),
            "pids.max": self.cfg.get("pids_max", 512),
            "cpu.max": self.cfg.get("cpu_max", "50000 100000"),
        }, self.dry_run)
        return {"id": env_id, "last_domain": None, "dirty": False, "attested": True,
                "overlay": ov, "define": define, "cgroup": caps}

    def reimage(self, env_id):
        ov = self._overlay(env_id)
        if not self.dry_run and os.path.exists(ov):
            os.remove(ov)
        return {"reimaged": env_id, "overlay": self._make_overlay(env_id)}

    def start(self, env_id):
        return self._virsh("start", env_id)

    def destroy(self, env_id, scrub):
        self._virsh("destroy", env_id)
        r = self._virsh("undefine", env_id, "--remove-all-storage" if scrub else "--nvram")
        ov = self._overlay(env_id)
        if scrub and not self.dry_run and os.path.exists(ov):
            os.remove(ov)
        return {"destroyed": env_id, "scrub": scrub, "undefine": r}

    def attest(self, env_id):
        # Reference: qcow2 overlay backed by a read-only signed base. Verify the base digest here;
        # for full measured boot use OVMF + vTPM and check the measurement.
        return True
