# Running the governor against real Firecracker (Linux + KVM)

The selftest proves the governance logic on any OS in dry-run. This walkthrough takes **one real
Firecracker microVM** through `request → heartbeat → quarantine` with live cgroup v2 caps and real
host pressure. Everything here runs on a **Linux host with KVM**; it will not run on Windows/macOS
(no `/dev/kvm`).

## 0. Check readiness

```bash
bash scripts/fc_prereqs.sh
```

It verifies Linux, x86_64/aarch64, `/dev/kvm` (readable+writable), `firecracker` + `jailer` on PATH,
cgroup v2 mounted, PSI (`/proc/pressure/cpu`, kernel ≥4.20 `CONFIG_PSI=y`), Python ≥3.10, and iaiso.
Fix any `NO` lines before continuing.

## 1. Install Firecracker

```bash
ARCH=$(uname -m)
VER=$(curl -s https://api.github.com/repos/firecracker-microvm/firecracker/releases/latest | grep -oP '"tag_name":\s*"\K[^"]+')
curl -L "https://github.com/firecracker-microvm/firecracker/releases/download/${VER}/firecracker-${VER}-${ARCH}.tgz" | tar xz
sudo install -m0755 release-*/firecracker-* /usr/local/bin/firecracker
sudo install -m0755 release-*/jailer-*       /usr/local/bin/jailer
firecracker --version
```

Add yourself to the kvm group (then re-login): `sudo usermod -aG kvm "$USER"`.

## 2. Get a kernel + a READ-ONLY base rootfs

The provenance controls depend on the base image being **read-only and trusted**; each VM gets a
throwaway overlay on top, so "reimage" = discard the overlay.

```bash
sudo mkdir -p /var/lib/iaiso /run/iaiso
ARCH=$(uname -m)
# a known-good demo kernel + rootfs (replace with your own signed base in production)
curl -L -o /var/lib/iaiso/vmlinux \
  "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/${ARCH}/vmlinux-5.10.bin"
curl -L -o /tmp/rootfs.ext4 \
  "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/${ARCH}/ubuntu-22.04.ext4"
# make the base immutable (read-only); the governor mounts it is_read_only=true
sudo cp /tmp/rootfs.ext4 /var/lib/iaiso/base.ext4
sudo chmod 0444 /var/lib/iaiso/base.ext4
```

> Verify the current CI artifact paths against Firecracker's docs for your version — the exact URLs
> move between releases. In production, replace these with your own base image and **verify its
> signature / measured boot** in `FirecrackerAdapter.attest`.

## 3. Prepare the cgroup root

```bash
sudo mkdir -p /sys/fs/cgroup/iaiso
# (optional) delegate so a non-root service user can write the caps:
# sudo chown -R iaiso:iaiso /sys/fs/cgroup/iaiso
```

## 4. Point the config at the host and enable enforcement

Edit `config.yaml`:

```yaml
runtime: firecracker
dry_run: false            # actually boot and apply cgroup caps
adapter:
  firecracker:
    base_rootfs: /var/lib/iaiso/base.ext4
    kernel: /var/lib/iaiso/vmlinux
    run_dir: /run/iaiso
    mem_bytes: 536870912        # 512 MiB — enforced via cgroup memory.max
    cpu_max: "25000 100000"     # 25% of one core — enforced via cgroup cpu.max
    pids_max: 256
```

## 5. Run the live demo

```bash
sudo python3 scripts/fc_live_demo.py
```

It will:

1. **provision** a microVM from the read-only base + a fresh overlay, applying `memory.max`,
   `cpu.max`, `pids.max` in `/sys/fs/cgroup/iaiso/<env>/`;
2. **grant** a fenced lease (`env_id`, `epoch`, `token`);
3. **heartbeat**, reading the VM's **real** cpu pressure from its cgroup `cpu.pressure` (PSI) and
   feeding it to the IAIso `PressureEngine`;
4. when pressure crosses `pressure_cpu`, **quarantine** the VM from outside — the workload cannot
   stop it;
5. **verified teardown + scrub** (overlay discarded) if it completes without escalating.

To force the kill switch, generate CPU load **inside or against** the VM in another shell (e.g. a
busy loop) so its cgroup `cpu.pressure` climbs past 25%. You'll see `hbNN … -> {'ok': False,
'reason': 'pressure:…'}` followed by `QUARANTINED from outside the VM`.

## 6. Watch the audit trail

Set `iaiso.audit_sink: jsonl` and `audit_path: /var/log/iaiso/layer0.jsonl` in `config.yaml`, then:

```bash
tail -f /var/log/iaiso/layer0.jsonl
```

Ship it off-host (IAIso has Splunk/Elastic/Datadog/Loki sinks) so a host compromise can't erase it.

## 7. Cleanup

```bash
sudo pkill -f firecracker 2>/dev/null || true
sudo rm -rf /run/iaiso/*
sudo find /sys/fs/cgroup/iaiso -maxdepth 1 -type d -name 'env-*' -exec rmdir {} + 2>/dev/null || true
```

## Notes for production

- Run the governor under its **own service identity** (not the workload's), with the jailer dropping
  the VM's privileges — the governor must be outside the tenant's reach (Layer 0).
- Use the **jailer** for every VM (seccomp, chroot, cgroup, namespaces) rather than bare firecracker.
- Replace the demo base image with your **signed** base and implement real attestation.
- Calibrate IAIso's `PressureConfig` against measured traces, then set `strict: true`.
- Everything above applies with `runtime: cloudhypervisor` too (near-identical); `libvirt`,
  `kata`, `gvisor`, `nspawn`, `lxc`, and the WASM runtimes use their own host prerequisites.
