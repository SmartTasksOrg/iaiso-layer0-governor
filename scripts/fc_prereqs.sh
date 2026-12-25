#!/usr/bin/env bash
# Check a Linux host is ready to run the live Firecracker demo. Read-only; changes nothing.
ok=0; bad=0
chk(){ if eval "$2" >/dev/null 2>&1; then printf '  \033[32mOK\033[0m  %s\n' "$1"; ok=$((ok+1));
       else printf '  \033[31mNO\033[0m  %s  — %s\n' "$1" "$3"; bad=$((bad+1)); fi; }
echo "Firecracker Layer 0 — host readiness"
chk "Linux"                   '[ "$(uname -s)" = Linux ]'                 "must run on Linux"
chk "x86_64 or aarch64"       'uname -m | grep -qE "x86_64|aarch64"'      "Firecracker needs x86_64/arm64"
chk "/dev/kvm present"        '[ -e /dev/kvm ]'                           "enable virtualization / nested virt"
chk "/dev/kvm writable"       '[ -w /dev/kvm ]'                           "add your user to the kvm group"
chk "firecracker on PATH"     'command -v firecracker'                    "install from firecracker-microvm/firecracker releases"
chk "jailer on PATH"          'command -v jailer'                         "ships with Firecracker (recommended)"
chk "cgroup v2 mounted"       'mount | grep -q "cgroup2 on /sys/fs/cgroup"' "boot with unified cgroup hierarchy"
chk "PSI available"           '[ -r /proc/pressure/cpu ]'                 "kernel >=4.20 with CONFIG_PSI=y"
chk "python >=3.10"           'python3 -c "import sys;exit(0 if sys.version_info>=(3,10) else 1)"' "install Python 3.10+"
chk "iaiso installed"         'python3 -c "import iaiso"'                 "pip install iaiso (optional; fallback works)"
echo; echo "ready: $ok   missing: $bad"
[ "$bad" = 0 ] && echo "All set — run: sudo python3 scripts/fc_live_demo.py" || echo "Fix the NO items, then re-run."
exit 0
