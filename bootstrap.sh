#!/usr/bin/env bash
# One-command bootstrap for the IAIso Layer 0 governor.
#
#   ./bootstrap.sh [--uploads DIR] [--prefix DIR] [--act]
#
# Reproduces a running system from the uploaded component zips listed in manifest.yaml, so it can be
# rebuilt after an environment reset. Idempotent. Defaults to dry-run (no host mutation).
#
#   --uploads DIR   where the component zips are (default: ./uploads, then /mnt/user-data/uploads)
#   --prefix  DIR   install root (default: ./_iaiso_run)
#   --act           flip config to dry_run:false after install (enforce on the real host)
#
# Untrusted zips are expanded into their own directories under the prefix; this script is never run
# from inside an extracted dir.
set -euo pipefail

UPLOADS=""; PREFIX="$(pwd)/_iaiso_run"; ACT=0
while [ $# -gt 0 ]; do case "$1" in
  --uploads) UPLOADS="$2"; shift 2;;
  --prefix)  PREFIX="$2";  shift 2;;
  --act)     ACT=1; shift;;
  *) echo "unknown arg: $1"; exit 2;;
esac; done
[ -n "$UPLOADS" ] || { for d in ./uploads /mnt/user-data/uploads; do [ -d "$d" ] && UPLOADS="$d" && break; done; }
UPLOADS="${UPLOADS:-./uploads}"
SELF="$(cd "$(dirname "$0")" && pwd)"
say(){ printf '\033[1m[bootstrap]\033[0m %s\n' "$*"; }

say "python: $(python3 --version 2>&1)"
case "$(uname -s)" in Linux) : ;; *) say "WARNING: enforcement needs Linux; pure-Python parts still run here.";; esac

mkdir -p "$PREFIX"
# 1. core: use this checked-out tree, or the governor-core zip if present
if [ -f "$SELF/governor/governor.py" ]; then
  say "core: using in-place tree at $SELF"; CORE="$SELF"
elif [ -f "$UPLOADS/iaiso-governor.zip" ]; then
  say "core: extracting iaiso-governor.zip"; mkdir -p "$PREFIX/core"
  unzip -oq "$UPLOADS/iaiso-governor.zip" -d "$PREFIX/core"
  CORE="$(dirname "$(find "$PREFIX/core" -name governor.py -path '*/governor/*' | head -1)")/.."
else
  say "ERROR: no core found (neither in-place tree nor $UPLOADS/iaiso-governor.zip)"; exit 1
fi
CORE="$(cd "$CORE" && pwd)"

# 2. python deps from manifest (iaiso + pyyaml); tolerate offline
say "installing python deps (iaiso, pyyaml) ..."
python3 -m pip install --quiet --break-system-packages iaiso==0.4.1 "pyyaml>=6" 2>/dev/null \
  || say "pip install skipped/failed (offline?) — governor still runs with its fallback parser & shim"

# 3. optional component slots
mkdir -p "$CORE/integrations" "$CORE/vendor"
for spec in "IAISO.zip:vendor/iaiso" "sprint-battle.zip:integrations/sprint-battle" \
            "dsmart-dev.zip:integrations/dsmart-dev" "atlas-forge.zip:integrations/atlas-forge"; do
  z="${spec%%:*}"; dest="${spec##*:}"
  if [ -f "$UPLOADS/$z" ]; then
    say "component: $z -> $dest"; mkdir -p "$CORE/$dest"; unzip -oq "$UPLOADS/$z" -d "$CORE/$dest"
  fi
done

# 4. optionally flip to enforcing mode
if [ "$ACT" = 1 ] && [ -f "$CORE/config.yaml" ]; then
  sed -i.bak 's/^dry_run:.*/dry_run: false/' "$CORE/config.yaml"
  say "config set to dry_run:false (ENFORCING on this host)"
fi

# 5. verify
say "verifying (selftest) ..."
( cd "$CORE" && PYTHONPATH="$CORE" python3 -m governor selftest ) && say "VERIFIED: all controls enforced" \
  || { say "selftest FAILED"; exit 1; }

say "status:"; ( cd "$CORE" && PYTHONPATH="$CORE" python3 -m governor status )
say "done. Start with:  cd '$CORE' && python3 -m governor status   (edit config.yaml, then --act to enforce)"
