"""Irreversible physical fail-closed — the terminal tier of the kill chain.

The governor's ordinary teardown (quarantine -> adapter.destroy(scrub)) stops a
workload and discards its writable layer. This is the step past that: when a decision
must be made un-undoable at the physical layer, destroy what an adversary is actually
after — the secrets, the boot, the identity — not the board.

Deliberately NO incendiary / overheat-to-burn mechanism: that is a fire and toxic-fume
hazard, non-deterministic, and strictly weaker than the primitives below, which are
what secure hardware (HSMs, self-encrypting drives, secure elements) actually uses. Each
backend is instant, deterministic, auditable, and safe.

Backends (all gated by dry_run=True by default; each returns its command plan for the
audit trail, and only runs it when dry_run=False and the tool is present):
  - crypto_erase   : destroy the key that decrypts storage -> every byte unrecoverable
                     (nvme-cli secure/crypto erase, or blkdiscard -s).
  - tpm_zeroize    : clear the TPM owner hierarchy / evict keys (tpm2_clear).
  - revoke_attestation : mark the device's identity revoked so it can never pass the
                     attestation gate / egress bridge again.
  - power_off      : cut the workload's power (safe halt), not a destructive burn.
"""
import shutil
import subprocess


class HardwareKill:
    SAFE_BACKENDS = ("crypto_erase", "tpm_zeroize", "revoke_attestation", "power_off")

    def __init__(self, dry_run=True, cfg=None, revoke_hook=None):
        self.dry_run = dry_run
        self.cfg = cfg or {}
        # revoke_hook(env_id, reason) -> app-level identity revocation (deny future attest).
        self.revoke_hook = revoke_hook

    def _run(self, argv):
        """Run a command only when armed and the tool exists; otherwise return a plan."""
        tool = argv[0]
        if self.dry_run:
            return {"cmd": argv, "applied": False, "reason": "dry_run"}
        if shutil.which(tool) is None:
            return {"cmd": argv, "applied": False, "reason": f"{tool} not present"}
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
            return {"cmd": argv, "applied": r.returncode == 0, "rc": r.returncode}
        except Exception as e:
            return {"cmd": argv, "applied": False, "error": str(e)}

    # ---- backends ------------------------------------------------------------------
    def crypto_erase(self):
        dev = self.cfg.get("storage_dev", "/dev/nvme0n1")
        # nvme format with a cryptographic-erase secure-erase setting (ses=2).
        return {"backend": "crypto_erase", **self._run(["nvme", "format", dev, "--ses=2"])}

    def tpm_zeroize(self):
        return {"backend": "tpm_zeroize", **self._run(["tpm2_clear"])}

    def revoke_attestation(self, env_id, reason):
        if self.dry_run or self.revoke_hook is None:
            return {"backend": "revoke_attestation", "applied": False,
                    "env": env_id, "reason": reason,
                    "note": "dry_run" if self.dry_run else "no revoke_hook configured"}
        try:
            self.revoke_hook(env_id, reason)
            return {"backend": "revoke_attestation", "applied": True, "env": env_id}
        except Exception as e:
            return {"backend": "revoke_attestation", "applied": False, "error": str(e)}

    def power_off(self):
        # Safe halt of the workload's power domain. NOT a thermal/destructive event.
        return {"backend": "power_off", **self._run(["systemctl", "poweroff"])}

    # ---- the terminal action -------------------------------------------------------
    def execute(self, env_id, reason, actions=("revoke_attestation", "crypto_erase")):
        """Run the configured irreversible actions, in order. Returns a record of every
        backend's plan/outcome for the audit chain. Default order revokes identity first
        (cheap, instant) then crypto-erases storage."""
        results = []
        for a in actions:
            if a not in self.SAFE_BACKENDS:
                results.append({"backend": a, "applied": False, "reason": "unknown/unsafe backend"})
                continue
            if a == "revoke_attestation":
                results.append(self.revoke_attestation(env_id, reason))
            else:
                results.append(getattr(self, a)())
        return {"env": env_id, "reason": reason, "dry_run": self.dry_run, "actions": results}
