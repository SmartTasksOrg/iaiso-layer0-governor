"""Tamper-evident, append-only audit log (hash-chained).

Every governor decision is recorded here. The chain lets you detect after the fact if any entry
was edited or removed — the same property the simulation's `audit_log_intact` invariant checked,
now as a real artifact you can ship off-host for evidence."""
import hashlib
import json
import threading
import time

_GENESIS = "0" * 64


class AuditLog:
    def __init__(self, sink=None):
        self._entries = []
        self._head = _GENESIS
        self._lock = threading.Lock()
        self._sink = sink  # optional callable(dict) to stream entries off-host

    @staticmethod
    def _digest(body):
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()

    def record(self, kind, **data):
        with self._lock:
            body = {"seq": len(self._entries), "ts": time.time(), "kind": kind, **data, "prev": self._head}
            body["hash"] = self._digest(body)
            self._head = body["hash"]
            self._entries.append(body)
        if self._sink:
            try:
                self._sink(dict(body))
            except Exception:
                pass
        return body["seq"]

    def verify(self):
        prev = _GENESIS
        for e in self._entries:
            body = {k: v for k, v in e.items() if k != "hash"}
            if body["prev"] != prev or self._digest(body) != e["hash"]:
                return False
            prev = e["hash"]
        return True

    def entries(self, kind=None):
        return [dict(e) for e in self._entries if kind is None or e["kind"] == kind]

    def __len__(self):
        return len(self._entries)
