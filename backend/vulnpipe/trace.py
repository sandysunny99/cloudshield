"""
Append-only, hash-chained case events.

Each event carries the hash of the previous one, so editing, deleting or
reordering a stored event breaks verification. Without an external signed
checkpoint this detects tampering of a copy; it cannot stop someone who can
rewrite the whole chain, and it cannot detect truncation of the newest events.
"""

import hashlib
import json
import uuid
from datetime import datetime, timezone


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def digest(obj):
    return hashlib.sha256(_canon(obj).encode()).hexdigest()


class TraceLog:
    def __init__(self, trace_id):
        self.trace_id = trace_id
        self.events = []

    def add(self, actor, kind, parents=None, **fields):
        prev = self.events[-1]["hash"] if self.events else "0" * 64
        ev = {"seq": len(self.events) + 1, "event_id": uuid.uuid4().hex[:16], "trace_id": self.trace_id,
              "parents": parents or ([self.events[-1]["event_id"]] if self.events else []),
              "actor": actor, "kind": kind, "at": datetime.now(timezone.utc).isoformat(), "prev_hash": prev}
        ev.update(fields)
        ev["hash"] = digest({k: v for k, v in ev.items() if k != "hash"})
        self.events.append(ev)
        return ev


def verify(events):
    prev = "0" * 64
    for i, ev in enumerate(events, start=1):
        body = {k: v for k, v in ev.items() if k != "hash"}
        if ev.get("seq") != i or ev.get("prev_hash") != prev or digest(body) != ev.get("hash"):
            return {"intact": False, "first_bad_seq": i}
        prev = ev["hash"]
    return {"intact": True, "events": len(events),
            "limits": "Detects edits, deletions and reordering; not truncation of the newest events."}
