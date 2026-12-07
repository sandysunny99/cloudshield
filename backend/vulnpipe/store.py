"""
Persistence for the vulnerability pipeline.

A small JSON-file store (one process, guarded by a lock). Raw scanner output
is kept byte-for-byte under evidence/<sha256>.json so every finding can be
traced to the document it came from. The folder is set by VULNPIPE_DIR and is
git-ignored: real evidence never goes into the repository.
"""

import copy
import hashlib
import json
import os
import threading
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_LOCK = threading.RLock()
_DB = None
_COLLECTIONS = ("assets", "images", "evidence", "scan_runs", "findings", "cases", "vex", "advisories")


def now():
    return datetime.now(timezone.utc).isoformat()


def base_dir():
    return os.environ.get("VULNPIPE_DIR", os.path.join(_HERE, "instance", "vulnpipe"))


def _db_path():
    return os.path.join(base_dir(), "store.json")


def _load():
    global _DB
    if _DB is None:
        _DB = {c: {} for c in _COLLECTIONS}
        try:
            with open(_db_path(), encoding="utf-8") as fh:
                saved = json.load(fh)
            for c in _COLLECTIONS:
                _DB[c].update(saved.get(c, {}))
        except (OSError, ValueError):
            pass
    return _DB


def _save():
    os.makedirs(base_dir(), exist_ok=True)
    tmp = _db_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(_DB, fh, default=str)
    os.replace(tmp, _db_path())


def reset(path=None):
    """Tests: point the store at an empty folder."""
    global _DB
    with _LOCK:
        if path:
            os.environ["VULNPIPE_DIR"] = path
        _DB = None
        _load()


def put(collection, key, value):
    with _LOCK:
        _load()[collection][key] = copy.deepcopy(value)
        _save()
        return value


def get(collection, key):
    with _LOCK:
        v = _load()[collection].get(key)
        return copy.deepcopy(v)


def all_items(collection):
    with _LOCK:
        return copy.deepcopy(list(_load()[collection].values()))


def all_findings():
    return all_items("findings")


def save_evidence(raw_bytes, kind, tool, tool_version, target_image_id, provenance, collected_at=None, extra=None):
    """Store raw bytes once, keyed by their SHA-256. Returns the evidence record."""
    digest = hashlib.sha256(raw_bytes).hexdigest()
    ev_dir = os.path.join(base_dir(), "evidence")
    os.makedirs(ev_dir, exist_ok=True)
    path = os.path.join(ev_dir, digest + ".json")
    if not os.path.exists(path):
        with open(path, "wb") as fh:
            fh.write(raw_bytes)
    record = {"evidence_id": digest, "sha256": digest, "kind": kind, "tool": tool,
              "tool_version": tool_version, "target_image_id": target_image_id,
              "provenance": provenance, "collected_at": collected_at or now(),
              "stored_at": now(), "bytes": len(raw_bytes)}
    if extra:
        record.update(extra)
    put("evidence", digest, record)
    return record


def read_evidence(evidence_id):
    if not evidence_id or not all(c in "0123456789abcdef" for c in evidence_id) or len(evidence_id) != 64:
        return None
    path = os.path.join(base_dir(), "evidence", evidence_id + ".json")
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if hashlib.sha256(data).hexdigest() != evidence_id:
        return None  # tampered or truncated: do not use
    return data
