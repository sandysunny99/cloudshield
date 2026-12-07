"""
Persistence for the vulnerability pipeline.

A small JSON-file store. Gunicorn runs several worker processes, so every call
takes a file lock (where the platform has fcntl) and reloads store.json when
another process changed it; batch() groups many writes into one save. Raw scanner output
is kept byte-for-byte under evidence/<sha256>.json so every finding can be
traced to the document it came from. The folder is set by VULNPIPE_DIR and is
git-ignored: real evidence never goes into the repository.
"""

import copy
import hashlib
import json
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # Windows: one process only
    fcntl = None

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_LOCK = threading.RLock()
_DB = None
_STAMP = None      # (mtime_ns, size) of store.json when _DB was loaded or saved
_DEPTH = 0         # nesting of _locked(); the file lock is held while > 0
_DIRTY = False
_LOCK_FH = None
_COLLECTIONS = ("assets", "images", "evidence", "scan_runs", "findings", "cases", "vex", "advisories")


def now():
    return datetime.now(timezone.utc).isoformat()


def base_dir():
    return os.environ.get("VULNPIPE_DIR", os.path.join(_HERE, "instance", "vulnpipe"))


def _db_path():
    return os.path.join(base_dir(), "store.json")


def _stat():
    try:
        st = os.stat(_db_path())
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _load():
    """Return the in-memory store, reloading it if another process saved since."""
    global _DB, _STAMP
    stamp = _stat()
    if _DB is None or stamp != _STAMP:
        _DB = {c: {} for c in _COLLECTIONS}
        try:
            with open(_db_path(), encoding="utf-8") as fh:
                saved = json.load(fh)
            for c in _COLLECTIONS:
                _DB[c].update(saved.get(c, {}))
        except (OSError, ValueError):
            pass
        _STAMP = stamp
    return _DB


def _save():
    global _STAMP
    os.makedirs(base_dir(), exist_ok=True)
    tmp = _db_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(_DB, fh, default=str)
    os.replace(tmp, _db_path())
    _STAMP = _stat()


@contextmanager
def _locked():
    """Thread lock plus, at the outermost level, an exclusive lock on store.lock."""
    global _DEPTH, _DIRTY, _LOCK_FH
    with _LOCK:
        if _DEPTH == 0 and fcntl is not None:
            os.makedirs(base_dir(), exist_ok=True)
            _LOCK_FH = open(os.path.join(base_dir(), "store.lock"), "a")
            fcntl.flock(_LOCK_FH, fcntl.LOCK_EX)
        _DEPTH += 1
        try:
            yield _load()
        finally:
            _DEPTH -= 1
            if _DEPTH == 0:
                try:
                    if _DIRTY:
                        _save()
                finally:
                    _DIRTY = False
                    if _LOCK_FH is not None:
                        fcntl.flock(_LOCK_FH, fcntl.LOCK_UN)
                        _LOCK_FH.close()
                        _LOCK_FH = None


@contextmanager
def batch():
    """Group several put() calls into one locked read-modify-write and one save."""
    with _locked():
        yield


def reset(path=None):
    """Tests: point the store at an empty folder."""
    global _DB, _STAMP
    with _LOCK:
        if path:
            os.environ["VULNPIPE_DIR"] = path
        _DB, _STAMP = None, None
        _load()


def put(collection, key, value):
    global _DIRTY
    with _locked() as db:
        db[collection][key] = copy.deepcopy(value)
        _DIRTY = True
        return value


def get(collection, key):
    with _locked() as db:
        return copy.deepcopy(db[collection].get(key))


def all_items(collection):
    with _locked() as db:
        return copy.deepcopy(list(db[collection].values()))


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
