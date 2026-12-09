"""
Persistence for the vulnerability pipeline.

Two backends:

* SQL, when VULNPIPE_DATABASE_URL (or a Postgres DATABASE_URL) is set, for example a
  Render or Neon Postgres URL. Items and raw evidence live in two tables, so
  data survives restarts and redeploys. Any SQLAlchemy URL works; tests use
  SQLite.
* Otherwise a small JSON-file store. Gunicorn runs several worker processes, so every call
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
_ENGINE = None
_ENGINE_URL = None
_TLS = threading.local()   # .conn: the open transaction inside batch() (SQL backend)
_COLLECTIONS = ("assets", "images", "evidence", "scan_runs", "findings", "cases", "vex", "advisories",
                "cve_records", "epss", "intel_sources")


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


# ── SQL backend ───────────────────────────────────────────────────────────

def database_url():
    url = os.environ.get("VULNPIPE_DATABASE_URL") or ""
    if not url and os.environ.get("DATABASE_URL", "").startswith(("postgres://", "postgresql")):
        url = os.environ["DATABASE_URL"]  # the app's own Postgres; the tables are prefixed vulnpipe_
    url = url.replace("{dir}", base_dir())  # tests: one SQLite file per store folder
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def backend():
    return "sql" if database_url() else "json"


def _sql():
    """Return (engine, items table, evidence table) or None when no database is configured."""
    global _ENGINE, _ENGINE_URL, _TABLES
    url = database_url()
    if not url:
        return None
    if _ENGINE is None or _ENGINE_URL != url:
        import sqlalchemy as sa
        meta = sa.MetaData()
        items = sa.Table("vulnpipe_items", meta,
                         sa.Column("collection", sa.String(32), primary_key=True),
                         sa.Column("key", sa.String(512), primary_key=True),
                         sa.Column("value", sa.Text, nullable=False),
                         sa.Column("updated_at", sa.String(40), nullable=False))
        ev = sa.Table("vulnpipe_evidence", meta,
                      sa.Column("sha256", sa.String(64), primary_key=True),
                      sa.Column("data", sa.LargeBinary, nullable=False),
                      sa.Column("stored_at", sa.String(40), nullable=False))
        engine = sa.create_engine(url, pool_pre_ping=True, future=True)
        meta.create_all(engine)
        _ENGINE, _ENGINE_URL, _TABLES = engine, url, (items, ev)
    return (_ENGINE,) + _TABLES


_TABLES = None


@contextmanager
def _conn():
    """The batch's open transaction, or a new one for a single call."""
    conn = getattr(_TLS, "conn", None)
    if conn is not None:
        yield conn
        return
    engine = _sql()[0]
    with engine.begin() as c:
        yield c


def _upsert(conn, table, values, keys):
    import sqlalchemy as sa
    name = conn.dialect.name
    if name in ("postgresql", "sqlite"):
        mod = __import__(f"sqlalchemy.dialects.{name}", fromlist=["insert"])
        stmt = mod.insert(table).values(**values)
        stmt = stmt.on_conflict_do_update(index_elements=keys,
                                          set_={k: v for k, v in values.items() if k not in keys})
        conn.execute(stmt)
        return
    cond = sa.and_(*[table.c[k] == values[k] for k in keys])
    if conn.execute(sa.update(table).where(cond).values(**values)).rowcount == 0:
        conn.execute(sa.insert(table).values(**values))


def _sql_put(collection, key, value):
    _, items, _ = _sql()
    with _conn() as c:
        _upsert(c, items, {"collection": collection, "key": str(key),
                           "value": json.dumps(value, default=str), "updated_at": now()},
                ["collection", "key"])


def _sql_get(collection, key):
    import sqlalchemy as sa
    _, items, _ = _sql()
    with _conn() as c:
        row = c.execute(sa.select(items.c.value).where(items.c.collection == collection,
                                                       items.c.key == str(key))).first()
    return json.loads(row[0]) if row else None


def _sql_all(collection):
    import sqlalchemy as sa
    _, items, _ = _sql()
    with _conn() as c:
        rows = c.execute(sa.select(items.c.value).where(items.c.collection == collection)
                         .order_by(items.c.key)).all()
    return [json.loads(r[0]) for r in rows]


def _sql_save_evidence(digest, raw_bytes):
    import sqlalchemy as sa
    _, _, ev = _sql()
    with _conn() as c:
        if c.execute(sa.select(ev.c.sha256).where(ev.c.sha256 == digest)).first() is None:
            c.execute(sa.insert(ev).values(sha256=digest, data=raw_bytes, stored_at=now()))


def _sql_read_evidence(digest):
    import sqlalchemy as sa
    _, _, ev = _sql()
    with _conn() as c:
        row = c.execute(sa.select(ev.c.data).where(ev.c.sha256 == digest)).first()
    return bytes(row[0]) if row else None


@contextmanager
def batch():
    """Group several put() calls: one transaction (SQL) or one locked save (JSON)."""
    if _sql() is None:
        with _locked():
            yield
        return
    if getattr(_TLS, "conn", None) is not None:
        yield
        return
    with _sql()[0].begin() as c:
        _TLS.conn = c
        try:
            yield
        finally:
            _TLS.conn = None


def reset(path=None):
    """Tests: point the store at an empty folder."""
    global _DB, _STAMP, _ENGINE, _ENGINE_URL
    with _LOCK:
        if path:
            os.environ["VULNPIPE_DIR"] = path
        _DB, _STAMP = None, None
        if _ENGINE is not None:
            _ENGINE.dispose()
        _ENGINE = _ENGINE_URL = None
        if _sql() is None:
            _load()


def put(collection, key, value):
    global _DIRTY
    if _sql() is not None:
        _sql_put(collection, key, value)
        return value
    with _locked() as db:
        db[collection][key] = copy.deepcopy(value)
        _DIRTY = True
        return value


def get(collection, key):
    if _sql() is not None:
        return _sql_get(collection, key)
    with _locked() as db:
        return copy.deepcopy(db[collection].get(key))


def all_items(collection):
    if _sql() is not None:
        return _sql_all(collection)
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
    if _sql() is not None:
        _sql_save_evidence(digest, raw_bytes)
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
        data = _sql_read_evidence(evidence_id) if _sql() is not None else None
        if data is None:
            return None
    if hashlib.sha256(data).hexdigest() != evidence_id:
        return None  # tampered or truncated: do not use
    return data


def evidence_path(evidence_id):
    """A local file holding the evidence, written from the database if needed (Grype reads the SBOM from disk)."""
    data = read_evidence(evidence_id)
    if data is None:
        return None
    path = os.path.join(base_dir(), "evidence", evidence_id + ".json")
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
    return path
