"""
Vulnerability intelligence cache (CISA KEV) for the investigation agents.

* Reads a local snapshot only; agents never fetch the network themselves.
* `refresh_kev_snapshot()` downloads the official CISA feed into the cache
  file. Run it from a scheduled job or by hand, not from an agent.
* Every answer carries the snapshot's source, retrieved_at and a `stale`
  flag, so a missing or old feed is visible instead of reading as "not
  exploited".
* The bundled sample snapshot uses synthetic CVE ids (CVE-2099-*) and is
  marked as a fixture: it is for tests only (KEV_ALLOW_FIXTURE=1).
"""

import json
import os
import time
from datetime import datetime, timezone

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA's own GitHub copy of the same catalogue (cisagov/kev-data, CC0), tried when cisa.gov does not answer.
KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_PATH = os.environ.get("KEV_CACHE_PATH", os.path.join(_HERE, "instance", "kev_cache.json"))
FIXTURE_PATH = os.path.join(_HERE, "sample_data", "kev_snapshot_fixture.json")
STALE_AFTER_SECONDS = 3 * 24 * 3600

_loaded = {"path": None, "mtime": None, "data": None}
_last_refresh = {"at": 0.0, "error": None}


def _load():
    # The synthetic fixture is for tests only (KEV_ALLOW_FIXTURE=1). Without a
    # downloaded cache the feed is reported unavailable, never faked.
    if os.path.exists(CACHE_PATH):
        path = CACHE_PATH
    elif os.environ.get("KEV_ALLOW_FIXTURE") == "1":
        path = FIXTURE_PATH
    else:
        return None
    if not os.path.exists(path):
        return None
    mtime = os.path.getmtime(path)
    if _loaded["path"] != path or _loaded["mtime"] != mtime:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        index = {v.get("cveID", "").upper(): v for v in raw.get("vulnerabilities", [])}
        _loaded.update(path=path, mtime=mtime, data={"meta": raw.get("_cloudshield", {}), "raw": raw, "index": index})
    return _loaded["data"]


def kev_status():
    data = _load()
    if not data:
        return {"available": False, "stale": True, "source": None, "retrieved_at": None, "count": 0}
    meta = data["meta"]
    retrieved = meta.get("retrieved_at")
    age = None
    if retrieved:
        try:
            age = time.time() - datetime.fromisoformat(retrieved.replace("Z", "+00:00")).timestamp()
        except ValueError:
            age = None
    return {
        "available": True,
        "fixture": bool(meta.get("fixture")),
        "source": meta.get("source", KEV_URL),
        "catalog_version": data["raw"].get("catalogVersion"),
        "retrieved_at": retrieved,
        "stale": age is None or age > STALE_AFTER_SECONDS,
        "count": len(data["index"]),
    }


def lookup_kev(cve_ids):
    """Return KEV matches for exact CVE ids. Never infers a match by product name."""
    data = _load()
    status = kev_status()
    matches = {}
    if data:
        for cve in cve_ids:
            entry = data["index"].get(str(cve).upper())
            if entry:
                matches[str(cve).upper()] = {
                    "vendor": entry.get("vendorProject"), "product": entry.get("product"),
                    "date_added": entry.get("dateAdded"),
                    "known_ransomware": entry.get("knownRansomwareCampaignUse"),
                    "required_action": entry.get("requiredAction"), "due_date": entry.get("dueDate"),
                    "name": entry.get("vulnerabilityName"),
                }
    return {"matches": matches, "checked": len(cve_ids), "feed": status}


def refresh_kev_snapshot(timeout=20):
    """Download the official KEV feed into the local cache (operator action)."""
    raw, used, last_exc = None, None, None
    for url in (KEV_URL, KEV_MIRROR_URL):
        try:
            resp = requests.get(url, timeout=timeout)
            resp.raise_for_status()
            raw = resp.json()
            if not isinstance(raw.get("vulnerabilities"), list):
                raise ValueError("Unexpected KEV schema")
            used = url
            break
        except (requests.RequestException, ValueError) as exc:
            raw, last_exc = None, exc
    if raw is None:
        raise last_exc
    raw["_cloudshield"] = {"source": used, "fixture": False,
                           "retrieved_at": datetime.now(timezone.utc).isoformat()}
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    tmp = CACHE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(raw, fh)
    os.replace(tmp, CACHE_PATH)
    return kev_status()


def ensure_fresh(timeout=20):
    """Refresh the cache when missing or stale. On failure keep what exists and
    report it as stale or unavailable."""
    st = kev_status()
    if st.get("available") and not st.get("stale") and not st.get("fixture"):
        return st
    if time.time() - _last_refresh["at"] < 600:  # at most one refresh attempt per 10 minutes
        st["refresh_error"] = _last_refresh.get("error")
        return st
    _last_refresh["at"] = time.time()
    _last_refresh["error"] = None
    try:
        return refresh_kev_snapshot(timeout=timeout)
    except Exception as exc:  # network, HTTP or schema error
        st = kev_status()
        st["refresh_error"] = _last_refresh["error"] = type(exc).__name__
        return st
